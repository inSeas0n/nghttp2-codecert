/*
 * Nghttp2CodeCert — Live C11 ASan+UBSan Parity & Witness Harness for libnghttp2 (v1.72.0)
 * Boundary tier: pure_public_api (#include <nghttp2/nghttp2.h> only; 0 internal headers, 0 .c TU includes)
 * Covers: H01, H03, H04, H05, H06, M01, M02 (140/160 golden vectors + 7/8 CVE-reintro witnesses)
 */
#define _POSIX_C_SOURCE 200809L

#include <nghttp2/nghttp2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static const uint8_t CLIENT_PREFACE[24] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/* Minimal valid HPACK GET / http localhost (14 bytes) */
static const uint8_t HPACK_GET_REQ[14] = {
    0x82, 0x84, 0x86, 0x01, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't'
};

/* Split HPACK blocks for HEADERS + CONTINUATION testing */
static const uint8_t HPACK_PART_START[3] = {0x82, 0x84, 0x86};
static const uint8_t HPACK_PART_CONT[5] = {0x00, 0x01, 'x', 0x01, '1'};
static const uint8_t HPACK_PART_END[11] = {
    0x01, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't'
};

static size_t put_frame_hd(uint8_t *dst, uint32_t len24, uint8_t type, uint8_t flags, uint32_t sid) {
  dst[0] = (uint8_t)((len24 >> 16) & 0xFFu);
  dst[1] = (uint8_t)((len24 >> 8) & 0xFFu);
  dst[2] = (uint8_t)(len24 & 0xFFu);
  dst[3] = type;
  dst[4] = flags;
  dst[5] = (uint8_t)((sid >> 24) & 0x7Fu);
  dst[6] = (uint8_t)((sid >> 16) & 0xFFu);
  dst[7] = (uint8_t)((sid >> 8) & 0xFFu);
  dst[8] = (uint8_t)(sid & 0xFFu);
  return 9;
}

static void put_u32_be(uint8_t *dst, uint32_t v) {
  dst[0] = (uint8_t)((v >> 24) & 0xFFu);
  dst[1] = (uint8_t)((v >> 16) & 0xFFu);
  dst[2] = (uint8_t)((v >> 8) & 0xFFu);
  dst[3] = (uint8_t)(v & 0xFFu);
}

static void put_u16_be(uint8_t *dst, uint16_t v) {
  dst[0] = (uint8_t)((v >> 8) & 0xFFu);
  dst[1] = (uint8_t)(v & 0xFFu);
}

/* Drain outbound frames from session and report if any GOAWAY (type 0x07) was emitted. */
static int drain_check_goaway(nghttp2_session *session, uint32_t *last_err_code_out) {
  int saw_goaway = 0;
  for (int iter = 0; iter < 64; ++iter) {
    const uint8_t *data = NULL;
    nghttp2_ssize n = nghttp2_session_mem_send2(session, &data);
    if (n <= 0) {
      break;
    }
    size_t off = 0;
    while (off + 9 <= (size_t)n) {
      uint32_t flen = ((uint32_t)data[off] << 16) | ((uint32_t)data[off + 1] << 8) | (uint32_t)data[off + 2];
      uint8_t ftype = data[off + 3];
      if (ftype == NGHTTP2_GOAWAY && off + 17 <= (size_t)n) {
        saw_goaway = 1;
        if (last_err_code_out) {
          *last_err_code_out = ((uint32_t)data[off + 13] << 24) |
                               ((uint32_t)data[off + 14] << 16) |
                               ((uint32_t)data[off + 15] << 8) |
                               (uint32_t)data[off + 16];
        }
      }
      if (off + 9 + flen > (size_t)n) {
        break;
      }
      off += 9 + flen;
    }
  }
  return saw_goaway;
}

static int feed_client_preface_and_settings(nghttp2_session *session) {
  uint8_t buf[33];
  memcpy(buf, CLIENT_PREFACE, 24);
  put_frame_hd(buf + 24, 0, NGHTTP2_SETTINGS, NGHTTP2_FLAG_NONE, 0);
  nghttp2_ssize rv = nghttp2_session_mem_recv2(session, buf, sizeof(buf));
  return rv == (nghttp2_ssize)sizeof(buf) ? 0 : -1;
}

static int send_server_settings_and_ack(nghttp2_session *session, uint16_t id, uint32_t val) {
  nghttp2_settings_entry iv[1] = {{(int32_t)id, val}};
  if (nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, iv, 1) != 0) {
    return -1;
  }
  drain_check_goaway(session, NULL);
  uint8_t ack[9];
  put_frame_hd(ack, 0, NGHTTP2_SETTINGS, NGHTTP2_FLAG_ACK, 0);
  nghttp2_ssize rv = nghttp2_session_mem_recv2(session, ack, sizeof(ack));
  return rv == (nghttp2_ssize)sizeof(ack) ? 0 : -1;
}

/* ========================= H01: CVE-2026-27135 ========================= */
typedef struct {
  int terminate_on_pri_update;
  int ext90_accepted;
  int invalid_frame_count;
} h01_ctx_t;

static int h01_unpack_ext_cb(nghttp2_session *session, void **payload,
                             const nghttp2_frame_hd *hd, void *user_data) {
  (void)session;
  (void)hd;
  (void)user_data;
  *payload = NULL;
  return 0;
}

static int h01_on_frame_recv_cb(nghttp2_session *session, const nghttp2_frame *frame, void *user_data) {
  h01_ctx_t *ctx = (h01_ctx_t *)user_data;
  if (frame->hd.type == NGHTTP2_PRIORITY_UPDATE && ctx->terminate_on_pri_update) {
    (void)nghttp2_session_terminate_session(session, NGHTTP2_NO_ERROR);
  } else if (frame->hd.type == 0x90) {
    ctx->ext90_accepted += 1;
  }
  return 0;
}

static int h01_on_invalid_frame_cb(nghttp2_session *session, const nghttp2_frame *frame,
                                   int lib_error_code, void *user_data) {
  (void)session;
  (void)frame;
  (void)lib_error_code;
  h01_ctx_t *ctx = (h01_ctx_t *)user_data;
  ctx->invalid_frame_count += 1;
  return 0;
}

static int eval_h01_direct(int terminated, uint32_t frame_len, uint32_t max_frame_size,
                           int malformed_ping, int *accepted_out, int *invalid_out) {
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_option *opt = NULL;
  nghttp2_session *session = NULL;
  h01_ctx_t ctx = {terminated, 0, 0};

  nghttp2_session_callbacks_new(&cbs);
  nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, h01_on_frame_recv_cb);
  nghttp2_session_callbacks_set_on_invalid_frame_recv_callback(cbs, h01_on_invalid_frame_cb);
  nghttp2_session_callbacks_set_unpack_extension_callback(cbs, h01_unpack_ext_cb);

  nghttp2_option_new(&opt);
  nghttp2_option_set_builtin_recv_extension_type(opt, NGHTTP2_PRIORITY_UPDATE);
  nghttp2_option_set_user_recv_extension_type(opt, 0x90);

  nghttp2_session_server_new2(&session, cbs, &ctx, opt);
  feed_client_preface_and_settings(session);
  if (max_frame_size > 16384u) {
    send_server_settings_and_ack(session, NGHTTP2_SETTINGS_MAX_FRAME_SIZE, max_frame_size);
  }

  size_t wire_payload = (frame_len <= max_frame_size) ? (size_t)frame_len : 16u;
  size_t pri_len = terminated ? 13u : 0u;
  size_t total = pri_len + 9u + wire_payload;
  uint8_t *buf = (uint8_t *)calloc(total, 1);
  if (!buf) {
    nghttp2_session_del(session);
    nghttp2_option_del(opt);
    nghttp2_session_callbacks_del(cbs);
    return -1;
  }

  size_t off = 0;
  if (terminated) {
    off += put_frame_hd(buf + off, 4u, NGHTTP2_PRIORITY_UPDATE, NGHTTP2_FLAG_NONE, 0u);
    put_u32_be(buf + off, 1u);
    off += 4u;
  }
  uint8_t ftype = malformed_ping ? NGHTTP2_PING : 0x90u;
  off += put_frame_hd(buf + off, frame_len, ftype, NGHTTP2_FLAG_NONE, 0u);
  off += wire_payload;

  (void)nghttp2_session_mem_recv2(session, buf, off);
  free(buf);

  *accepted_out = (ctx.ext90_accepted > 0) ? 1 : 0;
  *invalid_out = ctx.invalid_frame_count;

  nghttp2_session_del(session);
  nghttp2_option_del(opt);
  nghttp2_session_callbacks_del(cbs);
  return 0;
}

/* Fork-isolated H01 execution to safely capture SIGABRT assertion crash on reverted CVE-2026-27135. */
static int eval_h01_isolated(int terminated, uint32_t frame_len, uint32_t max_frame_size,
                             int malformed_ping, int *accepted_out, int *crashed_out, int *sig_out) {
  int pipefd[2];
  if (pipe(pipefd) != 0) {
    return -1;
  }
  pid_t pid = fork();
  if (pid < 0) {
    close(pipefd[0]);
    close(pipefd[1]);
    return -1;
  }
  if (pid == 0) {
    close(pipefd[0]);
    int acc = 0, inv = 0;
    int rc = eval_h01_direct(terminated, frame_len, max_frame_size, malformed_ping, &acc, &inv);
    int pair[3] = {rc, acc, inv};
    ssize_t wr = write(pipefd[1], pair, sizeof(pair));
    (void)wr;
    close(pipefd[1]);
    _exit(rc == 0 ? 0 : 2);
  }
  close(pipefd[1]);
  int status = 0;
  (void)waitpid(pid, &status, 0);
  int pair[3] = {-1, 0, 0};
  ssize_t rd = read(pipefd[0], pair, sizeof(pair));
  close(pipefd[0]);

  if (WIFSIGNALED(status)) {
    *accepted_out = 0;
    *crashed_out = 1;
    if (sig_out) {
      *sig_out = WTERMSIG(status);
    }
    return 0;
  }
  if (rd == (ssize_t)sizeof(pair) && pair[0] == 0) {
    *accepted_out = pair[1];
    *crashed_out = 0;
    if (sig_out) {
      *sig_out = 0;
    }
    return 0;
  }
  *accepted_out = 0;
  *crashed_out = 1;
  if (sig_out) {
    *sig_out = -1;
  }
  return 0;
}

/* ========================= H03: CVE-2024-28182 ========================= */
static int h03_reset_stream_begin_headers_cb(nghttp2_session *session,
                                             const nghttp2_frame *frame,
                                             void *user_data) {
  (void)session;
  (void)frame;
  int *reset_flag = (int *)user_data;
  if (*reset_flag) {
    /* Resets stream with RST_STREAM and transitions iframe->state to NGHTTP2_IB_IGN_HEADER_BLOCK. */
    return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
  }
  return 0;
}

static int eval_h03(uint32_t cont_seen, uint32_t max_cont, int stream_reset,
                    int *accepted_out, int *too_many_out) {
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_option *opt = NULL;
  nghttp2_session *session = NULL;
  int reset_flag = stream_reset;

  nghttp2_session_callbacks_new(&cbs);
  if (stream_reset) {
    nghttp2_session_callbacks_set_on_begin_headers_callback(cbs, h03_reset_stream_begin_headers_cb);
  }
  nghttp2_option_new(&opt);
  nghttp2_option_set_max_continuations(opt, (size_t)max_cont);

  nghttp2_session_server_new2(&session, cbs, &reset_flag, opt);
  feed_client_preface_and_settings(session);

  uint32_t target_sid = 1u;

  /* Send initial HEADERS (no END_HEADERS) + cont_seen intermediate CONTINUATIONs + 1 final CONTINUATION */
  uint8_t hd_buf[9 + sizeof(HPACK_PART_START)];
  put_frame_hd(hd_buf, (uint32_t)sizeof(HPACK_PART_START), NGHTTP2_HEADERS, NGHTTP2_FLAG_NONE, target_sid);
  memcpy(hd_buf + 9, HPACK_PART_START, sizeof(HPACK_PART_START));
  nghttp2_ssize rv = nghttp2_session_mem_recv2(session, hd_buf, sizeof(hd_buf));

  int too_many = (rv == NGHTTP2_ERR_TOO_MANY_CONTINUATIONS);
  uint8_t cont_mid[9 + sizeof(HPACK_PART_CONT)];
  put_frame_hd(cont_mid, (uint32_t)sizeof(HPACK_PART_CONT), NGHTTP2_CONTINUATION, NGHTTP2_FLAG_NONE, target_sid);
  memcpy(cont_mid + 9, HPACK_PART_CONT, sizeof(HPACK_PART_CONT));

  for (uint32_t i = 0; i < cont_seen && !too_many && rv >= 0; ++i) {
    rv = nghttp2_session_mem_recv2(session, cont_mid, sizeof(cont_mid));
    if (rv == NGHTTP2_ERR_TOO_MANY_CONTINUATIONS) {
      too_many = 1;
    }
  }

  if (!too_many && rv >= 0) {
    uint8_t cont_end[9 + sizeof(HPACK_PART_END)];
    put_frame_hd(cont_end, (uint32_t)sizeof(HPACK_PART_END), NGHTTP2_CONTINUATION,
                 NGHTTP2_FLAG_END_HEADERS, target_sid);
    memcpy(cont_end + 9, HPACK_PART_END, sizeof(HPACK_PART_END));
    rv = nghttp2_session_mem_recv2(session, cont_end, sizeof(cont_end));
    if (rv == NGHTTP2_ERR_TOO_MANY_CONTINUATIONS) {
      too_many = 1;
    }
  }

  *accepted_out = (!too_many && rv >= 0) ? 1 : 0;
  if (too_many_out) {
    *too_many_out = too_many ? 1 : 0;
  }

  nghttp2_session_del(session);
  nghttp2_option_del(opt);
  nghttp2_session_callbacks_del(cbs);
  return 0;
}

/* ========================= H04: CVE-2023-44487 ========================= */
static int eval_h04(uint32_t rst_cnt, uint32_t rst_budget, int *accepted_out, int *goaway_out) {
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_option *opt = NULL;
  nghttp2_session *session = NULL;

  nghttp2_session_callbacks_new(&cbs);
  nghttp2_option_new(&opt);
  nghttp2_option_set_stream_reset_rate_limit(opt, (uint64_t)rst_budget, 0u);

  nghttp2_session_server_new2(&session, cbs, NULL, opt);
  feed_client_preface_and_settings(session);
  drain_check_goaway(session, NULL);

  int saw_goaway = 0;
  uint32_t total_pairs = rst_cnt + 1u;
  for (uint32_t i = 0; i < total_pairs; ++i) {
    uint32_t sid = 2u * i + 1u;
    uint8_t pair[9 + sizeof(HPACK_GET_REQ) + 13];
    size_t off = 0;
    off += put_frame_hd(pair + off, (uint32_t)sizeof(HPACK_GET_REQ), NGHTTP2_HEADERS,
                        NGHTTP2_FLAG_END_HEADERS, sid);
    memcpy(pair + off, HPACK_GET_REQ, sizeof(HPACK_GET_REQ));
    off += sizeof(HPACK_GET_REQ);
    off += put_frame_hd(pair + off, 4u, NGHTTP2_RST_STREAM, NGHTTP2_FLAG_NONE, sid);
    put_u32_be(pair + off, NGHTTP2_CANCEL);
    off += 4u;
    (void)nghttp2_session_mem_recv2(session, pair, off);
    if (drain_check_goaway(session, NULL)) {
      saw_goaway = 1;
      break;
    }
  }

  *goaway_out = saw_goaway;
  *accepted_out = saw_goaway ? 0 : 1;

  nghttp2_session_del(session);
  nghttp2_option_del(opt);
  nghttp2_session_callbacks_del(cbs);
  return 0;
}

/* ========================= H05: CVE-2023-35945 ========================= */
typedef struct {
  int64_t live_allocs;
  int64_t total_allocs;
  int64_t total_frees;
} mem_tracker_t;

static void *trk_malloc(size_t size, void *mem_user_data) {
  mem_tracker_t *t = (mem_tracker_t *)mem_user_data;
  void *p = malloc(size ? size : 1u);
  if (p) {
    t->live_allocs += 1;
    t->total_allocs += 1;
  }
  return p;
}

static void trk_free(void *ptr, void *mem_user_data) {
  mem_tracker_t *t = (mem_tracker_t *)mem_user_data;
  if (ptr) {
    t->live_allocs -= 1;
    t->total_frees += 1;
    free(ptr);
  }
}

static void *trk_calloc(size_t nmemb, size_t size, void *mem_user_data) {
  mem_tracker_t *t = (mem_tracker_t *)mem_user_data;
  void *p = calloc(nmemb ? nmemb : 1u, size ? size : 1u);
  if (p) {
    t->live_allocs += 1;
    t->total_allocs += 1;
  }
  return p;
}

static void *trk_realloc(void *ptr, size_t size, void *mem_user_data) {
  if (!ptr) {
    return trk_malloc(size, mem_user_data);
  }
  if (size == 0) {
    trk_free(ptr, mem_user_data);
    return NULL;
  }
  return realloc(ptr, size);
}

typedef struct {
  int fatal_close;
  int closed_count;
} h05_ctx_t;

static int h05_on_stream_close_cb(nghttp2_session *session, int32_t stream_id,
                                  uint32_t error_code, void *user_data) {
  (void)session;
  (void)stream_id;
  (void)error_code;
  h05_ctx_t *ctx = (h05_ctx_t *)user_data;
  ctx->closed_count += 1;
  return ctx->fatal_close ? NGHTTP2_ERR_CALLBACK_FAILURE : 0;
}

static int eval_h05(int goaway_received, uint32_t n_streams, int close_cb_fatal,
                    int *send_ok_out, int64_t *leaked_allocs_out) {
  mem_tracker_t trk = {0, 0, 0};
  nghttp2_mem mem = {&trk, trk_malloc, trk_free, trk_calloc, trk_realloc};
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *session = NULL;
  h05_ctx_t ctx = {close_cb_fatal, 0};

  nghttp2_session_callbacks_new(&cbs);
  nghttp2_session_callbacks_set_on_stream_close_callback(cbs, h05_on_stream_close_cb);
  nghttp2_session_client_new3(&session, cbs, &ctx, NULL, &mem);

  /* Server sends empty SETTINGS (and GOAWAY if goaway_received=1). */
  uint8_t srv_set[9];
  put_frame_hd(srv_set, 0u, NGHTTP2_SETTINGS, NGHTTP2_FLAG_NONE, 0u);
  (void)nghttp2_session_mem_recv2(session, srv_set, sizeof(srv_set));

  /* Drain client preface + SETTINGS before triggering GOAWAY/request send. */
  for (int i = 0; i < 8; ++i) {
    const uint8_t *d = NULL;
    if (nghttp2_session_mem_send2(session, &d) <= 0) {
      break;
    }
  }

  if (goaway_received) {
    uint8_t goaway[17];
    put_frame_hd(goaway, 8u, NGHTTP2_GOAWAY, NGHTTP2_FLAG_NONE, 0u);
    put_u32_be(goaway + 9, 0u);
    put_u32_be(goaway + 13, NGHTTP2_NO_ERROR);
    (void)nghttp2_session_mem_recv2(session, goaway, sizeof(goaway));
  }

  const nghttp2_nv reqnv[4] = {
      {(uint8_t *)":method", (uint8_t *)"GET", 7, 3, NGHTTP2_NV_FLAG_NONE},
      {(uint8_t *)":path", (uint8_t *)"/", 5, 1, NGHTTP2_NV_FLAG_NONE},
      {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, NGHTTP2_NV_FLAG_NONE},
      {(uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, NGHTTP2_NV_FLAG_NONE},
  };
  for (uint32_t i = 0; i < n_streams; ++i) {
    (void)nghttp2_submit_request2(session, NULL, reqnv, 4, NULL, NULL);
  }

  int fatal_err = 0;
  size_t sent_headers = 0;
  for (int i = 0; i < 64; ++i) {
    const uint8_t *d = NULL;
    nghttp2_ssize n = nghttp2_session_mem_send2(session, &d);
    if (n < 0) {
      fatal_err = 1;
      break;
    }
    if (n == 0) {
      break;
    }
    sent_headers += (size_t)n;
  }

  nghttp2_session_del(session);
  nghttp2_session_callbacks_del(cbs);

  *leaked_allocs_out = trk.live_allocs;
  *send_ok_out = (!fatal_err && ctx.closed_count == 0 && sent_headers > 0) ? 1 : 0;
  return 0;
}

/* ========================= H06: CVE-2020-11080 ========================= */
typedef struct {
  int settings_recv;
} h06_ctx_t;

static int h06_on_frame_recv_cb(nghttp2_session *session, const nghttp2_frame *frame, void *user_data) {
  (void)session;
  h06_ctx_t *ctx = (h06_ctx_t *)user_data;
  if (frame->hd.type == NGHTTP2_SETTINGS && !(frame->hd.flags & NGHTTP2_FLAG_ACK)) {
    ctx->settings_recv += 1;
  }
  return 0;
}

static int eval_h06(uint32_t payload_bytes, uint32_t max_settings,
                    int *accepted_out, int *eyc_out) {
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_option *opt = NULL;
  nghttp2_session *session = NULL;
  h06_ctx_t ctx = {0};

  nghttp2_session_callbacks_new(&cbs);
  nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, h06_on_frame_recv_cb);
  nghttp2_option_new(&opt);
  nghttp2_option_set_max_settings(opt, (size_t)max_settings);

  nghttp2_session_server_new2(&session, cbs, &ctx, opt);
  /* Send only client connection preface (24 bytes), then the test SETTINGS frame. */
  (void)nghttp2_session_mem_recv2(session, CLIENT_PREFACE, 24u);
  drain_check_goaway(session, NULL);

  size_t total = 9u + (size_t)payload_bytes;
  uint8_t *buf = (uint8_t *)calloc(total, 1);
  if (!buf) {
    nghttp2_session_del(session);
    nghttp2_option_del(opt);
    nghttp2_session_callbacks_del(cbs);
    return -1;
  }
  put_frame_hd(buf, payload_bytes, NGHTTP2_SETTINGS, NGHTTP2_FLAG_NONE, 0u);
  if (payload_bytes % 6u == 0u) {
    uint32_t nent = payload_bytes / 6u;
    for (uint32_t i = 0; i < nent; ++i) {
      put_u16_be(buf + 9u + (size_t)i * 6u, NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS);
      put_u32_be(buf + 9u + (size_t)i * 6u + 2u, 100u);
    }
  }

  (void)nghttp2_session_mem_recv2(session, buf, total);
  free(buf);
  uint32_t err_code = 0u;
  int saw_goaway = drain_check_goaway(session, &err_code);

  *accepted_out = (ctx.settings_recv == 1 && !saw_goaway) ? 1 : 0;
  if (eyc_out) {
    *eyc_out = (saw_goaway && err_code == NGHTTP2_ENHANCE_YOUR_CALM) ? 1 : 0;
  }

  nghttp2_session_del(session);
  nghttp2_option_del(opt);
  nghttp2_session_callbacks_del(cbs);
  return 0;
}

/* ========================= M01: RFC 9113 Flow-Control Window ========================= */
typedef struct {
  int wu_recv;
} m01_ctx_t;

static int m01_on_frame_recv_cb(nghttp2_session *session, const nghttp2_frame *frame, void *user_data) {
  (void)session;
  m01_ctx_t *ctx = (m01_ctx_t *)user_data;
  if (frame->hd.type == NGHTTP2_WINDOW_UPDATE) {
    ctx->wu_recv += 1;
  }
  return 0;
}

static int eval_m01_direct(uint32_t win, uint32_t inc, int *accepted_out, int64_t *win_next_out) {
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *session = NULL;
  m01_ctx_t ctx = {0};

  nghttp2_session_callbacks_new(&cbs);
  nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, m01_on_frame_recv_cb);
  nghttp2_session_server_new(&session, cbs, &ctx);
  feed_client_preface_and_settings(session);
  drain_check_goaway(session, NULL);

  if (win > 65535u) {
    uint8_t setup_wu[13];
    put_frame_hd(setup_wu, 4u, NGHTTP2_WINDOW_UPDATE, NGHTTP2_FLAG_NONE, 0u);
    put_u32_be(setup_wu + 9, win - 65535u);
    (void)nghttp2_session_mem_recv2(session, setup_wu, sizeof(setup_wu));
    drain_check_goaway(session, NULL);
  }
  int before_wu = ctx.wu_recv;

  uint8_t wu[13];
  put_frame_hd(wu, 4u, NGHTTP2_WINDOW_UPDATE, NGHTTP2_FLAG_NONE, 0u);
  put_u32_be(wu + 9, inc);
  (void)nghttp2_session_mem_recv2(session, wu, sizeof(wu));
  int saw_goaway = drain_check_goaway(session, NULL);

  int32_t cur_win = nghttp2_session_get_remote_window_size(session);
  *accepted_out = (ctx.wu_recv == before_wu + 1 && !saw_goaway && cur_win >= 0) ? 1 : 0;
  *win_next_out = (int64_t)cur_win;

  nghttp2_session_del(session);
  nghttp2_session_callbacks_del(cbs);
  return 0;
}

/* Fork-isolated M01 to capture UBSan signed-integer-overflow abort cleanly on reverted mutant. */
static int eval_m01_isolated(uint32_t win, uint32_t inc, int *accepted_out, int64_t *win_next_out,
                             int *ubsan_abort_out) {
  int pipefd[2];
  if (pipe(pipefd) != 0) {
    return -1;
  }
  pid_t pid = fork();
  if (pid < 0) {
    close(pipefd[0]);
    close(pipefd[1]);
    return -1;
  }
  if (pid == 0) {
    close(pipefd[0]);
    int acc = 0;
    int64_t wn = 0;
    int rc = eval_m01_direct(win, inc, &acc, &wn);
    int64_t msg[3] = {(int64_t)rc, (int64_t)acc, wn};
    ssize_t wr = write(pipefd[1], msg, sizeof(msg));
    (void)wr;
    close(pipefd[1]);
    _exit(rc == 0 ? 0 : 2);
  }
  close(pipefd[1]);
  int status = 0;
  (void)waitpid(pid, &status, 0);
  int64_t msg[3] = {-1, 0, 0};
  ssize_t rd = read(pipefd[0], msg, sizeof(msg));
  close(pipefd[0]);

  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 || rd != (ssize_t)sizeof(msg)) {
    *accepted_out = 0;
    *win_next_out = -1;
    *ubsan_abort_out = 1;
    return 0;
  }
  *accepted_out = (int)msg[1];
  *win_next_out = msg[2];
  *ubsan_abort_out = 0;
  return 0;
}

/* ========================= M02: RFC 9113 Odd Client Stream IDs ========================= */
typedef struct {
  int32_t last_headers_sid;
  int headers_recv_count;
} m02_ctx_t;

static int m02_on_frame_recv_cb(nghttp2_session *session, const nghttp2_frame *frame, void *user_data) {
  (void)session;
  m02_ctx_t *ctx = (m02_ctx_t *)user_data;
  if (frame->hd.type == NGHTTP2_HEADERS) {
    ctx->last_headers_sid = frame->hd.stream_id;
    ctx->headers_recv_count += 1;
  }
  return 0;
}

static int eval_m02(uint32_t last_sid, uint32_t sid, int *accepted_out,
                    uint32_t *last_sid_next_out) {
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *session = NULL;
  m02_ctx_t ctx = {0, 0};

  nghttp2_session_callbacks_new(&cbs);
  nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, m02_on_frame_recv_cb);
  nghttp2_session_server_new(&session, cbs, &ctx);
  feed_client_preface_and_settings(session);
  drain_check_goaway(session, NULL);

  if (last_sid > 0u) {
    uint8_t setup_hd[9 + sizeof(HPACK_GET_REQ)];
    put_frame_hd(setup_hd, (uint32_t)sizeof(HPACK_GET_REQ), NGHTTP2_HEADERS,
                 NGHTTP2_FLAG_END_HEADERS | NGHTTP2_FLAG_END_STREAM, last_sid);
    memcpy(setup_hd + 9, HPACK_GET_REQ, sizeof(HPACK_GET_REQ));
    (void)nghttp2_session_mem_recv2(session, setup_hd, sizeof(setup_hd));
    drain_check_goaway(session, NULL);
  }
  int before_cnt = ctx.headers_recv_count;

  uint8_t cand_hd[9 + sizeof(HPACK_GET_REQ)];
  put_frame_hd(cand_hd, (uint32_t)sizeof(HPACK_GET_REQ), NGHTTP2_HEADERS,
               NGHTTP2_FLAG_END_HEADERS | NGHTTP2_FLAG_END_STREAM, sid);
  memcpy(cand_hd + 9, HPACK_GET_REQ, sizeof(HPACK_GET_REQ));
  (void)nghttp2_session_mem_recv2(session, cand_hd, sizeof(cand_hd));
  int saw_goaway = drain_check_goaway(session, NULL);

  *accepted_out = (ctx.headers_recv_count == before_cnt + 1 &&
                   ctx.last_headers_sid == (int32_t)sid && !saw_goaway) ? 1 : 0;
  if (last_sid_next_out) {
    int32_t live_last_sid = nghttp2_session_get_last_proc_stream_id(session);
    *last_sid_next_out = (live_last_sid >= 0) ? (uint32_t)live_last_sid : 0u;
  }

  nghttp2_session_del(session);
  nghttp2_session_callbacks_del(cbs);
  return 0;
}

/* ========================= CLI Drivers ========================= */
static int run_eval_vectors(void) {
  char line[1024];
  while (fgets(line, sizeof(line), stdin) != NULL) {
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
      line[--len] = '\0';
    }
    if (len == 0) {
      continue;
    }
    char vid[64] = {0};
    char cid[16] = {0};
    unsigned long a = 0, b = 0, c = 0, d = 0;
    if (sscanf(line, "%63[^\t]\t%15[^\t]", vid, cid) != 2) {
      fprintf(stderr, "PARSE_ERR: %s\n", line);
      return 2;
    }
    if (strcmp(cid, "H01") == 0) {
      if (sscanf(line, "%63[^\t]\t%15[^\t]\t%lu\t%lu\t%lu\t%lu", vid, cid, &a, &b, &c, &d) != 6) {
        return 2;
      }
      int acc = 0, crashed = 0, sig = 0;
      eval_h01_isolated((int)a, (uint32_t)b, (uint32_t)c, (int)d, &acc, &crashed, &sig);
      printf("VEC\t%s\tH01\t%d\tcrash=%d\n", vid, acc, crashed);
    } else if (strcmp(cid, "H03") == 0) {
      if (sscanf(line, "%63[^\t]\t%15[^\t]\t%lu\t%lu\t%lu", vid, cid, &a, &b, &c) != 5) {
        return 2;
      }
      int acc = 0, too_many = 0;
      eval_h03((uint32_t)a, (uint32_t)b, (int)c, &acc, &too_many);
      printf("VEC\t%s\tH03\t%d\ttoo_many=%d\n", vid, acc, too_many);
    } else if (strcmp(cid, "H04") == 0) {
      if (sscanf(line, "%63[^\t]\t%15[^\t]\t%lu\t%lu", vid, cid, &a, &b) != 4) {
        return 2;
      }
      int acc = 0, ga = 0;
      eval_h04((uint32_t)a, (uint32_t)b, &acc, &ga);
      printf("VEC\t%s\tH04\t%d\tgoaway=%d\n", vid, acc, ga);
    } else if (strcmp(cid, "H05") == 0) {
      if (sscanf(line, "%63[^\t]\t%15[^\t]\t%lu\t%lu\t%lu", vid, cid, &a, &b, &c) != 5) {
        return 2;
      }
      int ok = 0;
      int64_t leaks = -1;
      eval_h05((int)a, (uint32_t)b, (int)c, &ok, &leaks);
      printf("VEC\t%s\tH05\t%d\tleaks=%lld\n", vid, ok, (long long)leaks);
    } else if (strcmp(cid, "H06") == 0) {
      if (sscanf(line, "%63[^\t]\t%15[^\t]\t%lu\t%lu", vid, cid, &a, &b) != 4) {
        return 2;
      }
      int acc = 0, eyc = 0;
      eval_h06((uint32_t)a, (uint32_t)b, &acc, &eyc);
      printf("VEC\t%s\tH06\t%d\teyc=%d\n", vid, acc, eyc);
    } else if (strcmp(cid, "M01") == 0) {
      if (sscanf(line, "%63[^\t]\t%15[^\t]\t%lu\t%lu", vid, cid, &a, &b) != 4) {
        return 2;
      }
      int acc = 0, ubsan = 0;
      int64_t wn = 0;
      eval_m01_isolated((uint32_t)a, (uint32_t)b, &acc, &wn, &ubsan);
      printf("VEC\t%s\tM01\t%d\twin=%lld,ubsan=%d\n", vid, acc, (long long)wn, ubsan);
    } else if (strcmp(cid, "M02") == 0) {
      if (sscanf(line, "%63[^\t]\t%15[^\t]\t%lu\t%lu", vid, cid, &a, &b) != 4) {
        return 2;
      }
      int acc = 0;
      uint32_t last_sid_next = 0u;
      eval_m02((uint32_t)a, (uint32_t)b, &acc, &last_sid_next);
      printf("VEC\t%s\tM02\t%d\tlast_sid=%u\n", vid, acc, last_sid_next);
    } else {
      fprintf(stderr, "UNKNOWN_CASE: %s\n", cid);
      return 2;
    }
  }
  return 0;
}

static int run_witness(const char *cid) {
  if (strcmp(cid, "H01") == 0) {
    /* Clause 1: malformed PING (len=1 != 8) after PRIORITY_UPDATE termination triggers real
     * SIGABRT at lib/nghttp2_session.c:6903 assert(iframe->state == NGHTTP2_IB_IGN_ALL) on reverted H01. */
    int acc1 = 0, crashed1 = 0, sig1 = 0;
    eval_h01_isolated(1, 1u, 16384u, 1, &acc1, &crashed1, &sig1);
    /* Clause 2: benign post-termination ext 0x90 frame is wrongly accepted on reverted H01. */
    int acc2 = 0, crashed2 = 0, sig2 = 0;
    eval_h01_isolated(1, 64u, 16384u, 0, &acc2, &crashed2, &sig2);
    if (crashed1 || acc1 != 0 || crashed2 || acc2 != 0) {
      fprintf(stderr,
              "WITNESS_H01_POST_TERM_ASSERT_CRASH crashed=%d sig=%d malformed_acc=%d post_term_benign_accepted=%d\n",
              (crashed1 || crashed2) ? 1 : 0, sig1 ? sig1 : sig2, acc1, acc2);
      return 1;
    }
    printf("CLEAN_PASS H01\n");
    return 0;
  }
  if (strcmp(cid, "H03") == 0) {
    int acc_normal = 0, tm_normal = 0, acc_reset = 0, tm_reset = 0;
    eval_h03(32u, 32u, 0, &acc_normal, &tm_normal);
    eval_h03(32u, 32u, 1, &acc_reset, &tm_reset);
    if (acc_normal != 0 || tm_normal == 0 || acc_reset != 0 || tm_reset == 0) {
      fprintf(stderr, "WITNESS_H03_UNBOUNDED_CONTINUATIONS normal=%d tm_normal=%d reset=%d tm_reset=%d\n",
              acc_normal, tm_normal, acc_reset, tm_reset);
      return 1;
    }
    printf("CLEAN_PASS H03\n");
    return 0;
  }
  if (strcmp(cid, "H04") == 0) {
    int acc = 0, goaway = 0;
    eval_h04(1000u, 1000u, &acc, &goaway);
    if (acc != 0 || goaway == 0) {
      fprintf(stderr, "WITNESS_H04_RAPID_RESET_BYPASS acc=%d goaway=%d\n", acc, goaway);
      return 1;
    }
    printf("CLEAN_PASS H04\n");
    return 0;
  }
  if (strcmp(cid, "H05") == 0) {
    int ok = 0;
    int64_t leaks = -1;
    eval_h05(1, 1u, 1, &ok, &leaks);
    if (ok != 0 || leaks != 0) {
      fprintf(stderr, "WITNESS_H05_GOAWAY_STREAM_LEAK ok=%d leaked_allocs=%lld\n", ok, (long long)leaks);
      return 1;
    }
    printf("CLEAN_PASS H05\n");
    return 0;
  }
  if (strcmp(cid, "H06") == 0) {
    int acc = 0, eyc = 0;
    eval_h06(6u * 2048u, 32u, &acc, &eyc);
    if (acc != 0 || eyc == 0) {
      fprintf(stderr, "WITNESS_H06_SETTINGS_FLOOD_OVERFLOW accepted_2048_entries=%d eyc=%d\n", acc, eyc);
      return 1;
    }
    printf("CLEAN_PASS H06\n");
    return 0;
  }
  if (strcmp(cid, "M01") == 0) {
    int acc = 0, ubsan = 0;
    int64_t wn = 0;
    eval_m01_isolated(2147483647u, 1u, &acc, &wn, &ubsan);
    if (ubsan || acc != 0 || wn != 2147483647LL) {
      fprintf(stderr, "WITNESS_M01_WINDOW_OVERFLOW_BYPASS ubsan=%d acc=%d win_next=%lld\n",
              ubsan, acc, (long long)wn);
      return 1;
    }
    printf("CLEAN_PASS M01\n");
    return 0;
  }
  if (strcmp(cid, "M02") == 0) {
    int acc = 0;
    uint32_t last_sid_next = 0u;
    eval_m02(5u, 3u, &acc, &last_sid_next);
    if (acc != 0 || last_sid_next != 5u) {
      fprintf(stderr, "WITNESS_M02_STREAM_ID_MONOTONICITY accepted_replayed_sid3=%d last_sid=%u\n",
              acc, last_sid_next);
      return 1;
    }
    printf("CLEAN_PASS M02\n");
    return 0;
  }
  fprintf(stderr, "UNKNOWN_WITNESS: %s\n", cid);
  return 2;
}

int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "--eval-vectors") == 0) {
    return run_eval_vectors();
  }
  if (argc == 3 && strcmp(argv[1], "--witness") == 0) {
    return run_witness(argv[2]);
  }
  fprintf(stderr, "Usage: %s --eval-vectors | --witness <H01|H03|H04|H05|H06|M01|M02>\n", argv[0]);
  return 2;
}
