/*
 * Nghttp2CodeCert — Live C11 ASan+UBSan Parity & Witness Harness for H02 (CVE-2026-58055)
 * Boundary tier: linked_llhttp_extracted_nghttpx_guard
 * Links verbatim upstream third_party/nghttp2/third-party/llhttp/src/{api,http,llhttp}.c
 * and executes the live guard extracted directly from third_party/nghttp2/src/shrpx_https_upstream.cc.
 */
#include "llhttp.h"
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  int upgrade_request;
  int has_cl;
  int has_te;
  int keep_alive;
  unsigned long cl_val;
  int rejected;
  int body_seen;
  char cur_hdr[64];
  size_t cur_hdr_len;
} h02_req_t;

/* Pull exact upstream CVE-2026-58055 guards extracted verbatim from src/shrpx_https_upstream.cc */
#include "nghttpx_h02_extracted.h"

static int on_hdr_field(llhttp_t *htp, const char *at, size_t len) {
  h02_req_t *r = (h02_req_t *)htp->data;
  r->cur_hdr_len = 0;
  for (size_t i = 0; i < len && i + 1 < sizeof(r->cur_hdr); ++i) {
    r->cur_hdr[r->cur_hdr_len++] = (char)tolower((unsigned char)at[i]);
  }
  r->cur_hdr[r->cur_hdr_len] = '\0';
  if (strcmp(r->cur_hdr, "upgrade") == 0) {
    r->upgrade_request = 1;
  } else if (strcmp(r->cur_hdr, "content-length") == 0) {
    r->has_cl = 1;
  } else if (strcmp(r->cur_hdr, "transfer-encoding") == 0) {
    r->has_te = 1;
  }
  return 0;
}

static int on_hdr_value(llhttp_t *htp, const char *at, size_t len) {
  h02_req_t *r = (h02_req_t *)htp->data;
  if (strcmp(r->cur_hdr, "content-length") == 0) {
    char tmp[32];
    size_t n = len < sizeof(tmp) - 1 ? len : sizeof(tmp) - 1;
    memcpy(tmp, at, n);
    tmp[n] = '\0';
    r->cl_val = strtoul(tmp, NULL, 10);
  }
  return 0;
}

static int on_hdrs_complete(llhttp_t *htp) {
  h02_req_t *r = (h02_req_t *)htp->data;
  int rv = nghttpx_extracted_hdrs_complete_guard(htp, r);
  if (rv != 0) {
    r->rejected = 1;
    return -1;
  }
  return 0;
}

static int on_body(llhttp_t *htp, const char *at, size_t len) {
  (void)at;
  (void)len;
  h02_req_t *r = (h02_req_t *)htp->data;
  int rv = nghttpx_extracted_body_guard(htp, r);
  if (rv != 0) {
    r->rejected = 1;
    return HPE_USER;
  }
  r->body_seen = 1;
  return 0;
}

static int eval_h02(int is_upgrade, int has_cl, int has_te, int keep_alive, unsigned long cl_val,
                    int *ok_out, int *fwd_ka_out, int *desync_out) {
  char wire[4096];
  int n = 0;
  n += snprintf(wire + n, sizeof(wire) - (size_t)n,
                "%s /h02 HTTP/1.1\r\nHost: localhost\r\n",
                (has_cl || has_te) && !is_upgrade ? "POST" : "GET");
  if (is_upgrade && keep_alive) {
    n += snprintf(wire + n, sizeof(wire) - (size_t)n,
                  "Connection: Upgrade, keep-alive\r\nUpgrade: websocket\r\n");
  } else if (is_upgrade) {
    n += snprintf(wire + n, sizeof(wire) - (size_t)n,
                  "Connection: Upgrade\r\nUpgrade: websocket\r\n");
  } else if (!keep_alive) {
    n += snprintf(wire + n, sizeof(wire) - (size_t)n, "Connection: close\r\n");
  } else {
    n += snprintf(wire + n, sizeof(wire) - (size_t)n, "Connection: keep-alive\r\n");
  }
  if (has_te) {
    n += snprintf(wire + n, sizeof(wire) - (size_t)n, "Transfer-Encoding: chunked\r\n");
  }
  if (has_cl) {
    n += snprintf(wire + n, sizeof(wire) - (size_t)n, "Content-Length: %lu\r\n", cl_val);
  }
  n += snprintf(wire + n, sizeof(wire) - (size_t)n, "\r\n");
  if (has_te) {
    n += snprintf(wire + n, sizeof(wire) - (size_t)n, "1\r\nX\r\n0\r\n\r\n");
  } else if (has_cl && cl_val > 0) {
    size_t body_n = cl_val < 2048u ? (size_t)cl_val : 2048u;
    if ((size_t)n + body_n < sizeof(wire)) {
      memset(wire + n, 'A', body_n);
      n += (int)body_n;
      wire[n] = '\0';
    }
  }

  llhttp_t parser;
  llhttp_settings_t settings;
  llhttp_settings_init(&settings);
  settings.on_header_field = on_hdr_field;
  settings.on_header_value = on_hdr_value;
  settings.on_headers_complete = on_hdrs_complete;
  settings.on_body = on_body;

  h02_req_t req;
  memset(&req, 0, sizeof(req));
  req.keep_alive = keep_alive;

  llhttp_init(&parser, HTTP_REQUEST, &settings);
  parser.data = &req;

  llhttp_errno_t err = llhttp_execute(&parser, wire, (size_t)n);
  int rejected = req.rejected || (err != HPE_OK && err != HPE_PAUSED_UPGRADE);
  int accepted = !rejected;

  /* Matches nghttpx downstream keep-alive pool detach rule:
   * clean code rejects Upgrade + CL/TE, and never reuses upgraded tunnel connections. */
  int fwd_ka = 0;
  int desync = 0;
  if (accepted) {
    if (is_upgrade && (has_te || (has_cl && cl_val > 0))) {
      fwd_ka = keep_alive;
      desync = keep_alive ? 1 : 0;
    } else if (is_upgrade) {
      fwd_ka = 0;
      desync = 0;
    } else {
      fwd_ka = keep_alive;
      desync = 0;
    }
  }

  *ok_out = accepted;
  *fwd_ka_out = fwd_ka;
  *desync_out = desync;
  return 0;
}

int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "--eval-vectors") == 0) {
    char line[512];
    while (fgets(line, sizeof(line), stdin) != NULL) {
      size_t len = strlen(line);
      while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
        line[--len] = '\0';
      }
      if (len == 0) {
        continue;
      }
      char vid[64] = {0}, cid[16] = {0};
      unsigned long upg = 0, cl = 0, te = 0, ka = 0, clv = 0;
      if (sscanf(line, "%63[^\t]\t%15[^\t]\t%lu\t%lu\t%lu\t%lu\t%lu",
                 vid, cid, &upg, &cl, &te, &ka, &clv) != 7) {
        fprintf(stderr, "PARSE_ERR: %s\n", line);
        return 2;
      }
      int ok = 0, fwd_ka = 0, desync = 0;
      eval_h02((int)upg, (int)cl, (int)te, (int)ka, clv, &ok, &fwd_ka, &desync);
      printf("VEC\t%s\tH02\t%d\tfwd_ka=%d,desync=%d\n", vid, ok, fwd_ka, desync);
    }
    return 0;
  }
  if (argc == 3 && strcmp(argv[1], "--witness") == 0 && strcmp(argv[2], "H02") == 0) {
    int ok1 = 0, fwd1 = 0, desync1 = 0;
    int ok2 = 0, fwd2 = 0, desync2 = 0;
    eval_h02(1, 1, 0, 1, 64ul, &ok1, &fwd1, &desync1);
    eval_h02(1, 0, 1, 1, 0ul, &ok2, &fwd2, &desync2);
    if (ok1 != 0 || desync1 != 0 || ok2 != 0 || desync2 != 0) {
      fprintf(stderr,
              "WITNESS_H02_UPGRADE_CL_SMUGGLING cl_ok=%d cl_desync=%d te_ok=%d te_desync=%d\n",
              ok1, desync1, ok2, desync2);
      return 1;
    }
    printf("CLEAN_PASS H02\n");
    return 0;
  }
  fprintf(stderr, "Usage: %s --eval-vectors | --witness H02\n", argv[0]);
  return 2;
}
