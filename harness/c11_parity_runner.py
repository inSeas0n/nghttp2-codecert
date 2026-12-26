#!/usr/bin/env python3
"""WSL2 C11 ASan+UBSan Parity & Isolated Witness Runner for Nghttp2CodeCert.

Drives live pinned third_party/nghttp2@v1.72.0 C11 libraries under WSL2 Ubuntu
clang-18 (-std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize=function
-fno-omit-frame-pointer -Werror=implicit-function-declaration):
  - c11_nghttp2_parity: H01, H03, H04, H05, H06, M01, M02 (pure_public_api, all 26 lib/*.c)
  - c11_llhttp_h02:     H02 (linked_llhttp_extracted_nghttpx_guard: live third-party/llhttp +
                             guard extracted directly from src/shrpx_https_upstream.cc)

Pin-guarded persistent WSL2 ext4 object cache:
  $HOME/.cache/nghttp2_objcache_f3ba7e87e1c7/
Populated ONLY after verifying artifacts/upstream_pin.json LF SHA-256 digests.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

UPSTREAM_COMMIT = "f3ba7e87e1c7fa901030199c88bb519ce8f56151"
CACHE_DIR_NAME = f"nghttp2_objcache_{UPSTREAM_COMMIT[:12]}"

LIBNGHTTP2_SRCS = [
    "nghttp2_pq.c",
    "nghttp2_map.c",
    "nghttp2_queue.c",
    "nghttp2_frame.c",
    "nghttp2_buf.c",
    "nghttp2_stream.c",
    "nghttp2_outbound_item.c",
    "nghttp2_session.c",
    "nghttp2_submit.c",
    "nghttp2_helper.c",
    "nghttp2_alpn.c",
    "nghttp2_hd.c",
    "nghttp2_hd_huffman.c",
    "nghttp2_hd_huffman_data.c",
    "nghttp2_version.c",
    "nghttp2_priority_spec.c",
    "nghttp2_option.c",
    "nghttp2_callbacks.c",
    "nghttp2_mem.c",
    "nghttp2_http.c",
    "nghttp2_rcbuf.c",
    "nghttp2_extpri.c",
    "nghttp2_ratelim.c",
    "nghttp2_time.c",
    "nghttp2_debug.c",
    "sfparse.c",
]

LLHTTP_SRCS = [
    "third-party/llhttp/src/llhttp.c",
    "third-party/llhttp/src/api.c",
    "third-party/llhttp/src/http.c",
]

CASE_TO_BINARY: dict[str, str] = {
    "H01": "c11_nghttp2_parity",
    "H02": "c11_llhttp_h02",
    "H03": "c11_nghttp2_parity",
    "H04": "c11_nghttp2_parity",
    "H05": "c11_nghttp2_parity",
    "H06": "c11_nghttp2_parity",
    "M01": "c11_nghttp2_parity",
    "M02": "c11_nghttp2_parity",
}


def base_env() -> dict[str, str]:
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["PYTHONUTF8"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    return env


def win_to_wsl(path: Path) -> str:
    resolved = path.resolve()
    s = resolved.as_posix()
    if len(s) >= 2 and s[1] == ":":
        return f"/mnt/{s[0].lower()}{s[2:]}"
    return s


def run_wsl_bash(
    script: str, stdin_text: str | None = None, timeout: int = 240
) -> subprocess.CompletedProcess[str]:
    clean_script = script.replace("\r\n", "\n")
    if stdin_text is None:
        return subprocess.run(
            ["wsl", "-d", "Ubuntu", "--", "bash", "-c", 'tr -d "\\r" | bash'],
            input=clean_script,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=base_env(),
            timeout=timeout,
        )
    return subprocess.run(
        ["wsl", "-d", "Ubuntu", "--", "bash", "-c", clean_script],
        input=stdin_text.replace("\r\n", "\n"),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=base_env(),
        timeout=timeout,
    )


def verify_upstream_pin(repo_root: Path) -> None:
    pin = json.loads((repo_root / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    ng_dir = repo_root / "third_party" / "nghttp2"
    if not ng_dir.is_dir():
        raise RuntimeError(f"Missing pinned upstream checkout: {ng_dir}")
    for rel, meta in sorted(pin["files"].items()):
        fp = ng_dir / rel
        if not fp.is_file():
            raise RuntimeError(f"Missing pinned upstream file: {rel}")
        raw = fp.read_bytes().replace(b"\r\n", b"\n")
        if hashlib.sha256(raw).hexdigest() != meta["sha256_lf"] or len(raw) != int(meta["bytes_lf"]):
            raise RuntimeError(f"Upstream pin mismatch on {rel}")


ASAN_OPTIONS_VALUE = "detect_leaks=0:abort_on_error=1:halt_on_error=1"
UBSAN_OPTIONS_VALUE = "print_stacktrace=1:halt_on_error=1"
ENV_SANITIZER_PREFIX = (
    f'ASAN_OPTIONS="{ASAN_OPTIONS_VALUE}" '
    f'UBSAN_OPTIONS="{UBSAN_OPTIONS_VALUE}" '
)


def _strip_log_enabled_blocks(block: str) -> str:
    """Remove `if (log_enabled(...)) { ... }` statements via balanced-brace scanning."""
    pattern = re.compile(r"if\s*\(\s*log_enabled\([^)]*\)\s*\)\s*\{")
    out: list[str] = []
    pos = 0
    n = len(block)
    while True:
        m = pattern.search(block, pos)
        if not m:
            out.append(block[pos:])
            break
        out.append(block[pos : m.start()])
        i = m.end()  # immediately after opening '{'
        depth = 1
        in_str: str | None = None
        while i < n and depth > 0:
            ch = block[i]
            if in_str is not None:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
            else:
                if ch in ('"', "'"):
                    in_str = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            i += 1
        if depth != 0:
            raise RuntimeError("Unbalanced braces inside upstream log_enabled(...) block")
        pos = i
    return "".join(out)


def detect_clang_version() -> str:
    proc = run_wsl_bash("clang-18 --version | head -n 1", timeout=30)
    if proc.returncode != 0 or not proc.stdout.strip():
        return "clang-18"
    return proc.stdout.strip()


def _wsl_cache_ready() -> bool:
    proc = run_wsl_bash(f'test -f "$HOME/.cache/{CACHE_DIR_NAME}/.nghttp2_cache_ready_v1"', timeout=30)
    return proc.returncode == 0


def extract_h02_guard_header(shrpx_path: Path) -> str:
    """Extract the exact upstream CVE-2026-58055 guards from src/shrpx_https_upstream.cc.

    Anchors strictly on immutable context lines outside patches/H02.diff hunks, asserting
    unique anchor match (count == 1) and intra-function bounds. Translates C++ member accesses
    into C11 struct accesses while preserving the exact upstream conditional guard presence/absence.
    """
    src = shrpx_path.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")

    h1_start = "  if (!downstream->inspect_http1_request()) {\n    return -1;\n  }"
    h1_end = "  if (htp->flags & F_CHUNKED) {"
    assert src.count(h1_start) == 1, f"H02 anchor 1 start count={src.count(h1_start)}"
    assert src.count(h1_end) == 1, f"H02 anchor 1 end count={src.count(h1_end)}"
    i1 = src.index(h1_start) + len(h1_start)
    j1 = src.index(h1_end)
    assert i1 < j1, "H02 anchor 1 ordering violated"
    slice1 = src[i1:j1]
    assert "\n}\n" not in slice1, "H02 anchor 1 crossed function boundary"

    h2_start = (
        "int htp_bodycb(llhttp_t *htp, const char *data, size_t len) {\n"
        "  auto upstream = static_cast<HttpsUpstream *>(htp->data);\n"
        "  auto downstream = upstream->get_downstream();\n"
        "  const auto &req = downstream->request();"
    )
    h2_end = "  downstream->reset_upstream_rtimer();"
    assert src.count(h2_start) == 1, f"H02 anchor 2 start count={src.count(h2_start)}"
    i2 = src.index(h2_start) + len(h2_start)
    j2 = src.index(h2_end, i2)
    assert i2 < j2, "H02 anchor 2 ordering violated"
    slice2 = src[i2:j2]
    assert "\n}\n" not in slice2, "H02 anchor 2 crossed function boundary"

    # Translate C++ member expressions inside the extracted slices into C11 h02_req_t expressions
    def lower_cpp_guard(block: str, ret_stmt: str) -> str:
        cleaned = _strip_log_enabled_blocks(block)
        cleaned = cleaned.replace("req.upgrade_request", "r->upgrade_request")
        cleaned = cleaned.replace("req.fs.header(http2::HD_TRANSFER_ENCODING)", "r->has_te")
        cleaned = cleaned.replace("req.fs.header(http2::HD_CONTENT_LENGTH)", "r->has_cl")
        cleaned = cleaned.replace("(void)req;", "(void)r;")
        cleaned = cleaned.strip()
        if not cleaned or "if (" not in cleaned:
            return "  (void)htp; (void)r;\n  return 0;"
        assert ret_stmt in cleaned, f"Expected {ret_stmt} in extracted guard:\n{cleaned}"
        return f"  {cleaned}\n  return 0;"

    body1 = lower_cpp_guard(slice1, "return -1;")
    body2 = lower_cpp_guard(slice2, "return HPE_USER;")
    return (
        "/* Auto-extracted verbatim guard from src/shrpx_https_upstream.cc (CVE-2026-58055) */\n"
        "#ifndef NGHTTPX_H02_EXTRACTED_H\n"
        "#define NGHTTPX_H02_EXTRACTED_H\n"
        "static int nghttpx_extracted_hdrs_complete_guard(llhttp_t *htp, const h02_req_t *r) {\n"
        f"{body1}\n"
        "}\n"
        "static int nghttpx_extracted_body_guard(llhttp_t *htp, const h02_req_t *r) {\n"
        f"{body2}\n"
        "}\n"
        "#endif\n"
    )


def ensure_clean_cache_and_binaries(
    repo_root: Path,
    *,
    verify_pin: bool = True,
    link_clean_bins: bool = True,
) -> None:
    if verify_pin:
        verify_upstream_pin(repo_root)
    wsl_repo = win_to_wsl(repo_root)
    h02_hdr = extract_h02_guard_header(repo_root / "third_party" / "nghttp2" / "src" / "shrpx_https_upstream.cc")
    srcs_str = " ".join(LIBNGHTTP2_SRCS)
    ll_str = " ".join(LLHTTP_SRCS)

    link_block = """
cat > "$CACHE/nghttpx_h02_extracted.h" << 'EOF_H02_HDR'
""" + h02_hdr + """EOF_H02_HDR
clang-18 -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer \\
  -Werror=implicit-function-declaration -Wall -Wextra \\
  -I"$CACHE/gen_includes" -I"$CACHE/lib/includes" \\
  "$REPO/harness/c11_nghttp2_parity.c" "$CACHE/libnghttp2.a" \\
  -o "$CACHE/c11_nghttp2_parity"

clang-18 -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer \\
  -Werror=implicit-function-declaration -Wall -Wextra \\
  -I"$CACHE" -I"$CACHE/third-party/llhttp/include" \\
  "$REPO/harness/c11_llhttp_h02.c" "$CACHE/libllhttp.a" \\
  -o "$CACHE/c11_llhttp_h02"
""" if link_clean_bins else ""

    script = f"""
set -euo pipefail
CACHE="$HOME/.cache/{CACHE_DIR_NAME}"
REPO={shlex.quote(wsl_repo)}
if [ ! -f "$CACHE/.nghttp2_cache_ready_v1" ]; then
    rm -rf "$CACHE"
    mkdir -p "$CACHE/gen_includes/nghttp2" "$CACHE/obj"
    git -C "$REPO/third_party/nghttp2" archive HEAD | tar -x -C "$CACHE"
    sed -e "s/@PACKAGE_VERSION@/1.72.0/g" -e "s/@PACKAGE_VERSION_NUM@/0x014800/g" \\
      "$CACHE/lib/includes/nghttp2/nghttp2ver.h.in" > "$CACHE/gen_includes/nghttp2/nghttp2ver.h"
    cat > "$CACHE/config.h" << 'EOF_CFG'
#define HAVE_ARPA_INET_H 1
#define HAVE_NETINET_IN_H 1
#define HAVE_UNISTD_H 1
#define HAVE_TIME_H 1
#define HAVE_SYS_TIME_H 1
#define HAVE_CLOCK_GETTIME 1
#define HAVE_STDINT_H 1
#define HAVE_LIMITS_H 1
#define PACKAGE_VERSION "1.72.0"
EOF_CFG
    CFLAGS="-std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer -Werror=implicit-function-declaration"
    for f in {srcs_str}; do
      clang-18 $CFLAGS -DHAVE_CONFIG_H -DBUILDING_NGHTTP2 \\
        -I"$CACHE" -I"$CACHE/gen_includes" -I"$CACHE/lib/includes" -I"$CACHE/lib" \\
        -c "$CACHE/lib/$f" -o "$CACHE/obj/${{f%.c}}.o"
    done
    ar rcs "$CACHE/libnghttp2.a" "$CACHE/obj"/*.o
    mkdir -p "$CACHE/llobj"
    for f in {ll_str}; do
      base=$(basename "$f" .c)
      clang-18 $CFLAGS -I"$CACHE/third-party/llhttp/include" \\
        -c "$CACHE/$f" -o "$CACHE/llobj/${{base}}.o"
    done
    ar rcs "$CACHE/libllhttp.a" "$CACHE/llobj"/*.o
    touch "$CACHE/.nghttp2_cache_ready_v1"
fi
{link_block}
"""
    proc = run_wsl_bash(script, timeout=240)
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to build WSL2 nghttp2 cache/binaries:\n{proc.stdout}\n{proc.stderr}")


def pearson_r(xs: list[int], ys: list[int]) -> float:
    n = len(xs)
    if n == 0:
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if dx == 0.0 or dy == 0.0:
        return 0.0
    return round(num / (dx * dy), 12)


def run_parity(repo_root: Path, write_path: Path | None) -> int:
    ensure_clean_cache_and_binaries(repo_root, verify_pin=True, link_clean_bins=True)
    gv_path = repo_root / "artifacts" / "golden_vectors.json"
    gv_raw = gv_path.read_bytes()
    gv_sha = hashlib.sha256(gv_raw).hexdigest()
    gv = json.loads(gv_raw.decode("utf-8"))
    vectors: list[dict[str, Any]] = gv["vectors"]

    ng2_lines: list[str] = []
    h02_lines: list[str] = []
    payload_keys: set[str] = set()

    for v in vectors:
        vid = str(v["id"])
        cid = str(v["case_id"])
        if cid == "H01":
            row = (
                f"{vid}\tH01\t{int(bool(v['terminated']))}\t{int(v['frame_len'])}\t"
                f"{int(v['max_frame_size'])}\t{int(bool(v['malformed_ping']))}"
            )
            ng2_lines.append(row)
        elif cid == "H02":
            row = (
                f"{vid}\tH02\t{int(bool(v['is_upgrade']))}\t{int(bool(v['has_cl']))}\t"
                f"{int(bool(v['has_te']))}\t{int(bool(v['keep_alive']))}\t{int(v['cl_val'])}"
            )
            h02_lines.append(row)
        elif cid == "H03":
            row = f"{vid}\tH03\t{int(v['cont_seen'])}\t{int(v['max_cont'])}\t{int(bool(v['stream_reset']))}"
            ng2_lines.append(row)
        elif cid == "H04":
            row = f"{vid}\tH04\t{int(v['rst_cnt'])}\t{int(v['rst_budget'])}"
            ng2_lines.append(row)
        elif cid == "H05":
            row = f"{vid}\tH05\t{int(bool(v['goaway_received']))}\t{int(v['n_streams'])}\t{int(bool(v['close_cb_fatal']))}"
            ng2_lines.append(row)
        elif cid == "H06":
            row = f"{vid}\tH06\t{int(v['payload_bytes'])}\t{int(v['max_settings'])}"
            ng2_lines.append(row)
        elif cid == "M01":
            row = f"{vid}\tM01\t{int(v['win'])}\t{int(v['inc'])}"
            ng2_lines.append(row)
        elif cid == "M02":
            row = f"{vid}\tM02\t{int(v['last_sid'])}\t{int(v['sid'])}"
            ng2_lines.append(row)
        else:
            raise RuntimeError(f"Unexpected case_id: {cid}")
        payload_keys.add(row.split("\t", 1)[1])

    p_ng2 = run_wsl_bash(
        f'{ENV_SANITIZER_PREFIX} "$HOME/.cache/{CACHE_DIR_NAME}/c11_nghttp2_parity" --eval-vectors',
        stdin_text="\n".join(ng2_lines) + "\n",
    )
    p_h02 = run_wsl_bash(
        f'{ENV_SANITIZER_PREFIX} "$HOME/.cache/{CACHE_DIR_NAME}/c11_llhttp_h02" --eval-vectors',
        stdin_text="\n".join(h02_lines) + "\n",
    )

    sanitizer_errors = 0
    for name, proc in [("c11_nghttp2_parity", p_ng2), ("c11_llhttp_h02", p_h02)]:
        if "AddressSanitizer" in proc.stderr or "UndefinedBehaviorSanitizer" in proc.stderr:
            sanitizer_errors += 1
        if proc.returncode != 0:
            raise RuntimeError(f"{name} failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}")

    observed: dict[str, tuple[int, str]] = {}
    for out in (p_ng2.stdout, p_h02.stdout):
        for ln in out.splitlines():
            if not ln.startswith("VEC\t"):
                continue
            parts = ln.split("\t")
            assert len(parts) == 5, f"Malformed VEC line: {ln}"
            observed[parts[1]] = (int(parts[3]), parts[4])

    lean_bits: list[int] = []
    c11_bits: list[int] = []
    mismatches: list[dict[str, Any]] = []
    per_case: dict[str, dict[str, int]] = {}

    for v in vectors:
        vid = str(v["id"])
        cid = str(v["case_id"])
        exp = 1 if bool(v["expected_ok"]) else 0
        if vid not in observed:
            raise RuntimeError(f"Missing C11 parity output for vector {vid}")
        act, extra = observed[vid]
        checked_expected_keys: set[str] = {"expected_ok"}
        extra_ok = True
        if cid == "H01":
            exp_crash = 1 if bool(v["expected_crash"]) else 0
            checked_expected_keys.add("expected_crash")
            if extra != f"crash={exp_crash}":
                extra_ok = False
        elif cid == "H02":
            exp_fwd = 1 if bool(v["expected_fwd_ka"]) else 0
            exp_des = 1 if bool(v["expected_desync"]) else 0
            checked_expected_keys.update({"expected_fwd_ka", "expected_desync"})
            if extra != f"fwd_ka={exp_fwd},desync={exp_des}":
                extra_ok = False
        elif cid == "H03":
            exp_tm = 1 if bool(v["expected_err_too_many"]) else 0
            checked_expected_keys.add("expected_err_too_many")
            if extra != f"too_many={exp_tm}":
                extra_ok = False
        elif cid == "H04":
            exp_ga = 1 if bool(v["expected_goaway"]) else 0
            checked_expected_keys.add("expected_goaway")
            if extra != f"goaway={exp_ga}":
                extra_ok = False
        elif cid == "H05":
            exp_zl = bool(v["expected_zero_leak"])
            checked_expected_keys.add("expected_zero_leak")
            if not extra.startswith("leaks="):
                extra_ok = False
            else:
                leaks_val = int(extra.split("=", 1)[1])
                if (leaks_val == 0) != exp_zl:
                    extra_ok = False
        elif cid == "H06":
            exp_eyc = 1 if bool(v["expected_enhance_your_calm"]) else 0
            checked_expected_keys.add("expected_enhance_your_calm")
            if extra != f"eyc={exp_eyc}":
                extra_ok = False
        elif cid == "M01":
            exp_wn = int(v["expected_win_next"])
            checked_expected_keys.add("expected_win_next")
            if extra != f"win={exp_wn},ubsan=0":
                extra_ok = False
        elif cid == "M02":
            exp_ls = int(v["expected_last_sid_next"])
            checked_expected_keys.add("expected_last_sid_next")
            if extra != f"last_sid={exp_ls}":
                extra_ok = False

        # Fail-closed guard: every `expected_*` field in golden_vectors.json MUST be checked.
        declared_expected = {k for k in v if k.startswith("expected_")}
        unchecked = declared_expected - checked_expected_keys
        if unchecked:
            raise RuntimeError(f"Unchecked expected_* fields on {vid}: {sorted(unchecked)}")

        if not extra_ok:
            act = 1 - exp

        lean_bits.append(exp)
        c11_bits.append(act)
        st = per_case.setdefault(cid, {"total": 0, "matched": 0, "accept": 0, "reject": 0})
        st["total"] += 1
        if exp == 1:
            st["accept"] += 1
        else:
            st["reject"] += 1
        if act == exp:
            st["matched"] += 1
        else:
            mismatches.append({"id": vid, "case_id": cid, "expected": exp, "actual": act, "extra": extra})

    total = len(vectors)
    matched = sum(1 for a, b in zip(lean_bits, c11_bits, strict=True) if a == b)
    r_val = pearson_r(lean_bits, c11_bits)
    clang_ver = detect_clang_version()
    ok = (
        total == int(gv["total_vectors"])
        and len(observed) == total
        and matched == total
        and sanitizer_errors == 0
        and len(payload_keys) == total
    )

    receipt: dict[str, Any] = {
        "schema_version": "nghttp2-c11-parity-receipt-v1",
        "upstream_repo": "https://github.com/nghttp2/nghttp2",
        "upstream_tag": "v1.72.0",
        "upstream_commit": UPSTREAM_COMMIT,
        "compiler": f"WSL2 ({clang_ver}) -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer -Werror=implicit-function-declaration",
        "asan_options": ASAN_OPTIONS_VALUE,
        "ubsan_options": UBSAN_OPTIONS_VALUE,
        "golden_vectors_sha256": gv_sha,
        "total_vectors": total,
        "checked_vectors": len(observed),
        "matched_vectors": matched,
        "accept_vectors": sum(1 for x in lean_bits if x == 1),
        "reject_vectors": sum(1 for x in lean_bits if x == 0),
        "distinct_harness_payloads": len(payload_keys),
        "agreement_rate": round(matched / total, 12) if total else 0.0,
        "pearson_r": r_val,
        "sanitizer_errors": sanitizer_errors,
        "zero_day_embargo_triggered": not ok,
        "status": "CLEAR_PUBLIC_PATCHED_UPSTREAM" if ok else "INVESTIGATE_PARITY_MISMATCH",
        "ok": ok,
        "harness_binaries": {
            "c11_nghttp2_parity": ["H01", "H03", "H04", "H05", "H06", "M01", "M02"],
            "c11_llhttp_h02": ["H02"],
        },
        "boundary_tiers": {
            "pure_public_api": ["H01", "H03", "H04", "H05", "H06", "M01", "M02"],
            "linked_llhttp_extracted_nghttpx_guard": ["H02"],
            "sole_tu_include": [],
        },
        "per_case": dict(sorted(per_case.items())),
        "mismatches": mismatches,
    }
    text = json.dumps(receipt, indent=2) + "\n"
    if write_path is not None:
        write_path.parent.mkdir(parents=True, exist_ok=True)
        write_path.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0 if ok else 1


def _target_matches_upstream_pin(repo_root: Path, upstream_src: Path, cid: str) -> bool:
    pin_path = repo_root / "artifacts" / "upstream_pin.json"
    pin = json.loads(pin_path.read_text(encoding="utf-8"))
    target_rel = "src/shrpx_https_upstream.cc" if cid == "H02" else "lib/nghttp2_session.c"
    meta = pin["files"].get(target_rel)
    if not meta:
        return False
    fp = upstream_src / target_rel
    if not fp.is_file():
        return False
    raw = fp.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(raw).hexdigest() == meta["sha256_lf"] and len(raw) == int(meta["bytes_lf"])


def run_witness_case(repo_root: Path, upstream_src: Path, case_id: str) -> int:
    cid = case_id.upper()
    if cid not in CASE_TO_BINARY:
        sys.stderr.write(f"UNKNOWN_CASE {cid}\n")
        return 2
    is_clean = _target_matches_upstream_pin(repo_root, upstream_src, cid)
    repo_clean = _target_matches_upstream_pin(repo_root, repo_root / "third_party" / "nghttp2", cid)

    # Populate pin-guarded clean cache when upstream matches pinned SHA-256s,
    # or on a cold machine when repo_root/third_party/nghttp2 is clean (standalone TempDir mode).
    if is_clean:
        ensure_clean_cache_and_binaries(repo_root, verify_pin=True, link_clean_bins=True)
    elif not _wsl_cache_ready() and repo_clean:
        ensure_clean_cache_and_binaries(repo_root, verify_pin=True, link_clean_bins=False)

    if is_clean:
        binary = CASE_TO_BINARY[cid]
        proc = run_wsl_bash(
            f'{ENV_SANITIZER_PREFIX} "$HOME/.cache/{CACHE_DIR_NAME}/{binary}" --witness {shlex.quote(cid)}'
        )
        sys.stdout.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        return int(proc.returncode)

    wsl_repo = win_to_wsl(repo_root)
    wsl_up = win_to_wsl(upstream_src)
    srcs_str = " ".join(LIBNGHTTP2_SRCS)
    ll_str = " ".join(LLHTTP_SRCS)

    if cid == "H02":
        shrpx = upstream_src / "src" / "shrpx_https_upstream.cc"
        if not shrpx.is_file():
            sys.stderr.write(f"COMPILE_ERROR_NOT_WITNESS: missing {shrpx}\n")
            return 2
        h02_hdr = extract_h02_guard_header(shrpx)
        script = f"""
set -euo pipefail
CACHE="$HOME/.cache/{CACHE_DIR_NAME}"
REPO={shlex.quote(wsl_repo)}
UP={shlex.quote(wsl_up)}
WORK=$(mktemp -d)
trap "rm -rf $WORK" EXIT
CFLAGS="-std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer -Werror=implicit-function-declaration"
if [ -f "$CACHE/.nghttp2_cache_ready_v1" ]; then
  LL_INC="$CACHE/third-party/llhttp/include"
  LL_LIB="$CACHE/libllhttp.a"
else
  mkdir -p "$WORK/llobj"
  for f in {ll_str}; do
    base=$(basename "$f" .c)
    clang-18 $CFLAGS -I"$UP/third-party/llhttp/include" \\
      -c "$UP/$f" -o "$WORK/llobj/${{base}}.o"
  done
  ar rcs "$WORK/libllhttp.a" "$WORK/llobj"/*.o
  LL_INC="$UP/third-party/llhttp/include"
  LL_LIB="$WORK/libllhttp.a"
fi
cat > "$WORK/nghttpx_h02_extracted.h" << 'EOF_H02_HDR'
{h02_hdr}EOF_H02_HDR
if ! clang-18 $CFLAGS -Wall -Wextra \\
    -I"$WORK" -I"$LL_INC" \\
    "$REPO/harness/c11_llhttp_h02.c" "$LL_LIB" \\
    -o "$WORK/c11_llhttp_h02"; then
  echo "COMPILE_ERROR_NOT_WITNESS" >&2
  exit 2
fi
{ENV_SANITIZER_PREFIX} "$WORK/c11_llhttp_h02" --witness H02
"""
        proc = run_wsl_bash(script, timeout=180)
        sys.stdout.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        return int(proc.returncode)

    # All other 7 cases patch lib/nghttp2_session.c -> reuse validated clean cache when present,
    # or compile all 26 lib/*.c cleanly inside isolated $WORK on a cold machine without persistent cache.
    script = f"""
set -euo pipefail
CACHE="$HOME/.cache/{CACHE_DIR_NAME}"
REPO={shlex.quote(wsl_repo)}
UP={shlex.quote(wsl_up)}
WORK=$(mktemp -d)
trap "rm -rf $WORK" EXIT
CFLAGS="-std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer -Werror=implicit-function-declaration"
if [ -f "$CACHE/.nghttp2_cache_ready_v1" ]; then
  cp -a "$CACHE/obj" "$WORK/obj"
  rm -f "$WORK/obj/nghttp2_session.o"
  CFG_DIR="$CACHE"
  GEN_INC="$CACHE/gen_includes"
  LIB_INC="$CACHE/lib/includes"
  LIB_DIR="$CACHE/lib"
else
  mkdir -p "$WORK/gen_includes/nghttp2" "$WORK/obj"
  sed -e "s/@PACKAGE_VERSION@/1.72.0/g" -e "s/@PACKAGE_VERSION_NUM@/0x014800/g" \\
    "$UP/lib/includes/nghttp2/nghttp2ver.h.in" > "$WORK/gen_includes/nghttp2/nghttp2ver.h"
  cat > "$WORK/config.h" << 'EOF_CFG'
#define HAVE_ARPA_INET_H 1
#define HAVE_NETINET_IN_H 1
#define HAVE_UNISTD_H 1
#define HAVE_TIME_H 1
#define HAVE_SYS_TIME_H 1
#define HAVE_CLOCK_GETTIME 1
#define HAVE_STDINT_H 1
#define HAVE_LIMITS_H 1
#define PACKAGE_VERSION "1.72.0"
EOF_CFG
  CFG_DIR="$WORK"
  GEN_INC="$WORK/gen_includes"
  LIB_INC="$UP/lib/includes"
  LIB_DIR="$UP/lib"
  for f in {srcs_str}; do
    [ "$f" = "nghttp2_session.c" ] && continue
    clang-18 $CFLAGS -DHAVE_CONFIG_H -DBUILDING_NGHTTP2 \\
      -I"$CFG_DIR" -I"$GEN_INC" -I"$LIB_INC" -I"$LIB_DIR" \\
      -c "$UP/lib/$f" -o "$WORK/obj/${{f%.c}}.o"
  done
fi
if ! clang-18 $CFLAGS -DHAVE_CONFIG_H -DBUILDING_NGHTTP2 \\
    -I"$CFG_DIR" -I"$GEN_INC" -I"$LIB_INC" -I"$LIB_DIR" \\
    -c "$UP/lib/nghttp2_session.c" -o "$WORK/obj/nghttp2_session.o"; then
  echo "COMPILE_ERROR_NOT_WITNESS" >&2
  exit 2
fi
ar rcs "$WORK/libnghttp2_mut.a" "$WORK/obj"/*.o
if ! clang-18 $CFLAGS -Wall -Wextra \\
    -I"$GEN_INC" -I"$LIB_INC" \\
    "$REPO/harness/c11_nghttp2_parity.c" "$WORK/libnghttp2_mut.a" \\
    -o "$WORK/c11_nghttp2_parity"; then
  echo "COMPILE_ERROR_NOT_WITNESS" >&2
  exit 2
fi
{ENV_SANITIZER_PREFIX} "$WORK/c11_nghttp2_parity" --witness {shlex.quote(cid)}
"""
    proc = run_wsl_bash(script, timeout=180)
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    return int(proc.returncode)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WSL2 C11 ASan+UBSan Parity & Witness Runner for Nghttp2CodeCert")
    parser.add_argument("--mode", choices=["parity", "witness"], required=True)
    parser.add_argument("--case", default="", help="Case ID (H01..H06, M01..M02) for --mode witness")
    parser.add_argument("--repo-root", default="", help="Repository root (defaults to parent of harness/)")
    parser.add_argument("--upstream-src", default="", help="Upstream nghttp2 source dir for witness mode")
    parser.add_argument("--write", default="", help="Optional JSON receipt output path for parity mode")
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parent.parent
    if args.mode == "parity":
        wp = Path(args.write) if args.write else None
        if wp is not None and not wp.is_absolute():
            wp = repo_root / wp
        return run_parity(repo_root, wp)

    up = Path(args.upstream_src).resolve() if args.upstream_src else (repo_root / "third_party" / "nghttp2")
    return run_witness_case(repo_root, up, args.case)


if __name__ == "__main__":
    raise SystemExit(main())
