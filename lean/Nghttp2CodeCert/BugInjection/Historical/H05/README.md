# H05 (CVE-2023-35945)

- **Target:** `lib/nghttp2_session.c` (`nghttp2/nghttp2@v1.72.0`)
- **Description:** Revert outbound item free before fatal rv2 return in nghttp2_session_mem_send_internal in lib/nghttp2_session.c (CVE-2023-35945).
- **Patch:** `patches/H05.diff` (`SHA-256: 4d1b4059e6e71e0a5c12dc086cec9325a8e18ec8a0a046483fc273bb684a7ba5`)
- **Lean Disproof:** `Nghttp2CodeCert.BugInjection.Historical.H05.buggy_not_safe` (`0 sorry`)
- **Witness Token:** `WITNESS_H05_GOAWAY_STREAM_LEAK`
