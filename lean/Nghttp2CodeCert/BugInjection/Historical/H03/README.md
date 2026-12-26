# H03 (CVE-2024-28182)

- **Target:** `lib/nghttp2_session.c` (`nghttp2/nghttp2@v1.72.0`)
- **Description:** Revert session->max_continuations check in lib/nghttp2_session.c (CVE-2024-28182).
- **Patch:** `patches/H03.diff` (`SHA-256: 5b8c9dd2e7c018ce1e3f9ffa3a79e5758d00c43d0e94c084e09d862dafae03a8`)
- **Lean Disproof:** `Nghttp2CodeCert.BugInjection.Historical.H03.buggy_not_safe` (`0 sorry`)
- **Witness Token:** `WITNESS_H03_UNBOUNDED_CONTINUATIONS`
