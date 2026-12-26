# M01 (MUTANT-NG2-M01)

- **Target:** `lib/nghttp2_session.c` (`nghttp2/nghttp2@v1.72.0`)
- **Description:** Revert RFC 9113 s6.9.1 connection WINDOW_UPDATE overflow check in lib/nghttp2_session.c.
- **Patch:** `patches/M01.diff` (`SHA-256: 62ca943f9f0ced1524a0eb648859f7fc9d71cad48bd033771ad0f7447a7c5aa5`)
- **Lean Disproof:** `Nghttp2CodeCert.BugInjection.Mutants.M01.buggy_not_safe` (`0 sorry`)
- **Witness Token:** `WITNESS_M01_WINDOW_OVERFLOW_BYPASS`
