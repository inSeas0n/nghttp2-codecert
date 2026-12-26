# H04 (CVE-2023-44487)

- **Target:** `lib/nghttp2_session.c` (`nghttp2/nghttp2@v1.72.0`)
- **Description:** Revert Rapid Reset stream_reset_ratelim enforcement in session_update_stream_reset_ratelim in lib/nghttp2_session.c (CVE-2023-44487).
- **Patch:** `patches/H04.diff` (`SHA-256: dd9ddb63e355e78fafd727dc7f6b4e6612a4b6cb68b18419474cf68480690973`)
- **Lean Disproof:** `Nghttp2CodeCert.BugInjection.Historical.H04.buggy_not_safe` (`0 sorry`)
- **Witness Token:** `WITNESS_H04_RAPID_RESET_BYPASS`
