# H06 (CVE-2020-11080)

- **Target:** `lib/nghttp2_session.c` (`nghttp2/nghttp2@v1.72.0`)
- **Description:** Revert session->max_settings entry cap in lib/nghttp2_session.c (CVE-2020-11080).
- **Patch:** `patches/H06.diff` (`SHA-256: 8f635c4f1a82ba57a1f9d33f97f5071fdad94ca164410e76d3dd2457c426d902`)
- **Lean Disproof:** `Nghttp2CodeCert.BugInjection.Historical.H06.buggy_not_safe` (`0 sorry`)
- **Witness Token:** `WITNESS_H06_SETTINGS_FLOOD_OVERFLOW`
