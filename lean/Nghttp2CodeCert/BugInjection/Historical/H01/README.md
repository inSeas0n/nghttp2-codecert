# H01 (CVE-2026-27135)

- **Target:** `lib/nghttp2_session.c` (`nghttp2/nghttp2@v1.72.0`)
- **Description:** Revert NGHTTP2_IB_IGN_ALL checks after PRIORITY_UPDATE, user-extension, and ALTSVC callbacks in lib/nghttp2_session.c (CVE-2026-27135).
- **Patch:** `patches/H01.diff` (`SHA-256: a6d2d3a915c39c272ba35c4b205ba18f4a2562cfae0de2da8ed680ae71b8bea8`)
- **Lean Disproof:** `Nghttp2CodeCert.BugInjection.Historical.H01.buggy_not_safe` (`0 sorry`)
- **Witness Token:** `WITNESS_H01_POST_TERM_ASSERT_CRASH`
