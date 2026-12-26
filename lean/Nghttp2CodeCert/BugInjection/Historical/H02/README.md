# H02 (CVE-2026-58055)

- **Target:** `src/shrpx_https_upstream.cc` (`nghttp2/nghttp2@v1.72.0`)
- **Description:** Revert HTTP/1.1 Upgrade + Content-Length/Transfer-Encoding and Upgrade body rejection guards in src/shrpx_https_upstream.cc (CVE-2026-58055).
- **Patch:** `patches/H02.diff` (`SHA-256: 86401f6f36e12fc1209c8716e2ee0b072a570c4eb2f629cf96a9f8fe6546f23a`)
- **Lean Disproof:** `Nghttp2CodeCert.BugInjection.Historical.H02.buggy_not_safe` (`0 sorry`)
- **Witness Token:** `WITNESS_H02_UPGRADE_CL_SMUGGLING`
