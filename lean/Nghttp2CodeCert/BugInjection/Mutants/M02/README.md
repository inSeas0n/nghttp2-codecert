# M02 (MUTANT-NG2-M02)

- **Target:** `lib/nghttp2_session.c` (`nghttp2/nghttp2@v1.72.0`)
- **Description:** Revert RFC 9113 s5.1.1 last_recv_stream_id < stream_id monotonicity guard in session_is_new_peer_stream_id in lib/nghttp2_session.c.
- **Patch:** `patches/M02.diff` (`SHA-256: 4f605aa87d17c6c4120e8b170675034292c85e754bd91327bdb1ac8bfb945809`)
- **Lean Disproof:** `Nghttp2CodeCert.BugInjection.Mutants.M02.buggy_not_safe` (`0 sorry`)
- **Witness Token:** `WITNESS_M02_STREAM_ID_MONOTONICITY`
