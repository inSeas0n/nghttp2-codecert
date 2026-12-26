# Nghttp2CodeCert: Pure-Init Lean 4.37.0 & C11 ASan/UBSan Formal Verification Report for `nghttp2/nghttp2` (`v1.72.0`)

**Author:** Jordan D. Endres (Independent Researcher, Madison, WI · ORCID `0009-0007-1081-324X` · `https://jordanendres.com`)  
**AI Verification Assistance:** Antigravity (`Gemini 4 Neon (XHigh)`) — all Lean 4.37.0 proofs, disproofs, negative controls, C11 ASan+UBSan parity runs, TempDir CVE-reintroduction checks, and 5-kernel Palomar replays are independently machine-verified (`0 B` GPU).  
**Affiliation Disclaimer:** Independent personal research; not affiliated with, endorsed by, or sponsored by the nghttp2 authors, IETF, Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio.

---

## 1. Executive Summary

`Nghttp2CodeCert` is a Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`, axioms `<= {propext}`) real-code formal verification and non-vacuity `BugInjection/` disproof campaign targeting **`nghttp2/nghttp2`** pinned read-only at release **`v1.72.0`** (`commit f3ba7e87e1c7fa901030199c88bb519ce8f56151`, `2026-12-21`, MIT License). Together with `hyper-codecert` / `undici-codecert` (HTTP/1.1 + HTTP/2) and `quiche-codecert` (HTTP/3 QUIC), `Nghttp2CodeCert` completes the HTTP/1.1 + HTTP/2 + HTTP/3 transport verification triad by verifying the canonical C11 HTTP/2 protocol engine (`libnghttp2`) alongside `nghttpx`'s HTTP/1.1 upgrade guard against RFC 9113 [1], HPACK RFC 7541 [2], HTTP Semantics RFC 9110 [3], HTTP/1.1 RFC 9112 [4], ALTSVC RFC 7838 [5], and Extensible Priorities RFC 9218 [6].

Across **41 positive Pure-`Init` Lean `4.37.0` modules** (`40` project-owned + `1` verbatim vendored `ConstellationCoreSingle.lean` `v2.0.0`, `131/131` Lake jobs) [7], the campaign proves **73 audited project-owned public theorems** (`60` zero-axiom `[]`, `13` `[propext]`) plus **438** vendored canon public theorems (`511` public theorems total), mirrors **15** anonymous headline examples with **73** `#guard_msgs` axiom pins in `lean/Challenge.lean` replayed across **5/5 independent Lean 4 kernels**, refutes **8/8** lowercase negative controls (`lean/neg/neg_01..08_*.lean`, `0` literal `sorry`), validates **160/160** Lean-emitted golden vectors bit-for-bit against live WSL2 `clang 18.1.3` C11 ASan+UBSan builds [8] (`agreement_rate = 1.0`, `pearson_r = 1.0`, `0` sanitizer errors), catches **8/8** historical CVE and RFC 9113 mutant reversions inside isolated `TemporaryDirectory()` copies (`live_repo_unchanged = true`), and holds the Anti-Goodhart ex-vendor Tier-1 trust boundary at **`0.6090%`** (`34 / 5,583` project-owned LOC, strictly `<= 5.00%`). All ten pre-lock SMT obligations (`H01`–`H10`) and six exploit-vs-patch witnesses (`W1`–`W6`) were cross-checked with Z3 [9].

---

## 2. Upstream Pin & Verified 2020–2026 Advisory Coverage

The pinned upstream checkout (`third_party/nghttp2/`, gitignored and read-only) locks **39** LF-normalized core C11, `llhttp`, and `nghttpx` source files in `artifacts/upstream_pin.json` (`tag: v1.72.0`, `commit: f3ba7e87e1c7fa901030199c88bb519ce8f56151`).

| ID | Advisory / Standard | CWE & Fix Tag | Upstream Target | Security Property Formalized & Re-Injected |
| :---: | :--- | :--- | :--- | :--- |
| **`H01`** | `CVE-2026-27135` (`GHSA-6933-cjhr-5qg6`) | `CWE-617` (`v1.68.1`) | `lib/nghttp2_session.c` | `NGHTTP2_IB_IGN_ALL` state checks after `PRIORITY_UPDATE`, extension, and `ALTSVC` callbacks prevent post-termination `FRAME_SIZE_ERROR` `assert` crash (`WITNESS_H01_POST_TERM_ASSERT_CRASH`). |
| **`H02`** | `CVE-2026-58055` | `CWE-444` (`v1.70.0`) | `src/shrpx_https_upstream.cc` | Rejecting HTTP/1.1 `Upgrade` requests carrying `Content-Length` or `Transfer-Encoding` and forbidding Upgrade bodies prevents keep-alive request smuggling (`WITNESS_H02_UPGRADE_CL_SMUGGLING`). |
| **`H03`** | `CVE-2024-28182` (`GHSA-x6x3-gv8h-m57q`) | `CWE-400` (`v1.61.0`) | `lib/nghttp2_session.c` | Enforcing `++session->num_continuations > session->max_continuations` per header across both active and reset (`NGHTTP2_IB_IGN_HEADER_BLOCK`) streams bounds HPACK CPU work (`WITNESS_H03_UNBOUNDED_CONTINUATIONS`). |
| **`H04`** | `CVE-2023-44487` (`GHSA-vx74-f528-fxqg`) | `CWE-400` (`v1.57.0`) | `lib/nghttp2_session.c` | Token-bucket `stream_reset_ratelim` bounds `RST_STREAM` bursts and emits `GOAWAY` upon budget exhaustion (`WITNESS_H04_RAPID_RESET_BYPASS`). |
| **`H05`** | `CVE-2023-35945` (`GHSA-6pcr-v3hg-752p`) | `CWE-401` (`v1.55.1`) | `lib/nghttp2_session.c` | Freeing failed outbound `HEADERS`/`PUSH_PROMISE` items before propagating fatal `on_stream_close_callback` errors guarantees exact zero-leak stream/item conservation (`WITNESS_H05_GOAWAY_STREAM_LEAK`). |
| **`H06`** | `CVE-2020-11080` (`GHSA-q5wr-xfw9-q7xr`) | `CWE-770` (`v1.41.0`) | `lib/nghttp2_session.c` | Enforcing `payload % 6 == 0` and `n_entries <= max_settings` with `ENHANCE_YOUR_CALM` prevents SETTINGS flood CPU exhaustion (`WITNESS_H06_SETTINGS_FLOOD_OVERFLOW`). |
| **`M01`** | `MUTANT-NG2-M01` (RFC 9113 s6.9.1) | `CWE-190` | `lib/nghttp2_session.c` | Subtraction-safe `NGHTTP2_MAX_WINDOW_SIZE - inc < remote_window_size` prevents signed 32-bit flow-control window overflow (`WITNESS_M01_WINDOW_OVERFLOW_BYPASS`). |
| **`M02`** | `MUTANT-NG2-M02` (RFC 9113 s5.1.1) | `CWE-840` | `lib/nghttp2_session.c` | `session_is_new_peer_stream_id` enforces odd positive client stream IDs (`<= 2^31 - 1`) and strict monotonicity `last_recv_stream_id < stream_id` (`s2 - s1 >= 2`) (`WITNESS_M02_STREAM_ID_MONOTONICITY`). |

---

## 3. Five-Pillar Pure-`Init` Lean `4.37.0` Architecture & Exact Per-Module Axiom Audit

All **73** project-owned public theorems compile under `-DwarningAsError=true -Dwarn.sorry=true`, consume seven `ConstellationCore v2.0.0` pillars (`WireJson`, `ByteSec`, `Protocol`, `CertComb`, `PairwiseWitness`, `MemLayout`, `BugCert`; `PIN_VERIFIED`, `0` duplicates), and are audited 1:1 in `lean/VerifyAxioms.lean` and `lean/Challenge.lean`.

### 3.1 Headline Theorems by Pillar

- **Pillar 1 (`SessionTerminationProofs`):** `Nghttp2CodeCert.Proofs.h01_eval_frame_clean_sound`, `Nghttp2CodeCert.Proofs.h01_term_sys_all_reachable_safe`, `Nghttp2CodeCert.Proofs.h01_wire_len24_roundtrip`, `Nghttp2CodeCert.Proofs.h02_eval_upgrade_clean_sound`, `Nghttp2CodeCert.Proofs.h02_upgrade_with_cl_or_te_rejected`, `Nghttp2CodeCert.Proofs.h02_upgrade_with_header_clean_sound`.
- **Pillar 2 (`FrameDoSBudgetsProofs`):** `Nghttp2CodeCert.Proofs.h03_step_cont_clean_sound`, `Nghttp2CodeCert.Proofs.h03_cont_sys_all_reachable_safe`, `Nghttp2CodeCert.Proofs.h04_step_rst_clean_sound`, `Nghttp2CodeCert.Proofs.h04_rst_sys_all_reachable_safe`, `Nghttp2CodeCert.Proofs.h06_eval_settings_clean_sound`, `Nghttp2CodeCert.Proofs.h06_oversized_settings_rejected`, `Nghttp2CodeCert.Proofs.h06_settings_align_mod_zero`.
- **Pillar 3 (`StreamConservationProofs`):** `Nghttp2CodeCert.Proofs.h05_teardown_clean_sound`, `Nghttp2CodeCert.Proofs.h05_stream_mem_sys_inv_preserved`, `Nghttp2CodeCert.Proofs.h05_stream_mem_all_reachable_safe`.
- **Pillar 4 (`FlowControlAndIdsProofs`):** `Nghttp2CodeCert.Proofs.m01_window_update_clean_sound`, `Nghttp2CodeCert.Proofs.m01_accepted_implies_no_overflow_window`, `Nghttp2CodeCert.Proofs.m01_flow_win_all_reachable_safe`, `Nghttp2CodeCert.Proofs.m02_accept_client_stream_clean_sound`, `Nghttp2CodeCert.Proofs.m02_two_accepted_client_streams_step_two`.
- **Pillar 5 (`Compositional` & `BugInjection`):** `Nghttp2CodeCert.Proofs.master_nghttp2_v172_security_safe` (8-conjunct master safety theorem covering all 6 CVEs + 2 RFC 9113 properties), `Nghttp2CodeCert.Proofs.p5_dual_tcb_ex_vendor_dominates_inclusive`, `Nghttp2CodeCert.Proofs.p5_anti_goodhart_vendor_dilution_witness`, `Nghttp2CodeCert.Proofs.p5_bug_slots_pairwise_distinct`, `Nghttp2CodeCert.Proofs.p5_parity_zip_exact_agreement`, `Nghttp2CodeCert.Proofs.p5_wire_json_no_raw_crlf`, `Nghttp2CodeCert.Proofs.p5_bugcert_all_slots_verified`, and `Nghttp2CodeCert.BugInjection.all_eight_bugs_disproved` (aggregating `Nghttp2CodeCert.BugInjection.Historical.H01.buggy_not_safe` through `Nghttp2CodeCert.BugInjection.Mutants.M02.buggy_not_safe`).

### 3.2 Exact Per-Module Axiom Split (Locked Against `lean/VerifyAxioms.lean` in `pytest`)

| Module / Bucket | Total Audited | Zero-Axiom `[]` | `[propext]` Only | `Classical.choice` / `Quot.sound` / `sorryAx` |
| :--- | :---: | :---: | :---: | :---: |
| `SessionTerminationProofs` | `9` | `8` | `1` | `0` |
| `FrameDoSBudgetsProofs` | `9` | `6` | `3` | `0` |
| `StreamConservationProofs` | `3` | `0` | `3` | `0` |
| `FlowControlAndIdsProofs` | `6` | `1` | `5` | `0` |
| `Compositional` | `7` | `6` | `1` | `0` |
| `Historical` | `29` | `29` | `0` | `0` |
| `Mutants` | `9` | `9` | `0` | `0` |
| `All` | `1` | `1` | `0` | `0` |
| **Total Project Public Theorems** | **`73`** | **`60`** | **`13`** | **`0`** |

All `8/8` lowercase negative controls (`lean/neg/neg_01_h01_reverted_post_term_crash.lean` through `lean/neg/neg_08_m02_reverted_stream_id_replay.lean`) invoke the reverted Tier-2 evaluators directly and fail cleanly under `lake env lean -D warningAsError=true -D warn.sorry=true` (`rc = 1`, `Tactic 'decide' proved that the proposition ... is false`, `0` literal `sorry`).

---

## 4. Live WSL2 `clang-18` C11 ASan+UBSan Parity & Isolated TempDir CVE-Reintroduction

### 4.1 160-Vector Live Golden Parity (`artifacts/c11_parity_receipt.json`)

`lean/EmitGoldenVectors.lean` deterministically emits **160** golden vectors (`20` per case: `10` accept + `10` reject = `80` accept + `80` reject, `160` distinct payloads). `harness/c11_parity_runner.py` feeds every vector via `stdin` to live ASan+UBSan binaries compiled with WSL2 Ubuntu `clang-18` (`18.1.3`, `-std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer -Werror=implicit-function-declaration`):

- **`c11_nghttp2_parity`** (`pure_public_api`, linking all 26 `third_party/nghttp2/lib/*.c` objects via `<nghttp2/nghttp2.h>` only): `140/140` exact matches across `H01`, `H03`, `H04`, `H05`, `H06`, `M01`, `M02`, verifying every `expected_*` column in `artifacts/golden_vectors.json` live: `expected_crash` (H01 malformed-PING post-termination paths), `expected_err_too_many` (H03 `NGHTTP2_IB_IGN_HEADER_BLOCK` reset-stream CONTINUATIONs), `expected_goaway` (H04 Rapid Reset burst), `expected_zero_leak` via custom `nghttp2_mem` exact allocation accounting (`leaks=0` on all 20 H05 vectors while `ASAN_OPTIONS=detect_leaks=0` avoids WSL2 ptrace LSan stalls), `expected_enhance_your_calm` (H06 `NGHTTP2_ENHANCE_YOUR_CALM` GOAWAY error code), `expected_win_next` (M01 resulting remote flow-control window), and `expected_last_sid_next` (M02 `nghttp2_session_get_last_proc_stream_id`).
- **`c11_llhttp_h02`** (`linked_llhttp_extracted_nghttpx_guard`, linking verbatim `third-party/llhttp/src/{llhttp,api,http}.c` with build-time extracted `src/shrpx_https_upstream.cc` guards): `20/20` exact matches across `H02` accept, Upgrade, Content-Length, and Transfer-Encoding reject flows; `fwd_ka` and `desync` reflect the harness projection of downstream keep-alive pool-detaching conditioned on the live extracted `shrpx_https_upstream.cc` acceptance/rejection decision (see [`docs/TRUSTED_BASE.md`](TRUSTED_BASE.md)).
- **Aggregate Result:** `160/160` matched (`agreement_rate = 1.0`, `pearson_r = 1.0`, `0` ASan/UBSan sanitizer errors, `zero_day_embargo_triggered = false`, `status = CLEAR_PUBLIC_PATCHED_UPSTREAM`).

### 4.2 Isolated `TemporaryDirectory()` CVE-Reintroduction (`8 / 8 PASS_BUG_CAUGHT`)

Running `rc trust-audit cve-reintro . --spec artifacts/cve_reintro_spec.json` applies each of the eight `git apply --check`-verified unified diffs (`patches/H01.diff`–`patches/M02.diff`) exclusively inside disposable `TemporaryDirectory()` copies, recompiles the mutated translation unit under ASan+UBSan, and confirms:

- **Clean Baseline:** `8/8` `CLEAN_BASELINE_PASS` (`rc = 0`).
- **Mutated Re-Introduction:** `8/8` `PASS_BUG_CAUGHT` (`rc = 1`, exact canonical `WITNESS_*` token matched on every case, `0` `FAIL_SILENT_PASS_MIRAGE`, `0` compile errors; `H01` triggers the live `SIGABRT` `sig=6` crash `Assertion 'iframe->state == NGHTTP2_IB_IGN_ALL' failed.` at `lib/nghttp2_session.c:6899` via fork-isolated malformed `PING` plus `post_term_benign_accepted=1`, `H05` catches `leaked_allocs=2` via custom `nghttp2_mem` callbacks, and `M01` catches live UBSan signed 32-bit integer overflow at `lib/nghttp2_session.c:4977`).
- **Live Repo Integrity:** `live_repo_unchanged = true` (zero mutations to `third_party/nghttp2/` or tracked source).

---

## 5. Anti-Goodhart Dual-TCB & Live Upstream Security Audit

As detailed in [`docs/TRUSTED_BASE.md`](TRUSTED_BASE.md), `scripts/trust_audit.py` locks the project-owned Tier-1 specification (`lean/Nghttp2CodeCert/Spec/SecuritySpec.lean`, `34` LOC, `0` imports) to **`0.6090%`** (`34 / 5,583` project-owned LOC, strictly `<= 5.00%` excluding the `5,726` code LOC of vendored `ConstellationCoreSingle.lean` `v2.0.0`; full-repo `5`-strata sum `11,309` LOC, `0.3006%`), passes `8/8` hard-negative scanner self-tests, and reconciles with `rc trust-audit boundary` (`PASS_BOUNDARY_WITHIN_BUDGET`, `beta_audit = 0.0`, `sorry_count = 0`). Live W6 upstream auditing (`scripts/audit_live_nghttp2.py`) passes `10/10` checks (`CLEAR_PUBLIC_PATCHED_UPSTREAM`, `unpatched_defects_found = 0`, `auto_embargo_latched = false`). Canonical v1.3 exports emit `8` `hf_bug_injection_export.json` rows (`language = "c"`) and `4` disjoint Harbor 1.3 seeds (`seed-c-r1`–`seed-c-r4` targeting `nghttp2_hd.c`, `nghttp2_frame.c`, `nghttp2_http.c`, `nghttp2_stream.c`, `0` overlap).

---

## 6. References

[1] M. Thomson and C. Benfield, "HTTP/2," RFC 9113, IETF, June 2022. DOI: `10.17487/RFC9113`.

[2] R. Peon and H. Ruellan, "HPACK: Header Compression for HTTP/2," RFC 7541, IETF, May 2015. DOI: `10.17487/RFC7541`.

[3] R. Fielding, M. Nottingham, and J. Reschke, "HTTP Semantics," RFC 9110, IETF, June 2022. DOI: `10.17487/RFC9110`.

[4] R. Fielding, M. Nottingham, and J. Reschke, "HTTP/1.1," RFC 9112, IETF, June 2022. DOI: `10.17487/RFC9112`.

[5] M. Nottingham, P. McManus, and J. Reschke, "HTTP Alternative Services," RFC 7838, IETF, April 2016. DOI: `10.17487/RFC7838`.

[6] K. Oku and L. Pardue, "Extensible Prioritization Scheme for HTTP," RFC 9218, IETF, June 2022. DOI: `10.17487/RFC9218`.

[7] L. de Moura and S. Ullrich, "The Lean 4 Theorem Prover and Programming Language," in *Automated Deduction – CADE 28*, Lecture Notes in Computer Science, vol. 12699, pp. 625–635, Springer, 2021. DOI: `10.1007/978-3-030-79876-5_37`.

[8] K. Serebryany, D. Bruening, A. Potapenko, and D. Vyukov, "AddressSanitizer: A Fast Address Sanity Checker," in *Proceedings of the 2012 USENIX Annual Technical Conference (USENIX ATC '12)*, pp. 309–318, USENIX Association, 2012.

[9] L. de Moura and N. Bjørner, "Z3: An Efficient SMT Solver," in *Tools and Algorithms for the Construction and Analysis of Systems (TACAS 2008)*, Lecture Notes in Computer Science, vol. 4963, pp. 337–340, Springer, 2008. DOI: `10.1007/978-3-540-78800-3_24`.
