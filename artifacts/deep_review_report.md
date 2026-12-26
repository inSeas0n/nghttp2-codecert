# Independent Adversarial Blind Deep Review: `nghttp2-codecert` (`nghttp2/nghttp2` `v1.72.0`)

## Review Scope & Methodology

An independent, read-only, adversarial review was executed directly against the repository (`nghttp2/nghttp2` pinned at tag `v1.72.0`, commit `f3ba7e87e1c7fa901030199c88bb519ce8f56151`, `2026-12-21`) across all four requested verification layers:

1. **Tier-1 Security Specification & Tier-2 Operational Models:** Full line-by-line inspection of `lean/Nghttp2CodeCert/Spec/SecuritySpec.lean` and all four Tier-2 model modules (`SessionTermination.lean`, `FrameDoSBudgets.lean`, `StreamConservation.lean`, `FlowControlAndIds.lean`), cross-referenced directly against pinned upstream `third_party/nghttp2/lib/nghttp2_session.c`, `third_party/nghttp2/src/shrpx_https_upstream.cc`, and `third_party/nghttp2/src/shrpx_downstream.cc`.
2. **Proofs, `BugInjection/` Disproofs, Negative Controls & Palomar Contract:** Full audit of `lean/Nghttp2CodeCert/Proofs/*.lean`, all 24 `BugInjection/` Lean files plus `Types.lean`/`All.lean` and per-case `README.md`/`witness.json`, `lean/VerifyAxioms.lean`, `lean/Challenge.lean`, `comparator.json`, `comparator/nghttp2.json`, `lean/neg/neg_01..08_*.lean`, and `lean/Vendor/ConstellationCoreSingle.lean` (`v2.0.0`), including an independent theorem-inventory cross-check against `VerifyAxioms.lean`.
3. **Live C11 ASan+UBSan Harnesses, Parity Runner & CVE-Reintro Patches:** Full code review of `lean/EmitGoldenVectors.lean`, `harness/c11_nghttp2_parity.c`, `harness/c11_llhttp_h02.c`, `harness/c11_parity_runner.py`, `scripts/run_cve_reintro.py`, and `patches/H01.diff`–`patches/M02.diff`, accompanied by live read-only replays:
   - `git apply --check` on all 8 diffs against `third_party/nghttp2` (`8/8` `rc = 0`);
   - In-memory clean vs. patched execution of `extract_h02_guard_header(...)`;
   - Live read-only `harness/c11_parity_runner.py --mode parity` (stdout byte-identical to `artifacts/c11_parity_receipt.json`, `160/160`, `r = 1.0`, `0` sanitizer errors);
   - Live read-only `scripts/run_cve_reintro.py --clean-baseline` (`8/8 CLEAN_BASELINE_PASS`, `rc = 0`).
4. **Anti-Goodhart Dual-TCB, Documentation & Hygiene Consistency:** Full inspection and live read-only re-execution of `scripts/trust_audit.py --repo . --self-test --pretty`, `scripts/audit_live_nghttp2.py --repo . --pretty`, `scripts/verify_all.py --strict --no-write --check-sha256`, `scripts/export_artifacts.py` (`build_exports`), `pytest tests/ -v -p no:cacheprovider`, `ruff check --no-cache scripts/ harness/ tests/`, and `ty check scripts/ harness/`, plus cross-file numerical, LF/BOM, host-leak, and brand-string sweeps across all tracked files, receipts, metadata, and SVGs.

---

## Checklist Matrix

| Review Axis | Result | Key Verified Evidence |
| :--- | :---: | :--- |
| **1A. Tier-1 SecuritySpec (`SecuritySpec.lean`)** | **PASS** | `0` imports, `34` code LOC, `8` genuine non-vacuous safety predicates covering `H01`–`H06` and `M01`–`M02`; zero tautologies or vacuous preconditions. |
| **1B. Tier-2 Model Symmetry & Upstream Alignment** | **PASS** | Symmetric observers (`h01ObserveAssertCrash`, `h02ObserveBodyDesync`, and identical transition-system observer clauses across clean/reverted `TransSys` relations); proper `terminated` state latching (`SessionTermination.lean:129-130`); exact alignment with `third_party/nghttp2/lib/nghttp2_session.c` (`L136-141`, `L2956-2968`, `L4295-4309`, `L4971-4984`, `L5829-5841`, `L6112-6123`, `L6184-6188`, `L6720-6731`, `L6895-6905`, `L7014-7016`, `L7306-7345`) and `src/shrpx_https_upstream.cc` (`L413-429`, `L588-601`). |
| **2A. Pure-Init Proofs & Axiom Ceiling** | **PASS** | `41` positive modules (`40` project + `1` verbatim `ConstellationCoreSingle.lean` `v2.0.0`), `0` Mathlib, `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`; independent AST/regex scan confirms exactly `73/73` project public theorems (`60 []`, `13 [propext]`) + `438` canon public theorems = `511` total, matching `VerifyAxioms.lean` 1:1. |
| **2B. `BugInjection/` Non-Vacuity & `neg/` Controls** | **PASS** | All `8/8` `Disproof.lean` theorems directly refute the real Tier-1 predicates (including `H02` refuting primary `fwdKeepAlive = false` clause `hSafe.1` for both CL and TE), paired with benign-accept / attack-reject / `clean_ne_buggy` proofs; `8/8` lowercase `lean/neg/neg_01..08_*.lean` cleanly fail (`rc = 1`, `0` literal `sorry`). |
| **2C. Palomar `Challenge.lean` & Comparator Contract** | **PASS** | `15` anonymous examples + `73` `#guard_msgs` pins matching `comparator.json` and identical mirror `comparator/nghttp2.json` 1:1; `comparator_hash` and all `7` `file_sha256` entries verified; `5/5` kernels recorded (`KERNEL_PARANOID`). |
| **3A. Golden Vector Parity & Field Coverage** | **PASS** | `EmitGoldenVectors.lean --stdout` byte-identical to `artifacts/golden_vectors.json` (`160` vectors: `80` accept / `80` reject, `160` distinct payloads). All `10` `expected_*` columns are live-checked in `harness/c11_parity_runner.py:372-431` with a fail-closed unchecked-field guard. Live WSL2 `clang 18.1.3` ASan+UBSan run matches `artifacts/c11_parity_receipt.json` byte-for-byte (`160/160`, `r = 1.0`, `0` sanitizer errors). |
| **3B. `H01` Live Crash & `H02` Extraction / Scoping** | **PASS** | `H01` triggers real fork-isolated `SIGABRT` (`sig=6`, `Assertion 'iframe->state == NGHTTP2_IB_IGN_ALL' failed.` at `lib/nghttp2_session.c:6899` on patched code) plus `post_term_benign_accepted=1`. `H02` extraction uses balanced-brace string/char-aware `_strip_log_enabled_blocks`, unique anchor assertions (`count == 1`), intra-function checks (`"\n}\n" not in slice`), independent CL/TE vectors & witnesses, and honest projection disclosure in `docs/TRUSTED_BASE.md:78`. |
| **3C. Cold-Machine Cache, Sanitizers & Surgical Diffs** | **PASS** | Cold-machine build paths work in both standalone TempDir (`repo_clean` cache build at `c11_parity_runner.py:461-462`) and `rc` TempDir (full `$WORK` fallback at `c11_parity_runner.py:501-565`, verified compatible with `artifacts/cve_reintro_spec.json` `copy_ignore`). `ASAN_OPTIONS` (`detect_leaks=0:abort_on_error=1:halt_on_error=1`) and `UBSAN_OPTIONS` are recorded and justified alongside `H05`'s exact custom `nghttp2_mem` tracker (`leaks=0` clean, `leaked_allocs=2` reverted). All `8/8` patches apply cleanly and surgically revert only targeted checks; `8/8` clean baseline passes. |
| **4A. Anti-Goodhart Dual-TCB & Live W6 Audit** | **PASS** | Live `scripts/trust_audit.py` matches `artifacts/trust_boundary_report.json` byte-for-byte (`34 / 5,583 = 0.6090% <= 5.00%` ex-vendor; `5,726` vendor canon excluded; `11,309` full-repo = `0.3006%`; `8/8` self-tests pass; reconciled cleanly against `artifacts/rc_trust_boundary_receipt.json` `7,995` Lean + `3,128` host = `11,123` LOC). Live `scripts/audit_live_nghttp2.py` matches `artifacts/live_audit_report.json` byte-for-byte (`10/10`, `CLEAR_PUBLIC_PATCHED_UPSTREAM`, `auto_embargo_latched = false`). |
| **4B. Cross-File Counts, Exports & Text Hygiene** | **PASS** | All metrics (`73`/`60`/`13`/`438`/`511`, `41`/`40`/`1`, `15`, `160`/`80`/`80`, `8`/`4`, `34`/`427`/`1,808`/`3,314`/`5,583`/`5,726`/`11,309`, `0.6090%`/`0.3006%`, `39` pinned files) are consistent across `README.md`, `docs/REPORT.md`, `docs/TRUSTED_BASE.md`, `formalization.yaml`, `codemeta.json`, `CITATION.cff`, `.zenodo.json`, `llms.txt`, `AGENTS.md`, `SECURITY.md`, `assets/hero-{light,dark}.svg`, and `artifacts/*.json`. `verify_all.py --strict --no-write --check-sha256` (`122/122` digests), `pytest` (`11/11`), `ruff`, and `ty` all pass. Zero CRLF, zero BOM, zero host paths/usernames, zero forbidden brand strings. |

---

## Findings

**0 Blocking Findings** (0 High, 0 Medium). Three minor non-blocking Low observations are noted for completeness:

1. **[Low — Staging Hygiene] `SHA256SUMS.txt` has unstaged working-tree updates (`git status` `AM`)** (`SHA256SUMS.txt:1-122`, `.github/workflows/ci.yml:43-45`):
   - On disk, `SHA256SUMS.txt` is 100% accurate and passes `scripts/verify_all.py --strict --no-write --check-sha256` (`122/122` matched; exact match with `git ls-files` minus `SHA256SUMS.txt`). Stage the final `SHA256SUMS.txt` before creating the initial commit so the committed manifest matches CI's `sha256sum -c SHA256SUMS.txt` gate.
2. **[Low — Modeling Edge Case] Reverted-mode `Content-Length: 0` projection difference in `H02` C11 harness** (`harness/c11_llhttp_h02.c:137-143` vs. `lean/Nghttp2CodeCert/Spec/SessionTermination.lean:183-184,204-206`):
   - `h02ObserveBodyDesync` in Lean flags `bodyDesync = true` on `fwdKeepAlive && isUpgrade && (hasTe || hasCl || clVal > 0)` (including `hasCl = true, clVal = 0`), whereas `harness/c11_llhttp_h02.c:137` projects `fwd_ka = keep_alive; desync = keep_alive` only when `has_te || (has_cl && cl_val > 0)`. This has zero effect on all `20/20` clean golden vectors and zero effect on the `H02` witness (`cl_val = 64` and `has_te = 1`).
3. **[Low — Documentation Provenance] Z3 pre-lock SMT obligations mentioned without an in-repo artifact** (`docs/REPORT.md:18`):
   - `docs/REPORT.md:18` notes that ten pre-lock SMT obligations (`H01`–`H10`) and six witnesses (`W1`–`W6`) were cross-checked with Z3 [9], while all headline security claims are independently kernel-checked in Pure-Init Lean `4.37.0` and C11 ASan+UBSan.

---

**Verdict: PASS**
