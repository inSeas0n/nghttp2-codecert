# Trusted Computing Base & Anti-Goodhart Dual-TCB Audit (`Nghttp2CodeCert`)

**Target:** `nghttp2/nghttp2` pinned read-only at tag **`v1.72.0`** (`commit f3ba7e87e1c7fa901030199c88bb519ce8f56151`, `2026-12-21`, MIT License)  
**Proof Engine:** Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`, axioms `<= {propext}`)  
**Vendored Shared Canon:** `lean/Vendor/ConstellationCoreSingle.lean` (`v2.0.0`, `318,445 B`, `7,131` raw lines / `5,726` code LOC, SHA-256 `70b26e3c3f774b0b06b71ea53a3c6af8cd9599fa52db77fc4a46f228d2df3044`, **strictly excluded** from project-owned Tier-1 denominator)

---

## 1. Anti-Goodhart Dual-TCB Partition (`50` Code Files)

To prevent vendored shared libraries from diluting the human-audit Tier-1 specification ratio, `scripts/trust_audit.py` enforces the `<= 5.00%` Tier-1 cap strictly over the **4-strata project-owned denominator** (`49` files, `5,583` LOC, `anti_goodhart_vendor_excluded = true`) and reports the **5-strata full-repository sum** (`50` files, `11,309` LOC) transparently alongside it.

### 1.1 Four-Strata Project-Owned Partition (`49` Files, Ex-Vendor)

| Stratum | Scope & Representative Paths | Files | Code LOC | Share of Project Owned |
| :---: | :--- | :---: | :---: | :---: |
| **1** | **Tier-1 Normative Security Spec** (`lean/Nghttp2CodeCert/Spec/SecuritySpec.lean`, `0` imports) | `1` | `34` | **`0.6090%`** (`<= 5.00%`) |
| **2** | **Tier-2 Formal Models** (`SessionTermination`, `FrameDoSBudgets`, `StreamConservation`, `FlowControlAndIds`) | `4` | `427` | `7.6482%` |
| **3** | **Disjoint Lean Proofs, Disproofs & Emitters** (`Proofs/`, `BugInjection/`, `Challenge`, `VerifyAxioms`, `EmitGoldenVectors`) | `35` | `1,808` | `32.3840%` |
| **4** | **Safe Host Code** (`harness/*.{c,py}`, `scripts/*.py`, `tests/*.py`; `0` dangerous exec/eval calls) | `9` | `3,314` | `59.3588%` |
| **Total** | **Project-Owned Exact Partition (`partition_sum_exact = true`)** | **`49`** | **`5,583`** | **`100.0000%`** |

- **Transitive Tier-1 Import Closure:** `lean/Nghttp2CodeCert/Spec/SecuritySpec.lean` has **0 `import` statements** (`stratum1_transitive_closure_loc = 34`, `0.6090% <= 5.00%`).

### 1.2 Tier-2 Model Breakdown (Sourced from `artifacts/trust_boundary_report.json`)

| Tier-2 Lean Module | Pillar & Covered Targets | Code LOC |
| :--- | :--- | :---: |
| `lean/Nghttp2CodeCert/Spec/SessionTermination.lean` | P1: `H01` (`CVE-2026-27135`), `H02` (`CVE-2026-58055`) | `149` |
| `lean/Nghttp2CodeCert/Spec/FrameDoSBudgets.lean` | P2: `H03` (`CVE-2024-28182`), `H04` (`CVE-2023-44487`), `H06` (`CVE-2020-11080`) | `118` |
| `lean/Nghttp2CodeCert/Spec/FlowControlAndIds.lean` | P4: `M01` (RFC 9113 s6.9.1 Window), `M02` (RFC 9113 s5.1.1 Stream IDs) | `81` |
| `lean/Nghttp2CodeCert/Spec/StreamConservation.lean` | P3: `H05` (`CVE-2023-35945`) | `79` |
| **Total Stratum 2** | **4 Tier-2 Model Modules** | **`427`** |

### 1.3 Five-Strata Full-Repository Sum (`50` Files, Vendor-Inclusive)

| Metric | Value |
| :--- | :---: |
| Project-Owned 4-Strata Total (`49` files) | `5,583` LOC |
| Stratum 5 — Vendored `lean/Vendor/ConstellationCoreSingle.lean` (`v2.0.0`, `1` file, excluded from Tier-1 cap) | `5,726` LOC |
| **5-Strata Full-Repository Total (`50` files)** | **`11,309` LOC** |
| Vendor-Inclusive Tier-1 Ratio (`34 / 11,309`, dominated by ex-vendor `0.6090%` per `p5_dual_tcb_ex_vendor_dominates_inclusive`) | **`0.3006%`** |

### 1.4 Exact Reconciliation: `scripts/trust_audit.py` vs. `rc trust-audit boundary`

| Auditor | Files Scanned | Machine-Verified Lean LOC | Host Code LOC | Total LOC | `sorry` / Holes | Verdict |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `scripts/trust_audit.py` (`artifacts/trust_boundary_report.json`) | `50` (`41` Lean + `9` C/Py) | `7,995` (`34 + 427 + 1,808 + 5,726`) | `3,314` | `11,309` | `0` | `ok: true` (`0.6090% <= 5%`) |
| `rc trust-audit boundary` (`artifacts/rc_trust_boundary_receipt.json`) | `50` (`41` Lean + `9` C/Py) | `7,995` | `3,128` | `11,123` | `0` | `PASS_BOUNDARY_WITHIN_BUDGET` (`beta_audit = 0.0`) |
| **Delta** | **`0`** | **`0`** | **`+186`** | **`+186`** | **`0`** | Exact Lean parity; `+186` host LOC is Python triple-quoted docstrings stripped by `rc` and counted conservatively by `trust_audit.py`. |

---

## 2. Hard-Negative Scanner Self-Tests (`8 / 8` Passing)

`scripts/trust_audit.py --repo . --self-test` verifies all eight anti-bypass negative tests:

1. `anti_goodhart_vendor_excluded`: Adding a 500-LOC vendored canon cannot rescue a `10.0%` project-owned Tier-1 cap breach.
2. `reject_c_comment_string_literal_mask`: `const char *p = "/*"; system("id");` is caught by the string-literal-aware C11 lexer.
3. `reject_lean_sorry_after_quote_char_literal`: `def c : Char := '"'; def bad : Prop := sorry` is caught.
4. `reject_lean_hole_after_primed_ident`: Primed Lean identifiers (`s'`) never swallow subsequent `sorry`.
5. `reject_lean_hole_after_string_literal`: Inline `"https://example.com -- not a comment" ++ sorry` is caught.
6. `reject_python_eval_after_string_literal`: Zero-exemption Python `tokenize` scanner catches live `eval(...)` following comment-like strings.
7. `reject_silent_pass_mirage`: `rc == 0` maps strictly to `FAIL_SILENT_PASS_MIRAGE` even when a `WITNESS_*` token is printed.
8. `reject_corrupt_patch_apply`: Malformed `.diff` hunks fail closed under `git apply --check`.

---

## 3. C11 Harness Linking Boundary Tiers (`0` `.c` TU Includes)

Matching `artifacts/c11_parity_receipt.json` 1-to-1:

| Boundary Tier | Cases Covered | Compilation & Linking Surface |
| :--- | :--- | :--- |
| **`pure_public_api`** (`7/8` cases, `140/160` vectors) | `H01`, `H03`, `H04`, `H05`, `H06`, `M01`, `M02` | `harness/c11_nghttp2_parity.c` includes **only** `<nghttp2/nghttp2.h>` and links directly against all `26` upstream `third_party/nghttp2/lib/*.c` objects compiled with WSL2 `clang-18 -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer -Werror=implicit-function-declaration` (`0` internal headers, `0` `.c` TU includes). |
| **`linked_llhttp_extracted_nghttpx_guard`** (`1/8` cases, `20/160` vectors) | `H02` (`CVE-2026-58055`) | `harness/c11_llhttp_h02.c` links verbatim upstream `third_party/nghttp2/third-party/llhttp/src/{llhttp,api,http}.c` (pure C11 ASan+UBSan) and compiles the exact `htp_hdrs_completecb` + `htp_bodycb` guards extracted at build time from `third_party/nghttp2/src/shrpx_https_upstream.cc` between immutable context anchors outside `patches/H02.diff` (asserting unique anchor match `count == 1`). |
| **`sole_tu_include`** (`0/8` cases) | *(none)* | Zero upstream `.c` translation-unit `#include`s anywhere in the repository. |

---

## 4. Modeling Boundaries & Explicit Assumptions

1. **Specification-to-Implementation Bridge:** Lean `4.37.0` proves safety properties over explicit Pure-`Init` Tier-2 transition systems and evaluators (`Spec/*.lean`), not by mechanically translating the entire 26-file C11 AST of `libnghttp2` into CompCert/VST. Faithfulness between Tier-2 Lean models and live `nghttp2/nghttp2@v1.72.0` is empirically anchored by (a) `160/160` bit-exact live WSL2 `clang-18` ASan+UBSan golden vectors (`pearson_r = 1.0`, `80` accept / `80` reject, `160` distinct payloads) and (b) `8/8` isolated `TemporaryDirectory()` CVE/mutant reversions (`PASS_BUG_CAUGHT`, `0` silent-pass mirages).
2. **`H02` (`CVE-2026-58055`) Proxy Isolation & Projection Boundary:** Because `nghttpx` (`src/shrpx_*.cc`) requires C++23 plus external OpenSSL/ngtcp2/mruby/libev stacks while `libnghttp2` is a zero-dependency C11 library, `H02` drives real upstream `third-party/llhttp` C11 HTTP/1.1 parsing paired with the verbatim `htp_hdrs_completecb` + `htp_bodycb` guard slices extracted at build time from `src/shrpx_https_upstream.cc` (while `lib/nghttp2_http.c`'s HTTP/2 `NGHTTP2_TOKEN_UPGRADE` ban is also audited in `scripts/audit_live_nghttp2.py`). The `fwd_ka` and `desync` output columns of `c11_llhttp_h02.c` are harness projections of the downstream keep-alive pool-detach rule (`Downstream::can_detach_downstream_connection`) conditioned on the live `llhttp` + extracted `shrpx_https_upstream.cc` acceptance/rejection decision; they do not execute the full C++23 `nghttpx` connection-pool state machine.
3. **Sanitizer Runtime Flags & Exact `H05` Zero-Leak Accounting:** All C11 parity and witness binaries execute under `ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:halt_on_error=1"` and `UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"` (recorded verbatim in `artifacts/c11_parity_receipt.json`). LeakSanitizer (`detect_leaks=0`) is disabled under WSL2 because ptrace-based LSan stop-the-world scans are restricted inside the WSL2 container kernel; AddressSanitizer memory-safety checks (heap/stack/global OOB, UAF, double-free) and UndefinedBehaviorSanitizer checks (signed-integer overflow, null/alignment UB) remain fully active with `halt_on_error=1`. Memory-leak freedom for `H05` (`CVE-2023-35945`) is verified deterministically via custom `nghttp2_mem` allocator callbacks (`trk_malloc`/`trk_calloc`/`trk_realloc`/`trk_free`) tracking every live `libnghttp2` heap allocation (`live_allocs == 0` on all 20 clean parity rows; `leaked_allocs = 2` caught on reverted `H05`).
4. **Deterministic Rate-Limit Timing (`H04`):** Live `H04` parity and witness runs configure `nghttp2_option_set_stream_reset_rate_limit(opt, burst, 0)` (`rate = 0`) so token-bucket burst exhaustion depends strictly on frame count without wall-clock race conditions.
5. **External Toolchain Trust:** Proof checking is independently cross-validated across `5/5` Lean 4 kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`) with axioms restricted strictly to `<= {propext}` (`60` zero-axiom `[]`, `13` `[propext]`). C11 execution trusts WSL2 Ubuntu `clang-18` (18.1.3), glibc, AddressSanitizer, and UndefinedBehaviorSanitizer.
