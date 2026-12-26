<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
    <img alt="Nghttp2CodeCert v1.0.0: Pure-Init Lean 4.37.0 and C11 ASan/UBSan Real-Code Formal Verification Suite for nghttp2/nghttp2 v1.72.0" src="assets/hero-light.svg" width="100%">
  </picture>
</p>

<!-- fleet:constellation:start -->
> **[@inSeas0n Research Constellation](https://github.com/inSeas0n)** · [Pillar III · Formal Verification & Silicon](https://jordanendres.com/systems) · Related: [`constellation-core`](https://doi.org/10.5281/zenodo.25642332) · [`hyper-codecert`](https://doi.org/10.5281/zenodo.25638132) · [`quiche-codecert`](https://doi.org/10.5281/zenodo.25638771) · [`curl-codecert`](https://doi.org/10.5281/zenodo.25552916) · [Agent Index](llms.txt) · [Security Policy](SECURITY.md)
<!-- fleet:constellation:end -->

# Nghttp2CodeCert: Pure-Init Lean 4.37.0 & C11 ASan/UBSan Real-Code Formal Verification Suite for `nghttp2/nghttp2` (`v1.72.0`)

[![Lean 4.37.0](https://img.shields.io/badge/Lean-4.37.0%20Pure--Init-1A73E8)](lean/lean-toolchain)
[![Palomar 5/5](https://img.shields.io/badge/Palomar-5%2F5%20Kernels-0D7A44)](comparator.json)
[![C11 Parity](https://img.shields.io/badge/C11%20ASan%2BUBSan-160%2F160%20(r%3D1.0)-7C3AED)](artifacts/c11_parity_receipt.json)
[![CVE Reintro](https://img.shields.io/badge/TempDir%20CVE--Reintro-8%2F8%20Caught-0D7A44)](artifacts/rc_cve_reintro_receipt.json)
[![Dual TCB](https://img.shields.io/badge/Tier--1%20Dual%20TCB-0.6090%25-C5221F)](docs/TRUSTED_BASE.md)
[![License](https://img.shields.io/badge/License-MIT%20%7C%20CC0%20%7C%20CC--BY--4.0-4B5563)](LICENSE)

Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`) real-code formal verification and non-vacuity disproof suite targeting **`nghttp2/nghttp2`** pinned read-only at tag **`v1.72.0`** (`commit f3ba7e87e1c7fa901030199c88bb519ce8f56151`, released `2026-12-21`, MIT License). Completing the HTTP/1.1 (`hyper-codecert`/`undici-codecert`) + HTTP/2 (`nghttp2-codecert`) + HTTP/3 (`quiche-codecert`) transport verification triad, this campaign consumes seven pillars of verbatim vendored **`ConstellationCore v2.0.0`** (`WireJson`, `ByteSec`, `Protocol`, `CertComb`, `PairwiseWitness`, `MemLayout`, `BugCert`; `PIN_VERIFIED`, `0` duplicates) and bridges Lean models to live WSL2 `clang 18.1.3` ASan+UBSan C11 harnesses (`CLEAR_PUBLIC_PATCHED_UPSTREAM`, `auto_embargo_latched = false`).

## Key Verified Results

| Gate | Measured Result | Artifact / Command |
|---|---|---|
| **Lean 4.37.0 Proof Tower (`lean/`)** | **131 / 131** Lake jobs (`41` positive modules: `40` project + `1` vendored `ConstellationCore v2.0.0`), **73** audited project public theorems (`60 []`, `13 [propext]`, `0` choice/`Quot.sound`/`sorryAx`) + **438** canon = **511** public total | `cd lean && lake build` · [`lean/VerifyAxioms.lean`](lean/VerifyAxioms.lean) |
| **Palomar `Challenge.lean` 5-Kernel Replay** | **5 / 5 kernels** (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`), **15** anonymous `example`s, **73** `#guard_msgs` pins (`60 []`, `13 [propext]`) | [`comparator.json`](comparator.json) · [`lean/Challenge.lean`](lean/Challenge.lean) |
| **Live C11 ASan+UBSan Parity** | **160 / 160** Lean-emitted vectors (`80` accept / `80` reject, `160` distinct payloads, `agreement_rate = 1.0`, `pearson_r = 1.0`, `0` ASan/UBSan errors) across 2 binaries (`7` `pure_public_api`, `1` `linked_llhttp_extracted_nghttpx_guard`, `0` `.c` TU includes) | [`artifacts/c11_parity_receipt.json`](artifacts/c11_parity_receipt.json) · [`harness/c11_parity_runner.py`](harness/c11_parity_runner.py) |
| **`BugInjection/` & Isolated CVE-Reintro** | **8 / 8** constructive zero-axiom disproofs (`0 sorry`) + **8 / 8 `PASS_BUG_CAUGHT`** via `rc trust-audit cve-reintro` in isolated `TemporaryDirectory()` (`live_repo_unchanged = true`) | [`artifacts/rc_cve_reintro_receipt.json`](artifacts/rc_cve_reintro_receipt.json) · [`patches/`](patches/) |
| **Anti-Goodhart Dual TCB (`50` Code Files)** | **Tier-1:** `34` LOC (**`0.6090%`** `<= 5.00%` of `5,583` project LOC) · **Tier-2:** `427` LOC · **Proofs:** `1,808` LOC · **Safe Host:** `3,314` LOC · **Vendor (`5,726` LOC):** excluded (`11,309` full-repo, `0.3006%`) | [`docs/TRUSTED_BASE.md`](docs/TRUSTED_BASE.md) · [`artifacts/trust_boundary_report.json`](artifacts/trust_boundary_report.json) |
| **Negative Controls & Disjoint Exports** | **8 / 8** lowercase `lean/neg/neg_*.lean` kernel refutations (`rc = 1`); **8 / 8** hard-negative `trust_audit` self-tests; **39** pinned upstream files; **8** v1.3 HF rows + **4** disjoint Harbor seeds (`0` overlap) | [`scripts/verify_all.py`](scripts/verify_all.py) · [`docs/REPORT.md`](docs/REPORT.md) |

## `8 / 8` Certified Advisory & Mutant Matrix (`nghttp2/nghttp2@v1.72.0`)

| ID | Advisory / Standard | Upstream C11 / C++ Target | Harness Boundary | Canonical `WITNESS_*` Token (`8/8` Caught) |
| :---: | :--- | :--- | :---: | :--- |
| `H01` | `CVE-2026-27135` (`GHSA-6933-cjhr-5qg6`) | `lib/nghttp2_session.c` | `pure_public_api` | `WITNESS_H01_POST_TERM_ASSERT_CRASH` |
| `H02` | `CVE-2026-58055` | `src/shrpx_https_upstream.cc` | `linked_llhttp_extracted_nghttpx_guard` | `WITNESS_H02_UPGRADE_CL_SMUGGLING` |
| `H03` | `CVE-2024-28182` (`GHSA-x6x3-gv8h-m57q`) | `lib/nghttp2_session.c` | `pure_public_api` | `WITNESS_H03_UNBOUNDED_CONTINUATIONS` |
| `H04` | `CVE-2023-44487` (`GHSA-vx74-f528-fxqg`) | `lib/nghttp2_session.c` | `pure_public_api` | `WITNESS_H04_RAPID_RESET_BYPASS` |
| `H05` | `CVE-2023-35945` (`GHSA-6pcr-v3hg-752p`) | `lib/nghttp2_session.c` | `pure_public_api` | `WITNESS_H05_GOAWAY_STREAM_LEAK` |
| `H06` | `CVE-2020-11080` (`GHSA-q5wr-xfw9-q7xr`) | `lib/nghttp2_session.c` | `pure_public_api` | `WITNESS_H06_SETTINGS_FLOOD_OVERFLOW` |
| `M01` | `MUTANT-NG2-M01` (RFC 9113 s6.9.1) | `lib/nghttp2_session.c` | `pure_public_api` | `WITNESS_M01_WINDOW_OVERFLOW_BYPASS` |
| `M02` | `MUTANT-NG2-M02` (RFC 9113 s5.1.1) | `lib/nghttp2_session.c` | `pure_public_api` | `WITNESS_M02_STREAM_ID_MONOTONICITY` |

## Quick Local Verification (`0 B` GPU)

```powershell
# Run from the repository root (nghttp2-codecert/)
$env:CUDA_VISIBLE_DEVICES = '-1'; $env:HIPPO_TELEMETRY = '0'; $env:CONNECTOME_DISABLE_LEDGER = '1'; $env:ELAN_NO_UPDATE = '1'; $env:PYTHONUTF8 = '1'; $env:PYTHONDONTWRITEBYTECODE = '1'
Push-Location lean; lake build; Pop-Location
python -B scripts/trust_audit.py --repo . --self-test --pretty
python -B scripts/verify_all.py --strict --no-write
uv run --no-project --with pytest pytest tests/ -v -p no:cacheprovider
```

## Attribution, Licensing & Non-Affiliation

- **Author:** Jordan D. Endres (`Independent Researcher`, Madison, WI · ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X) · [`jordanendres.com`](https://jordanendres.com))
- **AI Verification Assistance:** Developed with AI assistance from **Gemini 4 Neon (XHigh)** (Antigravity); all Lean `4.37.0` proofs, disproofs, negative controls, C11 ASan+UBSan parity checks, isolated TempDir CVE-reintroduction runs, and `5/5` kernel replays were independently machine-verified.
- **Licenses:** Code: [`MIT`](LICENSE) · Data & receipts: [`CC0-1.0`](LICENSE-DATA-CC0) · Documentation: [`CC-BY-4.0`](LICENSE-DOCS-CC-BY-4.0). Upstream `nghttp2/nghttp2` is MIT-licensed.
- **Affiliation Disclaimer:** Independent personal research by Jordan D. Endres; not affiliated with, endorsed by, or sponsored by the nghttp2 authors, IETF, Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio.
