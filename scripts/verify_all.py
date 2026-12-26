#!/usr/bin/env python3
"""Deterministic single-entry verifier for Nghttp2CodeCert (nghttp2/nghttp2@v1.72.0).

Verifies:
  1. Upstream pin (`artifacts/upstream_pin.json`, 39 LF-pinned files) & ConstellationCore v2.0.0 pin
  2. Pure-Init Lean 4.37.0 build (`lake build`), `VerifyAxioms.lean` (73/73 per-module exact splits),
     `Challenge.lean` (15 examples + 73 axiom pins), and `comparator.json` mirror + hash parity
  3. Deterministic 160-vector golden replay (`EmitGoldenVectors.lean --stdout`)
  4. 8/8 lowercase `lean/neg/neg_*.lean` kernel refutations (`rc = 1`, zero literal `sorry`)
  5. Live WSL2 clang-18 C11 ASan+UBSan parity receipt (`160/160`, `r = 1.0`, `0` sanitizer errors)
  6. Isolated TempDir CVE-reintro receipt (`8/8 PASS_BUG_CAUGHT`, `live_repo_unchanged = true`)
  7. Live W6 upstream security audit (`CLEAR_PUBLIC_PATCHED_UPSTREAM`, `auto_embargo_latched = false`)
  8. Anti-Goodhart Dual-TCB boundary (`<= 5.0%` ex-vendor) + 8/8 hard-negative self-tests + disk parity
  9. Canonical v1.3 HF export (8 rows) + disjoint Harbor 1.3 seeds (4 seeds, 0 overlap)
 10. LF/no-BOM hygiene, zero workstation-path leaks, zero forbidden brand strings, optional SHA256SUMS

Emits a deterministic JSON report (`artifacts/verify_all_report.json`) with zero volatile
timestamps or `elapsed_sec` fields so repeated `--strict` runs produce zero diff.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.trust_audit import run_hard_negative_self_tests, scan_trust_boundary  # noqa: E402

EXPECTED_UPSTREAM_TAG = "v1.72.0"
EXPECTED_UPSTREAM_COMMIT = "f3ba7e87e1c7fa901030199c88bb519ce8f56151"
EXPECTED_UPSTREAM_FILE_COUNT = 39
EXPECTED_CORE_VERSION = "2.0.0"
EXPECTED_CORE_SHA256 = "70b26e3c3f774b0b06b71ea53a3c6af8cd9599fa52db77fc4a46f228d2df3044"
EXPECTED_CORE_BYTES = 318445
EXPECTED_CASE_IDS = ["H01", "H02", "H03", "H04", "H05", "H06", "M01", "M02"]

EXPECTED_MODULE_AXIOMS: dict[str, tuple[int, int]] = {
    "Nghttp2CodeCert.Proofs.SessionTerminationProofs": (8, 1),
    "Nghttp2CodeCert.Proofs.FrameDoSBudgetsProofs": (6, 3),
    "Nghttp2CodeCert.Proofs.StreamConservationProofs": (0, 3),
    "Nghttp2CodeCert.Proofs.FlowControlAndIdsProofs": (1, 5),
    "Nghttp2CodeCert.Proofs.Compositional": (6, 1),
    "Nghttp2CodeCert.BugInjection.Historical": (29, 0),
    "Nghttp2CodeCert.BugInjection.Mutants": (9, 0),
    "Nghttp2CodeCert.BugInjection.All": (1, 0),
}

EXPECTED_PER_CASE_VECTORS: dict[str, dict[str, int]] = {
    cid: {"total": 20, "matched": 20, "accept": 10, "reject": 10} for cid in EXPECTED_CASE_IDS
}

FORBIDDEN_AXIOMS = (
    "Classical.choice",
    "Quot.sound",
    "sorryAx",
    "Lean.ofReduceBool",
    "Lean.trustCompiler",
)

BAD_NEG_ERROR_MARKERS = (
    "unknown module prefix",
    "object file",
    "no such file",
    "unexpected token",
    "expected command",
    "failed to synthesize",
    "tactic 'unfold' failed",
    "unknown identifier",
)

GOOD_NEG_REFUTATION_MARKERS = (
    "proved that the proposition",
    "is false",
    "type mismatch",
    "unsolved goals",
)

SKIP_DIRS = {
    ".git",
    ".lake",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "third_party",
    "build",
    "out",
    "tmp",
}

TEXT_EXTS = {
    ".lean",
    ".py",
    ".c",
    ".h",
    ".sh",
    ".json",
    ".sha256",
    ".toml",
    ".yaml",
    ".yml",
    ".md",
    ".diff",
    ".txt",
    ".svg",
    ".cff",
}

HOST_LEAK_RE = re.compile(
    r"(?:[A-Za-z]:[/\\]+(?:Users|Anti"
    + r"gravity)"
    + r"|/mnt/[a-z]/(?:Users|Anti"
    + r"gravity)"
    + r"|AppData[/\\]+Local[/\\]+Temp"
    + r"|\b"
    + "jd"
    + "end"
    + r"\b)",
    re.IGNORECASE,
)

FORBIDDEN_LABELS = (
    "Google " + "Research",
    "Anthro" + "pic",
    "NATURE " + "2-COL",
    "Nature " + "Preprint PDF",
    "analytica" + ".gg",
)


def base_env() -> dict[str, str]:
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    return env


def sha256_lf(path: Path) -> tuple[str, int]:
    norm = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(norm).hexdigest(), len(norm)


def classify_axiom_bucket(decl_name: str) -> str:
    if decl_name == "Nghttp2CodeCert.BugInjection.all_eight_bugs_disproved":
        return "Nghttp2CodeCert.BugInjection.All"
    if decl_name.startswith("Nghttp2CodeCert.BugInjection.Historical."):
        return "Nghttp2CodeCert.BugInjection.Historical"
    if decl_name.startswith("Nghttp2CodeCert.BugInjection.Mutants."):
        return "Nghttp2CodeCert.BugInjection.Mutants"
    if decl_name.startswith("Nghttp2CodeCert.Proofs."):
        short = decl_name[len("Nghttp2CodeCert.Proofs.") :]
        if short == "master_nghttp2_v172_security_safe" or short.startswith("p5_"):
            return "Nghttp2CodeCert.Proofs.Compositional"
        if short.startswith(("h01_", "h02_")):
            return "Nghttp2CodeCert.Proofs.SessionTerminationProofs"
        if short.startswith(("h03_", "h04_", "h06_")):
            return "Nghttp2CodeCert.Proofs.FrameDoSBudgetsProofs"
        if short.startswith("h05_"):
            return "Nghttp2CodeCert.Proofs.StreamConservationProofs"
        if short.startswith(("m01_", "m02_")):
            return "Nghttp2CodeCert.Proofs.FlowControlAndIdsProofs"
    return "UNKNOWN"


def check_pins(repo: Path, failures: list[str]) -> dict[str, Any]:
    up = json.loads((repo / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    pinned = up.get("files", {})
    up_ok = (
        up.get("tag") == EXPECTED_UPSTREAM_TAG
        and up.get("commit") == EXPECTED_UPSTREAM_COMMIT
        and up.get("file_count") == EXPECTED_UPSTREAM_FILE_COUNT
        and len(pinned) == EXPECTED_UPSTREAM_FILE_COUNT
    )
    if not up_ok:
        failures.append("upstream_pin.json header or file count mismatch")

    up_dir = repo / "third_party" / "nghttp2"
    for rel, meta in sorted(pinned.items()):
        sha = str(meta.get("sha256_lf", ""))
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            up_ok = False
            failures.append(f"invalid sha256_lf in upstream_pin: {rel}")
        if up_dir.is_dir():
            fp = up_dir / rel
            if not fp.is_file():
                up_ok = False
                failures.append(f"missing pinned upstream file: {rel}")
                continue
            got_sha, got_len = sha256_lf(fp)
            if got_sha != sha or got_len != int(meta.get("bytes_lf", -1)):
                up_ok = False
                failures.append(f"upstream pin drift on {rel}")

    cc = json.loads((repo / "artifacts" / "constellation_core_pin.json").read_text(encoding="utf-8"))
    vendor_path = repo / str(cc.get("vendored_path", "lean/Vendor/ConstellationCoreSingle.lean"))
    cc_ok = (
        cc.get("version") == EXPECTED_CORE_VERSION
        and cc.get("sha256") == EXPECTED_CORE_SHA256
        and cc.get("bytes") == EXPECTED_CORE_BYTES
        and cc.get("anti_goodhart_vendor_excluded") is True
        and cc.get("excluded_from_tier1_tcb") is True
        and vendor_path.is_file()
    )
    if vendor_path.is_file():
        raw = vendor_path.read_bytes()
        if (
            b"\r\n" in raw
            or len(raw) != EXPECTED_CORE_BYTES
            or hashlib.sha256(raw).hexdigest() != EXPECTED_CORE_SHA256
        ):
            cc_ok = False
            failures.append("vendored ConstellationCoreSingle.lean hash/bytes/LF drift")
    else:
        failures.append("missing vendored ConstellationCoreSingle.lean")

    return {
        "upstream_tag": EXPECTED_UPSTREAM_TAG,
        "upstream_commit": EXPECTED_UPSTREAM_COMMIT,
        "upstream_files_pinned": len(pinned),
        "upstream_pin_ok": up_ok,
        "constellation_core_version": EXPECTED_CORE_VERSION,
        "constellation_core_sha256": EXPECTED_CORE_SHA256,
        "constellation_core_pin_ok": cc_ok,
    }


def check_lean_and_comparator(repo: Path, failures: list[str]) -> dict[str, Any]:
    lean_dir = repo / "lean"
    env = base_env()

    p_build = subprocess.run(["lake", "build"], cwd=str(lean_dir), env=env, capture_output=True, text=True)
    if p_build.returncode != 0:
        failures.append(f"lake build failed: {p_build.stderr.strip()[:400]}")

    for fname in ("Challenge.lean", "VerifyAxioms.lean"):
        pr = subprocess.run(
            ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", fname],
            cwd=str(lean_dir),
            env=env,
            capture_output=True,
            text=True,
        )
        if pr.returncode != 0:
            failures.append(f"lean check failed on {fname}: {(pr.stdout + pr.stderr).strip()[:400]}")

    va_text = (lean_dir / "VerifyAxioms.lean").read_text(encoding="utf-8")
    ch_text = (lean_dir / "Challenge.lean").read_text(encoding="utf-8")

    pin_pat = re.compile(
        r"/--\s*info:\s*'([^']+)'\s+(does not depend on any axioms|depends on axioms:\s*\[([^\]]*)\])\s*-/"
    )
    va_pins = pin_pat.findall(va_text)
    ch_pins = pin_pat.findall(ch_text)

    mod_counts: dict[str, list[int]] = {k: [0, 0] for k in EXPECTED_MODULE_AXIOMS}
    zero_ax = 0
    propext_only = 0
    for decl, status, ax_list in va_pins:
        for bad in FORBIDDEN_AXIOMS:
            if bad in status:
                failures.append(f"forbidden axiom {bad} on {decl}")
        bucket = classify_axiom_bucket(decl)
        if bucket not in mod_counts:
            failures.append(f"unclassified audited theorem: {decl}")
            continue
        if status == "does not depend on any axioms":
            zero_ax += 1
            mod_counts[bucket][0] += 1
        elif ax_list.strip() == "propext":
            propext_only += 1
            mod_counts[bucket][1] += 1
        else:
            failures.append(f"unexpected axioms on {decl}: {status}")

    for mod, expected_pair in EXPECTED_MODULE_AXIOMS.items():
        got_pair = tuple(mod_counts[mod])
        if got_pair != expected_pair:
            failures.append(f"module axiom split mismatch on {mod}: got {got_pair}, expected {expected_pair}")

    ch_examples = len(re.findall(r"(?m)^example\b", ch_text))
    comp_root = json.loads((repo / "comparator.json").read_text(encoding="utf-8"))
    comp_sub = json.loads((repo / "comparator" / "nghttp2.json").read_text(encoding="utf-8"))
    if comp_root != comp_sub:
        failures.append("comparator.json and comparator/nghttp2.json differ")
    if comp_root.get("permitted_axioms") != ["propext"]:
        failures.append(f"unexpected permitted_axioms: {comp_root.get('permitted_axioms')}")

    # Recompute canonical comparator_hash and verify all file_sha256 entries
    h = hashlib.sha256()
    h.update(b"comparator-hash-v1\x00")
    for rel in sorted(["lean/lake-manifest.json", "lean/lakefile.toml", "lean/lean-toolchain"]):
        raw = (repo / rel).read_bytes().replace(b"\r\n", b"\n")
        h.update(rel.encode("utf-8") + b"\x00" + raw + b"\x00")
    if comp_root.get("comparator_hash") != h.hexdigest():
        failures.append("comparator_hash mismatch in comparator.json")
    for rel, expected_sha in sorted(comp_root.get("file_sha256", {}).items()):
        got_sha, _ = sha256_lf(repo / rel)
        if got_sha != expected_sha:
            failures.append(f"comparator file_sha256 drift on {rel}")

    if [d for d, _, _ in ch_pins] != list(comp_root.get("theorem_names", [])):
        failures.append("Challenge.lean axiom pins do not match comparator.json theorem_names 1:1")

    # Golden vector deterministic replay via --stdout
    p_emit = subprocess.run(
        ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", "--run", "EmitGoldenVectors.lean", "--stdout"],
        cwd=str(lean_dir),
        env=env,
        capture_output=True,
        text=True,
    )
    gv_disk = (repo / "artifacts" / "golden_vectors.json").read_bytes().replace(b"\r\n", b"\n")
    gv_sha = hashlib.sha256(gv_disk).hexdigest()
    emit_bytes = p_emit.stdout.replace("\r\n", "\n").encode("utf-8")
    if p_emit.returncode != 0 or emit_bytes != gv_disk:
        failures.append("EmitGoldenVectors.lean --stdout does not match artifacts/golden_vectors.json")

    # 8/8 lowercase neg/ controls
    neg_dir = lean_dir / "neg"
    neg_files = sorted(neg_dir.glob("neg_*.lean"))
    neg_refuted = 0
    if any(p.name.startswith("Neg") for p in neg_dir.glob("*.lean")):
        failures.append("uppercase Neg*.lean file found in lean/neg/")
    for nf in neg_files:
        raw_nf = nf.read_text(encoding="utf-8")
        if re.search(r"\bsorry\b", raw_nf):
            failures.append(f"literal sorry found in {nf.name}")
        nr = subprocess.run(
            ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", str(nf)],
            cwd=str(lean_dir),
            env=env,
            capture_output=True,
            text=True,
        )
        out = nr.stdout + nr.stderr
        low = out.lower()
        if (
            nr.returncode != 0
            and not any(m in low for m in BAD_NEG_ERROR_MARKERS)
            and any(m in low for m in GOOD_NEG_REFUTATION_MARKERS)
        ):
            neg_refuted += 1
        else:
            failures.append(f"negative control {nf.name} did not refute cleanly (rc={nr.returncode})")
    if len(neg_files) < 8 or neg_refuted != len(neg_files):
        failures.append(f"neg controls failed: {neg_refuted}/{len(neg_files)}")

    return {
        "lake_build_ok": p_build.returncode == 0,
        "audited_project_theorems": len(va_pins),
        "zero_axiom_theorems": zero_ax,
        "propext_only_theorems": propext_only,
        "challenge_examples": ch_examples,
        "challenge_axiom_pins": len(ch_pins),
        "comparator_hash": comp_root.get("comparator_hash", ""),
        "golden_vectors_sha256": gv_sha,
        "neg_controls_total": len(neg_files),
        "neg_controls_refuted": neg_refuted,
    }


def check_receipts_and_tcb(repo: Path, failures: list[str], check_sha256: bool) -> dict[str, Any]:
    parity = json.loads((repo / "artifacts" / "c11_parity_receipt.json").read_text(encoding="utf-8"))
    if not (
        parity.get("ok") is True
        and parity.get("total_vectors") == 160
        and parity.get("matched_vectors") == 160
        and parity.get("accept_vectors") == 80
        and parity.get("reject_vectors") == 80
        and parity.get("distinct_harness_payloads") == 160
        and parity.get("agreement_rate") == 1.0
        and parity.get("pearson_r") == 1.0
        and parity.get("sanitizer_errors") == 0
        and parity.get("per_case") == EXPECTED_PER_CASE_VECTORS
    ):
        failures.append("c11_parity_receipt.json failed 160/160 parity contract")

    reintro = json.loads((repo / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8"))
    cases = reintro.get("cases", [])
    if not (
        reintro.get("passed") is True
        and reintro.get("live_repo_unchanged") is True
        and len(cases) == 8
        and all(c.get("verdict") == "PASS_BUG_CAUGHT" for c in cases)
    ):
        failures.append("rc_cve_reintro_receipt.json failed 8/8 PASS_BUG_CAUGHT contract")

    live_audit = json.loads((repo / "artifacts" / "live_audit_report.json").read_text(encoding="utf-8"))
    if not (
        live_audit.get("ok") is True
        and live_audit.get("status") == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
        and live_audit.get("auto_embargo_latched") is False
        and live_audit.get("unpatched_defects_found") == 0
    ):
        failures.append("live_audit_report.json failed W6 clear status contract")

    tcb = scan_trust_boundary(repo, tier1_cap_pct=5.0)
    st = run_hard_negative_self_tests()
    if not tcb["ok"] or not st["ok"]:
        failures.append("Dual-TCB boundary or 8/8 hard-negative self-test failed")

    tcb_disk_path = repo / "artifacts" / "trust_boundary_report.json"
    if tcb_disk_path.is_file():
        disk_tcb = json.loads(tcb_disk_path.read_text(encoding="utf-8"))
        if (
            disk_tcb.get("four_strata_project_owned") != tcb["four_strata_project_owned"]
            or disk_tcb.get("five_strata_repo_sum") != tcb["five_strata_repo_sum"]
        ):
            failures.append("artifacts/trust_boundary_report.json is stale vs live disk scan")

    hf = json.loads((repo / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
    seeds = json.loads((repo / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8"))
    if hf.get("row_count") != 8 or len(hf.get("rows", [])) != 8:
        failures.append("hf_bug_injection_export.json row count != 8")
    if seeds.get("seed_count") != 4 or len(seeds.get("seeds", [])) != 4:
        failures.append("codecert_bench_seeds.json seed count != 4")

    # Hygiene scan: LF, no BOM, no workstation leaks, no forbidden labels
    crlf_files: list[str] = []
    bom_files: list[str] = []
    leak_files: list[str] = []
    for p in sorted(repo.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(repo).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if p.suffix.lower() not in TEXT_EXTS:
            continue
        rel = p.relative_to(repo).as_posix()
        raw = p.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            bom_files.append(rel)
        if b"\r\n" in raw:
            crlf_files.append(rel)
        txt = raw.decode("utf-8", errors="replace")
        if HOST_LEAK_RE.search(txt):
            leak_files.append(rel)
        for lbl in FORBIDDEN_LABELS:
            if lbl in txt:
                leak_files.append(f"{rel}:{lbl}")
    if crlf_files or bom_files or leak_files:
        failures.append(f"text hygiene violations: crlf={crlf_files[:3]} bom={bom_files[:3]} leaks={leak_files[:3]}")

    sha_ok = True
    sha_checked = 0
    sha_path = repo / "SHA256SUMS.txt"
    if check_sha256 and sha_path.is_file():
        for ln in sha_path.read_text(encoding="utf-8").splitlines():
            ln = ln.strip()
            if not ln:
                continue
            digest, rel = ln.split("  ", 1)
            fp = repo / rel
            if not fp.is_file() or hashlib.sha256(fp.read_bytes()).hexdigest() != digest:
                sha_ok = False
                failures.append(f"SHA256SUMS mismatch on {rel}")
            sha_checked += 1

    return {
        "c11_parity_matched": f"{parity.get('matched_vectors')}/{parity.get('total_vectors')}",
        "c11_pearson_r": parity.get("pearson_r"),
        "cve_reintro_caught": f"{sum(1 for c in cases if c.get('verdict') == 'PASS_BUG_CAUGHT')}/{len(cases)}",
        "live_audit_status": live_audit.get("status"),
        "tier1_spec_loc": tcb["four_strata_project_owned"]["stratum1_tier1_security_spec_loc"],
        "project_owned_loc": tcb["four_strata_project_owned"]["project_owned_total_loc"],
        "tier1_pct_project_owned": tcb["four_strata_project_owned"]["tier1_pct_project_owned"],
        "full_repo_loc": tcb["five_strata_repo_sum"]["five_strata_total_loc"],
        "trust_self_tests_passed": f"{st['passed_checks']}/{st['total_checks']}",
        "hf_rows": hf.get("row_count"),
        "harbor_seeds": seeds.get("seed_count"),
        "hygiene_clean": not (crlf_files or bom_files or leak_files),
        "sha256sums_checked": sha_checked,
        "sha256sums_ok": sha_ok,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Deterministic single-entry verifier for Nghttp2CodeCert")
    ap.add_argument("--strict", action="store_true", help="Fail closed on any discrepancy")
    ap.add_argument("--no-write", action="store_true", help="Do not write artifacts/verify_all_report.json")
    ap.add_argument("--check-sha256", action="store_true", help="Verify SHA256SUMS.txt digests")
    args = ap.parse_args(argv)

    failures: list[str] = []
    pins = check_pins(REPO_ROOT, failures)
    lean = check_lean_and_comparator(REPO_ROOT, failures)
    receipts = check_receipts_and_tcb(REPO_ROOT, failures, check_sha256=args.check_sha256)

    ok = len(failures) == 0
    report: dict[str, Any] = {
        "schema_version": "nghttp2-verify-all-v1",
        "repo": "nghttp2-codecert",
        "ok": ok,
        "pins": pins,
        "lean": lean,
        "receipts_and_tcb": receipts,
        "failures": failures,
    }
    text = json.dumps(report, indent=2) + "\n"
    if not args.no_write:
        out = REPO_ROOT / "artifacts" / "verify_all_report.json"
        out.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    if args.strict and not ok:
        return 1
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
