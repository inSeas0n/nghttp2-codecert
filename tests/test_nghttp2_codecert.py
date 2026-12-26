#!/usr/bin/env python3
"""Comprehensive deterministic verification suite for Nghttp2CodeCert (nghttp2/nghttp2@v1.72.0)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.trust_audit import (  # noqa: E402
    run_hard_negative_self_tests,
    scan_c_dangerous_calls,
    scan_lean_holes,
    scan_python_forbidden_calls,
    scan_trust_boundary,
)
from scripts.verify_all import (  # noqa: E402
    EXPECTED_CASE_IDS,
    EXPECTED_CORE_BYTES,
    EXPECTED_CORE_SHA256,
    EXPECTED_CORE_VERSION,
    EXPECTED_MODULE_AXIOMS,
    EXPECTED_UPSTREAM_COMMIT,
    EXPECTED_UPSTREAM_FILE_COUNT,
    EXPECTED_UPSTREAM_TAG,
    FORBIDDEN_LABELS,
    HOST_LEAK_RE,
    SKIP_DIRS,
    TEXT_EXTS,
)

ALLOWED_PUBLIC_CODECERT_SLUGS = {
    "nghttp2-codecert",
    "hyper-codecert",
    "undici-codecert",
    "quiche-codecert",
    "curl-codecert",
    "postgres-codecert",
    "sqlite-codecert",
    "libcrux-codecert",
    "wasmtime-codecert",
}


def _lf_bytes(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


def test_upstream_pin_lf_sha256_integrity() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    assert pin["upstream_repo"] == "https://github.com/nghttp2/nghttp2"
    assert pin["tag"] == EXPECTED_UPSTREAM_TAG
    assert pin["commit"] == EXPECTED_UPSTREAM_COMMIT
    assert pin["file_count"] == EXPECTED_UPSTREAM_FILE_COUNT
    assert len(pin["files"]) == EXPECTED_UPSTREAM_FILE_COUNT

    up_dir = REPO_ROOT / "third_party" / "nghttp2"
    for rel, meta in sorted(pin["files"].items()):
        assert re.fullmatch(r"[0-9a-f]{64}", meta["sha256_lf"])
        if up_dir.is_dir():
            fp = up_dir / rel
            assert fp.is_file(), f"Missing upstream file {rel}"
            raw = _lf_bytes(fp)
            assert hashlib.sha256(raw).hexdigest() == meta["sha256_lf"]
            assert len(raw) == int(meta["bytes_lf"])


def test_constellation_core_v200_pin_and_vendor_exclusion() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "constellation_core_pin.json").read_text(encoding="utf-8"))
    assert pin["version"] == EXPECTED_CORE_VERSION
    assert pin["sha256"] == EXPECTED_CORE_SHA256
    assert pin["bytes"] == EXPECTED_CORE_BYTES
    assert pin["excluded_from_tier1_tcb"] is True
    assert pin["anti_goodhart_vendor_excluded"] is True

    vendor = REPO_ROOT / "lean" / "Vendor" / "ConstellationCoreSingle.lean"
    raw = vendor.read_bytes()
    assert b"\r\n" not in raw
    assert len(raw) == EXPECTED_CORE_BYTES
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_CORE_SHA256


def test_anti_goodhart_dual_tcb_and_self_tests() -> None:
    tcb = scan_trust_boundary(REPO_ROOT, tier1_cap_pct=5.0)
    assert tcb["ok"] is True
    assert tcb["anti_goodhart_vendor_excluded"] is True
    owned = tcb["four_strata_project_owned"]
    assert owned["partition_sum_exact"] is True
    assert 0 < owned["stratum1_tier1_security_spec_loc"] <= 50
    assert owned["tier1_pct_project_owned"] <= 5.0
    assert tcb["five_strata_repo_sum"]["stratum5_vendored_canon_loc"] > 5000
    assert tcb["security_scans"]["lean_holes_found"] == {}
    assert tcb["security_scans"]["c_dangerous_calls_found"] == {}
    assert tcb["security_scans"]["python_forbidden_calls_found"] == {}

    st = run_hard_negative_self_tests()
    assert st["ok"] is True
    assert st["total_checks"] >= 14
    assert st["passed_checks"] == st["total_checks"]

    # Disk receipt parity when present
    disk_path = REPO_ROOT / "artifacts" / "trust_boundary_report.json"
    if disk_path.is_file():
        disk = json.loads(disk_path.read_text(encoding="utf-8"))
        assert disk["four_strata_project_owned"] == owned
        assert disk["five_strata_repo_sum"] == tcb["five_strata_repo_sum"]


def test_scanner_hard_negative_edge_cases() -> None:
    assert "sorry" in scan_lean_holes('def s := "https://example.com -- note" ++ sorry\n')
    assert "sorry" in scan_lean_holes("theorem f (s s' : Nat) : s = s := rfl\ntheorem x : False := sorry\n")
    assert "system" in scan_c_dangerous_calls('const char *p = "/*";\nint g(void){return system("ls");}\n')
    assert "eval" in scan_python_forbidden_calls('x = "eval(0)"\ny = eval("2+2")\n')


def test_lean_verify_axioms_and_challenge_comparator_parity() -> None:
    va_text = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    ch_text = (REPO_ROOT / "lean" / "Challenge.lean").read_text(encoding="utf-8")
    comp_root = json.loads((REPO_ROOT / "comparator.json").read_text(encoding="utf-8"))
    comp_sub = json.loads((REPO_ROOT / "comparator" / "nghttp2.json").read_text(encoding="utf-8"))
    assert comp_root == comp_sub
    assert comp_root["permitted_axioms"] == ["propext"]

    pin_re = re.compile(
        r"/--\s*info:\s*'([^']+)'\s+(does not depend on any axioms|depends on axioms:\s*\[([^\]]*)\])\s*-/"
    )
    va_pins = pin_re.findall(va_text)
    ch_pins = pin_re.findall(ch_text)
    assert len(va_pins) == 73
    assert len(ch_pins) == 73
    assert [d for d, _, _ in ch_pins] == comp_root["theorem_names"]

    for decl, status, ax in va_pins:
        assert "Classical.choice" not in status, decl
        assert "Quot.sound" not in status, decl
        assert "sorryAx" not in status, decl
        assert status == "does not depend on any axioms" or ax.strip() == "propext", (decl, status)

    zero_ax = sum(1 for _, st, _ in va_pins if st == "does not depend on any axioms")
    propext = sum(1 for _, st, ax in va_pins if ax.strip() == "propext")
    assert (zero_ax, propext) == (60, 13)
    assert len(re.findall(r"(?m)^example\b", ch_text)) == 15


def test_lowercase_neg_controls_and_zero_literal_sorry() -> None:
    neg_dir = REPO_ROOT / "lean" / "neg"
    names = [p.name for p in sorted(neg_dir.glob("*.lean"))]
    assert [n for n in names if n.startswith("Neg")] == []
    assert len(names) == 8
    for p in sorted(neg_dir.glob("neg_*.lean")):
        txt = p.read_text(encoding="utf-8")
        assert not re.search(r"\bsorry\b", txt), f"Literal sorry in {p.name}"


def test_golden_vectors_and_c11_parity_receipt_locked() -> None:
    gv = json.loads((REPO_ROOT / "artifacts" / "golden_vectors.json").read_text(encoding="utf-8"))
    parity = json.loads((REPO_ROOT / "artifacts" / "c11_parity_receipt.json").read_text(encoding="utf-8"))
    assert gv["total_vectors"] == 160
    assert len(gv["vectors"]) == 160
    assert gv["accept_vectors"] == 80
    assert gv["reject_vectors"] == 80
    assert parity["ok"] is True
    assert parity["total_vectors"] == 160
    assert parity["matched_vectors"] == 160
    assert parity["distinct_harness_payloads"] == 160
    assert parity["agreement_rate"] == 1.0
    assert parity["pearson_r"] == 1.0
    assert parity["sanitizer_errors"] == 0
    assert parity["zero_day_embargo_triggered"] is False
    assert parity["status"] == "CLEAR_PUBLIC_PATCHED_UPSTREAM"

    # Cross-doc total_vectors lock once docs exist
    for doc_rel in ("README.md", "llms.txt", "docs/REPORT.md", "formalization.yaml"):
        dp = REPO_ROOT / doc_rel
        if dp.is_file():
            assert "160" in dp.read_text(encoding="utf-8"), f"Missing total_vectors=160 in {doc_rel}"


def test_bug_injection_patches_reintro_and_exports_consistent() -> None:
    spec = json.loads((REPO_ROOT / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    reintro = json.loads((REPO_ROOT / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8"))
    hf = json.loads((REPO_ROOT / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
    seeds = json.loads((REPO_ROOT / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8"))
    live = json.loads((REPO_ROOT / "artifacts" / "live_audit_report.json").read_text(encoding="utf-8"))

    assert len(spec["cases"]) == 8
    assert reintro["passed"] is True
    assert reintro["live_repo_unchanged"] is True
    assert [c["case_id"] for c in reintro["cases"]] == EXPECTED_CASE_IDS
    assert all(c["verdict"] == "PASS_BUG_CAUGHT" for c in reintro["cases"])

    assert hf["row_count"] == 8
    assert len(hf["rows"]) == 8
    assert seeds["seed_count"] == 4
    assert len(seeds["seeds"]) == 4
    assert live["ok"] is True
    assert live["status"] == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
    assert live["auto_embargo_latched"] is False
    assert live["unpatched_defects_found"] == 0

    hf_files = set()
    for row in hf["rows"]:
        p = REPO_ROOT / row["patch"]
        raw = _lf_bytes(p)
        sha = hashlib.sha256(raw).hexdigest()
        assert sha == row["patch_sha256"]
        assert raw.decode("utf-8") == row["patch_diff"]
        hf_files.update(row["target_files"].split(","))
    for sd in seeds["seeds"]:
        assert sd["ghsa_id"] is None
        for tf in sd["target_files"]:
            assert tf not in hf_files


def test_report_theorem_names_and_module_axiom_splits() -> None:
    report_path = REPO_ROOT / "docs" / "REPORT.md"
    if not report_path.is_file():
        pytest.skip("docs/REPORT.md not authored yet")
    report_txt = report_path.read_text(encoding="utf-8")
    va_txt = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    audited = set(re.findall(r"#print axioms\s+(\S+)", va_txt))

    for tok in re.findall(r"`(Nghttp2CodeCert\.[A-Za-z0-9_.']+)`", report_txt):
        leaf = tok.rsplit(".", 1)[-1]
        if leaf == "lean" or not leaf[0].islower():
            continue
        assert tok in audited, f"Theorem cited in docs/REPORT.md not in VerifyAxioms.lean: {tok}"

    for mod, (z, p) in EXPECTED_MODULE_AXIOMS.items():
        short_mod = mod.rsplit(".", 1)[-1]
        assert short_mod in report_txt, f"Missing module {short_mod} in docs/REPORT.md"
        assert f"| `{short_mod}` | `{z + p}` | `{z}` | `{p}` |" in report_txt, (
            f"Missing exact per-module axiom row for {short_mod} ({z}/{p}) in docs/REPORT.md"
        )


def test_lf_hygiene_no_host_leaks_and_allowlisted_slugs() -> None:
    # Negative test confirming JSON-escaped Windows paths trigger HOST_LEAK_RE
    synthetic_leak = json.dumps({"repo_root": "C:\\Anti" + "gravity\\nghttp2-codecert"})
    assert HOST_LEAK_RE.search(synthetic_leak) is not None

    slug_re = re.compile(r"\b[a-z0-9_-]+-codecert\b")
    for p in sorted(REPO_ROOT.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(REPO_ROOT).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if p.suffix.lower() not in TEXT_EXTS:
            continue
        rel = p.relative_to(REPO_ROOT).as_posix()
        raw = p.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"BOM found in {rel}"
        assert b"\r\n" not in raw, f"CRLF found in {rel}"
        txt = raw.decode("utf-8", errors="replace")
        assert HOST_LEAK_RE.search(txt) is None, f"Host path leak in {rel}"
        for lbl in FORBIDDEN_LABELS:
            assert lbl not in txt, f"Forbidden label {lbl!r} in {rel}"
        for slug in slug_re.findall(txt):
            assert slug in ALLOWED_PUBLIC_CODECERT_SLUGS, f"Non-allowlisted codecert slug {slug!r} in {rel}"


def test_verify_all_deterministic_strict() -> None:
    env = os.environ.copy()
    env.update(
        {
            "CUDA_VISIBLE_DEVICES": "-1",
            "HIPPO_TELEMETRY": "0",
            "CONNECTOME_DISABLE_LEDGER": "1",
            "ELAN_NO_UPDATE": "1",
            "PYTHONUTF8": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
    )
    proc = subprocess.run(
        [sys.executable, "-B", "scripts/verify_all.py", "--strict", "--no-write"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    data = json.loads(proc.stdout)
    assert data["ok"] is True
    assert "elapsed_sec" not in data
    assert data["failures"] == []
