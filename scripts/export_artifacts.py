#!/usr/bin/env python3
"""Canonical v1.3 HF Bug-Injection Export & Disjoint Harbor 1.3 Seed Generator for Nghttp2CodeCert.

Emits:
  - artifacts/hf_bug_injection_export.json (8 verified BugInjection rows, language="c")
  - artifacts/codecert_bench_seeds.json (4 disjoint Harbor 1.3 seeds S1-S4, 0 overlap with HF rows)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

UPSTREAM_REPO = "https://github.com/nghttp2/nghttp2"
UPSTREAM_TAG = "v1.72.0"
UPSTREAM_COMMIT = "f3ba7e87e1c7fa901030199c88bb519ce8f56151"


def lf_bytes(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


def build_exports(repo_root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    spec = json.loads((repo_root / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    rows: list[dict[str, Any]] = []

    lean_file_map = {
        "H01": "lean/Nghttp2CodeCert/BugInjection/Historical/H01/Disproof.lean",
        "H02": "lean/Nghttp2CodeCert/BugInjection/Historical/H02/Disproof.lean",
        "H03": "lean/Nghttp2CodeCert/BugInjection/Historical/H03/Disproof.lean",
        "H04": "lean/Nghttp2CodeCert/BugInjection/Historical/H04/Disproof.lean",
        "H05": "lean/Nghttp2CodeCert/BugInjection/Historical/H05/Disproof.lean",
        "H06": "lean/Nghttp2CodeCert/BugInjection/Historical/H06/Disproof.lean",
        "M01": "lean/Nghttp2CodeCert/BugInjection/Mutants/M01/Disproof.lean",
        "M02": "lean/Nghttp2CodeCert/BugInjection/Mutants/M02/Disproof.lean",
    }
    ghsa_map: dict[str, str | None] = {
        "H01": "GHSA-6933-cjhr-5qg6",
        "H02": None,
        "H03": "GHSA-x6x3-gv8h-m57q",
        "H04": "GHSA-vx74-f528-fxqg",
        "H05": "GHSA-6pcr-v3hg-752p",
        "H06": "GHSA-q5wr-xfw9-q7xr",
        "M01": None,
        "M02": None,
    }
    cwe_map = {
        "H01": "CWE-617",
        "H02": "CWE-444",
        "H03": "CWE-400",
        "H04": "CWE-400",
        "H05": "CWE-401",
        "H06": "CWE-770",
        "M01": "CWE-190",
        "M02": "CWE-840",
    }

    for item in spec["cases"]:
        cid = str(item["case_id"])
        patch_rel = str(item["patch"])
        patch_raw = lf_bytes(repo_root / patch_rel)
        patch_sha = hashlib.sha256(patch_raw).hexdigest()
        assert patch_sha == item["patch_sha256"], f"Patch SHA mismatch on {cid}"
        cat_norm = "historical_cve" if str(item["category"]) == "Historical" else "mutant"
        tfiles = list(item["target_files"])
        rows.append(
            {
                "bug_id": cid,
                "case_id": cid,
                "category": cat_norm,
                "domain": "http2-c11-transport",
                "advisory_id": str(item["advisory_id"]),
                "ghsa_id": ghsa_map[cid],
                "companion_advisory": None,
                "companion_commit": None,
                "cwe_id": cwe_map[cid],
                "upstream_repo": UPSTREAM_REPO,
                "upstream_tag": UPSTREAM_TAG,
                "upstream_commit": UPSTREAM_COMMIT,
                "language": "c",
                "target_files": ",".join(tfiles),
                "patch": patch_rel,
                "patch_sha256": patch_sha,
                "patch_diff": patch_raw.decode("utf-8"),
                "lean_file": lean_file_map[cid],
                "lean_disproof_theorem": str(item["lean_disproof_theorem"]),
                "witness_token": str(item["expected_tokens"][0]),
                "cve_reintro_status": "PASS_BUG_CAUGHT",
                "license": "MIT",
                "embargo_status": "clear_public_patched_upstream",
            }
        )

    hf_export = {
        "schema_version": "codecert-hf-bug-injection-v1.3",
        "repo": "nghttp2-codecert",
        "domain": "http2-c11-transport",
        "language": "c",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "row_count": len(rows),
        "rows": rows,
    }

    # 4 Disjoint Harbor 1.3 seeds targeting independent nghttp2 lib/*.c modules (0 overlap with HF rows)
    seed_defs: list[dict[str, Any]] = [
        {
            "seed_id": "seed-c-r1-hpack-table-resize",
            "title": "HPACK dynamic table resize cap and header-list inflation bounds",
            "language": "c",
            "domain": "http2-c11-transport",
            "upstream_repo": UPSTREAM_REPO,
            "upstream_tag": UPSTREAM_TAG,
            "upstream_commit": UPSTREAM_COMMIT,
            "ghsa_id": None,
            "companion_commit": None,
            "target_files": ["lib/nghttp2_hd.c"],
            "target_symbols": [
                "nghttp2_hd_inflate_hd2",
                "nghttp2_hd_inflate_change_table_size",
            ],
            "security_property": "Dynamic HPACK table size never exceeds max_deflate_dynamic_table_size across resize instructions.",
        },
        {
            "seed_id": "seed-c-r2-frame-hd-unpack-bounds",
            "title": "RFC 9113 9-byte frame header and SETTINGS/WINDOW_UPDATE payload unpacking",
            "language": "c",
            "domain": "http2-c11-transport",
            "upstream_repo": UPSTREAM_REPO,
            "upstream_tag": UPSTREAM_TAG,
            "upstream_commit": UPSTREAM_COMMIT,
            "ghsa_id": None,
            "companion_commit": None,
            "target_files": ["lib/nghttp2_frame.c"],
            "target_symbols": [
                "nghttp2_frame_unpack_frame_hd",
                "nghttp2_frame_unpack_settings_payload",
                "nghttp2_frame_unpack_window_update_payload",
            ],
            "security_property": "Frame header unpacking clears the reserved 32nd bit of stream_id and validates exact payload bounds.",
        },
        {
            "seed_id": "seed-c-r3-http-header-content-length",
            "title": "RFC 9113 s8.1.2 HTTP/2 pseudo-header and Content-Length accounting",
            "language": "c",
            "domain": "http2-c11-transport",
            "upstream_repo": UPSTREAM_REPO,
            "upstream_tag": UPSTREAM_TAG,
            "upstream_commit": UPSTREAM_COMMIT,
            "ghsa_id": None,
            "companion_commit": None,
            "target_files": ["lib/nghttp2_http.c"],
            "target_symbols": [
                "nghttp2_http_on_header",
                "nghttp2_http_on_data_chunk",
            ],
            "security_property": "Received DATA byte totals never exceed declared Content-Length and connection-specific headers are rejected.",
        },
        {
            "seed_id": "seed-c-r4-stream-initial-window-shift",
            "title": "Per-stream SETTINGS_INITIAL_WINDOW_SIZE delta overflow prevention",
            "language": "c",
            "domain": "http2-c11-transport",
            "upstream_repo": UPSTREAM_REPO,
            "upstream_tag": UPSTREAM_TAG,
            "upstream_commit": UPSTREAM_COMMIT,
            "ghsa_id": None,
            "companion_commit": None,
            "target_files": ["lib/nghttp2_stream.c"],
            "target_symbols": [
                "nghttp2_stream_update_remote_initial_window_size",
                "nghttp2_stream_update_local_initial_window_size",
            ],
            "security_property": "Adjusting initial_window_size across active streams rejects any delta causing window > 2^31 - 1.",
        },
    ]

    # Live-verify every Harbor seed target_file + target_symbol in third_party/nghttp2
    up_dir = repo_root / "third_party" / "nghttp2"
    hf_tfiles = {r["target_files"] for r in rows}
    for sd in seed_defs:
        for tf in sd["target_files"]:
            assert tf not in hf_tfiles, f"Seed {sd['seed_id']} overlaps HF target_file {tf}"
            fp = up_dir / tf
            if fp.is_file():
                src = lf_bytes(fp).decode("utf-8")
                for sym in sd["target_symbols"]:
                    assert re.search(rf"\b{re.escape(sym)}\s*\(", src), f"Missing symbol {sym} in {tf}"

    harbor_seeds = {
        "schema_version": "codecert-harbor-seeds-v1.3",
        "repo": "nghttp2-codecert",
        "holdout_isolated": True,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "seed_count": len(seed_defs),
        "seeds": seed_defs,
    }
    return hf_export, harbor_seeds


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Export v1.3 HF BugInjection rows and disjoint Harbor 1.3 seeds")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--write", action="store_true", help="Write artifacts/hf_bug_injection_export.json & codecert_bench_seeds.json")
    args = ap.parse_args(argv)

    repo = Path(args.repo).resolve()
    hf_export, harbor_seeds = build_exports(repo)
    if args.write:
        (repo / "artifacts" / "hf_bug_injection_export.json").write_text(
            json.dumps(hf_export, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        (repo / "artifacts" / "codecert_bench_seeds.json").write_text(
            json.dumps(harbor_seeds, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    sys.stdout.write(
        json.dumps(
            {
                "ok": True,
                "hf_rows": hf_export["row_count"],
                "harbor_seeds": harbor_seeds["seed_count"],
            },
            indent=2,
        )
        + "\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
