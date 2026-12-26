# Security Policy (`Nghttp2CodeCert`)

## Scope & Public Patched-Advisory Baseline

`Nghttp2CodeCert` targets **`nghttp2/nghttp2`** pinned read-only at release **`v1.72.0`**
(`commit f3ba7e87e1c7fa901030199c88bb519ce8f56151`, released `2026-12-21`, MIT License).
All six historical vulnerabilities formalized in `BugInjection/Historical/` (`CVE-2026-27135`,
`CVE-2026-58055`, `CVE-2024-28182`, `CVE-2023-44487`, `CVE-2023-35945`, `CVE-2020-11080`)
were **already patched upstream** prior to `v1.72.0`. Live W6 auditing confirms
`CLEAR_PUBLIC_PATCHED_UPSTREAM` (`unpatched_defects_found = 0`, `auto_embargo_latched = false`).

## Defensive-Only Live-Defect Disclosure Protocol

If any verification run discovers an unpatched defect in `nghttp2/nghttp2`:

1. **Zero Exploit Payloads:** Author zero crash or denial-of-service exploit payloads; restrict
   artifacts strictly to benign minimal static-verifier witnesses and remediation patches.
2. **Coordinated Private Disclosure:** Report privately to the upstream nghttp2 maintainers via
   GitHub Private Vulnerability Reporting at
   <https://github.com/nghttp2/nghttp2/security/advisories/new> (upstream repository:
   <https://github.com/nghttp2/nghttp2>).
3. **Local Embargo:** Hold all unpatched findings strictly local (`0` remotes, `0` public pushes,
   `0` public issues or pull requests) until coordinated disclosure and upstream remediation conclude.

## Reporting Issues in `Nghttp2CodeCert`

To report a proof soundness issue or harness bug in `Nghttp2CodeCert` itself, contact
Jordan D. Endres (`jdendres93@gmail.com`). Independent personal research; unaffiliated with the
nghttp2 maintainers or IETF.
