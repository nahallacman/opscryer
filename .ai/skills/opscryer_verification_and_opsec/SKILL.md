---
name: opscryer_verification_and_opsec
description: "Air-gapped CI verification, <=600-LOC module governance, SPDX headers, Conventional Commits, and strict tool-vs-data OPSEC rules for OpsCryer v2."
---
# OpsCryer v2 Verification, CI Gates & Public OPSEC

## 1. Air-Gapped CI Verification (`scripts/ci_verify.py`)
Run `python scripts/ci_verify.py` before pushing. It enforces:
1. **LF Line Endings**: zero `\r\n` bytes across tracked text files.
2. **Public OPSEC**: zero homelab domains/IPs (outside sovereign `.gitlab-ci.yml`), zero raw API token literals, and zero tracked `curated-graph.json`, `knowledge-graph.json`, or `.env` files.
3. **URL Credentials Guard**: `scripts/git_url_credential_guard.py` scans tracked files for RFC-3986 embedded credentials via `opscryer.security.guardrails`.
4. **Module Cap & Licensing**: every production module under `src/opscryer/` is `<= 600` LOC and carries `# SPDX-License-Identifier: Apache-2.0`.
5. **Static UI Air-Gap Scan**: `meshworks.airgap.scan_static_ui_bundle_for_external_urls(Path("src/opscryer/static"))` returns 0 violations.
6. **Air-Gapped Unit & Integration Suites**: `tests/unit/` executes inside `meshworks.airgap.enforce_airgap_socket_trap()` in `< 10s`, followed by `tests/integration/`.

## 2. `.ai/` Project Hygiene & Commit Discipline
- Keep `.ai/project.json`, `.ai/design/`, `.ai/plans/`, and `.ai/skills/` generic with valid YAML frontmatter and zero homelab or secret literals.
- Commit messages must use lowercase Conventional Commits (`feat(v2): ...`, `fix: ...`).
