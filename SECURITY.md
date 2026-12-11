<!-- SPDX-License-Identifier: Apache-2.0 -->
# Security Policy

## Reporting a Vulnerability

Please report security issues responsibly through a private GitHub Security Advisory or direct maintainer contact rather than opening public unredacted issues with live credentials, internal topology, or exploit payloads.

## Security Architecture Highlights

- **Tool-Repository Data Separation**: Operational knowledge graphs and credentials are injected at runtime via environment configuration or mounted files, never tracked inside the application repository.
- **Bell-LaPadula MLS Filtering (`opscryer.security.mls`)**: Graph catalogs, drilldowns, search results, layouts, Brain proxy replies, MCP queries, and SSE streams enforce `(rank, compartments)` dominance (`OPAQUE`/`STUB`), failing closed on malformed labels.
- **Fail-Closed CSP & Pluggable UI Containment (`opscryer.security.headers`, `opscryer.ui_host`)**: Emits strict `script-src 'self'` CSP with `frame-ancestors 'none'` and `X-Frame-Options: DENY` by default; `OPSCRYER_ALLOWED_FRAME_ANCESTORS` rejects wildcards (`*`) and malformed origins; `PluggableUIHost` enforces resolved path containment and rejects symlinks, hidden files, and non-asset extensions.
- **Transport, Secret & Air-Gap Hygiene**: Enforces `Host` header validation, `Origin`/`Sec-Fetch-Site` POST CSRF checks, RFC-3986 `userinfo@` URL credential stripping (`opscryer.security.guardrails`), Vault-ref-only secret references (`vault://`, `openbao://`, `gitlab-ci-var://`, `k8s-secret://`), bounded SSE streams (`<= 16`), and air-gapped CI verification (`scripts/ci_verify.py`).
