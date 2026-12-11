<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

All notable changes to **OpsCryer** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [2.0.0] - 2026-12-10

### Added
- **Clean-Break `src/opscryer/` Architecture**: Reorganized the codebase into four bounded planes (`core/`, `security/`, `adapters/`, `api/` plus `ui_host.py`, `config.py`, `platform.py`, and `cli.py`), with every production module capped at `<= 600` LOC and carrying `# SPDX-License-Identifier: Apache-2.0`.
- **Zero-Build Native ESM UI (`src/opscryer/static/`)**: Replaced inline HTML/JS bundles with 12 native ES modules and 4 modular CSS stylesheets featuring zero inline `<script>`, zero `on*=` handlers, and zero external URLs or CDNs.
- **Pluggable Partner UI Host (`OPSCRYER_UI_DIR`) & Backstage 2.0 CSP**: Added `PluggableUIHost` with strict path containment and symlink refusal alongside fail-closed `OPSCRYER_ALLOWED_FRAME_ANCESTORS` CSP headers (`frame-ancestors 'none'` + `X-Frame-Options: DENY` by default) and `/api/v1/ui/bootstrap`.
- **Hexagonal FastAPI + Uvicorn Server (`opscryer[server]`)**: Added `opscryer.api.service` + `opscryer.api.app` (`opscryer-server`) with OpenAPI 3.1 `/openapi.json`, `/healthz` (`git_sha` reporting), `/readyz`, bounded SSE streaming (`MAX_CONCURRENT_SSE_STREAMS = 16`), and read-only Graph MCP (`/api/v1/mcp`).
- **Mechanical Air-Gap Verification (`scripts/ci_verify.py`)**: Integrated `meshworks>=2.0` air-gap socket trapping (`enforce_airgap_socket_trap()`) and static UI external-URL scanning (`scan_static_ui_bundle_for_external_urls()`) with sub-second unit test execution.
- **Hardened Non-Root Container Image (`Dockerfile.opscryer`)**: Configured UID/GID `10001`, explicit `umask 022` / `a+rX` site-packages permissions, build-time post-`USER` import smoke verification, and read-only rootfs compatibility (`docker-compose.yml`).

### Security
- Enforced Bell-LaPadula `(rank, compartments)` MLS filtering (`OPAQUE`/`STUB`) across catalog, drilldown, search, levels, dataset tree, spatial layouts, Brain proxy, task cast, MCP, and SSE endpoints (`opscryer.security.mls`).
- Enforced RFC-3986 URL `userinfo@` credential stripping and Vault-ref-only secret hygiene (`vault://`, `openbao://`, `gitlab-ci-var://`, `k8s-secret://`) via `opscryer.security.guardrails` and `scripts/git_url_credential_guard.py`.
- Hardened HTTP `Host` header checks, `Origin`/`Sec-Fetch-Site` POST CSRF validation, SVG archetype sanitization, and webhook SSRF protections.

### Changed
- Consolidated platform OS checks behind a single `PlatformAdapter` boundary in `src/opscryer/platform.py`.
- Delegated task casting, cost routing, and air-gap guards cleanly to `meshworks>=2.0,<3.0` instead of vendoring duplicate modules.
