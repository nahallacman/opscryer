<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

All notable changes to **OpsCryer** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [2.3.0] - 2026-12-25

### Added
- **Control Tower Traffic & Orchestration Cockpit (`core/control_tower.py`, `core/control_tower_schema.py`, `static/js/control_tower.js`):** Added live job registry, tier/budget/lease gating, run receipt stream, and polished modal UX inside the OpsCryer cockpit.
- **RTS Perimeter Cockpit Overhaul & Composable Widget Shell:** Upgraded the zero-build native ESM UI (`layout.css`, `hud.css`, `spatial.css`, `command_palette.js`, `layer_boxes.js`, `settings_studio.js`, `widget_shell.js`, `cluster_ops.js`) with anchored alerts, desktop `minmax(0, 1fr)` grid blowout guards, and responsive docks.
- **Synthetic Cockpit E2E Test, Screenshot & PyPI-First Onboarding:** Added air-gapped `tests/integration/test_synthetic_cockpit_e2e.py`, sanitized synthetic-data `docs/images/opscryer-cockpit.png`, `opscryer --version`, and PyPI-first `README.md` (`"Omnibus Knowledge API"`).

## [2.2.0] - 2026-12-22

### Added
- **Air-Gapped Meshworks Escalation Trace Replay & HUD Panel (`core/escalation_traces.py`, `static/js/hud.js`):** Ingests, validates, sanitizes, and replays `meshworks-escalation-trace/v1` capsules offline inside the OpsCryer cockpit HUD.
- **Omnibus Primary Upstream Adapter (`adapters/omnibus_proxy.py`):** Promoted `omnibus_proxy` as primary upstream adapter with a backwards-compatible `brain_proxy` shim.
- **Automated Release & PyPI Trusted Publishing:** Added `.release-it.json`, `scripts/sync_release_version.py`, `packaging/build-constraints.txt`, and `.github/workflows/publish-pypi.yml` (OIDC Trusted Publishing with PEP 740 attestations, `pip-audit`, and CycloneDX SBOM).

## [2.1.0] - 2026-12-15

### Added
- **Multi-Hop Relations Explorer & Deep-Link Boot (`/explore`, `/api/v1/graph/neighborhood`)**: Added interactive multi-hop neighborhood traversal (`depth`, `direction`) with `OPSCRYER_OMNIBUS_API_URL` alias support, sidebar dataset tree polish, and full API-to-JS contract parity testing (`tests/unit/test_ui_contract_parity.py`).
- **Stdlib ASGI 3.0 Test Client (`tests/_asgi_client.py`)**: Decoupled FastAPI integration and contract tests from `starlette.testclient` / `httpx2` version churn so all HTTP security and UI parity assertions run reliably across CI environments.

### Fixed
- **Workspace Preset Panel Mapping (`workspace.js`)**: Fixed panel preset restoration so saved workspace loadouts map panels accurately without dropping sidebar entries.

### Security
- **SSRF, Redirect, Cardinality & Header Hardening (`adapters/http_client.py`, `adapters/brain_proxy.py`, `adapters/metrics_poller.py`, `adapters/prom_loki.py`, `security/headers.py`)**: Enforced upstream URL validation, HTTP redirect refusal without retries, bounded response caps, Prometheus label validation & cardinality caps, and strict `Host` / `Origin` / `frame-ancestors` CSP header enforcement.
- **Airlock, SVG Sanitizer, Host Bridge & Guardrails (`security/airlock.py`, `security/sanitizer.py`, `security/guardrails.py`, `security/mls.py`, `static/js/host_bridge.js`, `static/js/main.js`)**: Hardened Unicode/URL-encoded airlock normalization, SVG sanitization, nested MLS clearance enforcement, SSE concurrency slot caps, postMessage host bridge validation, and compound key / basic-auth URL credential guardrails (`tests/unit/test_security_audit_wave2.py`, `tests/unit/test_security_audit_wave3.py`).

## [2.0.1] - 2026-12-12

### Fixed
- **Default `live_brain` Adapter Selection**: Automatically select the `live_brain` adapter profile in `/api/v1/ui/bootstrap` and catalog routing whenever `OPSCRYER_BRAIN_API_URL` is configured (unless `OPSCRYER_ADAPTER_PROFILE` is explicitly overridden or `?demo=1` / `?demo=true` is requested).
- **Fail-Closed Truth Mode (`OPSCRYER_TRUTH_MODE=1`)**: Added `LiveTruthSourceUnavailableError` and `fetch_live_brain_catalog()` so upstream Brain API failures (e.g., HTTP `401`/`403` or unreachable upstream) return HTTP `503` (`live_truth_source_unreachable`) instead of silently substituting synthetic demo catalog data, while preserving explicit `?demo=1` offline preview.
- **Authenticated Brain Status Probe**: Updated `/api/v1/brain/status` to probe the authenticated `/api/status` endpoint (falling back to `/healthz` only on HTTP `404`) so authentication or bearer-token errors are not masked by unauthenticated health checks.

### Added
- **Live Brain UI Controls & Truth-Error Banner**: Added the `Live Brain API` (`live_brain`) option to the adapter selector in `index.html` and wired `state.truthError` through `main.js` and `hud.js` to display live truth-source errors directly in the status banner.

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
