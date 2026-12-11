<!-- SPDX-License-Identifier: Apache-2.0 -->
# OpsCryer v2 Architecture

OpsCryer v2 decomposes the operations cockpit into four cleanly separated Python planes under `src/opscryer/`, a pluggable zero-build native browser ESM UI under `src/opscryer/static/`, and a Backstage 2.0 frontend plugin under `plugins/opscryer/`.

## 1. Package Layout (`src/opscryer/`)

Every production module is strictly `<= 600` LOC and carries an `# SPDX-License-Identifier: Apache-2.0` header. OS differences are isolated behind a single `os.name` boundary in `src/opscryer/platform.py` (`PlatformAdapter`, `PosixPlatformAdapter`, `WindowsPlatformAdapter`).

| Plane | Modules | Responsibilities |
| --- | --- | --- |
| Root | `config.py`, `platform.py`, `ui_host.py`, `cli.py` | 4-tier PyYAML configuration + secret redaction, OOP OS adapter, pluggable static UI host (`OPSCRYER_UI_DIR`), and `opscryer` CLI. |
| `core/` | `contract.py`, `graph_engine.py`, `layers.py`, `dataset_tree.py`, `layout.py`, `spatial_2d.py`, `spatial_3d.py`, `archetypes.py`, `event_bus.py` | `SpatialGraphContract v1` schema/validator, BM25/BFS/drilldown engine, 7-level/6-color taxonomy, DFS-interval dataset tree, workspace presets, 2D & 2.5D/3D spatial layouts, SVG-sanitized unit archetypes, and SSE ring buffer (`MAX_CONCURRENT_SSE_STREAMS = 16`). |
| `security/` | `mls.py`, `airlock.py`, `sanitizer.py`, `guardrails.py`, `host_snapshot.py`, `headers.py` | Bell-LaPadula MLS dominance + gateway catalog/JSON/SSE filtering, container security-context audit & code-search airlock, telemetry sanitizer, RFC-3986 credential guardrails, `OPSCRYER_HOST_SNAPSHOT` validation, Host/Origin/Bearer/1 MiB guards, and fail-closed Backstage CSP (`OPSCRYER_ALLOWED_FRAME_ANCESTORS`). |
| `adapters/` | `http_client.py`, `k8s_harvester.py`, `cluster_diff.py`, `metrics_poller.py`, `poller.py`, `prom_loki.py`, `brain_proxy.py`, `webhooks.py`, `registry.py`, `task_cast.py`, `mcp_bridge.py` | Loopback-proxy-bypass HTTP transport, read-only `kubectl` harvester, catalog diffing, Prometheus exposition + node exporter polling (`UNAVAILABLE_NO_EXPORTER`), continuous watch poller, Prometheus/Loki adapter, SSRF-hardened Brain proxy, webhooks, environment adapter registry, `meshworks.cast` delegation (`task_cast.py`), and read-only Graph MCP (`mcp_bridge.py`). |
| `api/` | `service.py`, `app.py` | Framework-agnostic `OpsCryerService` serving all ~28 core GET routes and 5 core POST routes, plus FastAPI + Pydantic v2 + Uvicorn ASGI factory (`create_app`, `opscryer-server`). |

## 2. Pluggable Zero-Build ESM UI & Backstage CSP

- Default UI lives in `src/opscryer/static/` (`index.html`, `styles/*.css`, `js/*.js`).
- Zero inline `<script>`, zero `on*=` attributes, zero external CDNs or fonts.
- `PluggableUIHost` (`src/opscryer/ui_host.py`) resolves `OPSCRYER_UI_DIR` (falling back to the packaged UI), refuses symlinks and path traversal (`is_relative_to`), and serves `GET /api/v1/ui/bootstrap` with allowed Backstage host origins.
- `security/headers.py` builds strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; ...`). Without valid `OPSCRYER_ALLOWED_FRAME_ANCESTORS` (or legacy `OPSCRYER_FRAME_ANCESTORS`), it emits `frame-ancestors 'none'` and `X-Frame-Options: DENY`. Wildcards (`*`) or malformed origins fail closed.

## 3. MLS & Air-Gap Enforcement

- Every catalog, drilldown, shortest-path, search, levels, dataset tree, spatial layout, Brain proxy response, task cast, MCP query, and SSE stream passes through `opscryer.security.mls`.
- `scripts/ci_verify.py` verifies static UI assets via `meshworks.airgap.scan_static_ui_bundle_for_external_urls()` and executes unit tests inside `meshworks.airgap.enforce_airgap_socket_trap()`.
