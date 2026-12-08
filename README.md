<!-- SPDX-License-Identifier: Apache-2.0 -->
# OpsCryer v2 — Spatial Knowledge Graph & Operations Cockpit

OpsCryer v2 is a clean-break, modular spatial operations platform (`src/opscryer/`, Python `>=3.11`) built around the open `SpatialGraphContract v1` schema, Bell-LaPadula Multi-Level Security (MLS) gateway filtering, a pluggable zero-build native browser ESM UI, and direct delegation to `meshworks>=2.0` for air-gapped task casting.

- **Single-Root `src/opscryer/` Architecture**: Every production module is capped at `<= 600` LOC across four planes (`core/`, `security/`, `adapters/`, `api/` + `ui_host.py`).
- **Zero-Build Native ESM UI (`src/opscryer/static/`)**: Pure ES Modules + external CSS stylesheets with zero inline `<script>`, zero `on*=` handlers, and zero external URLs or CDNs (verified by `meshworks.airgap.scan_static_ui_bundle_for_external_urls()`).
- **Pluggable UI & Backstage 2.0 Ready**: Mount custom partner UI bundles via `OPSCRYER_UI_DIR` with strict path containment and symlink refusal; enable Backstage iframe hosting via explicit `OPSCRYER_ALLOWED_FRAME_ANCESTORS` (fail-closed to `frame-ancestors 'none'` + `X-Frame-Options: DENY`).
- **Hexagonal API (`opscryer.api.service` + `opscryer.api.app`)**: Pure-Python `OpsCryerService` backed by a FastAPI + Pydantic v2 + Uvicorn server (`opscryer[server]`) with auto-generated `/openapi.json`, SSE event streaming (`MAX_CONCURRENT_SSE_STREAMS = 16`), and read-only airlocked Graph MCP (`/api/v1/mcp`).
- **License**: Apache License, Version 2.0 (`SPDX-License-Identifier: Apache-2.0`).

## Quickstart

```bash
# Install core library + FastAPI/Uvicorn server
pip install -e ".[server]"

# Start the OpsCryer v2 HTTP server (:8088)
opscryer-server --host 127.0.0.1 --port 8088

# Inspect runtime health, config, routes, and search from the CLI
opscryer doctor
opscryer routes
opscryer adapters
opscryer search deployment
```

## Backstage Embedding & Custom Partner UI

```bash
# Embed inside Backstage 2.0 with fail-closed CSP frame-ancestors
OPSCRYER_ALLOWED_FRAME_ANCESTORS="https://backstage.example.internal" \
  opscryer-server --host 127.0.0.1 --port 8088

# Mount a custom partner static UI bundle under identical CSP & path containment
OPSCRYER_UI_DIR=/srv/partner-ui \
  opscryer-server --host 127.0.0.1 --port 8088
```

See [plugins/opscryer/README.md](plugins/opscryer/README.md) for Backstage 2.0 `app-config.yaml` and `postMessage` delegated token handshaking details.

## Verification

```bash
python scripts/ci_verify.py
```

`scripts/ci_verify.py` enforces air-gapped execution (`meshworks.airgap.enforce_airgap_socket_trap()`), 0 external URLs in static UI assets, strict `<= 600`-LOC module caps, LF line endings, OPSEC/URL-credential hygiene, and both `tests/unit/` and `tests/integration/`.
