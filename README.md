<!-- SPDX-License-Identifier: Apache-2.0 -->
# OpsCryer

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![UI](https://img.shields.io/badge/UI-Zero--Build_ESM-0F766E.svg)](src/opscryer/static)
[![Air-Gapped](https://img.shields.io/badge/Verification-Air--Gapped_CI-15803D.svg)](scripts/ci_verify.py)

**OpsCryer** is a security-first, air-gap-verified **spatial knowledge graph and operations cockpit** for platform engineering teams. It turns infrastructure topology, service dependencies, verification evidence, and multi-level security (MLS) boundaries into a fast, zero-build browser UI that runs standalone, in hardened read-only containers, or embedded inside **Backstage 2.0**.

![OpsCryer Spatial Operations Cockpit](https://raw.githubusercontent.com/nahallacman/opscryer/main/docs/images/opscryer-cockpit.png)

---

## Architecture

```mermaid
flowchart LR
  subgraph Client["Browser / Backstage 2.0 Host"]
    UI["Zero-Build Native ESM UI<br/>(or Partner OPSCRYER_UI_DIR)"]
    BS["Backstage Plugin<br/>(postMessage + CSP frame-ancestors)"]
  end

  subgraph Gateway["OpsCryer v2 Server (FastAPI + Uvicorn :8088)"]
    API["Hexagonal Service<br/>OpenAPI 3.1 • SSE • Read-Only MCP"]
    SEC["Security & MLS Airlock<br/>Bell-LaPadula • CSP • RFC-3986 • Vault-Ref"]
    CORE["Spatial Graph Engine<br/>BM25 • Control Tower • 2D/2.5D/3D"]
  end

  subgraph Sources["Pluggable Data Sources"]
    OMNIBUS["Omnibus Knowledge API"]
    K8S["Kubernetes / Prometheus"]
    MW["Meshworks (>=2.0)<br/>Air-Gap Guard & Escalation Traces"]
  end

  UI --> API
  BS --> UI
  API --> SEC --> CORE
  API --> OMNIBUS
  API --> K8S
  API --> MW
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the complete 4-plane module layout (`core/`, `security/`, `adapters/`, `api/` + `ui_host.py`).

---

## Highlights

| Capability | Details |
| :--- | :--- |
| **Three Synchronized Spatial Views** | Switch seamlessly between **3-Column Links**, **Layer Boxes**, and **2D / 2.5D / 3D Spatial Maps** with a 7-level taxonomy (`project`, `feature`, `dependency`, `requirement`, `test`, `deployment`, `contract`), BM25 search, and a dataset tree sidebar. |
| **Control Tower & Escalation Replay** | Inspect scheduled orchestration jobs, scope leases, budget/egress gates, and offline `meshworks-escalation-trace/v1` replay capsules directly inside the cockpit. |
| **Zero-Build Native ESM UI** | Pure ES modules and CSS under `src/opscryer/static/` — **zero bundler required**, zero inline `<script>` or `on*=` handlers, and **zero external URLs or CDNs** (enforced mechanically in CI). |
| **Pluggable UI & Backstage 2.0 Ready** | Swap in custom partner UI bundles via `OPSCRYER_UI_DIR` (strict path containment + symlink refusal) and embed in Backstage via explicit `OPSCRYER_ALLOWED_FRAME_ANCESTORS` (fail-closed default: `frame-ancestors 'none'` + `X-Frame-Options: DENY`). |
| **Bell-LaPadula MLS & Secret Hygiene** | Every graph, search, layout, proxy, MCP, and SSE response enforces `(rank, compartments)` dominance (`OPAQUE`/`STUB`), strips RFC-3986 `userinfo@` URL credentials, and restricts secret pointers to `vault://`, `openbao://`, `gitlab-ci-var://`, or `k8s-secret://`. |
| **Hexagonal FastAPI + Read-Only MCP** | Auto-generated `/openapi.json`, bounded SSE event streaming (`MAX_CONCURRENT_SSE_STREAMS = 16`), read-only airlocked Graph MCP (`/api/v1/mcp`), and full CLI diagnostics (`opscryer doctor`, `routes`, `adapters`, `search`). |
| **Bounded, Air-Gap Verified Codebase** | Single `src/opscryer/` package, every production module capped at `<= 600` LOC, single OS boundary (`src/opscryer/platform.py`), and sub-second air-gapped unit tests (`meshworks.airgap.enforce_airgap_socket_trap()`). |

---

## Quickstart

### 1. Install from PyPI & Run Locally (Python `>= 3.11`)

```bash
# Install OpsCryer with the FastAPI / Uvicorn server extra (web cockpit + opscryer-server)
# Note: `pip install opscryer` (without [server]) includes the offline CLI diagnostics below.
pip install "opscryer[server]"

# Start the standalone cockpit on http://127.0.0.1:8088 (built-in synthetic demo dataset)
opscryer-server --host 127.0.0.1 --port 8088

# Optional: connect to a local Omnibus Knowledge API (legacy OPSCRYER_BRAIN_API_URL also supported)
OPSCRYER_OMNIBUS_API_URL=http://127.0.0.1:8089 \
  opscryer-server --host 127.0.0.1 --port 8088

# Inspect version, health, routes, adapters, and graph search via offline CLI
opscryer --version
opscryer doctor
opscryer routes
opscryer adapters
opscryer search deployment
```

Key HTTP endpoints served by `opscryer-server`:
- `/` — Spatial Operations Cockpit UI (`2D/3D World Map`, `Layer Boxes`, `3-Column Links`, `Control Tower`)
- `/healthz`, `/readyz` — Liveness and readiness probes
- `/api/v1/ui/bootstrap` — UI runtime bootstrap and active adapter profile
- `/api/v1/graph/catalog` — MLS-filtered spatial graph catalog (`nodes`, `edges`)
- `/docs` — Interactive OpenAPI 3.1 documentation (`/openapi.json`)

### 2. Run in a Hardened Read-Only Container

```bash
# Starts non-root UID 10001 with read-only rootfs, cap_drop: ALL, and no-new-privileges
docker compose up --build
```

Then open `http://127.0.0.1:8088` (or verify `curl http://127.0.0.1:8088/healthz`).

### 3. Embed in Backstage 2.0 or Mount a Custom UI

```bash
# Enable iframe hosting exclusively for your Backstage origin (wildcards fail closed)
OPSCRYER_ALLOWED_FRAME_ANCESTORS="https://backstage.example.org" \
  opscryer-server --host 127.0.0.1 --port 8088

# Serve a custom partner UI bundle under identical CSP and symlink/path containment
OPSCRYER_UI_DIR=/srv/partner-ui \
  opscryer-server --host 127.0.0.1 --port 8088
```

See [plugins/opscryer/README.md](plugins/opscryer/README.md) and [docs/HOST_SNAPSHOT_CONTRACT.md](docs/HOST_SNAPSHOT_CONTRACT.md) for Backstage 2.0 integration and origin-scoped `postMessage` contracts.

### 4. Contributor / From-Source Development

```bash
pip install -e ".[server,dev]"
python scripts/ci_verify.py
```

---

## Verification & Quality Gates

```bash
python scripts/ci_verify.py
```

The verification gate enforces:
- **Air-gapped execution:** Unit tests execute inside `meshworks.airgap.enforce_airgap_socket_trap()` (blocking outbound DNS/sockets).
- **Zero external UI dependencies:** `meshworks.airgap.scan_static_ui_bundle_for_external_urls()` scans every file in `src/opscryer/static/`.
- **Architectural & security invariants:** `<= 600` LOC per production module, `SPDX-License-Identifier: Apache-2.0` headers, LF line endings, RFC-3986 URL credential guard, and public OPSEC checks.

---

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — 4-plane package layout, CSP model, and MLS/air-gap invariants
- [SECURITY.md](SECURITY.md) — Security policy, vulnerability reporting, and defensive architecture
- [CONTRIBUTING.md](CONTRIBUTING.md) — Local development workflow, coding standards, and commit conventions
- [CHANGELOG.md](CHANGELOG.md) — Release history (`v2.0.0` clean-break highlights)
- [docs/HOST_SNAPSHOT_CONTRACT.md](docs/HOST_SNAPSHOT_CONTRACT.md) — Origin-scoped host snapshot `postMessage` specification
- [docs/ADR-0001-GRAPH-BOUNDARY-AND-SECRET-HYGIENE.md](docs/ADR-0001-GRAPH-BOUNDARY-AND-SECRET-HYGIENE.md) — Bell-LaPadula graph boundary and Vault-ref secret hygiene ADR
- [plugins/opscryer/README.md](plugins/opscryer/README.md) — Backstage 2.0 frontend plugin setup

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).
