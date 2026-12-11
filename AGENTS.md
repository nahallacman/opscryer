<!-- SPDX-License-Identifier: Apache-2.0 -->
# OpsCryer v2 Agent Rules & Quick Reference

## 1. Fast CLI Entrypoints
Inspect runtime health, configured routes, adapters, and graph nodes without scanning the entire codebase:

```bash
opscryer doctor
opscryer routes
opscryer adapters
opscryer search deployment
python scripts/ci_verify.py
```

## 2. 3-Tool Interoperable Architecture (`OpsCryer`, `Central Brain`, `Meshworks`)
- **OpsCryer (`src/opscryer/`, `:8088`)**: Modular `<= 600`-LOC spatial Knowledge Graph engine, Bell-LaPadula MLS gateway, zero-build native ESM UI (`src/opscryer/static/`), pluggable `OPSCRYER_UI_DIR`, and Backstage 2.0 iframe integration (`plugins/opscryer/`).
- **Central Brain (`brain_engine`, `:8091`)**: Authoritative multi-replica Knowledge Graph store, swappable harvester pipeline, 4-scope `.ai/` compiler, and MLS lattice.
- **Meshworks (`meshworks>=2.0`)**: Air-gapped agent execution, socket-trap enforcement, static UI air-gap scanner, and pre-dumped task casting (`opscryer.adapters.task_cast`).

## 3. Public OPSEC, Licensing & Air-Gap Invariants
- **License & Headers:** Every `.py` file under `src/opscryer/` requires `# SPDX-License-Identifier: Apache-2.0` (`LICENSE`) and must stay `<= 600` LOC.
- **Zero Private Environment Data:** Never commit internal cluster hostnames, residential WAN IPs (`203.0.113.1` only), API tokens, `.env` files, or external `knowledge-graph.json` / `curated-graph.json` payloads.
- **Single OS Boundary & Zero-Build UI:** Keep `os.name` isolated to `src/opscryer/platform.py` and keep `src/opscryer/static/` free of inline `<script>`, `on*=` attributes, and external URLs.
- **Verification:** Preserve `LF` (`\n`) line endings, use lowercase Conventional Commits (`<= 100` chars), and confirm `python scripts/ci_verify.py` exits `0` before pushing.
