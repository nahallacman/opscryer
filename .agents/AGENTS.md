<!-- SPDX-License-Identifier: Apache-2.0 -->
# OpsCryer v2 Agent Rules & 3-Tool Architecture

1. **Read Design & Roadmap First**: Review `.ai/design/architecture.md`, `.ai/plans/roadmap.md`, and `.ai/skills/` before modifying gateway routes, spatial views, or layout presets.
2. **3-Tool Interoperable Architecture**:
   - **OpsCryer (`src/opscryer/`)**: Modular `<= 600`-LOC spatial Knowledge Graph engine, MLS gateway, pluggable zero-build ESM UI (`src/opscryer/static/`), and Backstage 2.0 iframe integration.
   - **Central Brain**: Authoritative Knowledge Graph core, swappable `HarvesterPlugin` pipeline, 4-scope `.ai/` compiler, and MLS lattice.
   - **Meshworks (`meshworks>=2.0`)**: Air-gapped agent execution, socket-trap enforcement, static UI air-gap scanner, and pre-dumped task casting (`opscryer.adapters.task_cast`).
3. **Public OPSEC & Tool-vs-Data Separation**: Never commit internal cluster hostnames, residential WAN IPs, API tokens, or external `knowledge-graph.json` / `curated-graph.json` files. Use `example.org`, `cluster.example.org`, and `203.0.113.1` placeholders cleanly.
4. **SPDX, LF Endings, Module Caps & Zero-Build ESM UI**: Every `.py` file under `src/opscryer/` requires `# SPDX-License-Identifier: Apache-2.0` and must stay `<= 600` LOC. All files must use LF (`\n`). Keep `src/opscryer/static/` free of inline `<script>`, `on*=` attributes, and external URLs.
5. **Commit & Verify**: Commit with a lowercase Conventional Commit subject, then run `python scripts/ci_verify.py` and confirm zero failures across static gates, air-gapped unit tests, and integration tests.
