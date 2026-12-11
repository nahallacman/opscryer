# NOTICE — OpsCryer v2

Copyright 2026 OpsCryer Authors and Contributors.
Licensed under the Apache License, Version 2.0 (the "License").

See [LICENSE](LICENSE) for the complete terms. This notice is informational and
does not modify the License, including the exceptions stated in Sections 7 and 8.

## 1. Public Open-Source Release & No-Warranty Disclaimer ("AS IS" — Apache 2.0 Sections 7 & 8)
This software is published under the **Apache License, Version 2.0** and is provided on an **"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND**, either express or implied, including without limitation any warranties or conditions of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A PARTICULAR PURPOSE (Section 7), and with full Limitation of Liability (Section 8).

## 2. Commercial Distribution, SaaS & Enterprise Usage Rights (Apache 2.0 Sections 2, 4 & 9)
Under the Apache License 2.0, you are free to reproduce, prepare derivative works of, and distribute copies or commercial editions of this software, deploy it internally across organizations, offer hosted editions, or provide paid support/warranty agreements under Section 9. Section 6 reserves all trademark and brand rights in the project name.

## 3. Architectural Scope of This Public Release
This repository distributes **OpsCryer v2** — the standalone spatial knowledge graph engine, MLS operations gateway, zero-build native ESM UI, and Backstage 2.0 frontend plugin implementing **`SpatialGraphContract v1`**:
- **Zero Backend Lock-In:** Runs 100% standalone using built-in sample data or any custom `SpatialGraphContract v1` JSON/YAML dataset.
- **Pluggable & Air-Gap Safe:** Supports custom partner UI bundles (`OPSCRYER_UI_DIR`), explicit Backstage iframe embedding (`OPSCRYER_ALLOWED_FRAME_ANCESTORS`), optional upstream Brain/Kubernetes/Prometheus adapters, and air-gapped verification via `meshworks>=2.0`.
