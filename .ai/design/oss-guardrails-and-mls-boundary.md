<!-- SPDX-License-Identifier: Apache-2.0 -->
# OpsCryer — OSS Guardrails, Bell-LaPadula Boundary & Vault-Ref Hygiene

## 1. Bell-LaPadula (`No Read-Up` / `No Write-Down`) Graph Boundary
- **4-Scope Confidentiality Lattice**: `company` (public OSS baseline, rank `0`, `{}`) `<` `group` `<` `project` `<` `personal`.
- **No Read-Up (`filter_spatial_catalog_by_clearance`)**: Viewer sessions only receive full attributes for nodes whose `(classification_rank, compartments)` they dominate; non-dominated nodes are stripped (`OPAQUE`) or masked to pseudonymous structural stubs (`STUB`).
- **No Write-Down (`*-Property`)**: Higher-tier state (`personal`, `project`, `group`, `.ai/local/`) must never be written into `company` or public OSS artifacts. Keep all committed docs, configs, and fixtures 100% generic (`example.org`, `cluster.example.org`, `203.0.113.1`) with zero personal paths, workstation URIs, internal hostnames, or contributor name lists.

## 2. RFC-3986 Git-URL Credential Sanitization (`opscryer.security.guardrails`)
- Strip RFC-3986 `userinfo@` prefixes from HTTP, HTTPS, Git, credentialed SSH, database/broker URIs, and credentialed SCP git remotes before emitting any `SpatialGraphContract` node, edge, summary, or currency signal.
- Enforce zero embedded URL credentials in `.git/config`, `.gitmodules`, and tracked files via `scripts/git_url_credential_guard.py` and `.pre-commit-config.yaml` (`gitleaks` + `rfc3986-git-url-credential-guard`).

## 3. Vault-Ref-Only Secret Invariant
- Reject raw secret literals, tokens, private keys, and unapproved secret schemes with `SecretHygieneError` (never echoing raw secret material).
- Permit only opaque secret references in graph metadata:
  - `vault://` (for example `vault://kv/data/opscryer/service#token`)
  - `openbao://` (for example `openbao://kv/data/opscryer/service#token`)
  - `gitlab-ci-var://` (for example `gitlab-ci-var://OPSCRYER_DEPLOY_TOKEN`)
  - `k8s-secret://` (for example `k8s-secret://namespace/secret-name#key`)

See [ADR-0001](../../docs/ADR-0001-GRAPH-BOUNDARY-AND-SECRET-HYGIENE.md) for full rationale and enforcement scope.
