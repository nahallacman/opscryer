<!-- SPDX-License-Identifier: Apache-2.0 -->
# ADR-0001: Bell-LaPadula (No Write-Down) Graph Boundary, RFC-3986 URL Sanitization & Vault-Ref-Only Invariants

- **Status:** Accepted
- **Scope:** `bridge/`, `scripts/`, `dogfood_graph.py`, `graph_layers.py`, `cluster_harvester.py`, `live_gitops_signals.py`, `.pre-commit-config.yaml`
- **License:** Apache-2.0

## 1. Context & Problem Statement

OpsCryer renders interactive spatial topologies (`SpatialGraphContract v1`) synthesized from multi-tier Knowledge Graphs, GitOps repository metadata, and read-only Kubernetes cluster harvests. Without deterministic boundary enforcement at graph emission and commit time, two classes of security and hygiene defects can occur:

1. **Cross-Scope Write-Down Leaks:** Higher-sensitivity operational tiers (`personal`, `project`, `group`) can inadvertently export classified node attributes, private topology identifiers, local workstation paths, or internal domain names downward into lower-clearance catalogs (`company` or public open-source mirrors).
2. **Embedded Transport & Secret Material:** Git remote URLs formatted with RFC-3986 `userinfo` authority prefixes before `@host` or inline secret literals in workload/skill metadata can enter serialized graph nodes, revision digests, or version control history.

## 2. Architectural Decisions

### 2.1 Bell-LaPadula Confidentiality Lattice & No Write-Down (`*-Property`)

OpsCryer enforces a strict multi-level security (MLS) lattice ordered from lowest to highest confidentiality:

```text
public / company (rank 0, {})  <  group  <  project  <  personal
```

Each graph entity carries an optional dominance label `(classification_rank, compartments, visibility)`:

- **Simple Security Property (`No Read-Up`):** A viewer session with clearance `(v_rank, v_compartments)` may inspect full node attributes if and only if `v_rank >= node_rank` and `node_compartments <= v_compartments`. Non-dominated nodes are either omitted (`OPAQUE`, yielding zero existence oracle) or projected into pseudonymous structural placeholders (`STUB`, `redacted-stub-<sha256>`). Malformed classification carriers fail closed to an unreachable rank (`OPAQUE`).
- **Star Property (`No Write-Down`):** Artifacts, skills, ADRs, fixtures, and graph snapshots originating in higher scopes (`personal`, `project`, `group`, or `.ai/local/`) MUST NEVER be written downward into lower scopes (`company` or public OSS repositories). Public repository artifacts must remain 100% generic (`example.org`, `cluster.example.org`, RFC 5737 `203.0.113.1`, synthetic `10.20.x.x` / `172.20.x.x` test fixtures) with zero personal paths, workstation URIs, private hostnames, or contributor-identifying ownership manifests.

### 2.2 RFC-3986 Remote URL Credential Sanitization

Before any URL is emitted into a `SpatialGraphContract` payload, currency signal, or workspace truth graph (`bridge/oss_guardrails.py`):

- All HTTP, HTTPS, Git, WebSocket, and FTP transport URLs strip any RFC-3986 `userinfo@` authority prefix so emitted links normalize cleanly to `https://git.example.org/org/repo.git`.
- Credentialed SSH, database/broker URIs, and credentialed SCP-style git remotes strip embedded secret material while preserving passwordless `git@git.example.org:org/repo.git` transport syntax.
- Malformed authorities where stripping `userinfo@` leaves an empty host fail closed with `UrlCredentialLeakError`.
- URL sanitization runs *prior* to telemetry token redaction so credentialed URLs normalize cleanly to `https://git.example.org/org/repo.git` without leaving residual `userinfo` prefixes.

### 2.3 Vault-Ref-Only Graph Secret Hygiene

OpsCryer graphs store **pointers to secrets, never secret values**:

- Raw secret literals, API tokens, passwords, private keys, JWTs, and unapproved reference schemes (`env:` or local file URIs or inline strings) are rejected at graph construction time with `SecretHygieneError` (a `ValueError` subclass that never echoes the rejected value).
- Secret reference fields (`secret_ref`, `secret_refs`, `vault_ref`, `openbao_ref`, `credential_ref`, `token_ref`, `api_key_ref`, `auth_ref`, `password_ref`) and secret-bearing metadata fields allow **only** well-formed opaque references under four approved URI schemes:
  - `vault://` (for example `vault://kv/data/opscryer/service#token`)
  - `openbao://` (for example `openbao://kv/data/opscryer/service#token`)
  - `gitlab-ci-var://` (for example `gitlab-ci-var://OPSCRYER_DEPLOY_TOKEN`)
  - `k8s-secret://` (for example `k8s-secret://namespace/secret-name#key`)
- Opaque secret references must not contain whitespace, control characters, embedded `@` userinfo in their authority segment, or known raw token prefixes.

### 2.4 Pre-Commit & CI Gate Enforcement

1. **`.pre-commit-config.yaml`:** Runs `gitleaks` alongside the pure-Python `scripts/git_url_credential_guard.py` hook (inspecting both staged text files and `.git/config` / `.gitmodules` remotes) on `pre-commit` and `pre-push`, plus `golden_path_gates.py` on `pre-push`.
2. **`scripts/ci_verify.py`:** Executes the full unit test suite, `.ai/` hygiene checks, RFC-3986 URL credential guard (`all_files=True`, `check_git_remotes=True`), CLI entrypoint checks, and six-gate pre-push audit with explicit `checked` / `passed` counters.

## 3. Consequences

- **Positive:** Graph catalogs across `bridge/opscryer_bridge.py`, `dogfood_graph.py`, `graph_layers.py`, `cluster_harvester.py`, and `live_gitops_signals.py` enforce identical stdlib-only URL stripping and Vault-ref invariants without external runtime dependencies.
- **Positive:** Developers receive immediate pre-commit feedback if a git remote or tracked file embeds RFC-3986 `userinfo@` credentials or raw secrets.
- **Trade-off:** Callers supplying plaintext credentials in graph payloads or unapproved secret reference schemes fail fast with `SecretHygieneError` and must migrate to `vault://`, `openbao://`, `gitlab-ci-var://`, or `k8s-secret://` references.
