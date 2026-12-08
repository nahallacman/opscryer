# SPDX-License-Identifier: Apache-2.0
"""7-Level Knowledge Graph breakdown, 6-color tactical status classifier, and workspace truth harvester."""

from __future__ import annotations

import ast
import os
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from opscryer.security.guardrails import sanitize_and_validate_graph_payload, sanitize_rfc3986_url


GRAPH_LAYERS_SCHEMA_VERSION = "1.0-graph-levels-breakdown"

GRAPH_LEVELS: tuple[dict[str, Any], ...] = (
    {
        "id": "project",
        "label": "Project",
        "short_label": "Project",
        "icon": "📦",
        "color": "#38BDF8",
        "z_elevation": 120,
        "description": "Repositories, services, applications, and owning project boundaries.",
    },
    {
        "id": "feature",
        "label": "Feature",
        "short_label": "Feature",
        "icon": "✨",
        "color": "#A855F7",
        "z_elevation": 98,
        "description": "Capabilities, interactive views, workflows, skills, and autonomous units.",
    },
    {
        "id": "dependency",
        "label": "Include / Dependency",
        "short_label": "Include/Dep",
        "icon": "🔗",
        "color": "#F59E0B",
        "z_elevation": 78,
        "description": "Includes, shared libraries, packages, Helm charts, services, and backing compute.",
    },
    {
        "id": "requirement",
        "label": "Requirement",
        "short_label": "Requirement",
        "icon": "📋",
        "color": "#14B8A6",
        "z_elevation": 60,
        "description": "Requirements (REQ-*), ADRs, compliance policies, controls, and runbook specs.",
    },
    {
        "id": "test",
        "label": "Test",
        "short_label": "Test",
        "icon": "🧪",
        "color": "#22C55E",
        "z_elevation": 42,
        "description": "Automated unit/integration/E2E suites, CI gates, benchmarks, and verifiers.",
    },
    {
        "id": "deployment",
        "label": "Deployment",
        "short_label": "Deployment",
        "icon": "🚀",
        "color": "#06B6D4",
        "z_elevation": 24,
        "description": "Kubernetes namespaces, deployments, pods, ingresses, ArgoCD apps, and environments.",
    },
    {
        "id": "contract",
        "label": "Contract",
        "short_label": "Contract",
        "icon": "📜",
        "color": "#E879F9",
        "z_elevation": 8,
        "description": "OpenAPI specs, JSON schemas, CRDs, and API/RBAC contracts.",
    },
)

GRAPH_LEVEL_IDS: tuple[str, ...] = tuple(item["id"] for item in GRAPH_LEVELS)
GRAPH_LEVEL_MAP: dict[str, dict[str, Any]] = {item["id"]: item for item in GRAPH_LEVELS}

_LEVEL_ALIASES: dict[str, str] = {
    "project": "project", "projects": "project", "repo": "project", "repository": "project", "system": "project",
    "feature": "feature", "features": "feature", "capability": "feature",
    "include": "dependency", "includes": "dependency", "dependency": "dependency", "dependencies": "dependency",
    "include/dependency": "dependency", "include_dependency": "dependency", "dep": "dependency",
    "library": "dependency", "package": "dependency",
    "requirement": "requirement", "requirements": "requirement", "req": "requirement", "policy": "requirement", "adr": "requirement",
    "test": "test", "tests": "test", "verification": "test",
    "deployment": "deployment", "deployments": "deployment", "deploy": "deployment", "runtime": "deployment",
    "contract": "contract", "contracts": "contract", "schema": "contract", "interface": "contract", "api": "contract",
}

TACTICAL_STATUSES: tuple[dict[str, str], ...] = (
    {"id": "red", "label": "Critical / Error", "color": "#EF4444", "hotkey": "1"},
    {"id": "orange", "label": "Unseen / Degraded", "color": "#F97316", "hotkey": "2"},
    {"id": "blue", "label": "Pending / Stalled", "color": "#38BDF8", "hotkey": "3"},
    {"id": "purple", "label": "MLS / Locked", "color": "#A855F7", "hotkey": "4"},
    {"id": "yellow", "label": "Warning / Watch", "color": "#F59E0B", "hotkey": "5"},
    {"id": "green", "label": "Nominal / Ready", "color": "#22C55E", "hotkey": "6"},
)


def classify_node_graph_level(node: Mapping[str, Any]) -> str:
    """Deterministically classify any spatial graph node into one of the 7 canonical levels."""
    if not isinstance(node, Mapping):
        return "feature"
    for explicit_key in ("graph_level", "architecture_level", "kg_level"):
        mapped = _LEVEL_ALIASES.get(str(node.get(explicit_key) or "").strip().lower())
        if mapped:
            return mapped

    nid = str(node.get("id") or "").lower()
    kind = str(node.get("kind") or "").lower()
    rkind = str(
        node.get("resource_kind")
        or (node.get("resource", {}).get("kind") if isinstance(node.get("resource"), Mapping) else "")
        or ""
    ).lower()
    domain = str(node.get("domain") or "").lower()
    section = str(node.get("section") or "").lower()
    label = str(node.get("label") or "").lower()
    tags_raw = node.get("tags")
    tags = " ".join(str(t).lower() for t in tags_raw) if isinstance(tags_raw, (list, tuple, set)) else ""
    combined = f"{nid} {kind} {rkind} {domain} {section} {label} {tags}"

    if (
        kind in {"contract", "api_contract", "openapi", "schema", "crd", "interface", "sla_contract"}
        or nid.startswith(("contract-", "api-", "schema-", "crd-", "openapi-"))
        or any(tok in combined for tok in ("openapi", "contract", "json schema", "spatialgraphcontract", "crd ", "interface spec"))
    ):
        return "contract"
    if (
        kind in {"test", "test_suite", "ci_gate", "benchmark", "verification", "eval_suite"}
        or nid.startswith(("test-", "tests/", "gate-", "eval-", "bench-"))
        or any(tok in combined for tok in ("pytest", "unittest", "test_", "e2e", "smoke test", "benchmark", "verifier", "ci gate"))
    ):
        return "test"
    if (
        kind in {"requirement", "adr", "policy", "compliance_control", "knowledge_article", "security_policy"}
        or nid.startswith(("req-", "adr-", "kb-", "policy-", "oscal-", "nist-"))
        or any(tok in combined for tok in ("requirement", "req-", "adr-", "runbook", "policy", "nist", "oscal", "compliance", "zero-trust"))
    ):
        return "requirement"
    if (
        kind in {"deployment", "kubernetes_deployment", "kubernetes_namespace", "kubernetes_pod", "kubernetes_ingress", "environment", "argocd_app"}
        or rkind in {"deployment", "namespace", "pod", "ingress", "statefulset", "daemonset", "application"}
        or nid.startswith(("deploy-", "k8s/deployment/", "k8s/namespace/", "k8s/pod/", "k8s/ingress/", "env-", "argocd-"))
        or "deployments_k8s" in domain
    ):
        return "deployment"
    if (
        kind in {"dependency", "include", "library", "package", "helm_chart", "kubernetes_service", "physical_hardware", "storage_volume", "database"}
        or rkind in {"service", "node", "persistentvolumeclaim", "configmap"}
        or nid.startswith(("dep-", "inc-", "lib-", "pkg-", "chart-", "hw-", "k8s/service/", "k8s/node/", "res-"))
        or "hardware_topology" in domain
        or any(tok in combined for tok in ("dependency", "include ", "helm chart", "container registry", "storage", "postgres", "valkey"))
    ):
        return "dependency"
    if (
        kind in {"project", "engineering_project", "backstage_component", "repository", "company_root", "company_team", "system"}
        or nid.startswith(("proj-", "project-", "repo-", "root-", "cluster-", "org-", "pillar-", "dept-", "team-"))
    ):
        return "project"
    return "feature"


def summarize_test_verification(node: Mapping[str, Any]) -> dict[str, Any]:
    """Return explicit pass/fail/error/executed counts so 0 errors with 0 run is never passing."""
    if not isinstance(node, Mapping):
        return {"passed": 0, "failed": 0, "errors": 0, "skipped": 0, "executed": 0, "verification_state": "UNVERIFIED_NOT_RUN"}
    raw_tr = node.get("test_results") if isinstance(node.get("test_results"), Mapping) else {}

    def _nonneg(val: Any) -> int:
        if isinstance(val, bool):
            return 0
        try:
            n = int(val)
            return n if n >= 0 else 0
        except (TypeError, ValueError):
            return 0

    passed = _nonneg(raw_tr.get("passed", node.get("tests_passed", 0)))
    failed = _nonneg(raw_tr.get("failed", node.get("tests_failed", 0)))
    errors = _nonneg(raw_tr.get("errors", node.get("tests_errors", 0)))
    skipped = _nonneg(raw_tr.get("skipped", node.get("tests_skipped", 0)))
    executed = passed + failed + errors
    state = "FAILED" if (failed > 0 or errors > 0) else ("VERIFIED_PASS" if (executed > 0 and passed > 0) else "UNVERIFIED_NOT_RUN")
    return {
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "skipped": skipped,
        "executed": executed,
        "verification_state": state,
    }


def classify_tactical_status(node: Mapping[str, Any]) -> str:
    """Classify real node operational status into the 6-color tactical HUD palette (zero fabrication)."""
    if not isinstance(node, Mapping):
        return "blue"
    if (
        node.get("mls_redacted")
        or node.get("opaqued")
        or node.get("locked")
        or (isinstance(node.get("classification_rank"), int) and node["classification_rank"] >= 20)
    ):
        return "purple"

    severity = str(node.get("severity") or node.get("status") or "").strip().lower()
    bh_state = ""
    telem = node.get("rts_ai_unit_telemetry")
    if isinstance(telem, Mapping) and isinstance(telem.get("behavioral_health"), Mapping):
        bh_state = str(telem["behavioral_health"].get("state") or "").strip().lower()

    has_test_results = isinstance(node.get("test_results"), Mapping) or any(
        k in node for k in ("tests_passed", "tests_failed", "tests_errors")
    )
    if has_test_results or classify_node_graph_level(node) == "test":
        tv = summarize_test_verification(node)
        if tv["verification_state"] == "FAILED":
            return "red"
        if tv["verification_state"] == "VERIFIED_PASS":
            return "green"
        if severity in {"critical", "error", "failed", "down"}:
            return "red"
        if severity in {"degraded", "novel", "anomaly", "high"}:
            return "orange"
        return "blue"

    if (
        node.get("alert") is True
        or severity in {"critical", "error", "failed", "down", "crashloopbackoff", "unhealthy"}
        or bh_state in {"critical", "alert", "failed"}
    ):
        return "red"
    if severity in {"degraded", "novel", "anomaly", "high"} or bh_state in {"degraded"}:
        return "orange"
    if severity in {"pending", "stalled", "progressing", "offline", "unavailable", "unknown", "cached", "unverified", "not_run"}:
        return "blue"

    metrics = node.get("metrics")
    cpu_pct = None
    if isinstance(metrics, Mapping):
        raw_cpu = metrics.get("cpu_pct", metrics.get("cpu_percent"))
        if isinstance(raw_cpu, (int, float)) and not isinstance(raw_cpu, bool):
            cpu_pct = float(raw_cpu)
    if severity in {"warn", "warning", "medium"} or (cpu_pct is not None and cpu_pct >= 70.0):
        return "yellow"
    return "green"


def analyze_selection_graph_levels(
    catalog: Mapping[str, Any],
    selected_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Compute graph-wide and selection-scoped 7-level breakdowns plus 6-color tactical counts."""
    sanitized = sanitize_and_validate_graph_payload(dict(catalog)) if isinstance(catalog, Mapping) else {}
    raw_nodes = [dict(n) for n in (sanitized.get("nodes") or ()) if isinstance(n, Mapping) and n.get("id")]
    raw_edges = [dict(e) for e in (sanitized.get("edges") or ()) if isinstance(e, Mapping)]
    by_id: dict[str, dict[str, Any]] = {str(n["id"]): n for n in raw_nodes}

    outbound: dict[str, set[str]] = {nid: set() for nid in by_id}
    inbound: dict[str, set[str]] = {nid: set() for nid in by_id}
    for n in raw_nodes:
        uid = str(n["id"])
        for cid in n.get("drilldown_children") or ():
            sc = str(cid or "")
            if sc in by_id and sc != uid:
                outbound[uid].add(sc)
                inbound[sc].add(uid)
    for e in raw_edges:
        u, v = str(e.get("source") or ""), str(e.get("target") or "")
        if u in by_id and v in by_id and u != v:
            outbound[u].add(v)
            inbound[v].add(u)

    node_levels: dict[str, str] = {}
    global_buckets: dict[str, list[str]] = {lvl: [] for lvl in GRAPH_LEVEL_IDS}
    tactical_counts: dict[str, int] = {item["id"]: 0 for item in TACTICAL_STATUSES}
    for n in raw_nodes:
        nid = str(n["id"])
        lvl = classify_node_graph_level(n)
        node_levels[nid] = lvl
        global_buckets[lvl].append(nid)
        st = classify_tactical_status(n)
        tactical_counts[st] = tactical_counts.get(st, 0) + 1

    eff_selected = list(dict.fromkeys(str(sid) for sid in (selected_ids or ()) if str(sid) in by_id))
    direct_set = set(eff_selected)
    linked_set: set[str] = set()
    for sid in eff_selected:
        linked_set.update(nb for nb in outbound.get(sid, ()) if nb not in direct_set)
        linked_set.update(nb for nb in inbound.get(sid, ()) if nb not in direct_set)

    def _agg_tests(ids: Sequence[str]) -> dict[str, int]:
        suites_pass = suites_fail = suites_unrun = 0
        tests_passed = tests_failed = tests_errors = tests_executed = 0
        for nid in ids:
            n = by_id.get(nid)
            if not n:
                continue
            tv = summarize_test_verification(n)
            tests_passed += tv["passed"]
            tests_failed += tv["failed"]
            tests_errors += tv["errors"]
            tests_executed += tv["executed"]
            if tv["verification_state"] == "VERIFIED_PASS":
                suites_pass += 1
            elif tv["verification_state"] == "FAILED":
                suites_fail += 1
            else:
                suites_unrun += 1
        return {
            "suites_total": len(ids),
            "suites_verified_pass": suites_pass,
            "suites_failed": suites_fail,
            "suites_unverified_not_run": suites_unrun,
            "tests_passed": tests_passed,
            "tests_failed": tests_failed,
            "tests_errors": tests_errors,
            "tests_executed": tests_executed,
        }

    scope_ids = list(dict.fromkeys([*eff_selected, *sorted(linked_set)]))
    selection_breakdown: dict[str, dict[str, Any]] = {}
    global_breakdown: dict[str, dict[str, Any]] = {}
    for lvl_meta in GRAPH_LEVELS:
        lid = lvl_meta["id"]
        direct_in = [nid for nid in eff_selected if node_levels.get(nid) == lid]
        linked_in = [nid for nid in sorted(linked_set) if node_levels.get(nid) == lid]
        all_sel = [*direct_in, *linked_in]
        s_entry: dict[str, Any] = {
            "level": lid, "label": lvl_meta["label"], "short_label": lvl_meta["short_label"],
            "icon": lvl_meta["icon"], "color": lvl_meta["color"],
            "count": len(all_sel), "direct_count": len(direct_in),
            "linked_count": len(linked_in), "node_ids": all_sel,
        }
        g_ids = global_buckets[lid]
        g_entry: dict[str, Any] = {
            "level": lid, "label": lvl_meta["label"], "short_label": lvl_meta["short_label"],
            "icon": lvl_meta["icon"], "color": lvl_meta["color"],
            "count": len(g_ids), "node_ids": g_ids,
        }
        if lid == "test":
            s_entry["test_verification"] = _agg_tests(all_sel)
            g_entry["test_verification"] = _agg_tests(g_ids)
        selection_breakdown[lid] = s_entry
        global_breakdown[lid] = g_entry

    return {
        "schema_version": GRAPH_LAYERS_SCHEMA_VERSION,
        "levels": [dict(item) for item in GRAPH_LEVELS],
        "total_nodes": len(raw_nodes),
        "selected_ids": eff_selected,
        "linked_neighbor_count": len(linked_set),
        "scope_node_count": len(scope_ids),
        "global_breakdown": global_breakdown,
        "selection_breakdown": selection_breakdown,
        "test_verification": (
            selection_breakdown["test"]["test_verification"]
            if eff_selected
            else global_breakdown["test"]["test_verification"]
        ),
        "tactical_status_counts": tactical_counts,
        "node_levels": node_levels,
    }


def harvest_workspace_truth_graph(
    workspace_root: Path,
    *,
    project_name: str | None = None,
    max_files: int = 250,
    remote_url: str | None = None,
    secret_refs: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Harvest a real 7-level SpatialGraphContract v1 catalog from a local repository."""
    root = Path(workspace_root).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Workspace root not found: {root}")
    resolved_name = (project_name or root.name).strip() or "workspace"
    slug = re.sub(r"[^a-zA-Z0-9_.-]+", "-", resolved_name.lower()).strip("-") or "workspace"
    root_id = f"proj-{slug}"

    nodes: list[dict[str, Any]] = []
    node_by_id: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, str]] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def _add_node(node: dict[str, Any]) -> None:
        nid = str(node["id"])
        if nid not in node_by_id:
            node.setdefault("drilldown_children", [])
            node_by_id[nid] = node
            nodes.append(node)

    def _add_edge(src: str, dst: str, rel: str, *, attach_child: bool = True) -> None:
        if src == dst or src not in node_by_id or dst not in node_by_id:
            return
        if (src, dst, rel) not in seen_edges:
            seen_edges.add((src, dst, rel))
            edges.append({"source": src, "target": dst, "relation": rel})
        if attach_child and dst not in node_by_id[src]["drilldown_children"]:
            node_by_id[src]["drilldown_children"].append(dst)

    root_payload: dict[str, Any] = {
        "id": root_id,
        "label": f"Project: {resolved_name}",
        "kind": "engineering_project",
        "graph_level": "project",
        "domain": "company_org",
        "section": "section_project",
        "level_index": 0,
        "summary": f"Workspace repository harvested from {root.name} across all 7 architectural levels.",
        "primary_url": f"/{slug}",
        "status": "nominal",
    }
    if remote_url is not None:
        clean_remote = sanitize_rfc3986_url(remote_url)
        root_payload["remote_url"] = clean_remote
        root_payload["control_plane_urls"] = [clean_remote]
    if secret_refs is not None:
        root_payload["secret_refs"] = list(secret_refs)
    _add_node(root_payload)

    skip_dirs = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build", ".pytest_cache", "scratch"}
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs and not d.startswith(".tox"))
        for fname in sorted(filenames):
            files.append(Path(dirpath) / fname)
            if len(files) >= max_files:
                break
        if len(files) >= max_files:
            break

    py_by_stem: dict[str, str] = {}
    code_ids: list[str] = []
    for fpath in files:
        rel = fpath.relative_to(root).as_posix()
        low_rel, low_name = rel.lower(), fpath.name.lower()
        slug_rel = re.sub(r"[^a-z0-9]+", "-", low_rel).strip("-")
        if low_name in {"openapi.json", "openapi.yaml"} or "contract" in low_name or low_name.endswith(".schema.json"):
            cid = f"contract-{slug_rel}"
            _add_node({"id": cid, "label": f"Contract: {rel}", "kind": "contract", "graph_level": "contract", "domain": "processes_workflows", "level_index": 1, "summary": f"Schema contract at {rel}.", "primary_url": "/openapi.json", "source_path": rel, "status": "nominal"})
            _add_edge(root_id, cid, "exposes_contract")
            if fpath.suffix == ".py":
                py_by_stem[fpath.stem] = cid
        elif (low_rel.startswith("tests/") and low_name.startswith("test_")) or low_name.endswith((".test.ts", ".test.tsx")):
            tid = f"test-{slug_rel}"
            _add_node({"id": tid, "label": f"Test: {rel}", "kind": "test_suite", "graph_level": "test", "domain": "processes_workflows", "level_index": 2, "summary": f"Test suite at {rel}.", "primary_url": f"/{rel}", "source_path": rel, "status": "unverified", "test_results": {"passed": 0, "failed": 0, "errors": 0, "skipped": 0, "executed": 0, "verification_state": "UNVERIFIED_NOT_RUN"}})
            _add_edge(root_id, tid, "verified_by")
            code_ids.append(tid)
        elif low_name.startswith("dockerfile") or low_name in {"kustomization.yaml", "deployment.yaml", "chart.yaml"}:
            did = f"deploy-{slug_rel}"
            _add_node({"id": did, "label": f"Deployment: {rel}", "kind": "kubernetes_deployment", "graph_level": "deployment", "domain": "deployments_k8s", "level_index": 2, "summary": f"Deployment manifest at {rel}.", "primary_url": f"/{rel}", "source_path": rel, "status": "nominal"})
            _add_edge(root_id, did, "deployed_by")
        elif low_name in {"security.md", "agents.md", "skill.md"} or (low_rel.startswith(("docs/", ".ai/")) and low_name.endswith(".md")):
            rid = f"req-{slug_rel}"
            _add_node({"id": rid, "label": f"Requirement: {rel}", "kind": "requirement", "graph_level": "requirement", "domain": "processes_workflows", "level_index": 1, "summary": f"Specification at {rel}.", "primary_url": f"/{rel}", "source_path": rel, "status": "nominal"})
            _add_edge(root_id, rid, "satisfies_requirement")
        elif low_name in {"pyproject.toml", "requirements.txt", "package.json", "chart.lock"}:
            dep_id = f"dep-{slug_rel}"
            _add_node({"id": dep_id, "label": f"Dependency: {rel}", "kind": "dependency", "graph_level": "dependency", "domain": "hardware_topology", "level_index": 1, "summary": f"Dependency manifest at {rel}.", "primary_url": f"/{rel}", "source_path": rel, "status": "nominal"})
            _add_edge(root_id, dep_id, "depends_on")
        elif fpath.suffix in {".py", ".ts", ".tsx", ".js"} and not low_name.startswith("__"):
            fid = f"feat-{slug_rel}"
            _add_node({"id": fid, "label": f"Feature: {rel}", "kind": "feature", "graph_level": "feature", "domain": "company_org", "level_index": 1, "summary": f"Module at {rel}.", "primary_url": f"/{rel}", "source_path": rel, "status": "nominal"})
            _add_edge(root_id, fid, "has_feature")
            code_ids.append(fid)
            if fpath.suffix == ".py":
                py_by_stem[fpath.stem] = fid

    for nid in code_ids:
        rel = str(node_by_id[nid].get("source_path") or "")
        if not rel.endswith(".py"):
            continue
        try:
            tree = ast.parse((root / rel).read_text(encoding="utf-8", errors="ignore"))
        except SyntaxError:
            continue
        imported: set[str] = set()
        for stmt in ast.walk(tree):
            if isinstance(stmt, ast.Import):
                imported.update(a.name.split(".")[-1] for a in stmt.names)
            elif isinstance(stmt, ast.ImportFrom) and stmt.module:
                imported.add(stmt.module.split(".")[-1])
        for stem in sorted(imported):
            target = py_by_stem.get(stem)
            if target and target != nid:
                _add_edge(nid, target, "tests_module" if nid.startswith("test-") else "imports_include", attach_child=False)

    return sanitize_and_validate_graph_payload(
        {
            "schema_version": "1.0-separable-spatial-graph-contract",
            "source": "workspace_truth_harvest",
            "example": False,
            "truth_mode": True,
            "root_node_id": root_id,
            "node_count": len(nodes),
            "edge_count": len(edges),
            "nodes": nodes,
            "edges": edges,
        }
    )


__all__ = [
    "GRAPH_LAYERS_SCHEMA_VERSION",
    "GRAPH_LEVELS",
    "GRAPH_LEVEL_IDS",
    "GRAPH_LEVEL_MAP",
    "TACTICAL_STATUSES",
    "analyze_selection_graph_levels",
    "classify_node_graph_level",
    "classify_tactical_status",
    "harvest_workspace_truth_graph",
    "summarize_test_verification",
]
