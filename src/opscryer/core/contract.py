# SPDX-License-Identifier: Apache-2.0
"""SpatialGraphContract v1 schema validator, demo catalog loader, and external-graph path guard."""

from __future__ import annotations

from copy import deepcopy
import json
import os
from pathlib import Path
from typing import Any, Mapping


CONTRACT_VERSION = "1.0-separable-spatial-graph-contract"
EXTERNAL_GRAPH_FILE_ENV = "OPSCRYER_GRAPH_FILE"
MAX_CATALOG_NODES = 50_000
MAX_CATALOG_EDGES = 200_000
DOMAINS: tuple[str, ...] = (
    "company_org",
    "processes_workflows",
    "deployments_k8s",
    "hardware_topology",
)
NODE_FIELDS: tuple[str, ...] = ("id", "label", "kind", "domain", "summary", "primary_url")
SEARCH_FIELDS: tuple[str, ...] = ("id", "label", "kind", "domain", "summary", "steps", "workloads", "specs")

STANDALONE_OBJECT_ARCHETYPES: dict[str, dict[str, Any]] = {
    "company_root": {
        "archetype_id": "SYSTEM_ROOT",
        "archetype_title": "Platform Architecture Root",
        "crest_icon": "◈",
        "border_color": "#38BDF8",
        "vital_label": "Ecosystem Readiness",
        "vital_pct": 98,
    },
    "company_team": {
        "archetype_id": "ENGINEERING_TEAM",
        "archetype_title": "Engineering Team",
        "crest_icon": "⬢",
        "border_color": "#60A5FA",
        "vital_label": "Team Sprint Capacity",
        "vital_pct": 94,
    },
    "engineering_project": {
        "archetype_id": "PROJECT_REPO",
        "archetype_title": "Engineering Project",
        "crest_icon": "⌘",
        "border_color": "#A855F7",
        "vital_label": "Pipeline Gate Health",
        "vital_pct": 97,
    },
    "ai_agent_unit": {
        "archetype_id": "AI_AGENT_UNIT",
        "archetype_title": "Autonomous AI Unit",
        "crest_icon": "◉",
        "border_color": "#22C55E",
        "vital_label": "Cognitive Grounding SLA",
        "vital_pct": 96,
    },
    "operational_process": {
        "archetype_id": "PROCESS_SPEC",
        "archetype_title": "Operating Process",
        "crest_icon": "⎇",
        "border_color": "#14B8A6",
        "vital_label": "Policy Coverage",
        "vital_pct": 100,
    },
    "knowledge_article": {
        "archetype_id": "KNOWLEDGE_SPEC",
        "archetype_title": "Runbook & Spec",
        "crest_icon": "☷",
        "border_color": "#38BDF8",
        "vital_label": "Runbook Freshness",
        "vital_pct": 100,
    },
    "kubernetes_deployment": {
        "archetype_id": "CLUSTER_WORKLOAD",
        "archetype_title": "Cluster Workload",
        "crest_icon": "☸",
        "border_color": "#06B6D4",
        "vital_label": "Replica Readiness",
        "vital_pct": 95,
    },
    "physical_hardware": {
        "archetype_id": "COMPUTE_NODE",
        "archetype_title": "Compute & GPU Node",
        "crest_icon": "▤",
        "border_color": "#F59E0B",
        "vital_label": "Thermal & RAM Headroom",
        "vital_pct": 88,
    },
}


def validate_spatial_graph_contract(
    catalog: Any,
    max_nodes: int = MAX_CATALOG_NODES,
    max_edges: int = MAX_CATALOG_EDGES,
) -> list[str]:
    """Return structural and referential errors without echoing untrusted field values."""
    errors: list[str] = []
    if not isinstance(catalog, dict):
        return ["catalog must be an object"]
    if catalog.get("schema_version") != CONTRACT_VERSION:
        errors.append("unsupported schema_version")
    nodes = catalog.get("nodes")
    edges = catalog.get("edges", [])
    if not isinstance(nodes, list) or not nodes:
        return errors + ["nodes must be a nonempty array"]
    if type(max_nodes) is int and max_nodes > 0 and len(nodes) > max_nodes:
        return errors + ["nodes array exceeds max_nodes bound"]
    if not isinstance(edges, list):
        errors.append("edges must be an array")
        edges = []
    elif type(max_edges) is int and max_edges > 0 and len(edges) > max_edges:
        return errors + ["edges array exceeds max_edges bound"]

    ids: set[str] = set()
    for idx, node in enumerate(nodes):
        prefix = f"nodes[{idx}]"
        if not isinstance(node, dict):
            errors.append(f"{prefix} must be an object")
            continue
        for field in NODE_FIELDS:
            val = node.get(field)
            if not isinstance(val, str) or (field != "summary" and not val.strip()):
                errors.append(f"{prefix}.{field} must be a string")
        node_id = node.get("id")
        if isinstance(node_id, str):
            if node_id in ids:
                errors.append(f"{prefix} has duplicate id")
            ids.add(node_id)
        if node.get("domain") not in DOMAINS:
            errors.append(f"{prefix} has unsupported domain")
        children = node.get("drilldown_children")
        if not isinstance(children, list) or any(not isinstance(c, str) or not c for c in children):
            errors.append(f"{prefix}.drilldown_children must be an array of ids")
        elif len(set(children)) != len(children):
            errors.append(f"{prefix} has duplicate children")

    for idx, node in enumerate(nodes):
        if isinstance(node, dict) and isinstance(node.get("drilldown_children"), list):
            if any(isinstance(c, str) and c not in ids for c in node["drilldown_children"]):
                errors.append(f"nodes[{idx}] has unknown child")

    for idx, edge in enumerate(edges):
        if not isinstance(edge, dict):
            errors.append(f"edges[{idx}] must be an object")
            continue
        for field in ("source", "target"):
            if not isinstance(edge.get(field), str) or edge[field] not in ids:
                errors.append(f"edges[{idx}] has unknown {field}")
        if not isinstance(edge.get("relation"), str) or not edge["relation"].strip():
            errors.append(f"edges[{idx}] requires relation")

    for field, count in (("node_count", len(nodes)), ("edge_count", len(edges))):
        if field in catalog and (type(catalog[field]) is not int or catalog[field] != count):
            errors.append(f"{field} does not match array length")

    try:
        json.dumps(catalog, allow_nan=False)
    except (ValueError, TypeError, OverflowError, RecursionError):
        errors.append("catalog must contain finite JSON data")
    return errors


def _package_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _repo_root_if_editable() -> Path:
    pkg_parent = _package_root().parent
    if pkg_parent.name == "src" and (pkg_parent.parent / "pyproject.toml").is_file():
        return pkg_parent.parent.resolve()
    return _package_root().resolve()


def resolve_external_graph_path(
    explicit_path: str | Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> Path | None:
    """Resolve optional external graph path strictly outside the OpsCryer tool repository."""
    env = environ if environ is not None else os.environ
    raw = str(explicit_path) if explicit_path is not None else str(env.get(EXTERNAL_GRAPH_FILE_ENV, "") or "")
    raw = raw.strip()
    if not raw:
        return None
    candidate = Path(raw).expanduser()
    if candidate.is_symlink():
        raise ValueError("External graph file cannot be a symbolic link")
    resolved = candidate.resolve()
    tool_root = _repo_root_if_editable()
    pkg_root = _package_root().resolve()
    # Reject paths resolving inside either the editable repository or installed package tree.
    if (
        resolved == tool_root
        or resolved.is_relative_to(tool_root)
        or resolved == pkg_root
        or resolved.is_relative_to(pkg_root)
    ):
        raise ValueError(
            "TOOL_REPO_GRAPH_PATH_BLOCKED: External graph file must reside outside the OpsCryer tool repository"
        )
    if not resolved.is_file():
        raise FileNotFoundError(f"External graph file not found: {resolved}")
    return resolved


def load_default_demo_catalog() -> dict[str, Any]:
    """Load the packaged generic SpatialGraphContract v1 demo catalog."""
    data_path = _package_root() / "data" / "sample-graph-data.json"
    return json.loads(data_path.read_text(encoding="utf-8"))


def build_standalone_rts_currencies() -> list[dict[str, Any]]:
    """Return the 7 standalone demo RTS currencies from the packaged catalog."""
    catalog = load_default_demo_catalog()
    return deepcopy(catalog.get("rts_currencies", []))


def build_empty_truth_catalog(reason: str) -> dict[str, Any]:
    """Return an honest zero-fabrication catalog when no live truth source is available."""
    return {
        "schema_version": CONTRACT_VERSION,
        "source": "truth_source_unavailable",
        "example": False,
        "truth_mode": True,
        "error": reason,
        "node_count": 0,
        "edge_count": 0,
        "nodes": [],
        "edges": [],
        "rts_currencies": [
            {
                "currency_id": cid,
                "icon": icon,
                "label": lbl,
                "display_value": "Unavailable",
                "supply_kind": kind,
                "hex_color": "#94A3B8",
                "available": False,
                "dropdown_items": [],
            }
            for cid, icon, lbl, kind in (
                ("nodes", "🖥️", "Nodes", "supply_cap"),
                ("cpu_load", "⚡", "CPU Load", "currency_rate"),
                ("ram_load", "🧠", "RAM Load", "currency_rate"),
                ("network_load", "🌐", "Network Routes", "currency_rate"),
                ("build_supply", "⚙️", "Build Supply", "food_supply"),
                ("renovate_failures", "🔧", "Renovate", "upkeep_alert"),
                ("open_mrs", "📬", "Open MRs", "production_queue"),
            )
        ],
        "object_archetypes": deepcopy(STANDALONE_OBJECT_ARCHETYPES),
    }


__all__ = [
    "CONTRACT_VERSION",
    "DOMAINS",
    "EXTERNAL_GRAPH_FILE_ENV",
    "MAX_CATALOG_EDGES",
    "MAX_CATALOG_NODES",
    "NODE_FIELDS",
    "SEARCH_FIELDS",
    "STANDALONE_OBJECT_ARCHETYPES",
    "build_empty_truth_catalog",
    "build_standalone_rts_currencies",
    "load_default_demo_catalog",
    "resolve_external_graph_path",
    "validate_spatial_graph_contract",
]
