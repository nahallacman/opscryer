# SPDX-License-Identifier: Apache-2.0
"""OpsCryer Bridge: translates brain and meshworks state into spatial graph catalogs."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, List, Optional


CONTRACT_VERSION = "1.0-separable-spatial-graph-contract"

_CATEGORY_TO_DOMAIN = {
    "platform": "deployments_k8s",
    "infrastructure": "deployments_k8s",
    "process": "processes_workflows",
    "tooling": "processes_workflows",
    "productivity": "company_org",
    "hardware": "hardware_topology",
}


def build_spatial_graph_catalog(
    tasks: Optional[List[Dict[str, Any]]] = None,
    mrs: Optional[List[Dict[str, Any]]] = None,
    projects: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Generate a lightweight bridge summary catalog dictionary."""
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tasks": tasks or [],
        "merge_requests": mrs or [],
        "projects": projects or [],
    }


def _load_json_safe(path: Optional[Path]) -> Any:
    if path is None or not Path(path).is_file():
        return None
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _safe_id(prefix: str, raw: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in ("-", "_") else "-" for ch in str(raw)).strip("-")
    return f"{prefix}-{cleaned or 'item'}"


def build_spatial_contract_from_ecosystem(
    brain_manifest_path: Optional[Path] = None,
    brain_state_path: Optional[Path] = None,
    meshworks_graph: Optional[Dict[str, Any]] = None,
    triage_records: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Translate brain manifests/watcher state and meshworks graphs into ``SpatialGraphContract v1``."""
    manifest = _load_json_safe(brain_manifest_path) or {}
    watch_state = _load_json_safe(brain_state_path) or {}

    root_children: List[str] = ["brain-skills-hub", "meshworks-coordinator"]
    nodes: List[Dict[str, Any]] = [
        {
            "id": "root-company",
            "label": "3-Tool Operations Ecosystem (OpsCryer + Brain + Meshworks)",
            "kind": "company_root",
            "domain": "company_org",
            "section": "z0_overview",
            "level_index": 0,
            "summary": "Unified spatial view connecting Brain skill sync, Meshworks workflow/triage, and OpsCryer visual cockpits.",
            "primary_url": "http://127.0.0.1:8088",
            "drilldown_children": root_children,
        },
        {
            "id": "brain-skills-hub",
            "label": "Brain Skill Sync & Source Watcher",
            "kind": "company_team",
            "domain": "company_org",
            "section": "section_1_company",
            "level_index": 1,
            "summary": "Multi-source three-tier skill synchronization (personal > group > company) and upstream watcher.",
            "primary_url": "http://127.0.0.1:8089",
            "drilldown_children": [],
        },
        {
            "id": "meshworks-coordinator",
            "label": "Meshworks Agent Triage & Knowledge Graph",
            "kind": "engineering_project",
            "domain": "processes_workflows",
            "section": "section_2_processes",
            "level_index": 1,
            "summary": "Natural-language playbook triage, agent workflow execution, graph slicing, and golf anti-speculation scoring.",
            "primary_url": "http://127.0.0.1:8089/api/meshworks?query=deploy%20k8s",
            "drilldown_children": [],
        },
    ]
    edges: List[Dict[str, str]] = [
        {"source": "root-company", "target": "brain-skills-hub", "relation": "contains_subsystem"},
        {"source": "root-company", "target": "meshworks-coordinator", "relation": "contains_subsystem"},
        {"source": "meshworks-coordinator", "target": "brain-skills-hub", "relation": "ingests_skills"},
    ]
    seen_ids = {n["id"] for n in nodes}

    # Add Brain synced skills
    brain_children: List[str] = []
    for entry in manifest.get("skills", []) or []:
        if not isinstance(entry, dict):
            continue
        skill_id = str(entry.get("id") or entry.get("name") or "unknown")
        node_id = _safe_id("skill", skill_id)
        if node_id in seen_ids:
            continue
        seen_ids.add(node_id)
        category = str(entry.get("category") or "process").lower()
        domain = _CATEGORY_TO_DOMAIN.get(category, "processes_workflows")
        source_tier = str(entry.get("source") or "company")
        version = str(entry.get("version") or "1.0.0")
        nodes.append(
            {
                "id": node_id,
                "label": f"{entry.get('name', skill_id)} [{source_tier} v{version}]",
                "kind": "operational_process",
                "domain": domain,
                "section": "section_2_processes",
                "level_index": 2,
                "summary": str(entry.get("description") or f"Synced skill {skill_id} from tier {source_tier}"),
                "primary_url": f"http://127.0.0.1:8089/?skill={skill_id}",
                "drilldown_children": [],
            }
        )
        brain_children.append(node_id)
        edges.append({"source": "brain-skills-hub", "target": node_id, "relation": "provides_skill"})
    nodes[1]["drilldown_children"] = brain_children

    # Add Brain watched source entries if present
    for src_name, src_info in (watch_state.get("sources") or {}).items():
        if not isinstance(src_info, dict):
            continue
        node_id = _safe_id("watch", src_name)
        if node_id in seen_ids:
            continue
        seen_ids.add(node_id)
        nodes.append(
            {
                "id": node_id,
                "label": f"Watcher Source: {src_name}",
                "kind": "knowledge_article",
                "domain": "company_org",
                "section": "section_1_company",
                "level_index": 2,
                "summary": f"Tracks {src_info.get('project_path', src_name)} (last_seen={src_info.get('last_seen_sha') or 'none'})",
                "primary_url": str(src_info.get("web_url") or "http://127.0.0.1:8089"),
                "drilldown_children": [],
            }
        )
        nodes[1]["drilldown_children"].append(node_id)
        edges.append({"source": "brain-skills-hub", "target": node_id, "relation": "watches_repo"})

    # Add Meshworks KnowledgeGraph nodes & edges if supplied
    mesh_children: List[str] = []
    if isinstance(meshworks_graph, dict):
        raw_nodes = meshworks_graph.get("nodes") or {}
        if isinstance(raw_nodes, dict):
            for raw_id, attrs in raw_nodes.items():
                if not isinstance(attrs, dict):
                    continue
                node_id = _safe_id("mesh", str(raw_id))
                if node_id in seen_ids:
                    continue
                seen_ids.add(node_id)
                domain = str(attrs.get("domain") or "deployments_k8s")
                if domain not in ("company_org", "processes_workflows", "deployments_k8s", "hardware_topology"):
                    domain = "processes_workflows"
                nodes.append(
                    {
                        "id": node_id,
                        "label": str(attrs.get("label") or raw_id),
                        "kind": str(attrs.get("kind") or "kubernetes_deployment"),
                        "domain": domain,
                        "section": "section_3_workloads",
                        "level_index": 2,
                        "summary": str(attrs.get("summary") or attrs.get("description") or f"Meshworks node {raw_id}"),
                        "primary_url": str(attrs.get("primary_url") or "http://127.0.0.1:8089"),
                        "drilldown_children": [],
                    }
                )
                mesh_children.append(node_id)
                edges.append({"source": "meshworks-coordinator", "target": node_id, "relation": "manages_node"})

        for edge in meshworks_graph.get("edges") or []:
            if not isinstance(edge, dict):
                continue
            src = _safe_id("mesh", str(edge.get("source", "")))
            dst = _safe_id("mesh", str(edge.get("target", "")))
            if src in seen_ids and dst in seen_ids:
                edges.append(
                    {
                        "source": src,
                        "target": dst,
                        "relation": str(edge.get("relation") or "linked_to"),
                    }
                )

    for rec in triage_records or []:
        if not isinstance(rec, dict):
            continue
        pb_name = str(rec.get("playbook") or "triage")
        node_id = _safe_id("playbook", pb_name)
        if node_id not in seen_ids:
            seen_ids.add(node_id)
            nodes.append(
                {
                    "id": node_id,
                    "label": f"Playbook: {pb_name}",
                    "kind": "operational_process",
                    "domain": "processes_workflows",
                    "section": "section_2_processes",
                    "level_index": 2,
                    "summary": str(rec.get("query") or f"Meshworks playbook {pb_name}"),
                    "primary_url": "http://127.0.0.1:8089",
                    "drilldown_children": [],
                }
            )
            mesh_children.append(node_id)
            edges.append({"source": "meshworks-coordinator", "target": node_id, "relation": "routes_to_playbook"})

    nodes[2]["drilldown_children"] = mesh_children

    return {
        "schema_version": CONTRACT_VERSION,
        "piece_role": "ECOSYSTEM_BRIDGE_SPATIAL_CATALOG",
        "backend_coupled": False,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "node_count": len(nodes),
        "edge_count": len(edges),
        "nodes": nodes,
        "edges": edges,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="OpsCryer bridge")
    parser.add_argument("--catalog", action="store_true", help="Print lightweight bridge summary catalog")
    parser.add_argument(
        "--spatial-contract",
        action="store_true",
        help="Build and print validated SpatialGraphContract v1 payload from Brain/Meshworks state",
    )
    parser.add_argument("--brain-manifest", type=Path, default=None, help="Path to brain skills-manifest.json")
    parser.add_argument("--brain-state", type=Path, default=None, help="Path to brain skill_watch_state.json")
    parser.add_argument("--output", type=Path, default=None, help="Optional JSON output file path")
    args = parser.parse_args(argv)

    if args.spatial_contract:
        payload = build_spatial_contract_from_ecosystem(
            brain_manifest_path=args.brain_manifest,
            brain_state_path=args.brain_state,
        )
    elif args.catalog:
        payload = build_spatial_graph_catalog()
    else:
        payload = build_spatial_contract_from_ecosystem(
            brain_manifest_path=args.brain_manifest,
            brain_state_path=args.brain_state,
        )

    encoded = json.dumps(payload, indent=2)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded + "\n", encoding="utf-8", newline="\n")
    else:
        print(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
