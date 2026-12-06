# SPDX-License-Identifier: Apache-2.0
"""OpsCryer spatial bridge with RFC-3986 URL credential stripping and Vault-ref secret hygiene."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from bridge.oss_guardrails import (
    ALLOWED_SECRET_REF_SCHEMES,
    SecretHygieneError,
    UrlCredentialLeakError,
    has_rfc3986_url_credentials,
    is_allowed_opaque_secret_ref,
    sanitize_and_validate_graph_payload,
    sanitize_rfc3986_url,
    validate_secret_ref,
)
from opscryer.bridge.opscryer_bridge import (
    CONTRACT_VERSION,
    _CATEGORY_TO_DOMAIN,
    _extract_node_mls,
    _load_json_safe,
    _map_meshworks_kind,
    _resolve_meshworks_node_id,
    _safe_id,
    build_spatial_contract_from_ecosystem as _upstream_build_spatial_contract_from_ecosystem,
    build_spatial_graph_catalog as _upstream_build_spatial_graph_catalog,
    filter_spatial_catalog_by_clearance as _upstream_filter_spatial_catalog_by_clearance,
    overlay_ecosystem_onto_catalog as _upstream_overlay_ecosystem_onto_catalog,
)


def _validate_json_file_guardrails(path: Optional[Path]) -> None:
    loaded = _load_json_safe(path)
    if loaded is not None:
        sanitize_and_validate_graph_payload(loaded)


def _recompute_ecosystem_revision(contract: Dict[str, Any], watch_state: Optional[Dict[str, Any]] = None) -> str:
    nodes = contract.get("nodes") if isinstance(contract.get("nodes"), list) else []
    edges = contract.get("edges") if isinstance(contract.get("edges"), list) else []
    fingerprint_material = {
        "nodes": [
            {k: n.get(k) for k in ("id", "label", "kind", "domain", "summary", "primary_url", "drilldown_children")}
            for n in nodes
            if isinstance(n, dict)
        ],
        "edges": edges,
        "watch_sources": {
            k: v.get("last_seen_sha")
            for k, v in sorted(((watch_state or {}).get("sources") or {}).items())
            if isinstance(v, dict)
        },
    }
    return hashlib.sha256(json.dumps(fingerprint_material, sort_keys=True).encode("utf-8")).hexdigest()[:12]


def build_spatial_graph_catalog(
    tasks: Optional[List[Dict[str, Any]]] = None,
    mrs: Optional[List[Dict[str, Any]]] = None,
    projects: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Generate a lightweight bridge summary catalog with RFC-3986 URL and Vault-ref guardrails."""
    clean_tasks = sanitize_and_validate_graph_payload(tasks) if tasks is not None else None
    clean_mrs = sanitize_and_validate_graph_payload(mrs) if mrs is not None else None
    clean_projects = sanitize_and_validate_graph_payload(projects) if projects is not None else None
    raw = _upstream_build_spatial_graph_catalog(
        tasks=clean_tasks,
        mrs=clean_mrs,
        projects=clean_projects,
    )
    return sanitize_and_validate_graph_payload(raw)


def filter_spatial_catalog_by_clearance(
    catalog: Dict[str, Any],
    viewer_rank: int = 0,
    viewer_compartments: Optional[List[str]] = None,
    system_high: bool = False,
) -> Dict[str, Any]:
    """Filter SpatialGraphContract nodes by MLS clearance after enforcing URL and secret guardrails."""
    clean_catalog = sanitize_and_validate_graph_payload(catalog)
    filtered = _upstream_filter_spatial_catalog_by_clearance(
        clean_catalog,
        viewer_rank=viewer_rank,
        viewer_compartments=viewer_compartments,
        system_high=system_high,
    )
    return sanitize_and_validate_graph_payload(filtered)


def build_spatial_contract_from_ecosystem(
    brain_manifest_path: Optional[Path] = None,
    brain_state_path: Optional[Path] = None,
    meshworks_graph: Optional[Dict[str, Any]] = None,
    triage_records: Optional[List[Dict[str, Any]]] = None,
    brain_alerts_path: Optional[Path] = None,
    meshworks_graph_path: Optional[Path] = None,
    project_overlays: Optional[List[Dict[str, Any]]] = None,
    viewer_rank: Optional[int] = None,
    viewer_compartments: Optional[List[str]] = None,
    system_high: bool = False,
) -> Dict[str, Any]:
    """Build a SpatialGraphContract v1 payload with RFC-3986 URL stripping and Vault-ref validation."""
    for candidate_path in (brain_manifest_path, brain_state_path, brain_alerts_path, meshworks_graph_path):
        _validate_json_file_guardrails(candidate_path)
    clean_mesh = sanitize_and_validate_graph_payload(meshworks_graph) if meshworks_graph is not None else None
    clean_triage = sanitize_and_validate_graph_payload(triage_records) if triage_records is not None else None
    clean_overlays = sanitize_and_validate_graph_payload(project_overlays) if project_overlays is not None else None

    raw_contract = _upstream_build_spatial_contract_from_ecosystem(
        brain_manifest_path=brain_manifest_path,
        brain_state_path=brain_state_path,
        meshworks_graph=clean_mesh,
        triage_records=clean_triage,
        brain_alerts_path=brain_alerts_path,
        meshworks_graph_path=meshworks_graph_path,
        project_overlays=clean_overlays,
        viewer_rank=viewer_rank,
        viewer_compartments=viewer_compartments,
        system_high=system_high,
    )
    sanitized_contract = sanitize_and_validate_graph_payload(raw_contract)
    if sanitized_contract != raw_contract and "ecosystem_revision" in sanitized_contract:
        watch_state = _load_json_safe(brain_state_path)
        sanitized_contract["ecosystem_revision"] = _recompute_ecosystem_revision(
            sanitized_contract,
            watch_state if isinstance(watch_state, dict) else None,
        )
    return sanitized_contract


def overlay_ecosystem_onto_catalog(
    base_catalog: Dict[str, Any],
    brain_manifest_path: Optional[Path] = None,
    brain_state_path: Optional[Path] = None,
    brain_alerts_path: Optional[Path] = None,
    meshworks_graph_path: Optional[Path] = None,
    project_overlays: Optional[List[Dict[str, Any]]] = None,
    viewer_rank: Optional[int] = None,
    viewer_compartments: Optional[List[str]] = None,
    system_high: bool = False,
) -> Dict[str, Any]:
    """Overlay Brain/Meshworks ecosystem onto a catalog with RFC-3986 URL and Vault-ref guardrails."""
    for candidate_path in (brain_manifest_path, brain_state_path, brain_alerts_path, meshworks_graph_path):
        _validate_json_file_guardrails(candidate_path)
    clean_base = sanitize_and_validate_graph_payload(base_catalog)
    clean_overlays = sanitize_and_validate_graph_payload(project_overlays) if project_overlays is not None else None

    raw_merged = _upstream_overlay_ecosystem_onto_catalog(
        clean_base,
        brain_manifest_path=brain_manifest_path,
        brain_state_path=brain_state_path,
        brain_alerts_path=brain_alerts_path,
        meshworks_graph_path=meshworks_graph_path,
        project_overlays=clean_overlays,
        viewer_rank=viewer_rank,
        viewer_compartments=viewer_compartments,
        system_high=system_high,
    )
    return sanitize_and_validate_graph_payload(raw_merged)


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
    parser.add_argument("--brain-alerts", type=Path, default=None, help="Path to brain skill_watch_alerts.json")
    parser.add_argument("--meshworks-graph", type=Path, default=None, help="Path to meshworks knowledge-graph.json")
    parser.add_argument("--output", type=Path, default=None, help="Optional JSON output file path")
    args = parser.parse_args(argv)

    if args.catalog and not args.spatial_contract:
        payload = build_spatial_graph_catalog()
    else:
        payload = build_spatial_contract_from_ecosystem(
            brain_manifest_path=args.brain_manifest,
            brain_state_path=args.brain_state,
            brain_alerts_path=args.brain_alerts,
            meshworks_graph_path=args.meshworks_graph,
        )

    encoded = json.dumps(payload, indent=2)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded + "\n", encoding="utf-8", newline="\n")
    else:
        print(encoded)
    return 0


__all__ = [
    "ALLOWED_SECRET_REF_SCHEMES",
    "CONTRACT_VERSION",
    "SecretHygieneError",
    "UrlCredentialLeakError",
    "_CATEGORY_TO_DOMAIN",
    "_extract_node_mls",
    "_load_json_safe",
    "_map_meshworks_kind",
    "_resolve_meshworks_node_id",
    "_safe_id",
    "build_spatial_contract_from_ecosystem",
    "build_spatial_graph_catalog",
    "filter_spatial_catalog_by_clearance",
    "has_rfc3986_url_credentials",
    "is_allowed_opaque_secret_ref",
    "main",
    "overlay_ecosystem_onto_catalog",
    "sanitize_and_validate_graph_payload",
    "sanitize_rfc3986_url",
    "validate_secret_ref",
]

if __name__ == "__main__":
    raise SystemExit(main())
