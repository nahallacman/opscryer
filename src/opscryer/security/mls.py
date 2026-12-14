# SPDX-License-Identifier: Apache-2.0
"""Multi-Level Security (Bell-LaPadula) lattice dominance and gateway filtering."""

from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
import hashlib
import json
import os
from typing import Any

from opscryer.core.contract import CONTRACT_VERSION
from opscryer.security.guardrails import sanitize_and_validate_graph_payload


_UNREACHABLE_MLS_META: dict[str, Any] = {
    "classification_rank": 10**9,
    "compartments": ["__malformed_classification__"],
    "visibility": "OPAQUE",
}
_VISIBILITY_STRICTNESS: dict[str, int] = {"FULL": 0, "STUB": 1, "OPAQUE": 2}
DEFAULT_OMNIBUS_API_URL = "http://127.0.0.1:8091"


def resolve_lease_request_url(environ: Mapping[str, str] | None = None) -> str:
    """Resolve STUB lease URL from OPSCRYER_OMNIBUS_API_URL (fallback OPSCRYER_BRAIN_API_URL, default :8091)."""
    env = environ if environ is not None else os.environ
    raw = str(env.get("OPSCRYER_OMNIBUS_API_URL") or "").strip() or str(env.get("OPSCRYER_BRAIN_API_URL") or "").strip()
    # Fall back to loopback :8091 when unset, non-http(s), missing host, or containing control/query/fragment chars.
    if not raw or not raw.lower().startswith(("http://", "https://")) or not raw.split("://", 1)[1].strip("/") or any(
        ch.isspace() or ord(ch) < 32 or ord(ch) >= 127 or ch in ("?", "#", "\\") for ch in raw
    ):
        return f"{DEFAULT_OMNIBUS_API_URL}/request-lease"
    return f"{raw.rstrip('/')}/request-lease"


def _safe_level_index(raw: Any, default: int = 1) -> int:
    if isinstance(raw, (bool, float)) or raw is None:
        return default
    try:
        return int(raw)
    except (TypeError, ValueError, OverflowError):
        return default


def _parse_strict_rank(raw: Any) -> int | None:
    # Reject booleans, floats (NaN/Inf or truncation), negative ints, and non-digit strings.
    if isinstance(raw, (bool, float)):
        return None
    if isinstance(raw, int):
        return raw if raw >= 0 else None
    if isinstance(raw, str):
        text = raw.strip()
        if text.isascii() and text.isdigit():
            return int(text)
    return None


def _parse_strict_comps(raw: Any) -> list[str] | None:
    if raw is None:
        return []
    if isinstance(raw, (str, bytes)) or not isinstance(raw, (list, tuple, set, frozenset)):
        return None
    return sorted({str(c).strip().lower() for c in raw if str(c).strip()})


def _merge_strictest_visibility(current: str | None, candidate_raw: Any) -> tuple[bool, str | None]:
    if candidate_raw is None or str(candidate_raw).strip() == "":
        return True, current
    cand = str(candidate_raw).strip().upper()
    if cand not in _VISIBILITY_STRICTNESS:
        return False, None
    if current is None or _VISIBILITY_STRICTNESS[cand] > _VISIBILITY_STRICTNESS[current]:
        return True, cand
    return True, current


def extract_node_mls(source: Mapping[str, Any]) -> dict[str, Any] | None:
    """Extract normalized MLS metadata across mls/mls_label/classification/security_label/top-level; fail closed if malformed."""
    if not isinstance(source, Mapping):
        return None
    carrier_keys = ("mls", "mls_label", "classification", "security_label")
    has_container = any(k in source and source.get(k) is not None for k in carrier_keys)
    has_top_level = any(
        k in source and source.get(k) is not None
        for k in ("classification_rank", "compartments", "visibility", "scope")
    )
    if not has_container and not has_top_level:
        return None

    max_rank = 0
    comps_set: set[str] = set()
    scope = ""
    strictest_vis: str | None = None

    # Inspect all container carriers and monotonically join rank, compartments, and strictest visibility.
    for key in carrier_keys:
        if key not in source or source.get(key) is None:
            continue
        carrier = source.get(key)
        if not isinstance(carrier, Mapping):
            return dict(_UNREACHABLE_MLS_META)
        raw_rank = carrier.get("classification_rank")
        if raw_rank is None:
            raw_rank = carrier.get("rank")
        if raw_rank is not None:
            parsed_rank = _parse_strict_rank(raw_rank)
            if parsed_rank is None:
                return dict(_UNREACHABLE_MLS_META)
            max_rank = max(max_rank, parsed_rank)
        parsed_comps = _parse_strict_comps(carrier.get("compartments"))
        if parsed_comps is None:
            return dict(_UNREACHABLE_MLS_META)
        comps_set.update(parsed_comps)
        cand_scope = str(carrier.get("scope") or "").strip().lower()
        if cand_scope == "project" or (not scope and cand_scope):
            scope = cand_scope
        vis_ok, strictest_vis = _merge_strictest_visibility(strictest_vis, carrier.get("visibility"))
        if not vis_ok:
            return dict(_UNREACHABLE_MLS_META)

    if "classification_rank" in source and source.get("classification_rank") is not None:
        top_rank = _parse_strict_rank(source.get("classification_rank"))
        if top_rank is None:
            return dict(_UNREACHABLE_MLS_META)
        max_rank = max(max_rank, top_rank)
    if "compartments" in source and source.get("compartments") is not None:
        top_comps = _parse_strict_comps(source.get("compartments"))
        if top_comps is None:
            return dict(_UNREACHABLE_MLS_META)
        comps_set.update(top_comps)
    top_scope = str(source.get("scope") or "").strip().lower()
    if top_scope == "project" or (not scope and top_scope):
        scope = top_scope
    vis_ok, strictest_vis = _merge_strictest_visibility(strictest_vis, source.get("visibility"))
    if not vis_ok:
        return dict(_UNREACHABLE_MLS_META)

    if strictest_vis in _VISIBILITY_STRICTNESS:
        vis = strictest_vis
    elif (scope == "project" and max_rank > 0) or max_rank >= 30:
        vis = "OPAQUE"
    else:
        vis = "STUB"
    result: dict[str, Any] = {
        "classification_rank": max_rank,
        "compartments": sorted(comps_set),
        "visibility": vis,
    }
    if scope:
        result["scope"] = scope
    return result


def resolve_gateway_mls_clearance(environ: Mapping[str, str] | None = None) -> tuple[int, list[str]]:
    """Read OpsCryer gateway MLS viewer clearance from env; fail closed to ``(0, [])``."""
    env = environ if environ is not None else os.environ
    raw_rank = str(env.get("OPSCRYER_VIEWER_RANK", "0") or "").strip()
    parsed_rank = _parse_strict_rank(raw_rank) if raw_rank else 0
    rank = parsed_rank if parsed_rank is not None else 0
    raw_comps = str(env.get("OPSCRYER_VIEWER_COMPARTMENTS", "") or "")
    comps = sorted({c.strip().lower() for c in raw_comps.split(",") if c.strip()})
    return rank, comps


def is_mls_meta_dominated(
    mls: Mapping[str, Any] | None,
    viewer_rank: int,
    comp_set: frozenset[str],
) -> bool:
    """Return True iff viewer ``(rank, compartments)`` dominates extracted MLS metadata."""
    if mls is None:
        return True
    if not isinstance(mls, Mapping):
        return False
    v_rank = _parse_strict_rank(viewer_rank)
    node_rank = _parse_strict_rank(mls.get("classification_rank", 0))
    parsed_comps = _parse_strict_comps(mls.get("compartments"))
    # Fail closed if viewer rank, node rank, or compartments are malformed.
    if v_rank is None or node_rank is None or parsed_comps is None:
        return False
    return v_rank >= node_rank and frozenset(parsed_comps).issubset(comp_set)


def filter_spatial_catalog_by_clearance(
    catalog: Mapping[str, Any],
    viewer_rank: int = 0,
    viewer_compartments: list[str] | None = None,
    system_high: bool = False,
    *,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Filter or scrub SpatialGraphContract nodes according to viewer ``(rank, compartments)`` dominance."""
    clean_input = sanitize_and_validate_graph_payload(dict(catalog)) if isinstance(catalog, Mapping) else {}
    filtered = deepcopy(clean_input)
    comp_set = frozenset(str(c).strip().lower() for c in (viewer_compartments or []) if str(c).strip())
    parsed_v_rank = _parse_strict_rank(viewer_rank)
    v_rank = parsed_v_rank if parsed_v_rank is not None else 0

    raw_nodes = filtered.get("nodes") if isinstance(filtered.get("nodes"), list) else []
    raw_edges = filtered.get("edges") if isinstance(filtered.get("edges"), list) else []

    if system_high:
        kept_nodes = [deepcopy(n) for n in raw_nodes if isinstance(n, dict) and n.get("id")]
        valid_ids = {str(n["id"]) for n in kept_nodes}
        for node in kept_nodes:
            nid = str(node["id"])
            children = [
                str(cid) for cid in (node.get("drilldown_children") or [])
                if isinstance(cid, str) and cid and cid != nid and cid in valid_ids
            ]
            node["drilldown_children"] = list(dict.fromkeys(children))
        kept_edges = [
            deepcopy(e) for e in raw_edges
            if isinstance(e, dict) and str(e.get("source")) in valid_ids and str(e.get("target")) in valid_ids
        ]
        filtered["nodes"] = kept_nodes
        filtered["edges"] = kept_edges
        filtered["node_count"] = len(kept_nodes)
        filtered["edge_count"] = len(kept_edges)
        filtered["security_posture"] = {
            "system_high": True,
            "viewer_rank": v_rank,
            "viewer_compartments": sorted(comp_set),
            "stripped_opaque_count": 0,
            "redacted_stub_count": 0,
        }
        return filtered

    kept_nodes: list[dict[str, Any]] = []
    id_remap: dict[str, str] = {}
    redacted_stub_count = 0

    for node in raw_nodes:
        if not isinstance(node, dict) or not node.get("id"):
            continue
        nid = str(node["id"])
        level_idx = _safe_level_index(node.get("level_index"), default=1)
        is_root = nid in ("root-company", "cluster-home") or level_idx == 0
        mls = extract_node_mls(node)
        nested_ok = _object_tree_permitted_by_mls(node, v_rank, comp_set)
        if mls is None:
            if nested_ok:
                kept_nodes.append(deepcopy(node))
            continue

        node_rank = int(mls.get("classification_rank", 0))
        node_comps = frozenset(str(c).strip().lower() for c in (mls.get("compartments") or []) if str(c).strip())
        # Root nodes bypass MLS only when unclassified (rank 0, zero compartments, and no nested secrets).
        if is_root and node_rank == 0 and not node_comps and nested_ok:
            kept_nodes.append(deepcopy(node))
            continue
        if v_rank >= node_rank and node_comps.issubset(comp_set):
            if nested_ok:
                kept_nodes.append(deepcopy(node))
            continue

        vis = str(mls.get("visibility") or "STUB").upper()
        scope = str(mls.get("scope") or "").lower()
        if scope == "project" and node_rank > 0 and vis != "STUB":
            vis = "OPAQUE"
        if vis == "OPAQUE":
            continue

        redacted_msg = f"[REDACTED Rank {node_rank} - Request Lease]"
        # Pseudonymous digest hides original entity ID while preserving graph connectivity for STUBs.
        stub_id = f"redacted-stub-{hashlib.sha256(nid.encode('utf-8')).hexdigest()[:12]}"
        id_remap[nid] = stub_id
        kept_nodes.append(
            {
                "id": stub_id,
                "label": redacted_msg,
                "kind": str(node.get("kind") or "operational_process"),
                "domain": str(node.get("domain") or "processes_workflows"),
                "section": str(node.get("section") or "section_2_processes"),
                "level_index": _safe_level_index(node.get("level_index"), default=2),
                "summary": redacted_msg,
                "primary_url": resolve_lease_request_url(environ),
                "drilldown_children": [],
                "redacted": True,
                "mls": {"classification_rank": node_rank, "visibility": "STUB", "redacted": True},
            }
        )
        redacted_stub_count += 1

    surviving_ids = {str(n["id"]) for n in kept_nodes}
    for node in kept_nodes:
        nid = str(node["id"])
        children: list[str] = []
        for raw_cid in node.get("drilldown_children") or []:
            if not isinstance(raw_cid, str) or not raw_cid:
                continue
            mapped_cid = id_remap.get(raw_cid, raw_cid)
            if mapped_cid != nid and mapped_cid in surviving_ids:
                children.append(mapped_cid)
        node["drilldown_children"] = list(dict.fromkeys(children))

    surviving_edges: list[dict[str, Any]] = []
    for raw_edge in raw_edges:
        if not isinstance(raw_edge, dict) or not str(raw_edge.get("relation") or "").strip():
            continue
        if not _object_tree_permitted_by_mls(raw_edge, v_rank, comp_set):
            continue
        mapped_src = id_remap.get(str(raw_edge.get("source") or ""), str(raw_edge.get("source") or ""))
        mapped_dst = id_remap.get(str(raw_edge.get("target") or ""), str(raw_edge.get("target") or ""))
        if mapped_src in surviving_ids and mapped_dst in surviving_ids:
            edge_copy = deepcopy(raw_edge)
            edge_copy["source"] = mapped_src
            edge_copy["target"] = mapped_dst
            surviving_edges.append(edge_copy)

    filtered["nodes"] = kept_nodes
    filtered["edges"] = surviving_edges
    filtered["node_count"] = len(kept_nodes)
    filtered["edge_count"] = len(surviving_edges)
    # Recursively MLS-filter nested multi-source catalog entries so classified nodes cannot survive in sources[].
    if isinstance(filtered.get("sources"), list):
        filtered_sources: list[dict[str, Any]] = []
        for src_entry in filtered["sources"]:
            if not isinstance(src_entry, dict):
                continue
            if not is_mls_meta_dominated(extract_node_mls(src_entry), v_rank, comp_set):
                continue
            if isinstance(src_entry.get("nodes"), list):
                filtered_sources.append(
                    filter_spatial_catalog_by_clearance(src_entry, v_rank, sorted(comp_set), False, environ=environ)
                )
            else:
                filtered_sources.append(src_entry)
        filtered["sources"] = filtered_sources
        if "source_count" in filtered:
            filtered["source_count"] = len(filtered_sources)
        if "total_nodes" in filtered:
            filtered["total_nodes"] = sum(
                len(s.get("nodes", [])) for s in filtered_sources if isinstance(s.get("nodes"), list)
            )
        if "total_edges" in filtered:
            filtered["total_edges"] = sum(
                len(s.get("edges", [])) for s in filtered_sources if isinstance(s.get("edges"), list)
            )
    # Omit stripped_opaque_count for non-System-High viewers so OPAQUE nodes produce zero existence oracle.
    filtered["security_posture"] = {
        "system_high": False,
        "viewer_rank": v_rank,
        "viewer_compartments": sorted(comp_set),
        "redacted_stub_count": redacted_stub_count,
    }
    return sanitize_and_validate_graph_payload(filtered)


def filter_gateway_catalog_by_mls(
    payload: Any,
    *,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Apply fail-closed MLS dominance filtering to any spatial graph catalog served by the HTTP gateway."""
    env = environ if environ is not None else os.environ
    viewer_rank, viewer_comps = resolve_gateway_mls_clearance(env)
    if not isinstance(payload, dict) or not isinstance(payload.get("nodes"), list):
        return {
            "schema_version": CONTRACT_VERSION,
            "nodes": [],
            "edges": [],
            "node_count": 0,
            "edge_count": 0,
            "error": "mls_invalid_catalog_structure",
            "security_posture": {
                "system_high": False,
                "viewer_rank": viewer_rank,
                "viewer_compartments": viewer_comps,
                "redacted_stub_count": 0,
            },
        }
    had_posture = "security_posture" in payload
    has_mls_nodes = any(isinstance(n, dict) and extract_node_mls(n) is not None for n in payload.get("nodes", []))
    explicit_env = bool(
        str(env.get("OPSCRYER_VIEWER_RANK", "") or "").strip()
        or str(env.get("OPSCRYER_VIEWER_COMPARTMENTS", "") or "").strip()
    )
    filtered = filter_spatial_catalog_by_clearance(payload, viewer_rank, viewer_comps, False, environ=env)
    posture = filtered.get("security_posture") or {}
    if not (had_posture or has_mls_nodes or explicit_env or posture.get("redacted_stub_count", 0) > 0):
        filtered.pop("security_posture", None)
    return filtered


def filter_gateway_json_payload_by_mls(
    payload: Any,
    *,
    allowed_node_ids: set[str] | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Filter non-catalog Brain/ask/source JSON payloads by MLS dominance (fail closed)."""
    if not isinstance(payload, dict):
        return {"error": "mls_invalid_payload", "redacted": True}
    viewer_rank, viewer_comps = resolve_gateway_mls_clearance(environ)
    comp_set = frozenset(viewer_comps)
    if not is_mls_meta_dominated(extract_node_mls(payload), viewer_rank, comp_set):
        return {
            "status": "restricted_by_mls",
            "redacted": True,
            "answer": "Access restricted by MLS clearance.",
            "matches": [],
            "results": [],
            "quick_links": [],
            "cited_node_ids": [],
        }
    if "nodes" in payload:
        return filter_gateway_catalog_by_mls(payload, environ=environ)

    out = deepcopy(payload)
    stripped_any = False

    def _entry_permitted(item: Any) -> bool:
        if not isinstance(item, dict):
            return True
        if not _object_tree_permitted_by_mls(item, viewer_rank, comp_set):
            return False
        if allowed_node_ids is not None:
            raw_id = item.get("id") or item.get("node_id")
            if raw_id is not None and str(raw_id) not in allowed_node_ids:
                return False
        return True

    known_list_keys = (
        "matches", "matched_nodes", "results", "bm25_hits", "sources",
        "items", "scopes", "added_nodes", "updated_nodes", "events",
    )
    stripped_node_ids: set[str] = set()
    for list_key in known_list_keys:
        if list_key not in out:
            continue
        raw_val = out.get(list_key)
        if not isinstance(raw_val, list):
            out[list_key] = []
            stripped_any = True
            continue
        kept: list[Any] = []
        for item in raw_val:
            if _entry_permitted(item):
                kept.append(item)
            else:
                stripped_any = True
                if isinstance(item, dict):
                    raw_id = item.get("id") or item.get("node_id")
                    if not raw_id and isinstance(item.get("data"), dict):
                        raw_id = item["data"].get("node_id") or (
                            item["data"].get("node", {}).get("id")
                            if isinstance(item["data"].get("node"), dict)
                            else None
                        )
                    if raw_id:
                        stripped_node_ids.add(str(raw_id))
        out[list_key] = kept

    # Recursively strip undominated nested MLS objects in arbitrary keys (e.g. metadata, data, node, details).
    for key in list(out.keys()):
        if key in known_list_keys or not isinstance(out[key], (dict, list)):
            continue
        pruned, changed = _prune_nested_mls(out[key], viewer_rank, comp_set)
        if changed:
            stripped_any = True
        if pruned is None:
            out.pop(key, None)
        else:
            out[key] = pruned

    if stripped_node_ids and isinstance(out.get("removed_nodes"), list):
        out["removed_nodes"] = [nid for nid in out["removed_nodes"] if str(nid) not in stripped_node_ids]
    if "events" in out and isinstance(out.get("events"), list) and "event_count" in out:
        out["event_count"] = len(out["events"])

    if allowed_node_ids is not None and isinstance(out.get("cited_node_ids"), list):
        kept_cited = [cid for cid in out["cited_node_ids"] if str(cid) in allowed_node_ids]
        if len(kept_cited) != len(out["cited_node_ids"]):
            stripped_any = True
        out["cited_node_ids"] = kept_cited

    if stripped_any:
        if "answer" in out and not out.get("matches"):
            out["answer"] = "No accessible nodes matched under active MLS clearance."
        if "summary" in out and not out.get("matches") and not out.get("results"):
            out["summary"] = "Filtered by MLS clearance."
        if isinstance(out.get("quick_links"), list) and not out.get("matches"):
            out["quick_links"] = []
    return out


def _prune_nested_mls(
    obj: Any, viewer_rank: int, comp_set: frozenset[str], *, depth: int = 0, max_depth: int = 16
) -> tuple[Any, bool]:
    """Recursively remove undominated nested MLS dicts/items; return ``(pruned, stripped_any)``."""
    if depth > max_depth:
        return None, True
    if isinstance(obj, dict):
        if not is_mls_meta_dominated(extract_node_mls(obj), viewer_rank, comp_set):
            return None, True
        cleaned: dict[str, Any] = {}
        changed = False
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                sub, sub_changed = _prune_nested_mls(v, viewer_rank, comp_set, depth=depth + 1, max_depth=max_depth)
                changed = changed or sub_changed
                if sub is not None:
                    cleaned[k] = sub
            else:
                cleaned[k] = v
        return cleaned, changed
    if isinstance(obj, list):
        kept_items: list[Any] = []
        changed = False
        for item in obj:
            if isinstance(item, (dict, list)):
                sub, sub_changed = _prune_nested_mls(item, viewer_rank, comp_set, depth=depth + 1, max_depth=max_depth)
                changed = changed or sub_changed
                if sub is not None:
                    kept_items.append(sub)
            else:
                kept_items.append(item)
        return kept_items, changed
    return obj, False


def _object_tree_permitted_by_mls(
    obj: Any,
    viewer_rank: int,
    comp_set: frozenset[str],
    *,
    depth: int = 0,
    max_depth: int = 16,
) -> bool:
    if depth > max_depth:
        return False
    if isinstance(obj, dict):
        if not is_mls_meta_dominated(extract_node_mls(obj), viewer_rank, comp_set):
            return False
        return all(
            _object_tree_permitted_by_mls(val, viewer_rank, comp_set, depth=depth + 1, max_depth=max_depth)
            for val in obj.values()
            if isinstance(val, (dict, list))
        )
    if isinstance(obj, list):
        return all(
            _object_tree_permitted_by_mls(item, viewer_rank, comp_set, depth=depth + 1, max_depth=max_depth)
            for item in obj
            if isinstance(item, (dict, list))
        )
    return True


def is_sse_chunk_permitted_by_mls(
    chunk: str,
    viewer_rank: int,
    viewer_compartments: list[str],
) -> bool:
    """Reassemble full SSE events, inspect nested objects, and fail closed on malformed JSON."""
    v_rank = _parse_strict_rank(viewer_rank)
    if not isinstance(chunk, str) or v_rank is None:
        return False
    comp_set = frozenset(str(c).strip().lower() for c in (viewer_compartments or []) if str(c).strip())
    normalized = chunk.replace("\r\n", "\n").replace("\r", "\n")
    for block in (b for b in normalized.split("\n\n") if b.strip()):
        data_lines: list[str] = []
        for line in block.split("\n"):
            if line.startswith(":"):
                continue
            if line.startswith("data:"):
                raw_part = line[len("data:") :]
                data_lines.append(raw_part[1:] if raw_part.startswith(" ") else raw_part)
        if not data_lines:
            continue
        joined = "\n".join(data_lines).strip()
        if not joined:
            continue
        try:
            parsed = json.loads(joined)
        except json.JSONDecodeError:
            return False
        if not _object_tree_permitted_by_mls(parsed, v_rank, comp_set):
            return False
    return True


__all__ = [
    "DEFAULT_OMNIBUS_API_URL",
    "extract_node_mls",
    "filter_gateway_catalog_by_mls",
    "filter_gateway_json_payload_by_mls",
    "filter_spatial_catalog_by_clearance",
    "is_mls_meta_dominated",
    "is_sse_chunk_permitted_by_mls",
    "resolve_gateway_mls_clearance",
    "resolve_lease_request_url",
]
