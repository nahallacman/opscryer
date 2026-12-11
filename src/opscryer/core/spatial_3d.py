# SPDX-License-Identifier: Apache-2.0
"""2.5D / 3D Spatial Knowledge Graph world map coordinate layout engine."""

from __future__ import annotations

from collections import deque
from copy import deepcopy
import math
from typing import Any, Mapping

from opscryer.core.archetypes import (
    UNIT_ARCHETYPES_SCHEMA_VERSION,
    list_unit_types,
    resolve_node_unit_type,
)
from opscryer.core.layers import (
    GRAPH_LEVEL_IDS,
    GRAPH_LEVEL_MAP,
    classify_node_graph_level,
    classify_tactical_status,
)


WORLD_MAP_SCHEMA_VERSION = "1.0-world-map-layout"
WORLD_MAP_MODES = ("unit_type", "domain_squads", "graph_layers", "cloud_3d")
PROJECTION_MODES = ("flat_2d", "iso_25d", "orbit_3d")
PROJECTION_GUIDE: dict[str, dict[str, Any]] = {
    "flat_2d": {
        "id": "flat_2d",
        "short": "2D Schematic",
        "title": "2D Orthographic Schematic",
        "pitch_deg": 89.2,
        "relevance": "Best for dense dependency auditing, layer alignment, and exact box selection.",
    },
    "iso_25d": {
        "id": "iso_25d",
        "short": "2.5D Elevation",
        "title": "2.5D Architectural Elevation",
        "pitch_deg": 54.0,
        "relevance": "Best for reading vertical architecture tiers anchored onto ground sectors.",
    },
    "orbit_3d": {
        "id": "orbit_3d",
        "short": "3D Volumetric",
        "title": "3D Volumetric Cloud",
        "pitch_deg": 34.0,
        "relevance": "Best for untangling high-node-count hubs across spherical Z-depth with free orbit.",
    },
}


def _compute_level_indices(nodes: list[dict[str, Any]], edge_pairs: list[tuple[str, str]]) -> dict[str, int]:
    by_id = {str(n["id"]): n for n in nodes}
    levels: dict[str, int] = {}
    roots = [
        str(n["id"])
        for n in nodes
        if str(n.get("kind") or "").lower() == "company_root"
        or str(n.get("id") or "") in {"root-company", "cluster-home"}
    ]
    if not roots and nodes:
        roots = [str(nodes[0]["id"])]
    adj: dict[str, list[str]] = {nid: [] for nid in by_id}
    for u, v in edge_pairs:
        if u in adj and v in by_id:
            adj[u].append(v)
    for n in nodes:
        nid = str(n["id"])
        for cid in n.get("drilldown_children") or ():
            sc = str(cid)
            if sc in by_id:
                adj[nid].append(sc)
    queue: deque[tuple[str, int]] = deque()
    for r in roots:
        if r in by_id and r not in levels:
            levels[r] = 0
            queue.append((r, 0))
    while queue:
        curr, depth = queue.popleft()
        for nxt in adj.get(curr, ()):
            if nxt not in levels:
                levels[nxt] = min(6, depth + 1)
                queue.append((nxt, depth + 1))
    for n in nodes:
        nid = str(n["id"])
        explicit = n.get("level_index", n.get("zoom_level"))
        if isinstance(explicit, int) and not isinstance(explicit, bool):
            levels[nid] = max(0, min(6, explicit))
        else:
            levels.setdefault(nid, 2)
    return levels


def _pack_formation_offset(index: int, count: int, formation: str, spacing: float) -> tuple[float, float]:
    if count <= 1:
        return 0.0, 0.0
    if formation == "ring":
        ring_cap, ring, rem = 8, 0, index
        while rem >= ring_cap:
            rem -= ring_cap
            ring += 1
            ring_cap += 6
        angle = (2.0 * math.pi * rem) / max(1, min(ring_cap, count - (index - rem)))
        rad = (1.0 + ring * 0.95) * spacing
        return round(math.cos(angle) * rad, 2), round(math.sin(angle) * rad, 2)
    if formation == "orbital":
        rad = spacing * 0.68 * math.sqrt(index + 1.0)
        theta = index * 2.399963229728653
        return round(math.cos(theta) * rad, 2), round(math.sin(theta) * rad * 0.78, 2)
    if formation == "hex":
        if count <= 6:
            angle = (2.0 * math.pi * index) / count
            rad = spacing * 0.92
            return round(math.cos(angle) * rad, 2), round(math.sin(angle) * rad, 2)
        if count <= 64:
            cols = max(2, math.ceil(math.sqrt(count)))
            row, col = index // cols, index % cols
            ox = (row % 2) * spacing * 0.5
            x = (col - (cols - 1) * 0.5) * spacing + ox
            y = (row - ((count - 1) // cols) * 0.5) * (spacing * 0.866)
            return round(x, 2), round(y, 2)
        rad = spacing * 0.62 * math.sqrt(index + 0.5)
        theta = index * 2.399963229728653
        return round(math.cos(theta) * rad, 2), round(math.sin(theta) * rad, 2)
    cols = max(1, math.ceil(math.sqrt(count)))
    rows = max(1, math.ceil(count / cols))
    row, col = index // cols, index % cols
    return round((col - (cols - 1) * 0.5) * spacing, 2), round((row - (rows - 1) * 0.5) * spacing, 2)


def _extract_node_vital_and_flags(node: Mapping[str, Any]) -> tuple[int, str, bool]:
    vital, status = 96, "nominal"
    telem = node.get("rts_ai_unit_telemetry")
    if isinstance(telem, Mapping) and isinstance(telem.get("behavioral_health"), Mapping):
        bh = telem["behavioral_health"]
        if bh.get("sla_utilization_pct") is not None:
            try:
                vital = max(10, min(100, int(round(100.0 - float(bh["sla_utilization_pct"]) * 0.4))))
            except (TypeError, ValueError):
                vital = 94
        if str(bh.get("state") or "").upper() in {"DEGRADED", "ALERT", "CRITICAL"}:
            status, vital = "alert", min(vital, 58)
    metrics = node.get("metrics")
    if isinstance(metrics, Mapping) and metrics.get("cpu_pct") is not None:
        try:
            cpu = float(metrics["cpu_pct"])
            vital = max(15, min(100, int(round(100.0 - cpu * 0.6))))
            if cpu >= 85.0:
                status = "alert"
            elif cpu >= 70.0 and status == "nominal":
                status = "warn"
        except (TypeError, ValueError):
            pass
    if node.get("alert") or str(node.get("severity") or "").lower() in {"high", "critical"}:
        status, vital = "alert", min(vital, 52)
    mls_locked = bool(
        node.get("mls_redacted")
        or node.get("opaqued")
        or (isinstance(node.get("classification_rank"), int) and node["classification_rank"] >= 20)
    )
    return vital, status, mls_locked


def build_world_map_layout(
    catalog: Mapping[str, Any],
    *,
    mode: str = "unit_type",
    scope: str = "",
    unit_types: Mapping[str, Mapping[str, Any]] | None = None,
    node_overrides: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Build deterministic 2.5D/3D World Map coordinates, unit territories, and compact graph arrays."""
    eff_mode = str(mode or "unit_type").strip().lower()
    if eff_mode not in WORLD_MAP_MODES:
        raise ValueError(f"Unsupported World Map layout mode '{eff_mode}'")
    eff_types = list_unit_types() if unit_types is None else deepcopy(dict(unit_types))

    id_to_idx: dict[str, int] = {}
    dedup_nodes: list[dict[str, Any]] = []
    for raw_n in catalog.get("nodes") or ():
        if isinstance(raw_n, Mapping) and raw_n.get("id"):
            nid = str(raw_n["id"])
            if nid not in id_to_idx:
                id_to_idx[nid] = len(dedup_nodes)
                dedup_nodes.append(dict(raw_n))

    edge_pairs_raw: list[tuple[str, str, str]] = []
    seen_edges: set[tuple[str, str]] = set()
    for e in catalog.get("edges") or ():
        if isinstance(e, Mapping):
            u, v = str(e.get("source") or ""), str(e.get("target") or "")
            if u in id_to_idx and v in id_to_idx and u != v and (u, v) not in seen_edges:
                seen_edges.add((u, v))
                edge_pairs_raw.append((u, v, str(e.get("relation") or "connected")))
    for n in dedup_nodes:
        u = str(n["id"])
        for c in n.get("drilldown_children") or ():
            v = str(c or "")
            if v in id_to_idx and u != v and (u, v) not in seen_edges:
                seen_edges.add((u, v))
                edge_pairs_raw.append((u, v, "encapsulates"))

    levels = _compute_level_indices(dedup_nodes, [(u, v) for u, v, _ in edge_pairs_raw])
    unit_counts: dict[str, int] = {}
    node_unit_types: list[str] = []
    for n in dedup_nodes:
        ut = resolve_node_unit_type(n, eff_types, node_overrides=node_overrides)
        node_unit_types.append(ut)
        unit_counts[ut] = unit_counts.get(ut, 0) + 1

    positions: list[tuple[float, float, float]] = [(0.0, 0.0, 0.0)] * len(dedup_nodes)
    territories: list[dict[str, Any]] = []

    if dedup_nodes:
        if eff_mode == "unit_type":
            groups: dict[str, list[int]] = {}
            for idx, ut in enumerate(node_unit_types):
                groups.setdefault(ut, []).append(idx)
            ordered = sorted(groups.keys(), key=lambda t: (-int(eff_types.get(t, {}).get("priority", 50)), t))
            ring_types = [t for t in ordered if t != "citadel_root"]
            if "citadel_root" in groups:
                members = groups["citadel_root"]
                spec = eff_types.get("citadel_root", {})
                base_z = float(spec.get("z_elevation", 85))
                for li, ni in enumerate(members):
                    dx, dy = _pack_formation_offset(li, len(members), str(spec.get("formation") or "ring"), 54.0)
                    lvl = levels.get(str(dedup_nodes[ni]["id"]), 0)
                    positions[ni] = (dx, dy, round(base_z + max(0, 4 - lvl) * 10.0, 2))
                territories.append(
                    {"territory_id": "terr-citadel_root", "label": str(spec.get("display_name") or "citadel_root"), "unit_type": "citadel_root", "color": str(spec.get("color_primary") or "#38BDF8"), "cx": 0.0, "cy": 0.0, "radius": round(max(95.0, 38.0 * math.sqrt(len(members)) + 32.0), 1), "count": len(members)}
                )
            ring_r = 340.0 + min(320.0, math.sqrt(len(dedup_nodes)) * 12.0)
            for s_idx, tid in enumerate(ring_types):
                members = groups[tid]
                spec = eff_types.get(tid, {})
                base_z = float(spec.get("z_elevation", 32))
                rad = max(115.0, 42.0 * math.sqrt(len(members)) + 36.0)
                local_r = ring_r + (s_idx // 8) * 320.0 + max(0.0, (rad - 180.0) * 0.75)
                ang = -math.pi * 0.5 + (2.0 * math.pi * s_idx) / max(1, len(ring_types))
                cx, cy = round(math.cos(ang) * local_r, 2), round(math.sin(ang) * local_r, 2)
                for li, ni in enumerate(members):
                    dx, dy = _pack_formation_offset(li, len(members), str(spec.get("formation") or "hex"), 54.0)
                    lvl = levels.get(str(dedup_nodes[ni]["id"]), 2)
                    positions[ni] = (round(cx + dx, 2), round(cy + dy, 2), round(base_z + max(0, 4 - lvl) * 6.0, 2))
                territories.append(
                    {"territory_id": f"terr-{tid}", "label": str(spec.get("display_name") or tid), "unit_type": tid, "color": str(spec.get("color_primary") or "#38BDF8"), "cx": cx, "cy": cy, "radius": round(rad, 1), "count": len(members)}
                )
        elif eff_mode == "domain_squads":
            dom_groups: dict[str, list[int]] = {}
            for idx, n in enumerate(dedup_nodes):
                dom_groups.setdefault(str(n.get("domain") or "company_org"), []).append(idx)
            ordered_doms = sorted(dom_groups.keys(), key=lambda d: (-len(dom_groups[d]), d))
            ring_r = 310.0 + min(300.0, math.sqrt(len(dedup_nodes)) * 11.0)
            for d_idx, dom in enumerate(ordered_doms):
                members = dom_groups[dom]
                ang = -math.pi * 0.5 + (2.0 * math.pi * d_idx) / max(1, len(ordered_doms))
                cx = round(math.cos(ang) * (ring_r if len(ordered_doms) > 1 else 0.0), 2)
                cy = round(math.sin(ang) * (ring_r if len(ordered_doms) > 1 else 0.0), 2)
                lead_ut = node_unit_types[members[0]]
                for li, ni in enumerate(members):
                    spec = eff_types.get(node_unit_types[ni], {})
                    dx, dy = _pack_formation_offset(li, len(members), "hex", 52.0)
                    lvl = levels.get(str(dedup_nodes[ni]["id"]), 2)
                    positions[ni] = (round(cx + dx, 2), round(cy + dy, 2), round(float(spec.get("z_elevation", 32)) + max(0, 4 - lvl) * 6.0, 2))
                territories.append(
                    {"territory_id": f"terr-dom-{dom}", "label": dom.replace("_", " ").title(), "unit_type": lead_ut, "color": str(eff_types.get(lead_ut, {}).get("color_primary") or "#38BDF8"), "cx": cx, "cy": cy, "radius": round(max(125.0, 44.0 * math.sqrt(len(members)) + 36.0), 1), "count": len(members)}
                )
        elif eff_mode == "graph_layers":
            lvl_groups: dict[str, list[int]] = {lid: [] for lid in GRAPH_LEVEL_IDS}
            for idx, n in enumerate(dedup_nodes):
                lvl_groups.setdefault(classify_node_graph_level(n), []).append(idx)
            active = [lid for lid in GRAPH_LEVEL_IDS if lvl_groups.get(lid)]
            ring_r = 340.0 + min(300.0, math.sqrt(len(dedup_nodes)) * 11.0)
            for b_idx, lid in enumerate(active):
                members = lvl_groups[lid]
                meta = GRAPH_LEVEL_MAP[lid]
                ang = -math.pi * 0.5 + (2.0 * math.pi * b_idx) / max(1, len(active))
                cx = round(math.cos(ang) * (ring_r if len(active) > 1 else 0.0), 2)
                cy = round(math.sin(ang) * (ring_r if len(active) > 1 else 0.0), 2)
                base_z = float(meta["z_elevation"])
                for li, ni in enumerate(members):
                    dx, dy = _pack_formation_offset(li, len(members), "hex", 52.0)
                    positions[ni] = (round(cx + dx, 2), round(cy + dy, 2), base_z)
                territories.append(
                    {"territory_id": f"terr-lvl-{lid}", "label": f"{meta['icon']} {meta['label']}", "graph_level": lid, "unit_type": node_unit_types[members[0]], "color": str(meta["color"]), "cx": cx, "cy": cy, "radius": round(max(125.0, 44.0 * math.sqrt(len(members)) + 36.0), 1), "count": len(members)}
                )
        else:
            groups_3d: dict[str, list[int]] = {}
            for idx, ut in enumerate(node_unit_types):
                groups_3d.setdefault(ut, []).append(idx)
            ordered_3d = sorted(groups_3d.keys(), key=lambda t: (-int(eff_types.get(t, {}).get("priority", 50)), t))
            sphere_r = 360.0 + min(280.0, math.sqrt(len(dedup_nodes)) * 10.0)
            golden = math.pi * (3.0 - math.sqrt(5.0))
            for c_idx, tid in enumerate(ordered_3d):
                members = groups_3d[tid]
                spec = eff_types.get(tid, {})
                if tid == "citadel_root":
                    cx, cy, cz = 0.0, 0.0, 140.0
                else:
                    y_u = 1.0 - (2.0 * (c_idx + 0.5)) / max(1, len(ordered_3d))
                    r_xy = math.sqrt(max(0.0, 1.0 - y_u * y_u))
                    th = c_idx * golden
                    cx, cy, cz = round(math.cos(th) * r_xy * sphere_r, 2), round(math.sin(th) * r_xy * sphere_r, 2), round(y_u * sphere_r * 0.72 + 110.0, 2)
                for li, ni in enumerate(members):
                    phi = li * golden
                    m_rad = 38.0 * math.sqrt(li + 1.0)
                    mz = math.sin(li * 1.15) * min(120.0, m_rad * 0.48)
                    positions[ni] = (round(cx + math.cos(phi) * m_rad, 2), round(cy + math.sin(phi) * m_rad, 2), round(cz + mz, 2))
                territories.append(
                    {"territory_id": f"terr-3d-{tid}", "label": str(spec.get("display_name") or tid), "unit_type": tid, "color": str(spec.get("color_primary") or "#38BDF8"), "cx": cx, "cy": cy, "radius": round(max(100.0, 40.0 * math.sqrt(len(members)) + 30.0), 1), "count": len(members)}
                )

    out_nodes: list[dict[str, Any]] = []
    xs = [p[0] for p in positions] or [0.0]
    ys = [p[1] for p in positions] or [0.0]
    zs = [p[2] for p in positions] or [0.0]
    for idx, n in enumerate(dedup_nodes):
        nid = str(n["id"])
        wx, wy, wz = positions[idx]
        vital_pct, status, mls_locked = _extract_node_vital_and_flags(n)
        out_nodes.append(
            {
                "id": nid,
                "label": str(n.get("label") or nid),
                "kind": str(n.get("kind") or "entity"),
                "domain": str(n.get("domain") or "company_org"),
                "summary": str(n.get("summary") or ""),
                "primary_url": str(n.get("primary_url") or ""),
                "unit_type": node_unit_types[idx],
                "graph_level": classify_node_graph_level(n),
                "tactical_status": classify_tactical_status(n),
                "level_index": levels.get(nid, 2),
                "wx": wx,
                "wy": wy,
                "wz": wz,
                "vital_pct": vital_pct,
                "child_count": len(n.get("drilldown_children") or ()),
                "status": status,
                "mls_locked": mls_locked,
            }
        )

    compact_edges = [[id_to_idx[u], id_to_idx[v], rel] for u, v, rel in edge_pairs_raw]
    return {
        "schema_version": WORLD_MAP_SCHEMA_VERSION,
        "unit_types_schema_version": UNIT_ARCHETYPES_SCHEMA_VERSION,
        "mode": eff_mode,
        "scope": str(scope or ""),
        "node_count": len(out_nodes),
        "edge_count": len(compact_edges),
        "world_bounds": {
            "min_x": round(min(xs) - 160.0, 1), "max_x": round(max(xs) + 160.0, 1),
            "min_y": round(min(ys) - 160.0, 1), "max_y": round(max(ys) + 160.0, 1),
            "min_z": round(min(zs), 1), "max_z": round(max(zs) + 80.0, 1),
        },
        "territories": territories,
        "unit_types": eff_types,
        "unit_counts": unit_counts,
        "nodes": out_nodes,
        "edges": compact_edges,
    }


__all__ = [
    "PROJECTION_GUIDE",
    "PROJECTION_MODES",
    "WORLD_MAP_MODES",
    "WORLD_MAP_SCHEMA_VERSION",
    "build_world_map_layout",
]
