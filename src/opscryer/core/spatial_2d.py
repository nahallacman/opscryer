# SPDX-License-Identifier: Apache-2.0
"""Orthographic 2D World Map layout engine (domain grid, layer bands, radial rings)."""

from __future__ import annotations

import math
from typing import Any, Mapping


WORLD_MAP_2D_SCHEMA_VERSION = "1.0-world-map-2d-standalone"
WORLD_MAP_2D_MODES: tuple[str, ...] = ("domain_grid", "layer_bands", "radial_ring")

_DOMAIN_PALETTE: tuple[str, ...] = (
    "#0ea5e9", "#10b981", "#f59e0b", "#8b5cf6",
    "#ec4899", "#14b8a6", "#6366f1", "#f97316",
)


def _normalize_status(node: Mapping[str, Any]) -> str:
    raw = str(node.get("status") or node.get("health") or "nominal").strip().lower()
    if raw in {"critical", "error", "down", "unhealthy", "degraded_critical", "red"}:
        return "critical"
    if raw in {"warning", "warn", "degraded", "amber", "yellow"}:
        return "warning"
    if raw in {"unknown", "stale", "offline", "unverified"}:
        return "unknown"
    return "nominal"


def _extract_mls_badge(node: Mapping[str, Any]) -> str:
    for key in ("mls", "mls_label", "classification"):
        carrier = node.get(key)
        if isinstance(carrier, Mapping):
            rank = carrier.get("rank", carrier.get("classification_rank"))
            comps = carrier.get("compartments") or []
            if rank is not None or comps:
                comp_str = ",".join(str(c) for c in comps) if isinstance(comps, list) else str(comps)
                return f"R{rank}" + (f" [{comp_str}]" if comp_str else "")
    top_rank = node.get("classification_rank")
    if isinstance(top_rank, int) and not isinstance(top_rank, bool) and top_rank > 0:
        return f"R{top_rank}"
    return ""


def _infer_layer_band(node: Mapping[str, Any]) -> tuple[int, str]:
    explicit = node.get("level_index", node.get("zoom_level"))
    kind = str(node.get("kind") or node.get("type") or "service").strip().lower()
    if isinstance(explicit, int) and not isinstance(explicit, bool):
        clamped = max(0, min(4, explicit))
        labels = ("Executive / Root", "Platform & Control", "Core Services", "Workloads & Data", "Edge & Hardware")
        return clamped, labels[clamped]
    if kind in {"company_root", "root", "organization", "tier"}:
        return 0, "Executive / Root"
    if kind in {"cluster", "control_plane", "identity", "security", "gitops", "gateway"}:
        return 1, "Platform & Control"
    if kind in {"database", "storage", "queue", "cache", "nas"}:
        return 3, "Workloads & Data"
    if kind in {"node", "host", "gpu", "hardware", "device", "workstation"}:
        return 4, "Edge & Hardware"
    return 2, "Core Services"


def _node_entry(node: Mapping[str, Any], domain: str, region_id: str, x: float, y: float, accent: str) -> dict[str, Any]:
    return {
        "id": str(node["id"]),
        "label": str(node.get("label") or node["id"]),
        "kind": str(node.get("kind") or "service"),
        "domain": domain,
        "status": _normalize_status(node),
        "mls_badge": _extract_mls_badge(node),
        "summary": str(node.get("summary") or ""),
        "primary_url": str(node.get("primary_url") or ""),
        "region_id": region_id,
        "x": x,
        "y": y,
        "accent": accent,
    }


def _build_domain_grid_layout(
    nodes: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, float]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for node in nodes:
        dom = str(node.get("domain") or node.get("namespace") or node.get("kind") or "core").strip() or "core"
        grouped.setdefault(dom, []).append(node)

    domain_names = sorted(grouped.keys())
    grid_cols = max(1, math.ceil(math.sqrt(max(1, len(domain_names)))))
    cell_gap_x, cell_gap_y = 48.0, 48.0
    step_x, step_y = 176.0, 78.0
    pad_x, pad_top, pad_bottom = 28.0, 48.0, 26.0

    row_heights: dict[int, float] = {}
    col_widths: dict[int, float] = {}
    region_dims: dict[str, tuple[float, float, int]] = {}
    for idx, dom in enumerate(domain_names):
        members = grouped[dom]
        inner_cols = max(1, min(20, math.ceil(math.sqrt(len(members) * 1.4))))
        inner_rows = max(1, math.ceil(len(members) / inner_cols))
        width = pad_x * 2 + inner_cols * step_x
        height = pad_top + pad_bottom + inner_rows * step_y
        region_dims[dom] = (width, height, inner_cols)
        row_heights[idx // grid_cols] = max(row_heights.get(idx // grid_cols, 0.0), height)
        col_widths[idx % grid_cols] = max(col_widths.get(idx % grid_cols, 0.0), width)

    col_x: dict[int, float] = {}
    cx = 40.0
    for c in range(grid_cols):
        col_x[c] = cx
        cx += col_widths.get(c, 240.0) + cell_gap_x

    total_rows = max(1, math.ceil(len(domain_names) / grid_cols))
    row_y: dict[int, float] = {}
    cy = 40.0
    for r in range(total_rows):
        row_y[r] = cy
        cy += row_heights.get(r, 180.0) + cell_gap_y

    region_boxes: list[dict[str, Any]] = []
    positioned: list[dict[str, Any]] = []
    for idx, dom in enumerate(domain_names):
        rx, ry = round(col_x[idx % grid_cols], 1), round(row_y[idx // grid_cols], 1)
        rw, rh, inner_cols = region_dims[dom]
        accent = _DOMAIN_PALETTE[idx % len(_DOMAIN_PALETTE)]
        members = sorted(grouped[dom], key=lambda item: str(item.get("id") or ""))
        region_boxes.append(
            {"id": f"region:{dom}", "label": dom, "x": rx, "y": ry, "width": round(rw, 1), "height": round(rh, 1), "accent": accent, "node_count": len(members)}
        )
        for m_idx, node in enumerate(members):
            nx = round(rx + pad_x + (m_idx % inner_cols + 0.5) * step_x, 1)
            ny = round(ry + pad_top + (m_idx // inner_cols + 0.5) * step_y, 1)
            positioned.append(_node_entry(node, dom, f"region:{dom}", nx, ny, accent))

    return positioned, region_boxes, {"width": round(max(920.0, cx), 1), "height": round(max(560.0, cy), 1)}


def _build_layer_bands_layout(
    nodes: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, float]]:
    bands: dict[int, tuple[str, list[dict[str, Any]]]] = {}
    for node in nodes:
        b_idx, b_label = _infer_layer_band(node)
        bands.setdefault(b_idx, (b_label, []))[1].append(node)

    band_keys = sorted(bands.keys())
    step_x, band_h, gap_y = 188.0, 112.0, 32.0
    max_cols = max((len(bands[k][1]) for k in band_keys), default=1)
    band_w = max(840.0, 80.0 + max_cols * step_x)
    region_boxes: list[dict[str, Any]] = []
    positioned: list[dict[str, Any]] = []
    cursor_y = 36.0

    for order_idx, b_idx in enumerate(band_keys):
        b_label, members = bands[b_idx]
        members = sorted(members, key=lambda item: str(item.get("id") or ""))
        accent = _DOMAIN_PALETTE[order_idx % len(_DOMAIN_PALETTE)]
        region_boxes.append(
            {"id": f"band:{b_idx}", "label": f"L{b_idx} · {b_label}", "x": 36.0, "y": round(cursor_y, 1), "width": round(band_w, 1), "height": round(band_h, 1), "accent": accent, "node_count": len(members)}
        )
        start_x = 36.0 + (band_w - len(members) * step_x) / 2.0 + step_x / 2.0
        for m_idx, node in enumerate(members):
            positioned.append(
                _node_entry(node, str(node.get("domain") or "core"), f"band:{b_idx}", round(start_x + m_idx * step_x, 1), round(cursor_y + band_h * 0.60, 1), accent)
            )
        cursor_y += band_h + gap_y

    return positioned, region_boxes, {"width": round(band_w + 72.0, 1), "height": round(max(560.0, cursor_y + 24.0), 1)}


def _build_radial_ring_layout(
    nodes: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, float]]:
    ordered = sorted(nodes, key=lambda item: (_infer_layer_band(item)[0], str(item.get("id") or "")))
    cx, cy = 540.0, 360.0
    if not ordered:
        return [], [], {"width": 1080.0, "height": 720.0}

    positioned: list[dict[str, Any]] = []
    region_boxes: list[dict[str, Any]] = []
    ring_step, max_r = 155.0, 180.0
    idx, ring = 0, 0
    while idx < len(ordered):
        cap = 1 if ring == 0 else max(6, ring * 8)
        chunk = ordered[idx : idx + cap]
        radius = 0.0 if ring == 0 else ring * ring_step
        max_r = max(max_r, radius + 120.0)
        accent = _DOMAIN_PALETTE[ring % len(_DOMAIN_PALETTE)]
        region_boxes.append(
            {"id": f"ring:{ring}", "label": f"Ring {ring}", "x": round(cx - max(90.0, radius), 1), "y": round(cy - max(90.0, radius), 1), "width": round(max(180.0, radius * 2.0), 1), "height": round(max(180.0, radius * 2.0), 1), "accent": accent, "node_count": len(chunk)}
        )
        for j, node in enumerate(chunk):
            angle = (2.0 * math.pi * j) / max(1, len(chunk)) - math.pi / 2.0
            positioned.append(
                _node_entry(node, str(node.get("domain") or "core"), f"ring:{ring}", round(cx + radius * math.cos(angle), 1), round(cy + radius * math.sin(angle), 1), accent)
            )
        idx += cap
        ring += 1

    shift_x, shift_y = max(0.0, max_r - cx + 40.0), max(0.0, max_r - cy + 40.0)
    if shift_x > 0.0 or shift_y > 0.0:
        for item in positioned:
            item["x"] = round(item["x"] + shift_x, 1)
            item["y"] = round(item["y"] + shift_y, 1)
        for box in region_boxes:
            box["x"] = round(box["x"] + shift_x, 1)
            box["y"] = round(box["y"] + shift_y, 1)

    return positioned, region_boxes, {"width": round((cx + shift_x) * 2.0, 1), "height": round((cy + shift_y) * 2.0, 1)}


def build_2d_world_map_layout(
    catalog: Mapping[str, Any] | None,
    *,
    mode: str = "domain_grid",
    scope: str = "",
) -> dict[str, Any]:
    """Build a pure orthographic 2D World Map layout decoupled from 2.5D/3D projection."""
    if mode not in WORLD_MAP_2D_MODES:
        raise ValueError(f"Unsupported 2D world map mode '{mode}'. Permitted: {', '.join(WORLD_MAP_2D_MODES)}")
    cat = catalog if isinstance(catalog, Mapping) else {}
    raw_nodes = [dict(n) for n in (cat.get("nodes") or []) if isinstance(n, Mapping) and n.get("id")]
    raw_edges = [dict(e) for e in (cat.get("edges") or []) if isinstance(e, Mapping)]

    if mode == "layer_bands":
        nodes_2d, regions, bounds = _build_layer_bands_layout(raw_nodes)
    elif mode == "radial_ring":
        nodes_2d, regions, bounds = _build_radial_ring_layout(raw_nodes)
    else:
        nodes_2d, regions, bounds = _build_domain_grid_layout(raw_nodes)

    node_ids = {n["id"] for n in nodes_2d}
    edges_2d = [
        {"source": str(e.get("source") or ""), "target": str(e.get("target") or ""), "relation": str(e.get("relation") or e.get("type") or "relates_to")}
        for e in raw_edges
        if str(e.get("source") or "") in node_ids and str(e.get("target") or "") in node_ids
    ]
    status_counts = {"nominal": 0, "warning": 0, "critical": 0, "unknown": 0}
    for n in nodes_2d:
        status_counts[n["status"]] = status_counts.get(n["status"], 0) + 1

    result: dict[str, Any] = {
        "schema_version": WORLD_MAP_2D_SCHEMA_VERSION,
        "engine": "standalone_2d_orthographic",
        "mode": mode,
        "available_modes": list(WORLD_MAP_2D_MODES),
        "scope": str(scope or ""),
        "bounds": bounds,
        "summary": {"node_count": len(nodes_2d), "edge_count": len(edges_2d), "region_count": len(regions), "status_counts": status_counts},
        "regions": regions,
        "nodes": nodes_2d,
        "edges": edges_2d,
        "spatial_3d_route": "/world-map",
    }
    if isinstance(cat.get("security_posture"), Mapping):
        result["security_posture"] = dict(cat["security_posture"])
    return result


__all__ = ["WORLD_MAP_2D_MODES", "WORLD_MAP_2D_SCHEMA_VERSION", "build_2d_world_map_layout"]
