# SPDX-License-Identifier: Apache-2.0
"""Dynamic Spatial Graph unit archetypes, vector SVG schematics, and strict geometry sanitizer."""

from __future__ import annotations

from copy import deepcopy
import math
import re
import threading
from typing import Any, Mapping
import xml.etree.ElementTree as ET


UNIT_ARCHETYPES_SCHEMA_VERSION = "1.0-world-map-unit-types"
MAX_CUSTOM_UNIT_TYPES = 64
MAX_SVG_BYTES = 16_384
MAX_SVG_ELEMENTS = 64
MAX_SVG_DEPTH = 6
MAX_ICON_LAYERS = 16

_VALID_TYPE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,47}$")
_VALID_SILHOUETTE_RE = re.compile(r"^[a-z0-9_-]{1,48}$")
_VALID_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
_VALID_SVG_HEX_RE = re.compile(r"^#(?:[0-9A-Fa-f]{3}|[0-9A-Fa-f]{4}|[0-9A-Fa-f]{6}|[0-9A-Fa-f]{8})$")
_VALID_PATH_D_RE = re.compile(r"^[0-9eE.,+\-\sMmLlHhVvCcSsQqTtAaZz]{1,2048}$")
_VALID_POINTS_RE = re.compile(r"^[0-9eE.,+\-\s]{1,1024}$")
_XML_DECL_RE = re.compile(
    r"^\s*<\?xml\s+version=['\"][0-9.]+['\"](?:\s+encoding=['\"][A-Za-z0-9._-]+['\"])?\s*\?>",
    re.IGNORECASE,
)

_SAFE_SVG_TAGS = frozenset({"svg", "g", "path", "circle", "rect", "ellipse", "line", "polygon", "polyline"})
_SAFE_SVG_NAMESPACES = frozenset({"", "http://www.w3.org/2000/svg"})
_FORBIDDEN_SVG_ATTRS = frozenset(
    {"href", "style", "filter", "clip-path", "mask", "src", "srcdoc", "action", "formaction", "base", "attributename"}
)
_SAFE_SVG_COLOR_NAMES = frozenset(
    {
        "none", "transparent", "currentcolor", "white", "black", "cyan", "gold", "amber", "red",
        "green", "blue", "purple", "teal", "indigo", "sky", "emerald", "slate", "gray", "grey",
        "orange", "yellow", "pink",
    }
)
_SAFE_ICON_SHAPES = frozenset(
    {"hex", "circle", "ring", "diamond", "rect", "star", "shield", "triangle", "cross", "pill", "path"}
)
_VALID_FORMATIONS = frozenset({"ring", "grid", "hex", "orbital"})
_VALID_OVERLAYS = frozenset({"health_bar", "child_count", "alert_pulse", "dependency_beam", "mls_badge"})
_FORBIDDEN_SVG_SUBSTRINGS = (
    "<!", "<script", "<foreignobject", "javascript:", "vbscript:", "data:", "url(", "@import", "expression(",
)
_DEFAULT_OVERLAYS = ["health_bar", "child_count", "alert_pulse"]


def _mk_builtin(
    tid: str,
    name: str,
    cat: str,
    c1: str,
    c2: str,
    scale: float,
    z: int,
    form: str,
    prio: int,
    sil: str,
    kinds: list[str],
    doms: list[str],
    prefixes: list[str],
    layers: list[dict[str, Any]],
    overlays: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "type_id": tid, "display_name": name, "category": cat, "color_primary": c1, "color_accent": c2,
        "unit_scale": scale, "z_elevation": z, "formation": form, "priority": prio, "silhouette": sil,
        "match_kinds": kinds, "match_domains": doms, "match_prefixes": prefixes,
        "minor_overlays": list(overlays or _DEFAULT_OVERLAYS), "builtin": True, "icon_layers": layers,
    }


BUILTIN_UNIT_TYPES: dict[str, dict[str, Any]] = {
    "citadel_root": _mk_builtin(
        "citadel_root", "System Root", "command", "#38BDF8", "#F59E0B", 1.45, 90, "ring", 100, "root_hub",
        ["company_root"], [], ["root-", "cluster-home"],
        [
            {"shape": "hex", "cx": 32, "cy": 32, "r": 27, "fill": "#0B1222", "stroke": "#38BDF8", "stroke_width": 2.8},
            {"shape": "ring", "cx": 32, "cy": 32, "r": 18, "stroke": "#F59E0B", "stroke_width": 2.0},
            {"shape": "diamond", "cx": 32, "cy": 32, "r": 9, "fill": "#F59E0B", "stroke": "#FEF3C7", "stroke_width": 1.2},
        ],
        ["health_bar", "child_count", "alert_pulse", "dependency_beam"],
    ),
    "guild_team": _mk_builtin(
        "guild_team", "Engineering Team", "org", "#60A5FA", "#93C5FD", 1.2, 65, "hex", 90, "team_mesh",
        ["company_team", "team", "group", "department"], [], ["team-", "dept-", "pillar-"],
        [
            {"shape": "hex", "cx": 32, "cy": 32, "r": 24, "fill": "#0F1E3A", "stroke": "#60A5FA", "stroke_width": 2.4},
            {"shape": "triangle", "cx": 32, "cy": 33, "r": 13, "fill": "#1D4ED8", "stroke": "#93C5FD", "stroke_width": 1.6},
        ],
    ),
    "ai_construct": _mk_builtin(
        "ai_construct", "AI Agent Runtime", "ai", "#22C55E", "#86EFAC", 1.1, 58, "orbital", 85, "agent_core",
        ["ai_agent_unit"], ["ai_agents"], ["unit-", "swarm-"],
        [
            {"shape": "ring", "cx": 32, "cy": 32, "r": 24, "stroke": "#22C55E", "stroke_width": 2.4},
            {"shape": "diamond", "cx": 32, "cy": 32, "r": 16, "fill": "#052E16", "stroke": "#86EFAC", "stroke_width": 2.0},
            {"shape": "circle", "cx": 32, "cy": 32, "r": 6.5, "fill": "#22C55E"},
        ],
        ["health_bar", "child_count", "alert_pulse", "dependency_beam"],
    ),
    "forge_project": _mk_builtin(
        "forge_project", "Project Repository", "code", "#A855F7", "#D8B4FE", 1.05, 48, "grid", 80, "repo_module",
        ["engineering_project", "backstage_component", "cli_tool"], ["company_org"], ["proj-", "tool-", "portal-"],
        [
            {"shape": "rect", "cx": 32, "cy": 32, "w": 40, "h": 34, "fill": "#1E1035", "stroke": "#A855F7", "stroke_width": 2.4},
            {"shape": "diamond", "cx": 32, "cy": 32, "r": 11, "fill": "#7E22CE", "stroke": "#D8B4FE", "stroke_width": 1.5},
        ],
    ),
    "k8s_nexus": _mk_builtin(
        "k8s_nexus", "Cluster Workload", "cluster", "#06B6D4", "#67E8F9", 1.05, 30, "hex", 75, "cluster_hex",
        ["kubernetes_deployment", "k8s_deployment", "k8s_namespace", "kubernetes_namespace", "service"],
        ["deployments_k8s"], ["deploy-", "k8s/Deployment", "k8s/Namespace"],
        [
            {"shape": "hex", "cx": 32, "cy": 32, "r": 24, "fill": "#082F49", "stroke": "#06B6D4", "stroke_width": 2.4},
            {"shape": "ring", "cx": 32, "cy": 32, "r": 15, "stroke": "#67E8F9", "stroke_width": 2.0},
            {"shape": "circle", "cx": 32, "cy": 32, "r": 6.5, "fill": "#22D3EE"},
        ],
    ),
    "gateway_sentinel": _mk_builtin(
        "gateway_sentinel", "Ingress Gateway", "network", "#818CF8", "#C7D2FE", 0.98, 42, "ring", 72, "ingress_prism",
        ["kubernetes_ingress", "kubernetes_service"], [], ["ing-", "svc-", "k8s/Ingress", "k8s/Service"],
        [
            {"shape": "ring", "cx": 32, "cy": 32, "r": 23, "fill": "#1E1B4B", "stroke": "#818CF8", "stroke_width": 2.4},
            {"shape": "cross", "cx": 32, "cy": 32, "r": 15, "stroke": "#C7D2FE", "stroke_width": 2.2},
        ],
        ["health_bar", "child_count", "dependency_beam"],
    ),
    "codex_process": _mk_builtin(
        "codex_process", "Operating Process", "process", "#14B8A6", "#5EEAD4", 0.95, 38, "grid", 70, "workflow_dag",
        ["operational_process"], ["processes_workflows", "security_governance"], ["proc-"],
        [
            {"shape": "pill", "cx": 32, "cy": 32, "w": 42, "h": 30, "fill": "#042F2E", "stroke": "#14B8A6", "stroke_width": 2.2},
            {"shape": "rect", "cx": 32, "cy": 32, "w": 22, "h": 4, "fill": "#5EEAD4"},
        ],
        ["health_bar", "child_count", "mls_badge"],
    ),
    "knowledge_tome": _mk_builtin(
        "knowledge_tome", "Runbook & Spec", "knowledge", "#0EA5E9", "#7DD3FC", 0.92, 34, "grid", 65, "spec_blueprint",
        ["knowledge_article"], [], ["kb-"],
        [
            {"shape": "rect", "cx": 32, "cy": 32, "w": 36, "h": 42, "fill": "#0C4A6E", "stroke": "#0EA5E9", "stroke_width": 2.2},
            {"shape": "diamond", "cx": 36, "cy": 32, "r": 7, "fill": "#38BDF8"},
        ],
        ["health_bar", "child_count", "mls_badge"],
    ),
    "compute_reactor": _mk_builtin(
        "compute_reactor", "Compute & GPU Node", "hardware", "#F59E0B", "#FDE68A", 1.1, 12, "hex", 60, "compute_blade",
        ["physical_hardware", "hardware_node"], ["hardware_topology"], ["hw-", "k8s/Node"],
        [
            {"shape": "hex", "cx": 32, "cy": 32, "r": 25, "fill": "#271705", "stroke": "#F59E0B", "stroke_width": 2.4},
            {"shape": "ring", "cx": 32, "cy": 32, "r": 16, "stroke": "#FDE68A", "stroke_width": 2.0},
            {"shape": "circle", "cx": 32, "cy": 32, "r": 6.5, "fill": "#FBBF24"},
        ],
    ),
    "k8s_pod": _mk_builtin(
        "k8s_pod", "Workload Pod", "cluster", "#10B981", "#6EE7B7", 0.85, 18, "grid", 55, "pod_container",
        ["kubernetes_pod", "k8s_pod"], [], ["pod-", "k8s/Pod"],
        [
            {"shape": "hex", "cx": 32, "cy": 32, "r": 21, "fill": "#022C22", "stroke": "#10B981", "stroke_width": 2.2},
            {"shape": "circle", "cx": 32, "cy": 32, "r": 9, "fill": "#34D399", "stroke": "#A7F3D0", "stroke_width": 1.4},
        ],
    ),
}

_CUSTOM_UNIT_TYPES_LOCK = threading.Lock()
_CUSTOM_UNIT_TYPES: dict[str, dict[str, Any]] = {}


def _strip_ns(tag: str) -> str:
    text = str(tag or "").strip()
    if "}" in text:
        text = text.rsplit("}", 1)[1]
    elif ":" in text:
        text = text.rsplit(":", 1)[1]
    return text.lower()


def _parse_finite_float(raw: Any, label: str, *, min_val: float | None = None, max_val: float | None = None) -> float:
    if isinstance(raw, bool):
        raise ValueError(f"Boolean SVG/icon value rejected for '{label}'")
    try:
        val = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid numeric SVG/icon value for '{label}'") from exc
    if not math.isfinite(val):
        raise ValueError(f"Non-finite SVG/icon value for '{label}'")
    if min_val is not None and val < min_val:
        raise ValueError(f"Value for '{label}' below minimum {min_val}")
    if max_val is not None and val > max_val:
        raise ValueError(f"Value for '{label}' exceeds maximum {max_val}")
    return round(val, 3)


def _validate_color(raw: Any, *, default: str | None = None) -> str | None:
    if raw is None or raw == "":
        return default
    text = str(raw).strip()
    if _VALID_SVG_HEX_RE.match(text):
        return text.upper() if len(text) == 7 else text
    if text.lower() in _SAFE_SVG_COLOR_NAMES:
        return text.lower()
    raise ValueError(f"Unsupported color specification: {text[:32]}")


def _validate_view_box(raw: Any) -> list[float]:
    if not raw:
        return [0.0, 0.0, 64.0, 64.0]
    parts = re.split(r"[\s,]+", str(raw).strip())
    if len(parts) != 4:
        raise ValueError("SVG viewBox must contain exactly 4 numbers")
    return [
        _parse_finite_float(parts[0], "viewBox.x", min_val=-4096, max_val=4096),
        _parse_finite_float(parts[1], "viewBox.y", min_val=-4096, max_val=4096),
        _parse_finite_float(parts[2], "viewBox.width", min_val=1.0, max_val=4096),
        _parse_finite_float(parts[3], "viewBox.height", min_val=1.0, max_val=4096),
    ]


def _validate_svg_points(raw: str) -> list[float]:
    text = str(raw or "").strip()
    if not text or not _VALID_POINTS_RE.match(text):
        raise ValueError("Invalid SVG polygon/polyline points attribute")
    nums = [_parse_finite_float(tok, "points", min_val=-4096, max_val=4096) for tok in re.split(r"[\s,]+", text) if tok]
    if len(nums) < 4 or len(nums) % 2 != 0:
        raise ValueError("SVG points attribute must contain even coordinate pairs (>= 4 values)")
    return nums


def sanitize_custom_svg(raw_svg: str) -> dict[str, Any]:
    """Parse and sanitize custom SVG into pure geometric Canvas primitives (zero DOM HTML)."""
    if not isinstance(raw_svg, str) or not raw_svg.strip():
        raise ValueError("SVG markup must be a non-empty string")
    if len(raw_svg.encode("utf-8", errors="strict")) > MAX_SVG_BYTES:
        raise ValueError(f"SVG markup exceeds {MAX_SVG_BYTES} byte limit")
    if any((ord(ch) < 32 and ch not in ("\t", "\n", "\r")) or ord(ch) == 127 for ch in raw_svg):
        raise ValueError("SVG contains disallowed control characters")
    lowered = raw_svg.lower()
    for bad in _FORBIDDEN_SVG_SUBSTRINGS:
        if bad in lowered:
            raise ValueError(f"SVG contains forbidden construct: {bad}")
    # Reject XML processing instructions (e.g. <?xml-stylesheet?>) except a single plain leading <?xml ...?> header.
    if "<?" in raw_svg:
        decl_match = _XML_DECL_RE.match(raw_svg)
        if decl_match is None or raw_svg.count("<?") > 1:
            raise ValueError("SVG contains disallowed XML processing instruction")
    try:
        root = ET.fromstring(raw_svg)
    except ET.ParseError as exc:
        raise ValueError("Malformed SVG XML markup") from exc
    if _strip_ns(root.tag) != "svg":
        raise ValueError("Root element of custom icon must be <svg>")

    view_box = _validate_view_box(root.attrib.get("viewBox"))
    primitives: list[dict[str, Any]] = []
    elem_count = 0

    def _walk(node: ET.Element, depth: int, inherited: dict[str, Any]) -> None:
        nonlocal elem_count
        if depth > MAX_SVG_DEPTH:
            raise ValueError(f"SVG nesting depth exceeds limit ({MAX_SVG_DEPTH})")
        if node.tag.startswith("{"):
            ns_uri = node.tag[1:].split("}", 1)[0]
            if ns_uri not in _SAFE_SVG_NAMESPACES:
                raise ValueError(f"Disallowed SVG XML namespace '{ns_uri}'")
        tag = _strip_ns(node.tag)
        if tag not in _SAFE_SVG_TAGS:
            raise ValueError(f"Disallowed SVG element <{tag}>")
        if (node.text and node.text.strip()) or (node.tail and node.tail.strip()):
            raise ValueError(f"Disallowed text content inside geometric SVG element <{tag}>")
        elem_count += 1
        if elem_count > MAX_SVG_ELEMENTS:
            raise ValueError(f"SVG element count exceeds limit ({MAX_SVG_ELEMENTS})")
        for attr_key, attr_val in node.attrib.items():
            local_attr = _strip_ns(attr_key)
            if local_attr.startswith("on") or local_attr in _FORBIDDEN_SVG_ATTRS:
                raise ValueError(f"Disallowed SVG attribute '{local_attr}'")
            if ":" in attr_key and attr_key.lower().endswith(":href"):
                raise ValueError("Disallowed SVG xlink:href attribute")
            # Re-check XML-entity-decoded attribute values against forbidden active-content substrings.
            decoded_val = str(attr_val or "").lower()
            for bad in _FORBIDDEN_SVG_SUBSTRINGS:
                if bad in decoded_val:
                    raise ValueError(f"SVG attribute '{local_attr}' contains forbidden construct: {bad}")

        style = dict(inherited)
        if "fill" in node.attrib:
            style["fill"] = _validate_color(node.attrib["fill"], default="none")
        if "stroke" in node.attrib:
            style["stroke"] = _validate_color(node.attrib["stroke"], default="none")
        if "stroke-width" in node.attrib:
            style["stroke_width"] = _parse_finite_float(node.attrib["stroke-width"], "stroke-width", min_val=0.0, max_val=64.0)
        if "opacity" in node.attrib:
            style["opacity"] = _parse_finite_float(node.attrib["opacity"], "opacity", min_val=0.0, max_val=1.0)

        if tag == "path":
            d_val = str(node.attrib.get("d") or "").strip()
            if not d_val or not _VALID_PATH_D_RE.match(d_val):
                raise ValueError("Invalid or empty SVG <path d> geometry")
            primitives.append({"tag": "path", "d": d_val, **style})
        elif tag == "circle":
            primitives.append({"tag": "circle", "cx": _parse_finite_float(node.attrib.get("cx", 0), "cx", min_val=-4096, max_val=4096), "cy": _parse_finite_float(node.attrib.get("cy", 0), "cy", min_val=-4096, max_val=4096), "r": _parse_finite_float(node.attrib.get("r", 1), "r", min_val=0.1, max_val=4096), **style})
        elif tag == "rect":
            primitives.append({"tag": "rect", "x": _parse_finite_float(node.attrib.get("x", 0), "x", min_val=-4096, max_val=4096), "y": _parse_finite_float(node.attrib.get("y", 0), "y", min_val=-4096, max_val=4096), "w": _parse_finite_float(node.attrib.get("width", 1), "width", min_val=0.1, max_val=4096), "h": _parse_finite_float(node.attrib.get("height", 1), "height", min_val=0.1, max_val=4096), "rx": _parse_finite_float(node.attrib.get("rx", 0), "rx", min_val=0.0, max_val=512), **style})
        elif tag == "ellipse":
            primitives.append({"tag": "ellipse", "cx": _parse_finite_float(node.attrib.get("cx", 0), "cx", min_val=-4096, max_val=4096), "cy": _parse_finite_float(node.attrib.get("cy", 0), "cy", min_val=-4096, max_val=4096), "rx": _parse_finite_float(node.attrib.get("rx", 1), "rx", min_val=0.1, max_val=4096), "ry": _parse_finite_float(node.attrib.get("ry", 1), "ry", min_val=0.1, max_val=4096), **style})
        elif tag == "line":
            primitives.append({"tag": "line", "x1": _parse_finite_float(node.attrib.get("x1", 0), "x1", min_val=-4096, max_val=4096), "y1": _parse_finite_float(node.attrib.get("y1", 0), "y1", min_val=-4096, max_val=4096), "x2": _parse_finite_float(node.attrib.get("x2", 0), "x2", min_val=-4096, max_val=4096), "y2": _parse_finite_float(node.attrib.get("y2", 0), "y2", min_val=-4096, max_val=4096), **style})
        elif tag in {"polygon", "polyline"}:
            primitives.append({"tag": tag, "points": _validate_svg_points(node.attrib.get("points", "")), **style})

        for child in list(node):
            _walk(child, depth + 1, style)

    _walk(root, 0, {})
    if not primitives:
        raise ValueError("Custom SVG must contain at least one visible geometry primitive")
    return {"view_box": view_box, "primitives": primitives, "element_count": len(primitives)}


def _validate_icon_layer(layer: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(layer, Mapping):
        raise ValueError("Each icon layer must be an object")
    shape = str(layer.get("shape") or "").strip().lower()
    if shape not in _SAFE_ICON_SHAPES:
        raise ValueError(f"Unsupported icon layer shape '{shape}'")
    out: dict[str, Any] = {
        "shape": shape,
        "cx": _parse_finite_float(layer.get("cx", 32), "cx", min_val=0, max_val=64),
        "cy": _parse_finite_float(layer.get("cy", 32), "cy", min_val=0, max_val=64),
    }
    for key, lo, hi in (("r", 1, 32), ("w", 1, 64), ("h", 1, 64), ("stroke_width", 0.2, 10.0), ("opacity", 0.05, 1.0)):
        if key in layer:
            out[key] = _parse_finite_float(layer[key], key, min_val=lo, max_val=hi)
    for col_k in ("fill", "stroke"):
        if col_k in layer and layer[col_k] is not None:
            out[col_k] = _validate_color(layer[col_k])
    if shape == "path":
        d_val = str(layer.get("d") or "").strip()
        if not d_val or not _VALID_PATH_D_RE.match(d_val):
            raise ValueError("Icon layer with shape='path' requires a valid SVG path 'd'")
        out["d"] = d_val
    return out


def _sanitize_str_list(raw: Any, *, field: str, max_items: int = 32, max_len: int = 64) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"'{field}' must be a list of strings")
    items: list[str] = []
    for entry in raw[:max_items]:
        text = str(entry or "").strip()
        if not text or len(text) > max_len or any(ord(c) < 32 or ord(c) == 127 for c in text):
            raise ValueError(f"Invalid item in '{field}'")
        if text not in items:
            items.append(text)
    return items


def validate_and_normalize_unit_type(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalize a custom Unit Type definition for World Map rendering."""
    if not isinstance(payload, Mapping):
        raise ValueError("Unit type payload must be a JSON object")
    type_id = str(payload.get("type_id") or "").strip().lower()
    if not _VALID_TYPE_ID_RE.match(type_id):
        raise ValueError("type_id must match ^[a-z0-9][a-z0-9_-]{1,47}$")
    display_name = " ".join(str(payload.get("display_name") or "").split())
    if not display_name or len(display_name) > 64 or any(ord(c) < 32 or ord(c) == 127 for c in display_name):
        raise ValueError("display_name must be 1..64 printable characters")
    category = str(payload.get("category") or "custom").strip().lower()
    if not re.fullmatch(r"[a-z0-9_-]{1,32}", category):
        raise ValueError("category must match ^[a-z0-9_-]{1,32}$")
    color_primary = str(payload.get("color_primary") or "#38BDF8").strip()
    color_accent = str(payload.get("color_accent") or "#F59E0B").strip()
    if not _VALID_HEX_COLOR_RE.match(color_primary) or not _VALID_HEX_COLOR_RE.match(color_accent):
        raise ValueError("color_primary and color_accent must be #RRGGBB hex colors")

    unit_scale = _parse_finite_float(payload.get("unit_scale", 1.0), "unit_scale", min_val=0.5, max_val=2.5)
    z_elevation = int(_parse_finite_float(payload.get("z_elevation", 36), "z_elevation", min_val=0, max_val=200))
    formation = str(payload.get("formation") or "hex").strip().lower()
    if formation not in _VALID_FORMATIONS:
        raise ValueError(f"formation must be one of {sorted(_VALID_FORMATIONS)}")
    priority = int(_parse_finite_float(payload.get("priority", 82), "priority", min_val=0, max_val=100))

    raw_overlays = payload.get("minor_overlays")
    minor_overlays = list(_DEFAULT_OVERLAYS) if raw_overlays is None else _sanitize_str_list(raw_overlays, field="minor_overlays", max_items=8)
    for ov in minor_overlays:
        if ov not in _VALID_OVERLAYS:
            raise ValueError(f"Unsupported minor overlay '{ov}'")

    raw_layers = payload.get("icon_layers") or []
    if not isinstance(raw_layers, (list, tuple)) or len(raw_layers) > MAX_ICON_LAYERS:
        raise ValueError(f"icon_layers must be a list of at most {MAX_ICON_LAYERS} items")
    icon_layers = [_validate_icon_layer(layer) for layer in raw_layers]

    svg_spec: dict[str, Any] | None = None
    raw_svg = payload.get("custom_svg")
    if raw_svg is not None and str(raw_svg).strip():
        svg_spec = sanitize_custom_svg(str(raw_svg))
    if not icon_layers and svg_spec is None:
        icon_layers = [
            {"shape": "hex", "cx": 32.0, "cy": 32.0, "r": 24.0, "fill": "#0F172A", "stroke": color_primary.upper(), "stroke_width": 2.6},
            {"shape": "diamond", "cx": 32.0, "cy": 32.0, "r": 12.0, "fill": color_accent.upper()},
        ]

    silhouette = str(payload.get("silhouette") or ("custom_svg" if svg_spec else "custom_layered")).strip().lower()
    if not _VALID_SILHOUETTE_RE.fullmatch(silhouette):
        raise ValueError("silhouette must match ^[a-z0-9_-]{1,48}$")

    return {
        "type_id": type_id, "display_name": display_name, "category": category,
        "color_primary": color_primary.upper(), "color_accent": color_accent.upper(),
        "unit_scale": unit_scale, "z_elevation": z_elevation, "formation": formation, "priority": priority,
        "silhouette": silhouette,
        "match_kinds": _sanitize_str_list(payload.get("match_kinds"), field="match_kinds"),
        "match_domains": _sanitize_str_list(payload.get("match_domains"), field="match_domains"),
        "match_prefixes": _sanitize_str_list(payload.get("match_prefixes"), field="match_prefixes"),
        "minor_overlays": minor_overlays, "builtin": False, "icon_layers": icon_layers,
        **({"svg_spec": svg_spec} if svg_spec is not None else {}),
    }


def list_unit_types() -> dict[str, dict[str, Any]]:
    merged = deepcopy(BUILTIN_UNIT_TYPES)
    with _CUSTOM_UNIT_TYPES_LOCK:
        for tid, spec in _CUSTOM_UNIT_TYPES.items():
            merged[tid] = deepcopy(spec)
    return merged


def upsert_custom_unit_type(payload: Mapping[str, Any]) -> dict[str, Any]:
    normalized = validate_and_normalize_unit_type(payload)
    tid = normalized["type_id"]
    with _CUSTOM_UNIT_TYPES_LOCK:
        if tid not in _CUSTOM_UNIT_TYPES and len(_CUSTOM_UNIT_TYPES) >= MAX_CUSTOM_UNIT_TYPES:
            raise ValueError(f"Custom unit type limit ({MAX_CUSTOM_UNIT_TYPES}) reached")
        _CUSTOM_UNIT_TYPES[tid] = deepcopy(normalized)
    return deepcopy(normalized)


def delete_custom_unit_type(type_id: str) -> bool:
    with _CUSTOM_UNIT_TYPES_LOCK:
        return _CUSTOM_UNIT_TYPES.pop(str(type_id or "").strip().lower(), None) is not None


def reset_custom_unit_types() -> None:
    with _CUSTOM_UNIT_TYPES_LOCK:
        _CUSTOM_UNIT_TYPES.clear()


def resolve_node_unit_type(
    node: Mapping[str, Any],
    unit_types: Mapping[str, Mapping[str, Any]],
    node_overrides: Mapping[str, str] | None = None,
) -> str:
    """Deterministically resolve a Knowledge Graph node's World Map Unit Type."""
    nid = str(node.get("id") or "")
    if node_overrides and nid in node_overrides and node_overrides[nid] in unit_types:
        return str(node_overrides[nid])
    alias_map = {
        "system_root": "citadel_root", "team_unit": "guild_team",
        "project_repo": "forge_project", "cluster_workload": "k8s_nexus",
    }
    explicit = alias_map.get(str(node.get("unit_type") or "").strip().lower(), str(node.get("unit_type") or "").strip().lower())
    if explicit and explicit in unit_types:
        return explicit

    kind = str(node.get("kind") or "").strip().lower()
    domain = str(node.get("domain") or "").strip().lower()
    rkind = str(node.get("resource_kind") or (node.get("resource") or {}).get("kind") or "").strip().lower()
    nid_low = nid.lower()
    best_id = "forge_project" if "forge_project" in unit_types else next(iter(unit_types), "citadel_root")
    best_score = -1
    for tid, spec in unit_types.items():
        score = 0
        if any(nid_low.startswith(str(p).lower()) for p in (spec.get("match_prefixes") or ())):
            score += 5
        kinds = {str(k).lower() for k in (spec.get("match_kinds") or ())}
        if kind in kinds or (rkind and (f"k8s_{rkind}" in kinds or f"kubernetes_{rkind}" in kinds)):
            score += 4
        if domain in {str(d).lower() for d in (spec.get("match_domains") or ())}:
            score += 1
        if score <= 0:
            continue
        total = score * 1000 + (0 if spec.get("builtin") else 200) + int(spec.get("priority", 50))
        if total > best_score:
            best_score, best_id = total, tid
    return best_id


__all__ = [
    "BUILTIN_UNIT_TYPES",
    "MAX_CUSTOM_UNIT_TYPES",
    "UNIT_ARCHETYPES_SCHEMA_VERSION",
    "delete_custom_unit_type",
    "list_unit_types",
    "reset_custom_unit_types",
    "resolve_node_unit_type",
    "sanitize_custom_svg",
    "upsert_custom_unit_type",
    "validate_and_normalize_unit_type",
]
