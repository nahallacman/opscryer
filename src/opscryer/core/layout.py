# SPDX-License-Identifier: Apache-2.0
"""Central Workspace Layout, Feature Sets, and Composable Widget Registry for OpsCryer v2."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit


WORKSPACE_LAYOUT_SCHEMA_VERSION = "2.1-workspace-layout"

WIDGET_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "id": "service_nav_bar",
        "label": "Service Launch Bar",
        "category": "top_rows",
        "default_slot": "top_nav",
        "allowed_slots": ["top_nav"],
        "description": "1-click control-plane links populated from OPSCRYER_NAV_LINKS_JSON.",
    },
    {
        "id": "currencies_bar",
        "label": "Operational Currencies Bar",
        "category": "top_rows",
        "default_slot": "top_telemetry",
        "allowed_slots": ["top_telemetry"],
        "description": "Interactive 7-currency telemetry chips with live popover breakdowns.",
    },
    {
        "id": "anomaly_beacon",
        "label": "Anomaly & Triage Beacon",
        "category": "top_rows",
        "default_slot": "top_telemetry",
        "allowed_slots": ["top_telemetry", "ribbon"],
        "description": "Pulsing alert count badge toggling [T] Triage Focus Mode.",
    },
    {
        "id": "knowledge_sources",
        "label": "Knowledge Sources HUD",
        "category": "top_rows",
        "default_slot": "ribbon",
        "allowed_slots": ["ribbon", "top_telemetry"],
        "description": "Active graph source toggles and provenance telemetry.",
    },
    {
        "id": "fast_finder",
        "label": "Fast Ops & Knowledge Finder",
        "category": "top_rows",
        "default_slot": "ribbon",
        "allowed_slots": ["ribbon"],
        "description": "Quick BM25 search bar paired with the [/] Command Palette.",
    },
    {
        "id": "layer_ribbon",
        "label": "Layer Breadcrumb & View Ribbon",
        "category": "top_rows",
        "default_slot": "ribbon",
        "allowed_slots": ["ribbon"],
        "description": "7-level breakdown selector and quick view controls.",
    },
    {
        "id": "level_breakdown",
        "label": "7-Level Graph Breakdown Bar",
        "category": "top_rows",
        "default_slot": "ribbon",
        "allowed_slots": ["ribbon"],
        "description": "Project, Feature, Include/Dep, Requirement, Test, Deployment & Contract pills.",
    },
    {
        "id": "tactical_ribbon",
        "label": "6-Color Tactical Status Ribbon",
        "category": "top_rows",
        "default_slot": "ribbon",
        "allowed_slots": ["ribbon", "top_telemetry"],
        "description": "Clickable [1-6] anomaly filter pills (Critical, Degraded, Stalled, Locked, Warn, Nominal).",
    },
    {
        "id": "warnings_objectives",
        "label": "Warnings & Objectives",
        "category": "docks",
        "default_slot": "left_dock",
        "allowed_slots": ["left_dock", "right_dock"],
        "description": "Anchored warnings queue and active operational objectives jumping directly to real hosts/services.",
    },
    {
        "id": "dataset_sidebar",
        "label": "Dataset Tree Sidebar",
        "category": "docks",
        "default_slot": "left_dock",
        "allowed_slots": ["left_dock", "right_dock"],
        "description": "Collapsible tri-state DFS-bitmask tree filtering visible graph nodes.",
    },
    {
        "id": "tactical_drawer",
        "label": "Tactical Technical Inspector",
        "category": "docks",
        "default_slot": "right_dock",
        "allowed_slots": ["right_dock", "left_dock", "bottom_dock"],
        "description": "Node telemetry, test verification, control-plane links, and copyable CLI commands.",
    },
    {
        "id": "cluster_ops",
        "label": "Live Cluster & Hardware Ops",
        "category": "debugging",
        "default_slot": "right_dock",
        "allowed_slots": ["right_dock", "left_dock", "bottom_dock"],
        "description": "Live hotspots, pod restarts, /nodes hardware status, and GitOps drift.",
    },
    {
        "id": "shortest_path",
        "label": "Shortest-Path Causal Tracer",
        "category": "debugging",
        "default_slot": "right_dock",
        "allowed_slots": ["right_dock", "left_dock", "bottom_dock"],
        "description": "Trace directed dependencies between any two nodes (or Shift+Click on canvas).",
    },
    {
        "id": "ops_advisor",
        "label": "Airlocked Ops Advisor",
        "category": "debugging",
        "default_slot": "right_dock",
        "allowed_slots": ["right_dock", "left_dock", "bottom_dock"],
        "description": "Ask operational questions and jump straight to clickable citation nodes.",
    },
    {
        "id": "escalation_replay",
        "label": "Escalation Trace Replay",
        "category": "debugging",
        "default_slot": "right_dock",
        "allowed_slots": ["right_dock", "left_dock", "bottom_dock"],
        "description": "Offline Meshworks escalation trace viewer with Mermaid diagram export.",
    },
    {
        "id": "bottom_console",
        "label": "Entire Bottom RTS Console",
        "category": "bottom_console",
        "default_slot": "bottom_dock",
        "allowed_slots": ["bottom_dock"],
        "description": "Master switch for bottom console (Minimap, Unit Vitals, 3x3 Command Card).",
    },
    {
        "id": "minimap",
        "label": "Spatial Minimap",
        "category": "bottom_console",
        "default_slot": "bottom_dock",
        "allowed_slots": ["bottom_dock"],
        "description": "Interactive minimap with live viewport frustum and drag-to-pan.",
    },
    {
        "id": "unit_console",
        "label": "Unit Portrait & 6-Slot Vitals",
        "category": "bottom_console",
        "default_slot": "bottom_dock",
        "allowed_slots": ["bottom_dock"],
        "description": "Consistent 6-slot unit telemetry bar for the selected entity.",
    },
    {
        "id": "command_card",
        "label": "Tactical 3x3 Command Card",
        "category": "bottom_console",
        "default_slot": "bottom_dock",
        "allowed_slots": ["bottom_dock"],
        "description": "Hotkey-bound [Q-C] rapid action grid.",
    },
)

LAYOUT_PANELS: tuple[dict[str, str], ...] = tuple(
    {
        "id": str(w["id"]),
        "label": str(w["label"]),
        "group": str(w["category"]),
        "description": str(w["description"]),
    }
    for w in WIDGET_CATALOG
)

PANEL_IDS: frozenset[str] = frozenset(panel["id"] for panel in LAYOUT_PANELS)

_DEFAULT_FALSE_PANELS = frozenset()


def _panels(**overrides: bool) -> dict[str, bool]:
    base = {pid: False for pid in PANEL_IDS}
    for key, val in overrides.items():
        if key in PANEL_IDS:
            base[key] = bool(val)
    return base


LAYOUT_PRESETS: dict[str, dict[str, Any]] = {
    "rapid_ops": {
        "preset_id": "rapid_ops",
        "label": "Comfortable (Default)",
        "description": "Clean RTS perimeter with 85%+ open viewport, collapsed [L]/[R] side rails, live minimap, and 1-click toggles.",
        "default_view": "layer_boxes",
        "default_theme": "command_dark",
        "auto_triage_on_critical": False,
        "panels": _panels(
            service_nav_bar=True,
            currencies_bar=True,
            anomaly_beacon=True,
            layer_ribbon=True,
            tactical_ribbon=True,
            bottom_console=True,
            minimap=True,
            unit_console=True,
            command_card=True,
        ),
    },
    "high_info": {
        "preset_id": "high_info",
        "label": "High-Information Command",
        "description": "Opens Left rail (Warnings & Objectives + Tree) and Right rail (collapsible Inspector, Cluster Ops, Path, Advisor).",
        "default_view": "layer_boxes",
        "default_theme": "command_dark",
        "auto_triage_on_critical": False,
        "panels": _panels(
            service_nav_bar=True,
            currencies_bar=True,
            anomaly_beacon=True,
            layer_ribbon=True,
            tactical_ribbon=True,
            warnings_objectives=True,
            dataset_sidebar=True,
            tactical_drawer=True,
            cluster_ops=True,
            shortest_path=True,
            ops_advisor=True,
            bottom_console=True,
            minimap=True,
            unit_console=True,
            command_card=True,
        ),
    },
    "deep_sre": {
        "preset_id": "deep_sre",
        "label": "Deep SRE & Incident Debug",
        "description": "All debugging docks active: warnings queue, hardware metrics, escalation replay, shortest path, and advisor.",
        "default_view": "layer_boxes",
        "default_theme": "command_dark",
        "auto_triage_on_critical": False,
        "panels": _panels(
            service_nav_bar=True,
            currencies_bar=True,
            anomaly_beacon=True,
            knowledge_sources=True,
            fast_finder=True,
            layer_ribbon=True,
            level_breakdown=True,
            tactical_ribbon=True,
            warnings_objectives=True,
            dataset_sidebar=True,
            tactical_drawer=True,
            cluster_ops=True,
            shortest_path=True,
            ops_advisor=True,
            escalation_replay=True,
            bottom_console=True,
            minimap=True,
            unit_console=True,
            command_card=True,
        ),
    },
    "tactical_rts": {
        "preset_id": "tactical_rts",
        "label": "Tactical RTS Command",
        "description": "High-craft RTS HUD theme with 2.5D/3D spatial map, minimap frustum, and [Q-C] command card.",
        "default_view": "world_map_3d",
        "default_theme": "tactical_rts",
        "auto_triage_on_critical": False,
        "panels": _panels(
            service_nav_bar=True,
            currencies_bar=True,
            anomaly_beacon=True,
            fast_finder=True,
            layer_ribbon=True,
            tactical_ribbon=True,
            tactical_drawer=True,
            shortest_path=True,
            bottom_console=True,
            minimap=True,
            unit_console=True,
            command_card=True,
        ),
    },
    "arch_explorer": {
        "preset_id": "arch_explorer",
        "label": "Architecture Explorer",
        "description": "Dataset tree, 7-level breakdown, and 3-column multi-hop relations explorer.",
        "default_view": "local_links",
        "default_theme": "command_dark",
        "auto_triage_on_critical": False,
        "panels": _panels(
            service_nav_bar=True,
            fast_finder=True,
            layer_ribbon=True,
            level_breakdown=True,
            dataset_sidebar=True,
            tactical_drawer=True,
            shortest_path=True,
            bottom_console=True,
            unit_console=True,
        ),
    },
    "focused": {
        "preset_id": "focused",
        "label": "Focused (Clean)",
        "description": "Uncluttered view: spatial stage, layer ribbon, and selected unit inspector.",
        "default_view": "layer_boxes",
        "default_theme": "command_dark",
        "auto_triage_on_critical": False,
        "panels": _panels(
            currencies_bar=True,
            fast_finder=True,
            layer_ribbon=True,
            bottom_console=True,
            unit_console=True,
        ),
    },
    "full": {
        "preset_id": "full",
        "label": "Full Command (Desktop)",
        "description": "Every ribbon, widget, dataset tree, and full 3-pane bottom console enabled.",
        "default_view": "world_map_2d",
        "default_theme": "command_dark",
        "auto_triage_on_critical": False,
        "panels": {pid: True for pid in PANEL_IDS},
    },
    "iframe": {
        "preset_id": "iframe",
        "label": "Iframe / Backstage Embed",
        "description": "Auto-applied inside iframes (Backstage): compact chrome maximizing graph stage.",
        "default_view": "layer_boxes",
        "default_theme": "command_dark",
        "auto_triage_on_critical": False,
        "panels": _panels(
            fast_finder=True,
            layer_ribbon=True,
            bottom_console=True,
            minimap=True,
            unit_console=True,
        ),
    },
    "minimal": {
        "preset_id": "minimal",
        "label": "Canvas Focus (Minimal)",
        "description": "Full-bleed canvas with only the top Settings and Command Palette triggers visible.",
        "default_view": "world_map_2d",
        "default_theme": "command_dark",
        "auto_triage_on_critical": False,
        "panels": {pid: False for pid in PANEL_IDS},
    },
    "triage": {
        "preset_id": "triage",
        "label": "Triage & Search",
        "description": "Warnings queue, Fast Ops Finder, 7-level and 6-color ribbons, cluster ops, and focal unit inspector.",
        "default_view": "layer_boxes",
        "default_theme": "command_dark",
        "auto_triage_on_critical": False,
        "panels": _panels(
            knowledge_sources=True,
            anomaly_beacon=True,
            fast_finder=True,
            layer_ribbon=True,
            level_breakdown=True,
            tactical_ribbon=True,
            warnings_objectives=True,
            dataset_sidebar=True,
            tactical_drawer=True,
            cluster_ops=True,
            shortest_path=True,
            ops_advisor=True,
            bottom_console=True,
            unit_console=True,
        ),
    },
}


def sanitize_nav_links_env(raw_json: str | None = None) -> list[dict[str, str]]:
    """Parse optional ``OPSCRYER_NAV_LINKS_JSON`` / ``OPSCRYER_NAV_LINKS`` into safe links."""
    if raw_json is None:
        raw_val = os.environ.get("OPSCRYER_NAV_LINKS_JSON") or os.environ.get("OPSCRYER_NAV_LINKS", "")
    else:
        raw_val = str(raw_json)
    text = raw_val.strip()
    if not text or len(text) > 16384:
        return []
    try:
        parsed = json.loads(text)
    except Exception:
        return []
    if not isinstance(parsed, list):
        return []
    safe_links: list[dict[str, str]] = []
    for item in parsed[:16]:
        if not isinstance(item, dict):
            continue
        label = " ".join(str(item.get("label") or "").split())[:48]
        href = str(item.get("href") or "").strip()
        if not label or not href or any(ord(c) < 32 or ord(c) == 127 for c in href):
            continue
        if href.startswith("/") and not href.startswith("//"):
            safe_links.append({"label": label, "href": href})
            continue
        parts = urlsplit(href)
        if parts.scheme.lower() in {"http", "https"} and parts.hostname and not parts.username and not parts.password:
            safe_links.append({"label": label, "href": href})
    return safe_links


def parse_enabled_plugins_env(raw: str | None = None) -> list[str]:
    """Parse optional ``OPSCRYER_PLUGINS`` / ``OPSCRYER_ENABLED_PLUGINS`` CSV into normalized names."""
    if raw is None:
        raw_val = os.environ.get("OPSCRYER_PLUGINS") or os.environ.get("OPSCRYER_ENABLED_PLUGINS", "")
    else:
        raw_val = str(raw)
    text = raw_val.strip()
    if not text:
        return []
    out: list[str] = []
    for part in text.split(","):
        slug = part.strip().lower()
        if slug and slug not in out and len(slug) <= 48:
            out.append(slug)
    return out


def resolve_default_loadout_config(env: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Resolve deployment-wide default UI loadout inherited by uncustomized sessions."""
    eff_env = env if env is not None else os.environ
    preset_id = "rapid_ops"
    panels = deepcopy(LAYOUT_PRESETS["rapid_ops"]["panels"])
    default_view = str(LAYOUT_PRESETS["rapid_ops"]["default_view"])
    default_theme = str(LAYOUT_PRESETS["rapid_ops"]["default_theme"])
    source = "builtin_default"

    env_preset = str(
        eff_env.get("OPSCRYER_DEFAULT_PRESET") or eff_env.get("OPSCRYER_DEFAULT_LAYOUT_PRESET") or ""
    ).strip().lower()
    if env_preset in LAYOUT_PRESETS:
        preset_id = env_preset
        panels = deepcopy(LAYOUT_PRESETS[env_preset]["panels"])
        default_view = str(LAYOUT_PRESETS[env_preset].get("default_view", default_view))
        default_theme = str(LAYOUT_PRESETS[env_preset].get("default_theme", default_theme))
        source = "env_preset"

    raw_obj: dict[str, Any] | None = None
    inline_json = str(eff_env.get("OPSCRYER_DEFAULT_LAYOUT_JSON") or "").strip()
    layout_file = str(eff_env.get("OPSCRYER_DEFAULT_LAYOUT_FILE") or "").strip()
    if inline_json and len(inline_json) <= 16384:
        try:
            parsed = json.loads(inline_json)
            if isinstance(parsed, dict):
                raw_obj = parsed
                source = "env_json"
        except Exception:
            raw_obj = None
    elif layout_file:
        try:
            p = Path(layout_file)
            if p.is_file():
                parsed = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(parsed, dict):
                    raw_obj = parsed
                    source = "env_file"
        except Exception:
            raw_obj = None

    if raw_obj is not None:
        raw_preset = str(raw_obj.get("preset") or "").strip().lower()
        if raw_preset in LAYOUT_PRESETS:
            preset_id = raw_preset
            panels = deepcopy(LAYOUT_PRESETS[raw_preset]["panels"])
            default_view = str(LAYOUT_PRESETS[raw_preset].get("default_view", default_view))
            default_theme = str(LAYOUT_PRESETS[raw_preset].get("default_theme", default_theme))
        raw_panels = raw_obj.get("panels")
        if isinstance(raw_panels, dict):
            changed = False
            for pid, enabled in raw_panels.items():
                if pid in PANEL_IDS:
                    panels[pid] = bool(enabled)
                    changed = True
            if changed and raw_preset not in LAYOUT_PRESETS:
                preset_id = "org_default"
        if isinstance(raw_obj.get("default_view"), str) and raw_obj["default_view"].strip():
            default_view = raw_obj["default_view"].strip().lower()
        if isinstance(raw_obj.get("default_theme"), str) and raw_obj["default_theme"].strip():
            default_theme = raw_obj["default_theme"].strip().lower()

    env_view = str(eff_env.get("OPSCRYER_DEFAULT_VIEW") or "").strip().lower()
    if env_view in {"layer_boxes", "world_map_2d", "world_map_3d", "local_links"}:
        default_view = env_view

    digest = hashlib.sha256(
        json.dumps(
            {"preset": preset_id, "panels": panels, "default_view": default_view, "default_theme": default_theme},
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()[:10]
    return {
        "preset": preset_id,
        "panels": panels,
        "default_view": default_view,
        "default_theme": default_theme,
        "source": source,
        "version_hash": digest,
    }


def build_workspace_config_payload(
    *,
    brain_api_enabled: bool = False,
    telemetry_api_enabled: bool = False,
    nav_links: list[dict[str, str]] | None = None,
    enabled_plugins: list[str] | None = None,
    default_loadout: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return workspace layout widgets, feature-set presets, default loadout, and opt-in plugins."""
    eff_default = deepcopy(default_loadout) if default_loadout is not None else resolve_default_loadout_config()
    eff_plugins = list(enabled_plugins) if enabled_plugins is not None else parse_enabled_plugins_env()
    feature_sets = [
        {
            "preset_id": pid,
            "label": spec["label"],
            "description": spec["description"],
            "default_view": spec.get("default_view", "layer_boxes"),
            "default_theme": spec.get("default_theme", "command_dark"),
            "enabled_count": sum(1 for v in spec["panels"].values() if v),
        }
        for pid, spec in LAYOUT_PRESETS.items()
    ]
    return {
        "schema_version": WORKSPACE_LAYOUT_SCHEMA_VERSION,
        "default_desktop_preset": eff_default["preset"],
        "default_iframe_preset": "iframe",
        "default_loadout": eff_default,
        "enabled_plugins": eff_plugins,
        "widgets": [deepcopy(w) for w in WIDGET_CATALOG],
        "feature_sets": feature_sets,
        "panels": [dict(p) for p in LAYOUT_PANELS],
        "presets": deepcopy(LAYOUT_PRESETS),
        "integrations": {
            "brain_api_enabled": bool(brain_api_enabled),
            "telemetry_api_enabled": bool(telemetry_api_enabled),
            "nav_links": list(nav_links) if nav_links is not None else sanitize_nav_links_env(),
        },
    }


__all__ = [
    "LAYOUT_PANELS",
    "LAYOUT_PRESETS",
    "PANEL_IDS",
    "WIDGET_CATALOG",
    "WORKSPACE_LAYOUT_SCHEMA_VERSION",
    "build_workspace_config_payload",
    "parse_enabled_plugins_env",
    "resolve_default_loadout_config",
    "sanitize_nav_links_env",
]
