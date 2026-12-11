# SPDX-License-Identifier: Apache-2.0
"""Central Workspace Layout & Panel Configurator for OpsCryer v2 (Desktop, Iframe, Minimal modes)."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit


WORKSPACE_LAYOUT_SCHEMA_VERSION = "2.0-workspace-layout"

LAYOUT_PANELS: tuple[dict[str, str], ...] = (
    {"id": "currencies_bar", "label": "Currencies, Theme & Adapter Bar", "group": "top_rows", "description": "Top resource currencies, theme selector, and scope controls."},
    {"id": "knowledge_sources", "label": "Knowledge Sources HUD", "group": "top_rows", "description": "Active graph source toggles and provenance telemetry."},
    {"id": "fast_finder", "label": "Fast Ops & Knowledge Finder", "group": "top_rows", "description": "Quick BM25 search bar and category filter controls."},
    {"id": "layer_ribbon", "label": "Layer Breadcrumb & View Ribbon", "group": "top_rows", "description": "Ancestor trail, Dive/Ascend buttons, and view mode switcher."},
    {"id": "level_breakdown", "label": "7-Level Graph Breakdown Bar", "group": "top_rows", "description": "Project, Feature, Include/Dep, Requirement, Test, Deployment & Contract filter pills."},
    {"id": "tactical_ribbon", "label": "6-Color Tactical Status Ribbon", "group": "top_rows", "description": "Real-signal status filter ribbon (Critical, Degraded, Pending, Locked, Warning, Nominal)."},
    {"id": "bottom_console", "label": "Entire Bottom RTS Console", "group": "bottom_console", "description": "Master switch for bottom console (Minimap, Unit Vitals, 3x3 Command Card)."},
    {"id": "minimap", "label": "Spatial Minimap", "group": "bottom_console", "description": "Left bottom panel showing interactive spatial minimap."},
    {"id": "unit_console", "label": "Unit Portrait & Vitals", "group": "bottom_console", "description": "Center bottom panel showing focal unit portrait and stat slots."},
    {"id": "command_card", "label": "Tactical Command Card (3x3)", "group": "bottom_console", "description": "Right bottom panel containing quick-action hotkey buttons."},
    {"id": "dataset_sidebar", "label": "Dataset Tree Sidebar", "group": "integrations", "description": "Collapsible tri-state tree toggling datasets, groups, 7 levels, and leaves."},
    {"id": "tactical_drawer", "label": "Tactical Details Drawer", "group": "integrations", "description": "Right-hand detail drawer for node metadata, paths, and live metrics."},
)

PANEL_IDS: frozenset[str] = frozenset(panel["id"] for panel in LAYOUT_PANELS)

LAYOUT_PRESETS: dict[str, dict[str, Any]] = {
    "focused": {
        "preset_id": "focused",
        "label": "Focused (Clean Default)",
        "description": "Uncluttered default view: spatial stage, layer ribbon, and selected unit inspector.",
        "panels": {
            "currencies_bar": True,
            "knowledge_sources": False,
            "fast_finder": True,
            "layer_ribbon": True,
            "level_breakdown": False,
            "tactical_ribbon": False,
            "bottom_console": True,
            "minimap": False,
            "unit_console": True,
            "command_card": False,
            "dataset_sidebar": False,
            "tactical_drawer": False,
        },
    },
    "full": {
        "preset_id": "full",
        "label": "Full Command (Desktop)",
        "description": "All ribbons, currencies, dataset tree, and full 3-pane bottom console.",
        "panels": {pid: True for pid in PANEL_IDS},
    },
    "iframe": {
        "preset_id": "iframe",
        "label": "Iframe / Backstage Embed",
        "description": "Auto-applied inside iframes (Backstage): compact chrome maximizing graph stage.",
        "panels": {
            "currencies_bar": False,
            "knowledge_sources": False,
            "fast_finder": True,
            "layer_ribbon": True,
            "level_breakdown": False,
            "tactical_ribbon": False,
            "bottom_console": True,
            "minimap": True,
            "unit_console": True,
            "command_card": False,
            "dataset_sidebar": False,
            "tactical_drawer": False,
        },
    },
    "minimal": {
        "preset_id": "minimal",
        "label": "Canvas Focus (Minimal)",
        "description": "Full-bleed canvas with only the floating Panels trigger visible.",
        "panels": {pid: False for pid in PANEL_IDS},
    },
    "triage": {
        "preset_id": "triage",
        "label": "Triage & Search",
        "description": "Fast Ops Finder, 7-level and 6-color ribbons, and focal unit inspector.",
        "panels": {
            "currencies_bar": False,
            "knowledge_sources": True,
            "fast_finder": True,
            "layer_ribbon": True,
            "level_breakdown": True,
            "tactical_ribbon": True,
            "bottom_console": True,
            "minimap": False,
            "unit_console": True,
            "command_card": False,
            "dataset_sidebar": True,
            "tactical_drawer": True,
        },
    },
}


def sanitize_nav_links_env(raw_json: str | None = None) -> list[dict[str, str]]:
    """Parse optional ``OPSCRYER_NAV_LINKS_JSON`` into safe http(s) or relative links."""
    text = (os.environ.get("OPSCRYER_NAV_LINKS_JSON", "") if raw_json is None else str(raw_json)).strip()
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
    """Parse optional ``OPSCRYER_PLUGINS`` CSV into normalized opt-in plugin names."""
    text = (os.environ.get("OPSCRYER_PLUGINS", "") if raw is None else str(raw)).strip()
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
    preset_id = "focused"
    panels = deepcopy(LAYOUT_PRESETS["focused"]["panels"])
    source = "builtin_default"

    env_preset = str(eff_env.get("OPSCRYER_DEFAULT_PRESET") or "").strip().lower()
    if env_preset in LAYOUT_PRESETS:
        preset_id = env_preset
        panels = deepcopy(LAYOUT_PRESETS[env_preset]["panels"])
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
        raw_panels = raw_obj.get("panels")
        if isinstance(raw_panels, dict):
            changed = False
            for pid, enabled in raw_panels.items():
                if pid in PANEL_IDS:
                    panels[pid] = bool(enabled)
                    changed = True
            if changed and raw_preset not in LAYOUT_PRESETS:
                preset_id = "org_default"

    digest = hashlib.sha256(
        json.dumps({"preset": preset_id, "panels": panels}, sort_keys=True).encode("utf-8")
    ).hexdigest()[:10]
    return {"preset": preset_id, "panels": panels, "source": source, "version_hash": digest}


def build_workspace_config_payload(
    *,
    brain_api_enabled: bool = False,
    telemetry_api_enabled: bool = False,
    nav_links: list[dict[str, str]] | None = None,
    enabled_plugins: list[str] | None = None,
    default_loadout: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return workspace layout panels, presets, deployment-wide default loadout, and opt-in plugins."""
    eff_default = deepcopy(default_loadout) if default_loadout is not None else resolve_default_loadout_config()
    eff_plugins = list(enabled_plugins) if enabled_plugins is not None else parse_enabled_plugins_env()
    return {
        "schema_version": WORKSPACE_LAYOUT_SCHEMA_VERSION,
        "default_desktop_preset": eff_default["preset"],
        "default_iframe_preset": "iframe",
        "default_loadout": eff_default,
        "enabled_plugins": eff_plugins,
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
    "WORKSPACE_LAYOUT_SCHEMA_VERSION",
    "build_workspace_config_payload",
    "parse_enabled_plugins_env",
    "resolve_default_loadout_config",
    "sanitize_nav_links_env",
]
