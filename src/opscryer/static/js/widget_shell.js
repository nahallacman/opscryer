/* SPDX-License-Identifier: Apache-2.0 */
/* Composable Slot & Widget UI Framework with Feature Sets, Custom Profiles, and Org Inheritance */

import { notify, state } from "./state.js";

const STORAGE_KEY = "opscryer_v3_workspace_prefs";

const SLOT_DOM_IDS = {
  top_nav: "slot-top-nav",
  top_telemetry: "slot-top-telemetry",
  ribbon: "slot-ribbon",
  left_dock: "slot-left-dock",
  right_dock: "slot-right-dock",
  bottom_dock: "slot-bottom-dock",
};

const BUILTIN_WIDGET_SPECS = [
  { id: "service_nav_bar", domId: "service-nav-bar", label: "Service Launch Bar", category: "top_rows", default_slot: "top_nav", allowed_slots: ["top_nav"], description: "1-click control-plane links from OPSCRYER_NAV_LINKS_JSON." },
  { id: "anomaly_beacon", domId: "btn-triage-beacon", label: "Anomaly & Triage Beacon", category: "top_rows", default_slot: "top_telemetry", allowed_slots: ["top_telemetry", "ribbon"], description: "Pulsing alert count badge toggling [T] Triage Focus Mode." },
  { id: "currencies_bar", domId: "currencies-bar", label: "Operational Currencies Bar", category: "top_rows", default_slot: "top_telemetry", allowed_slots: ["top_telemetry"], description: "Interactive 7-currency telemetry chips with live popovers." },
  { id: "knowledge_sources", domId: "banner-sources", label: "Knowledge Sources HUD", category: "top_rows", default_slot: "top_telemetry", allowed_slots: ["top_telemetry"], description: "Shows count of active connected graph sources." },
  { id: "layer_ribbon", domId: "layer-ribbon-bar", label: "Layer & Spatial Toolbar", category: "top_rows", default_slot: "ribbon", allowed_slots: ["ribbon"], description: "Spatial layout selector, zoom buttons, and Triage toggle." },
  { id: "level_breakdown", domId: "levels-ribbon", label: "7-Level Graph Breakdown", category: "top_rows", default_slot: "ribbon", allowed_slots: ["ribbon"], description: "Project, Feature, Dep, Requirement, Test, Deploy, Contract pills." },
  { id: "tactical_ribbon", domId: "tactical-strip", label: "6-Color Tactical Status Strip", category: "top_rows", default_slot: "ribbon", allowed_slots: ["ribbon", "top_telemetry"], description: "Clickable [1-6] anomaly filter pills." },
  { id: "fast_finder", domId: "fast-finder-form", label: "Fast Ops Finder", category: "top_rows", default_slot: "ribbon", allowed_slots: ["ribbon"], description: "Inline BM25 search bar paired with [/] Command Palette." },
  { id: "warnings_objectives", domId: "panel-warnings-objectives", label: "Warnings & Objectives", category: "docks", default_slot: "left_dock", allowed_slots: ["left_dock", "right_dock"], description: "Anchored warnings queue and active operational objectives jumping directly to real hosts/services." },
  { id: "dataset_sidebar", domId: "panel-dataset-tree", label: "Dataset Tree Sidebar", category: "docks", default_slot: "left_dock", allowed_slots: ["left_dock", "right_dock"], description: "Collapsible tri-state DFS-bitmask node visibility tree." },
  { id: "tactical_drawer", domId: "panel-tactical-drawer", label: "Technical Inspector", category: "docks", default_slot: "right_dock", allowed_slots: ["right_dock", "left_dock", "bottom_dock"], description: "Telemetry, test pass/fail, control-plane links, and CLI commands." },
  { id: "cluster_ops", domId: "panel-cluster-ops", label: "Cluster & Hardware Ops", category: "debugging", default_slot: "right_dock", allowed_slots: ["right_dock", "left_dock", "bottom_dock"], description: "Live hotspots, /nodes hardware status, and GitOps drift." },
  { id: "shortest_path", domId: "panel-shortest-path", label: "Shortest-Path Tracer", category: "debugging", default_slot: "right_dock", allowed_slots: ["right_dock", "left_dock", "bottom_dock"], description: "Directed causal path tracing (or Shift+Click on canvas)." },
  { id: "ops_advisor", domId: "panel-ops-advisor", label: "Airlocked Ops Advisor", category: "debugging", default_slot: "right_dock", allowed_slots: ["right_dock", "left_dock", "bottom_dock"], description: "Operational Q&A with clickable node citations." },
  { id: "escalation_replay", domId: "panel-escalation-replay", label: "Escalation Trace Replay", category: "debugging", default_slot: "right_dock", allowed_slots: ["right_dock", "left_dock", "bottom_dock"], description: "Offline escalation trace viewer and Mermaid export." },
  { id: "bottom_console", domId: "panel-rts-console", label: "Entire Bottom Console", category: "bottom_console", default_slot: "bottom_dock", allowed_slots: ["bottom_dock"], description: "Master toggle for Minimap, Unit Vitals, and Command Card." },
  { id: "minimap", domId: "console-minimap-wrap", label: "Spatial Minimap", category: "bottom_console", default_slot: "bottom_dock", allowed_slots: ["bottom_dock"], description: "Interactive minimap with live viewport rectangle." },
  { id: "unit_console", domId: "console-vitals-wrap", label: "Unit 6-Slot Vitals", category: "bottom_console", default_slot: "bottom_dock", allowed_slots: ["bottom_dock"], description: "Consistent 6-slot telemetry bar for selected node." },
  { id: "command_card", domId: "console-commands-wrap", label: "3x3 Command Card [Q-C]", category: "bottom_console", default_slot: "bottom_dock", allowed_slots: ["bottom_dock"], description: "Hotkey-bound rapid command grid." },
];

const registeredWidgets = new Map();
for (const spec of BUILTIN_WIDGET_SPECS) {
  registeredWidgets.set(spec.id, { ...spec });
}

let viewSwitcherRef = null;

export function registerWidget(spec) {
  if (!spec || typeof spec.id !== "string" || !spec.id.trim()) return;
  const existing = registeredWidgets.get(spec.id) || {};
  registeredWidgets.set(spec.id, {
    allowed_slots: ["right_dock", "left_dock", "bottom_dock"],
    default_slot: "right_dock",
    category: "custom",
    ...existing,
    ...spec,
  });
}

export function getRegisteredWidgets() {
  const serverCatalog = Array.isArray(state.workspaceConfig?.widgets) ? state.workspaceConfig.widgets : [];
  for (const srv of serverCatalog) {
    if (srv?.id && registeredWidgets.has(srv.id)) {
      const cur = registeredWidgets.get(srv.id);
      registeredWidgets.set(srv.id, {
        ...cur,
        label: srv.label || cur.label,
        description: srv.description || cur.description,
        category: srv.category || cur.category,
        default_slot: srv.default_slot || cur.default_slot,
        allowed_slots: Array.isArray(srv.allowed_slots) && srv.allowed_slots.length ? srv.allowed_slots : cur.allowed_slots,
      });
    }
  }
  return Array.from(registeredWidgets.values());
}

export function setWidgetShellViewSwitcher(fn) {
  viewSwitcherRef = fn;
}

function defaultPrefsFromPreset(presetSpec, widgets) {
  const panels = presetSpec?.panels || {};
  const prefs = {};
  widgets.forEach((w, idx) => {
    prefs[w.id] = {
      enabled: panels[w.id] !== undefined ? Boolean(panels[w.id]) : w.id !== "knowledge_sources",
      slot: w.default_slot,
      order: idx * 10,
    };
  });
  return prefs;
}

function readStoredPrefs() {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

export function persistWorkspacePrefs() {
  try {
    window.localStorage.setItem(
      STORAGE_KEY,
      JSON.stringify({
        orgHash: state.workspaceConfig?.default_loadout?.version_hash || "",
        activeProfileId: state.activeProfileId,
        theme: state.theme,
        density: state.density,
        defaultView: state.defaultView,
        reducedMotion: state.reducedMotion,
        autoTriageOnCritical: state.autoTriageOnCritical,
        sseMode: state.sseMode,
        widgetPrefs: state.widgetPrefs,
        customProfiles: state.customProfiles,
      }),
    );
  } catch {
    // Restricted storage inside sandboxed iframes; operate in memory.
  }
}

export function applyThemeAndDensity() {
  const root = document.documentElement;
  root.dataset.theme = state.theme || "command_dark";
  root.dataset.density = state.density || "comfortable";
  root.dataset.reducedMotion = state.reducedMotion ? "true" : "false";
}

function syncLegacyActivePanels() {
  state.activePanels.dataset_tree = Boolean(state.widgetPrefs.dataset_sidebar?.enabled);
  state.activePanels.tactical_drawer = Boolean(state.widgetPrefs.tactical_drawer?.enabled);
  state.activePanels.rts_console = Boolean(state.widgetPrefs.bottom_console?.enabled);
}

export function applyWidgetLayout() {
  const widgets = getRegisteredWidgets();
  const buckets = {
    top_nav: [],
    top_telemetry: [],
    ribbon: [],
    left_dock: [],
    right_dock: [],
    bottom_dock: [],
  };

  for (const w of widgets) {
    if (!w.domId) continue;
    const pref = state.widgetPrefs[w.id] || { enabled: true, slot: w.default_slot, order: 100 };
    const el = document.getElementById(w.domId);
    if (!el) continue;

    // Master bottom console sub-widgets stay inside #panel-rts-console; map toolbar stays hidden on non-map views.
    if (w.id === "layer_ribbon") {
      const isMapView = state.viewMode === "world_map_2d" || state.viewMode === "world_map_3d";
      el.classList.toggle("is-hidden", !pref.enabled || !isMapView);
      continue;
    }
    if (w.id === "bottom_console" || w.id === "minimap" || w.id === "unit_console" || w.id === "command_card" || w.id === "knowledge_sources") {
      el.classList.toggle("is-hidden", !pref.enabled);
      continue;
    }

    el.classList.toggle("is-hidden", !pref.enabled);
    const targetSlot = w.allowed_slots?.includes(pref.slot) ? pref.slot : w.default_slot;
    if (buckets[targetSlot]) {
      buckets[targetSlot].push({ el, pref, spec: w });
    }
  }

  for (const [slotName, entries] of Object.entries(buckets)) {
    const slotEl = document.getElementById(SLOT_DOM_IDS[slotName]);
    if (!slotEl) continue;
    entries.sort((a, b) => (a.pref.order ?? 0) - (b.pref.order ?? 0));
    for (const entry of entries) {
      if (entry.el.parentElement !== slotEl) {
        slotEl.appendChild(entry.el);
      } else {
        slotEl.appendChild(entry.el);
      }
    }
    if (slotName === "left_dock" || slotName === "right_dock" || slotName === "bottom_dock") {
      const hasVisible = entries.some((entry) => entry.pref.enabled);
      slotEl.classList.toggle("is-hidden", !hasVisible);
    }
  }

  // Collapse outer grid tracks when left or right docks have zero visible widgets.
  const grid = document.getElementById("workspace-grid");
  const leftDock = document.getElementById("slot-left-dock");
  const rightDock = document.getElementById("slot-right-dock");
  const leftEmpty = !leftDock || leftDock.classList.contains("is-hidden");
  const rightEmpty = !rightDock || rightDock.classList.contains("is-hidden");
  if (grid) {
    grid.classList.toggle("hide-tree", leftEmpty);
    grid.classList.toggle("hide-drawer", rightEmpty);
  }

  // Hide empty top ribbon row if every ribbon widget is disabled.
  const ribbonBar = document.getElementById("slot-ribbon");
  if (ribbonBar) {
    const ribbonActive = ["level_breakdown", "tactical_ribbon", "fast_finder"].some(
      (id) => Boolean(state.widgetPrefs[id]?.enabled),
    );
    ribbonBar.classList.toggle("is-hidden", !ribbonActive);
  }

  const profileBadge = document.getElementById("banner-profile");
  if (profileBadge) {
    const presetLabel =
      state.workspaceConfig?.presets?.[state.activeProfileId]?.label
      || state.customProfiles?.[state.activeProfileId]?.label
      || state.activeProfileId;
    profileBadge.textContent = `Profile: ${String(presetLabel).replace(/\s*\(Default\)\s*/i, "")}`;
  }

  // Sync top-bar perimeter rail toggles & Comfort / High Info segmented buttons.
  const leftToggle = document.getElementById("btn-toggle-left-rail");
  const rightToggle = document.getElementById("btn-toggle-right-rail");
  if (leftToggle) {
    leftToggle.classList.toggle("is-active", !leftEmpty);
    leftToggle.setAttribute("aria-pressed", !leftEmpty ? "true" : "false");
  }
  if (rightToggle) {
    rightToggle.classList.toggle("is-active", !rightEmpty);
    rightToggle.setAttribute("aria-pressed", !rightEmpty ? "true" : "false");
  }
  const btnComfort = document.getElementById("btn-mode-comfortable");
  const btnHigh = document.getElementById("btn-mode-highinfo");
  const isHighInfo = !leftEmpty && !rightEmpty;
  if (btnComfort) {
    btnComfort.classList.toggle("is-active", !isHighInfo);
    btnComfort.setAttribute("aria-pressed", !isHighInfo ? "true" : "false");
  }
  if (btnHigh) {
    btnHigh.classList.toggle("is-active", isHighInfo);
    btnHigh.setAttribute("aria-pressed", isHighInfo ? "true" : "false");
  }

  syncLegacyActivePanels();
  applyThemeAndDensity();
}

export function initWidgetShell(config) {
  state.workspaceConfig = config;
  const widgets = getRegisteredWidgets();
  const isEmbedded = window.parent !== window;
  const defLoadout = config?.default_loadout || {};
  const fallbackPresetId = isEmbedded
    ? (config?.default_iframe_preset || "iframe")
    : (defLoadout.preset || "rapid_ops");
  const fallbackPreset = config?.presets?.[fallbackPresetId] || defLoadout;

  const stored = readStoredPrefs();
  if (stored && stored.widgetPrefs && typeof stored.widgetPrefs === "object") {
    state.customProfiles = stored.customProfiles && typeof stored.customProfiles === "object" ? stored.customProfiles : {};
    state.activeProfileId = stored.activeProfileId || fallbackPresetId;
    state.theme = stored.theme || fallbackPreset?.default_theme || "command_dark";
    state.density = stored.density || "comfortable";
    state.defaultView = stored.defaultView || fallbackPreset?.default_view || "layer_boxes";
    state.reducedMotion = Boolean(stored.reducedMotion);
    state.autoTriageOnCritical = Boolean(stored.autoTriageOnCritical);
    state.sseMode = ["delta", "notify", "paused"].includes(stored.sseMode) ? stored.sseMode : "delta";
    state.widgetPrefs = defaultPrefsFromPreset(fallbackPreset, widgets);
    for (const [id, saved] of Object.entries(stored.widgetPrefs)) {
      if (saved && typeof saved === "object" && state.widgetPrefs[id]) {
        state.widgetPrefs[id] = {
          enabled: Boolean(saved.enabled),
          slot: typeof saved.slot === "string" ? saved.slot : state.widgetPrefs[id].slot,
          order: typeof saved.order === "number" ? saved.order : state.widgetPrefs[id].order,
        };
      }
    }
  } else {
    state.activeProfileId = fallbackPresetId;
    state.theme = defLoadout.default_theme || fallbackPreset?.default_theme || "command_dark";
    state.defaultView = defLoadout.default_view || fallbackPreset?.default_view || "layer_boxes";
    state.autoTriageOnCritical = Boolean(fallbackPreset?.auto_triage_on_critical);
    state.widgetPrefs = defaultPrefsFromPreset({ panels: defLoadout.panels || fallbackPreset?.panels }, widgets);
  }

  applyWidgetLayout();
}

export function setWidgetEnabled(widgetId, enabled) {
  const cur = state.widgetPrefs[widgetId];
  if (!cur) return;
  cur.enabled = Boolean(enabled);
  state.activeProfileId = "custom";
  persistWorkspacePrefs();
  applyWidgetLayout();
  notify("layout");
}

export function moveWidgetToSlot(widgetId, slot) {
  const spec = registeredWidgets.get(widgetId);
  const cur = state.widgetPrefs[widgetId];
  if (!spec || !cur || !spec.allowed_slots?.includes(slot)) return;
  cur.slot = slot;
  state.activeProfileId = "custom";
  persistWorkspacePrefs();
  applyWidgetLayout();
  notify("layout");
}

export function reorderWidget(widgetId, delta) {
  const cur = state.widgetPrefs[widgetId];
  if (!cur) return;
  const sameSlot = getRegisteredWidgets()
    .filter((w) => (state.widgetPrefs[w.id]?.slot || w.default_slot) === cur.slot)
    .sort((a, b) => (state.widgetPrefs[a.id]?.order ?? 0) - (state.widgetPrefs[b.id]?.order ?? 0));
  const idx = sameSlot.findIndex((w) => w.id === widgetId);
  const swapIdx = idx + delta;
  if (idx < 0 || swapIdx < 0 || swapIdx >= sameSlot.length) return;
  const otherId = sameSlot[swapIdx].id;
  const tmpOrder = state.widgetPrefs[widgetId].order;
  state.widgetPrefs[widgetId].order = state.widgetPrefs[otherId].order;
  state.widgetPrefs[otherId].order = tmpOrder;
  state.activeProfileId = "custom";
  persistWorkspacePrefs();
  applyWidgetLayout();
  notify("layout");
}

export function applyFeatureSet(profileId, { switchView = true } = {}) {
  const widgets = getRegisteredWidgets();
  const builtIn = state.workspaceConfig?.presets?.[profileId];
  const custom = state.customProfiles?.[profileId];
  const target = builtIn || custom;
  if (!target) return false;

  state.activeProfileId = profileId;
  if (builtIn) {
    state.widgetPrefs = defaultPrefsFromPreset(builtIn, widgets);
  } else if (custom?.widgetPrefs) {
    state.widgetPrefs = JSON.parse(JSON.stringify(custom.widgetPrefs));
  }
  if (target.default_theme || target.theme) {
    state.theme = target.default_theme || target.theme;
  }
  if (target.default_view || target.defaultView) {
    state.defaultView = target.default_view || target.defaultView;
  }
  if (typeof target.density === "string") {
    state.density = target.density;
  }
  persistWorkspacePrefs();
  applyWidgetLayout();
  if (switchView && viewSwitcherRef && state.defaultView) {
    viewSwitcherRef(state.defaultView);
  }
  notify("layout");
  return true;
}

export function saveCustomProfile(name) {
  const cleanName = String(name || "").trim().slice(0, 48);
  if (!cleanName) return null;
  const id = `custom_${cleanName.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "") || Date.now()}`;
  state.customProfiles[id] = {
    preset_id: id,
    label: cleanName,
    description: "User-saved workspace profile.",
    theme: state.theme,
    density: state.density,
    defaultView: state.defaultView,
    widgetPrefs: JSON.parse(JSON.stringify(state.widgetPrefs)),
  };
  state.activeProfileId = id;
  persistWorkspacePrefs();
  applyWidgetLayout();
  notify("layout");
  return id;
}

export function deleteCustomProfile(id) {
  if (!state.customProfiles?.[id]) return;
  delete state.customProfiles[id];
  if (state.activeProfileId === id) {
    state.activeProfileId = "rapid_ops";
  }
  persistWorkspacePrefs();
  notify("layout");
}

export function exportPrefsJson() {
  const panels = {};
  for (const [id, pref] of Object.entries(state.widgetPrefs)) {
    panels[id] = Boolean(pref.enabled);
  }
  return JSON.stringify(
    {
      preset: state.activeProfileId,
      default_view: state.defaultView,
      default_theme: state.theme,
      density: state.density,
      panels,
      widgetPrefs: state.widgetPrefs,
    },
    null,
    2,
  );
}

export function importPrefsJson(raw) {
  const parsed = JSON.parse(String(raw || ""));
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Profile JSON must be an object.");
  }
  const widgets = getRegisteredWidgets();
  if (parsed.panels && typeof parsed.panels === "object") {
    for (const w of widgets) {
      if (parsed.panels[w.id] !== undefined) {
        if (!state.widgetPrefs[w.id]) {
          state.widgetPrefs[w.id] = { enabled: true, slot: w.default_slot, order: 0 };
        }
        state.widgetPrefs[w.id].enabled = Boolean(parsed.panels[w.id]);
      }
    }
  }
  if (parsed.widgetPrefs && typeof parsed.widgetPrefs === "object") {
    for (const w of widgets) {
      const incoming = parsed.widgetPrefs[w.id];
      if (incoming && typeof incoming === "object") {
        state.widgetPrefs[w.id] = {
          enabled: Boolean(incoming.enabled),
          slot: w.allowed_slots?.includes(incoming.slot) ? incoming.slot : w.default_slot,
          order: typeof incoming.order === "number" ? incoming.order : 0,
        };
      }
    }
  }
  if (typeof parsed.default_theme === "string") state.theme = parsed.default_theme;
  if (typeof parsed.default_view === "string") state.defaultView = parsed.default_view;
  if (typeof parsed.density === "string") state.density = parsed.density;
  state.activeProfileId = "imported";
  persistWorkspacePrefs();
  applyWidgetLayout();
  if (viewSwitcherRef && state.defaultView) viewSwitcherRef(state.defaultView);
  notify("layout");
}

export function resetToOrgDefault() {
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore restricted storage.
  }
  const widgets = getRegisteredWidgets();
  const defLoadout = state.workspaceConfig?.default_loadout || {};
  state.activeProfileId = defLoadout.preset || "rapid_ops";
  state.theme = defLoadout.default_theme || "command_dark";
  state.density = "comfortable";
  state.reducedMotion = false;
  state.defaultView = defLoadout.default_view || "layer_boxes";
  state.autoTriageOnCritical = false;
  state.sseMode = "delta";
  state.widgetPrefs = defaultPrefsFromPreset({ panels: defLoadout.panels || state.workspaceConfig?.presets?.rapid_ops?.panels }, widgets);
  applyWidgetLayout();
  if (viewSwitcherRef && state.defaultView) viewSwitcherRef(state.defaultView);
  notify("layout");
}
