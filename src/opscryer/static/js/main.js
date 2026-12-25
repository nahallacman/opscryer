/* SPDX-License-Identifier: Apache-2.0 */
/* OpsCryer v2 Zero-Build Native ESM Entrypoint — Composable Shell + Rapid Ops Debugging Path */

import {
  fetchBootstrap,
  fetchBrainScopes,
  fetchBrainStatus,
  fetchCatalog,
  fetchCurrencies,
  fetchDatasetTree,
  fetchLevels,
  fetchSources,
  fetchWorkspaceConfig,
  fetchWorldMap2d,
  fetchWorldMap3d,
  findShortestPath,
  hydrateSessionDelegatedToken,
  openEventsStream,
  triggerBrainRefresh,
} from "./api.js";
import { refreshClusterOps, renderClusterOpsWidget } from "./cluster_ops.js";
import { initCommandPalette, openCommandPalette } from "./command_palette.js";
import { initControlTower, refreshControlTowerIfOpen } from "./control_tower.js";
import { renderAnomalyBeacon, renderCurrenciesBar } from "./currencies.js";
import {
  loadDatasetTree,
  refreshDatasetTreePreservingState,
  renderDatasetTree,
  setAllTreeVisible,
} from "./dataset_tree.js";
import { initHostBridge } from "./host_bridge.js";
import {
  initHudForms,
  loadEscalationTraces,
  openAuthSignInDialog,
  renderCommandCard,
  renderEscalationReplayPanel,
  renderLevelsRibbon,
  renderStatusBanners,
  renderTacticalDrawer,
  renderWarningsAndObjectives,
} from "./hud.js";
import {
  ascendLayerBox,
  diveIntoLayerBox,
  renderLayerBoxes,
  resetLayerBoxesToRoot,
} from "./layer_boxes.js";
import { renderLocalLinks } from "./local_links.js";
import { initNodeStudio } from "./node_studio.js";
import { initSettingsStudio, openSettingsStudio } from "./settings_studio.js";
import {
  computeAnomalySummary,
  notify,
  reconcileAnchoredAlerts,
  selectNode,
  setActivePathTrace,
  state,
  subscribe,
  TACTICAL_META,
} from "./state.js";
import {
  applyFeatureSet,
  applyThemeAndDensity,
  persistWorkspacePrefs,
  setWidgetEnabled,
  setWidgetShellViewSwitcher,
} from "./widget_shell.js";
import { initWorkspaceDialog } from "./workspace.js";
import {
  adjustWorldMapZoom,
  focusNodeOnCanvas,
  initWorldMapInteractions,
  renderMinimapPreview,
  renderWorldMap,
  resetWorldMapCamera,
} from "./world_map_canvas.js";

const LAYOUT_OPTIONS = {
  world_map_2d: [
    ["domain_grid", "Domain Grid"],
    ["layer_bands", "Layer Bands"],
    ["radial_ring", "Radial Ring"],
  ],
  world_map_3d: [
    ["unit_type", "Unit Archetypes"],
    ["domain_squads", "Domain Squads"],
    ["graph_layers", "7 Graph Layers"],
    ["cloud_3d", "3D Cloud"],
  ],
};

const VALID_VIEWS = new Set(["layer_boxes", "world_map_2d", "world_map_3d", "local_links"]);
const THEME_CYCLE = ["command_dark", "tactical_rts", "daylight_noc"];
let shortcutsWired = false;
let initialAutoTriageEvaluated = false;

function syncSpatialModeSelect() {
  const select = document.getElementById("spatial-layout-mode");
  if (!select) return;
  const opts = LAYOUT_OPTIONS[state.viewMode] || LAYOUT_OPTIONS.world_map_2d;
  const active = state.viewMode === "world_map_3d" ? state.layoutMode3d : state.layoutMode2d;
  select.replaceChildren(
    ...opts.map(([val, label]) => {
      const opt = document.createElement("option");
      opt.value = val;
      opt.textContent = label;
      opt.selected = val === active;
      return opt;
    }),
  );
}

function isEditableElement(el) {
  if (!el) return false;
  const tag = String(el.tagName || "").toUpperCase();
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || Boolean(el.isContentEditable);
}

function toggleTriageFocus() {
  state.triageFocusMode = !state.triageFocusMode;
  renderAnomalyBeacon();
  renderAllViews();
}

function clearAllFilters() {
  state.activeLevelFilter = null;
  state.activeStatusFilter = null;
  state.triageFocusMode = false;
  setActivePathTrace(null);
  const treeFilter = document.getElementById("dataset-tree-filter");
  if (treeFilter && treeFilter.value) {
    treeFilter.value = "";
    treeFilter.dispatchEvent(new Event("input", { bubbles: true }));
  }
  const resultsBar = document.getElementById("finder-results-bar");
  resultsBar?.replaceChildren();
  state.searchHits = [];
  notify("visibility");
}

function jumpToNode(nodeId, { openInspector = false } = {}) {
  if (!nodeId) return;
  if (openInspector && !state.widgetPrefs.tactical_drawer?.enabled) {
    setWidgetEnabled("tactical_drawer", true);
  }
  selectNode(nodeId);
  if (state.viewMode === "world_map_2d" || state.viewMode === "world_map_3d") {
    focusNodeOnCanvas(nodeId);
  } else if (state.viewMode === "layer_boxes") {
    const byId = new Map((state.catalog?.nodes || []).map((n) => [n.id, n]));
    const parent = (state.catalog?.nodes || []).find(
      (n) => Array.isArray(n.drilldown_children) && n.drilldown_children.includes(nodeId),
    );
    if (parent && parent.id !== state.layerFocusId) {
      state.layerFocusId = parent.id;
      notify("layers");
    } else if (byId.has(nodeId)) {
      renderLayerBoxes();
    }
  }
}

function toggleLeftRail() {
  const isOpen = Boolean(state.widgetPrefs.warnings_objectives?.enabled || state.widgetPrefs.dataset_sidebar?.enabled);
  const next = !isOpen;
  setWidgetEnabled("warnings_objectives", next);
  setWidgetEnabled("dataset_sidebar", next);
}

function toggleRightRail() {
  const isOpen = Boolean(state.widgetPrefs.tactical_drawer?.enabled);
  setWidgetEnabled("tactical_drawer", !isOpen);
}

function jumpToMapAndFocus(nodeId) {
  setViewMode("world_map_2d");
  if (nodeId) {
    selectNode(nodeId);
    focusNodeOnCanvas(nodeId);
  }
}

function initKeyboardShortcuts() {
  if (shortcutsWired) return;
  shortcutsWired = true;
  window.addEventListener("keydown", (ev) => {
    // Ctrl/Cmd+K always opens Command Palette when no dialog blocks input.
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
      ev.preventDefault();
      openCommandPalette();
      return;
    }

    if (document.querySelector("dialog[open]")) return;
    const active = document.activeElement;
    const inEditable = isEditableElement(active);

    if (ev.key === "Escape") {
      if (inEditable) {
        if (active?.id === "dataset-tree-filter" && active.value) {
          active.value = "";
          active.dispatchEvent(new Event("input", { bubbles: true }));
        }
        active.blur?.();
        return;
      }
      if (state.triageFocusMode || state.activeStatusFilter || state.activeLevelFilter) {
        clearAllFilters();
      } else if (state.viewMode === "layer_boxes" && state.layerFocusId) {
        ascendLayerBox();
      }
      return;
    }

    if (inEditable || ev.ctrlKey || ev.metaKey || ev.altKey) return;

    const k = ev.key.toLowerCase();
    if (ev.key === "/") {
      ev.preventDefault();
      openCommandPalette();
    } else if (ev.key === ",") {
      ev.preventDefault();
      openSettingsStudio();
    } else if (k === "t" || k === "e") {
      toggleTriageFocus();
    } else if (k === "l") {
      toggleLeftRail();
    } else if (k === "r") {
      toggleRightRail();
    } else if (k === "q" && state.selectedNodeId) {
      diveIntoLayerBox(state.selectedNodeId);
    } else if (k === "w" && state.viewMode === "layer_boxes") {
      ascendLayerBox();
    } else if (k === "a") {
      setViewMode("layer_boxes");
    } else if (k === "s") {
      setViewMode("world_map_2d");
    } else if (k === "d") {
      setViewMode("world_map_3d");
    } else if (k === "z") {
      setViewMode("local_links");
    } else if (k === "x") {
      clearAllFilters();
    } else if (k === "c") {
      triggerBrainRefresh().then(() => loadOperationalData({ preserveTree: true })).catch(() => {});
    } else if (["1", "2", "3", "4", "5", "6"].includes(ev.key)) {
      const match = TACTICAL_META.find((m) => m.hotkey === ev.key);
      if (match) {
        state.activeStatusFilter = state.activeStatusFilter === match.id ? null : match.id;
        notify("visibility");
      }
    }
  });
}

function syncDeepLinkUrl() {
  if (!window.history?.replaceState) return;
  const params = new URLSearchParams(window.location.search);
  if (state.selectedNodeId) params.set("node", state.selectedNodeId);
  else params.delete("node");
  params.set("view", state.viewMode);
  params.set("depth", String(state.linkDepth || 2));
  if (state.linkRelationFilter) params.set("relation", state.linkRelationFilter);
  else params.delete("relation");
  window.history.replaceState(null, "", `${window.location.pathname}?${params.toString()}`);
}

function setViewMode(nextMode) {
  state.viewMode = VALID_VIEWS.has(nextMode) ? nextMode : "layer_boxes";
  const viewSelect = document.getElementById("view-mode-select");
  if (viewSelect) viewSelect.value = state.viewMode;

  const isMap = state.viewMode === "world_map_2d" || state.viewMode === "world_map_3d";
  document.getElementById("view-layer-boxes")?.classList.toggle("is-hidden", state.viewMode !== "layer_boxes");
  document.getElementById("view-world-map")?.classList.toggle("is-hidden", !isMap);
  document.getElementById("view-local-links")?.classList.toggle("is-hidden", state.viewMode !== "local_links");
  // Hide canvas-only layout/zoom toolbar controls on non-map views to maximize viewport height.
  document.getElementById("layer-ribbon-bar")?.classList.toggle("is-hidden", !isMap);
  syncSpatialModeSelect();
  renderAllViews();
  syncDeepLinkUrl();
}

function renderAllViews() {
  renderStatusBanners();
  renderLevelsRibbon();
  renderAnomalyBeacon();
  renderWarningsAndObjectives({ onJumpToNode: jumpToNode });
  renderDatasetTree();
  renderTacticalDrawer({
    setView: setViewMode,
    onDive: (id) => {
      setViewMode("layer_boxes");
      diveIntoLayerBox(id);
    },
    jumpToMap: jumpToMapAndFocus,
  });
  renderClusterOpsWidget({ onJumpToNode: jumpToNode });
  renderEscalationReplayPanel();
  if (state.viewMode === "world_map_2d" || state.viewMode === "world_map_3d") {
    renderWorldMap();
  } else if (state.viewMode === "layer_boxes") {
    renderLayerBoxes();
    renderMinimapPreview();
  } else if (state.viewMode === "local_links") {
    renderLocalLinks({ setView: setViewMode });
    renderMinimapPreview();
  }
}

async function loadOperationalData({ preserveTree = false } = {}) {
  const adapter = state.adapter;
  try {
    const [catalog, sources, levels, tree, map2d, map3d, currencies] = await Promise.all([
      fetchCatalog(adapter),
      fetchSources(),
      fetchLevels(adapter),
      fetchDatasetTree(adapter),
      fetchWorldMap2d(state.layoutMode2d, adapter),
      fetchWorldMap3d(state.layoutMode3d, adapter),
      fetchCurrencies(adapter),
    ]);

    state.truthError = "";
    state.authRequired = false;
    state.pendingSseNotice = "";
    state.catalog = catalog;
    state.sources = sources;
    state.levels = levels;
    state.worldMap2d = map2d;
    state.worldMap3d = map3d;
    state.currencies = currencies;
    reconcileAnchoredAlerts();

    if (preserveTree) {
      refreshDatasetTreePreservingState(tree);
    } else {
      loadDatasetTree(tree);
    }
    renderCurrenciesBar(document.getElementById("currencies-bar"), currencies, { onJumpToNode: jumpToNode });

    if (!initialAutoTriageEvaluated) {
      initialAutoTriageEvaluated = true;
      if (state.autoTriageOnCritical && computeAnomalySummary().critical > 0) {
        state.triageFocusMode = true;
      }
    }

    renderAllViews();
    loadEscalationTraces().catch(() => {});
    refreshClusterOps({ onJumpToNode: jumpToNode }).catch(() => {});
    Promise.allSettled([fetchBrainStatus(), fetchBrainScopes()]).then(([stRes, scRes]) => {
      if (stRes.status === "fulfilled") state.brainStatus = stRes.value;
      if (scRes.status === "fulfilled") state.brainScopes = scRes.value;
      renderStatusBanners();
    });
  } catch (err) {
    state.truthError = err?.message || "Live Truth Source Unreachable";
    state.authRequired = err?.status === 401 || err?.status === 403 || /authentication required/i.test(state.truthError);
    renderStatusBanners();
  }
}

async function bootstrapApp() {
  hydrateSessionDelegatedToken();

  const [bootstrap, workspaceCfg] = await Promise.all([
    fetchBootstrap(),
    fetchWorkspaceConfig(),
  ]);
  state.bootstrap = bootstrap;
  state.navLinks = Array.isArray(workspaceCfg?.integrations?.nav_links) ? workspaceCfg.integrations.nav_links : [];

  const qs = new URLSearchParams(window.location.search);
  const demoRequested = qs.get("demo") === "1" || qs.get("demo") === "true";
  state.adapter = demoRequested ? "mock_dev" : (bootstrap.default_adapter_profile || "mock_dev");

  const badge = document.getElementById("ui-version-badge");
  if (badge) badge.textContent = `v${bootstrap.version || "2.2.0"}`;
  const adapterSel = document.getElementById("adapter-select");
  if (adapterSel) adapterSel.value = state.adapter;

  setWidgetShellViewSwitcher(setViewMode);
  initWorkspaceDialog(workspaceCfg);
  initSettingsStudio({
    setView: setViewMode,
    onAdapterChange: (nextAdapter) => {
      state.adapter = nextAdapter;
      if (adapterSel) adapterSel.value = nextAdapter;
      loadOperationalData();
    },
    onPollClusterOps: () => refreshClusterOps({ onJumpToNode: jumpToNode }),
    onOpenSignIn: openAuthSignInDialog,
  });

  initCommandPalette({
    jumpToNode,
    toggleTriage: toggleTriageFocus,
    setView: setViewMode,
    openSettings: () => openSettingsStudio(),
    pollClusterOps: () => refreshClusterOps({ onJumpToNode: jumpToNode }),
    clearFilters: clearAllFilters,
  });

  initHostBridge(bootstrap, (snapshot) => {
    if (!snapshot || typeof snapshot !== "object" || Array.isArray(snapshot) || !Array.isArray(snapshot.nodes)) {
      return;
    }
    const safeEdges = Array.isArray(snapshot.edges) ? snapshot.edges : [];
    state.catalog = { ...snapshot, nodes: snapshot.nodes, edges: safeEdges };
    if (state.selectedNodeId && !snapshot.nodes.some((n) => n && n.id === state.selectedNodeId)) {
      state.selectedNodeId = null;
    }
    notify("catalog");
  });

  initWorldMapInteractions({
    setView: setViewMode,
    onDive: (id) => {
      setViewMode("layer_boxes");
      diveIntoLayerBox(id);
    },
  });
  initHudForms({
    jumpToNode,
    onAuthUpdated: () => loadOperationalData(),
  });
  initKeyboardShortcuts();
  initControlTower();
  initNodeStudio(() => loadOperationalData({ preserveTree: true }));

  renderCommandCard({
    setView: setViewMode,
    diveSelected: () => state.selectedNodeId && diveIntoLayerBox(state.selectedNodeId),
    ascendLayer: ascendLayerBox,
    toggleTriage: toggleTriageFocus,
    clearFilters: clearAllFilters,
    refresh: async () => {
      await triggerBrainRefresh();
      await loadOperationalData({ preserveTree: true });
    },
  });

  const qsView = (qs.get("view") || "").trim().toLowerCase();
  const qsNode = (qs.get("node") || "").trim();
  const qsDepth = Number(qs.get("depth") || 2);
  const qsRelation = (qs.get("relation") || "").trim();
  const qsQuery = (qs.get("q") || "").trim();
  const qsPathTo = (qs.get("path_to") || "").trim();

  if (Number.isFinite(qsDepth) && qsDepth >= 1 && qsDepth <= 4) {
    state.linkDepth = Math.trunc(qsDepth);
  }
  if (qsRelation) state.linkRelationFilter = qsRelation;

  if (VALID_VIEWS.has(qsView)) {
    state.viewMode = qsView;
  } else if (window.location.pathname === "/explore" || qsNode) {
    state.viewMode = "local_links";
  } else if (window.location.pathname === "/world-map") {
    state.viewMode = "world_map_3d";
  } else if (window.location.pathname === "/map-2d") {
    state.viewMode = "world_map_2d";
  } else {
    state.viewMode = VALID_VIEWS.has(state.defaultView) ? state.defaultView : (bootstrap.default_view || "layer_boxes");
  }

  subscribe((_st, topic) => {
    renderAllViews();
    if (topic === "selection" || topic === "links") {
      syncDeepLinkUrl();
    }
  });

  document.getElementById("adapter-select")?.addEventListener("change", (ev) => {
    state.adapter = ev.target.value;
    loadOperationalData();
  });
  document.getElementById("view-mode-select")?.addEventListener("change", (ev) => setViewMode(ev.target.value));
  document.getElementById("perspective-select")?.addEventListener("change", (ev) => {
    state.perspective = String(ev.target.value || "all");
    state.layerFocusId = null;
    state.layerBreadcrumbs = [];
    notify("visibility");
  });
  document.getElementById("btn-mode-comfortable")?.addEventListener("click", () => {
    applyFeatureSet("rapid_ops", { switchView: false });
  });
  document.getElementById("btn-mode-highinfo")?.addEventListener("click", () => {
    applyFeatureSet("high_info", { switchView: false });
  });
  document.getElementById("btn-toggle-left-rail")?.addEventListener("click", toggleLeftRail);
  document.getElementById("btn-toggle-right-rail")?.addEventListener("click", toggleRightRail);
  document.getElementById("btn-rail-tab-warnings")?.addEventListener("click", () => {
    state.leftRailTab = "warnings";
    renderWarningsAndObjectives({ onJumpToNode: jumpToNode });
  });
  document.getElementById("btn-rail-tab-objectives")?.addEventListener("click", () => {
    state.leftRailTab = "objectives";
    renderWarningsAndObjectives({ onJumpToNode: jumpToNode });
  });
  document.getElementById("spatial-layout-mode")?.addEventListener("change", async (ev) => {
    if (state.viewMode === "world_map_3d") {
      state.layoutMode3d = ev.target.value;
      state.worldMap3d = await fetchWorldMap3d(state.layoutMode3d, state.adapter);
    } else {
      state.layoutMode2d = ev.target.value;
      state.worldMap2d = await fetchWorldMap2d(state.layoutMode2d, state.adapter);
    }
    renderWorldMap();
  });

  document.getElementById("btn-triage-beacon")?.addEventListener("click", toggleTriageFocus);
  document.getElementById("btn-triage-toggle-inline")?.addEventListener("click", toggleTriageFocus);
  document.getElementById("btn-cluster-ops")?.addEventListener("click", () => {
    const nextEnabled = !state.widgetPrefs.cluster_ops?.enabled;
    setWidgetEnabled("cluster_ops", nextEnabled);
    if (nextEnabled) refreshClusterOps({ onJumpToNode: jumpToNode });
  });
  document.getElementById("btn-refresh-cluster-ops")?.addEventListener("click", () => refreshClusterOps({ onJumpToNode: jumpToNode }));
  document.getElementById("btn-layer-ascend")?.addEventListener("click", ascendLayerBox);
  document.getElementById("btn-layer-root")?.addEventListener("click", resetLayerBoxesToRoot);
  document.getElementById("btn-zoom-in")?.addEventListener("click", () => adjustWorldMapZoom(1.18));
  document.getElementById("btn-zoom-out")?.addEventListener("click", () => adjustWorldMapZoom(0.84));
  document.getElementById("btn-zoom-reset")?.addEventListener("click", () => resetWorldMapCamera());
  document.getElementById("btn-tree-all")?.addEventListener("click", () => setAllTreeVisible(true));
  document.getElementById("btn-tree-none")?.addEventListener("click", () => setAllTreeVisible(false));
  document.getElementById("btn-sse-pending")?.addEventListener("click", () => loadOperationalData({ preserveTree: true }));
  document.getElementById("btn-refresh")?.addEventListener("click", async () => {
    await triggerBrainRefresh();
    await loadOperationalData({ preserveTree: true });
  });
  document.getElementById("btn-theme-toggle")?.addEventListener("click", () => {
    const idx = THEME_CYCLE.indexOf(state.theme);
    state.theme = THEME_CYCLE[(idx + 1) % THEME_CYCLE.length];
    persistWorkspacePrefs();
    applyThemeAndDensity();
  });

  setViewMode(state.viewMode);
  await loadOperationalData();

  const catalogNodes = Array.isArray(state.catalog?.nodes) ? state.catalog.nodes : [];
  let initialNodeId = "";
  if (qsNode && catalogNodes.some((n) => n.id === qsNode)) {
    initialNodeId = qsNode;
  } else if (qsNode) {
    const low = qsNode.toLowerCase();
    const fuzzy = catalogNodes.find((n) => `${n.id} ${n.label || ""}`.toLowerCase().includes(low));
    if (fuzzy) initialNodeId = fuzzy.id;
  } else if (qsQuery) {
    const low = qsQuery.toLowerCase();
    const hit = catalogNodes.find((n) => `${n.id} ${n.label || ""} ${n.summary || ""}`.toLowerCase().includes(low));
    if (hit) initialNodeId = hit.id;
  }
  if (initialNodeId) {
    selectNode(initialNodeId);
    if (state.viewMode === "world_map_2d" || state.viewMode === "world_map_3d") {
      focusNodeOnCanvas(initialNodeId);
    }
    if (qsPathTo) {
      const srcEl = document.getElementById("path-source-input");
      const dstEl = document.getElementById("path-target-input");
      const outEl = document.getElementById("path-finder-output");
      if (srcEl) srcEl.value = initialNodeId;
      if (dstEl) dstEl.value = qsPathTo;
      try {
        const res = await findShortestPath(initialNodeId, qsPathTo, state.adapter);
        setActivePathTrace(res);
        if (outEl) {
          outEl.textContent = res.path_found
            ? `Hops: ${res.hop_count}\n${res.ascii_lineage}`
            : "No path found between specified nodes.";
        }
      } catch (err) {
        if (outEl) outEl.textContent = `Error: ${err.message}`;
      }
    }
  }

  openEventsStream(
    (evt) => {
      if (state.sseMode === "paused") return;
      if (evt?.event_type === "meshworks_escalation_trace") {
        loadEscalationTraces();
      } else if (String(evt?.event_type || "").startsWith("control_tower_")) {
        refreshControlTowerIfOpen();
      } else if (state.sseMode === "notify") {
        state.pendingSseNotice = "Live update ready — Refresh";
        renderStatusBanners();
      } else {
        loadOperationalData({ preserveTree: true });
      }
    },
    (status) => {
      state.sseStatus = status;
      renderStatusBanners();
    },
  );
}

window.addEventListener("DOMContentLoaded", () => {
  bootstrapApp().catch((err) => {
    const truthEl = document.getElementById("banner-truth");
    if (truthEl) truthEl.textContent = `Bootstrap error: ${err.message}`;
  });
});
