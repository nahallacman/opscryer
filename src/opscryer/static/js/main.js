/* SPDX-License-Identifier: Apache-2.0 */
/* OpsCryer v2 Zero-Build Native ESM Entrypoint */

import {
  fetchBootstrap,
  fetchCatalog,
  fetchCurrencies,
  fetchDatasetTree,
  fetchLevels,
  fetchSources,
  fetchWorkspaceConfig,
  fetchWorldMap2d,
  fetchWorldMap3d,
  findShortestPath,
  openEventsStream,
  triggerBrainRefresh,
} from "./api.js";
import { renderCurrenciesBar } from "./currencies.js";
import { loadDatasetTree, renderDatasetTree, setAllTreeVisible } from "./dataset_tree.js";
import { initHostBridge } from "./host_bridge.js";
import {
  initHudForms,
  loadEscalationTraces,
  renderCommandCard,
  renderEscalationReplayPanel,
  renderLevelsRibbon,
  renderStatusBanners,
  renderTacticalDrawer,
} from "./hud.js";
import { renderLayerBoxes } from "./layer_boxes.js";
import { renderLocalLinks } from "./local_links.js";
import { initNodeStudio } from "./node_studio.js";
import { notify, selectNode, state, subscribe } from "./state.js";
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

const VALID_VIEWS = new Set(["world_map_2d", "world_map_3d", "layer_boxes", "local_links"]);
let shortcutsWired = false;

function isEditableElement(el) {
  if (!el) return false;
  const tag = String(el.tagName || "").toUpperCase();
  // Ignore global shortcuts while typing inside form controls or contenteditable regions.
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || Boolean(el.isContentEditable);
}

function initKeyboardShortcuts() {
  if (shortcutsWired) return;
  shortcutsWired = true;
  window.addEventListener("keydown", (ev) => {
    // Allow open modal <dialog> controls to handle Escape and typing unimpeded.
    if (document.querySelector("dialog[open]")) return;

    const active = document.activeElement;
    const inEditable = isEditableElement(active);

    if (ev.key === "Escape") {
      const treeFilter = document.getElementById("dataset-tree-filter");
      const resultsBar = document.getElementById("finder-results-bar");
      if (inEditable) {
        if (active === treeFilter && treeFilter.value) {
          treeFilter.value = "";
          treeFilter.dispatchEvent(new Event("input", { bubbles: true }));
        }
        if (active?.id === "fast-finder-input" && resultsBar) {
          resultsBar.replaceChildren();
          state.searchHits = [];
        }
        if (typeof active.blur === "function") {
          active.blur();
        }
        return;
      }
      if (treeFilter && treeFilter.value) {
        treeFilter.value = "";
        treeFilter.dispatchEvent(new Event("input", { bubbles: true }));
      }
      if (resultsBar && resultsBar.childNodes.length > 0) {
        resultsBar.replaceChildren();
        state.searchHits = [];
      }
      return;
    }

    // Skip single-key shortcuts when a form control is focused or modifier keys are held.
    if (inEditable || ev.ctrlKey || ev.metaKey || ev.altKey) {
      return;
    }

    if (ev.key === "/") {
      const finderInput = document.getElementById("fast-finder-input");
      if (finderInput) {
        ev.preventDefault();
        finderInput.focus();
        if (typeof finderInput.select === "function") {
          finderInput.select();
        }
      }
      return;
    }

    // In 3-Column Links mode, digits 1-4 switch multi-hop exploration depth directly.
    if (state.viewMode === "local_links" && (ev.key === "1" || ev.key === "2" || ev.key === "3" || ev.key === "4")) {
      state.linkDepth = Number(ev.key);
      notify("links");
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
  const nextUrl = `${window.location.pathname}?${params.toString()}`;
  window.history.replaceState(null, "", nextUrl);
}

function setViewMode(nextMode) {
  state.viewMode = VALID_VIEWS.has(nextMode) ? nextMode : "world_map_2d";
  const viewSelect = document.getElementById("view-mode-select");
  if (viewSelect) viewSelect.value = state.viewMode;

  const isMap = state.viewMode === "world_map_2d" || state.viewMode === "world_map_3d";
  document.getElementById("view-world-map")?.classList.toggle("is-hidden", !isMap);
  document.getElementById("view-layer-boxes")?.classList.toggle("is-hidden", state.viewMode !== "layer_boxes");
  document.getElementById("view-local-links")?.classList.toggle("is-hidden", state.viewMode !== "local_links");
  syncSpatialModeSelect();
  renderAllViews();
  syncDeepLinkUrl();
}

function renderAllViews() {
  renderStatusBanners();
  renderLevelsRibbon();
  renderDatasetTree();
  renderTacticalDrawer({ setView: setViewMode });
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

async function loadOperationalData() {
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
    state.catalog = catalog;
    state.sources = sources;
    state.levels = levels;
    state.worldMap2d = map2d;
    state.worldMap3d = map3d;
    state.currencies = currencies;

    loadDatasetTree(tree);
    renderCurrenciesBar(document.getElementById("currencies-bar"), currencies);
    renderAllViews();
    loadEscalationTraces().catch(() => {});
  } catch (err) {
    state.truthError = err?.message || "Live Truth Source Unreachable";
    renderStatusBanners();
  }
}

async function bootstrapApp() {
  const [bootstrap, workspaceCfg] = await Promise.all([
    fetchBootstrap(),
    fetchWorkspaceConfig(),
  ]);
  state.bootstrap = bootstrap;
  const qs = new URLSearchParams(window.location.search);
  const demoRequested = qs.get("demo") === "1" || qs.get("demo") === "true";
  state.adapter = demoRequested ? "mock_dev" : (bootstrap.default_adapter_profile || "mock_dev");

  const badge = document.getElementById("ui-version-badge");
  if (badge) badge.textContent = `v${bootstrap.version || "2.1.0"}`;
  const adapterSel = document.getElementById("adapter-select");
  if (adapterSel) adapterSel.value = state.adapter;

  initHostBridge(bootstrap, (snapshot) => {
    // Accept only validated plain catalog snapshots with an array of nodes.
    if (
      !snapshot
      || typeof snapshot !== "object"
      || Array.isArray(snapshot)
      || !Array.isArray(snapshot.nodes)
    ) {
      return;
    }
    const safeEdges = Array.isArray(snapshot.edges) ? snapshot.edges : [];
    state.catalog = { ...snapshot, nodes: snapshot.nodes, edges: safeEdges };
    if (state.selectedNodeId && !snapshot.nodes.some((n) => n && n.id === state.selectedNodeId)) {
      state.selectedNodeId = null;
    }
    notify("catalog");
  });
  initWorkspaceDialog(workspaceCfg);
  initWorldMapInteractions({ setView: setViewMode });
  initHudForms();
  initKeyboardShortcuts();
  initNodeStudio(() => loadOperationalData());

  renderCommandCard({
    setView: setViewMode,
    refresh: async () => {
      await triggerBrainRefresh();
      await loadOperationalData();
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
  if (qsRelation) {
    state.linkRelationFilter = qsRelation;
  }

  if (VALID_VIEWS.has(qsView)) {
    state.viewMode = qsView;
  } else if (window.location.pathname === "/explore" || qsNode) {
    state.viewMode = "local_links";
  } else if (window.location.pathname === "/world-map") {
    state.viewMode = "world_map_3d";
  } else if (window.location.pathname === "/map-2d") {
    state.viewMode = "world_map_2d";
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

  document.getElementById("view-mode-select")?.addEventListener("change", (ev) => {
    setViewMode(ev.target.value);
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

  document.getElementById("btn-zoom-in")?.addEventListener("click", () => adjustWorldMapZoom(1.18));
  document.getElementById("btn-zoom-out")?.addEventListener("click", () => adjustWorldMapZoom(0.84));
  document.getElementById("btn-zoom-reset")?.addEventListener("click", () => resetWorldMapCamera());
  document.getElementById("btn-tree-all")?.addEventListener("click", () => setAllTreeVisible(true));
  document.getElementById("btn-tree-none")?.addEventListener("click", () => setAllTreeVisible(false));
  document.getElementById("btn-refresh")?.addEventListener("click", async () => {
    await triggerBrainRefresh();
    await loadOperationalData();
  });

  document.getElementById("btn-theme-toggle")?.addEventListener("click", () => {
    const root = document.documentElement;
    root.dataset.theme = root.dataset.theme === "light" ? "dark" : "light";
  });

  setViewMode(state.viewMode);
  await loadOperationalData();

  // Apply deep-link focus (?node= or ?q=) and optional ?path_to= trace after initial catalog hydration.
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
      if (evt?.event_type === "meshworks_escalation_trace") {
        loadEscalationTraces();
      } else {
        loadOperationalData();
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
