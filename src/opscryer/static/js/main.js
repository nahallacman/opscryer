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
  openEventsStream,
  triggerBrainRefresh,
} from "./api.js";
import { renderCurrenciesBar } from "./currencies.js";
import { loadDatasetTree, renderDatasetTree, setAllTreeVisible } from "./dataset_tree.js";
import { initHostBridge } from "./host_bridge.js";
import {
  initHudForms,
  renderCommandCard,
  renderLevelsRibbon,
  renderStatusBanners,
  renderTacticalDrawer,
} from "./hud.js";
import { renderLayerBoxes } from "./layer_boxes.js";
import { renderLocalLinks } from "./local_links.js";
import { initNodeStudio } from "./node_studio.js";
import { notify, state, subscribe } from "./state.js";
import { initWorkspaceDialog } from "./workspace.js";
import {
  adjustWorldMapZoom,
  initWorldMapInteractions,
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

function setViewMode(nextMode) {
  state.viewMode = nextMode;
  const viewSelect = document.getElementById("view-mode-select");
  if (viewSelect) viewSelect.value = nextMode;

  const isMap = nextMode === "world_map_2d" || nextMode === "world_map_3d";
  document.getElementById("view-world-map")?.classList.toggle("is-hidden", !isMap);
  document.getElementById("view-layer-boxes")?.classList.toggle("is-hidden", nextMode !== "layer_boxes");
  document.getElementById("view-local-links")?.classList.toggle("is-hidden", nextMode !== "local_links");
  syncSpatialModeSelect();
  renderAllViews();
}

function renderAllViews() {
  renderStatusBanners();
  renderLevelsRibbon();
  renderDatasetTree();
  renderTacticalDrawer();
  if (state.viewMode === "world_map_2d" || state.viewMode === "world_map_3d") {
    renderWorldMap();
  } else if (state.viewMode === "layer_boxes") {
    renderLayerBoxes();
  } else if (state.viewMode === "local_links") {
    renderLocalLinks();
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
  if (badge) badge.textContent = `v${bootstrap.version || "2.0.1"}`;
  const adapterSel = document.getElementById("adapter-select");
  if (adapterSel) adapterSel.value = state.adapter;

  initHostBridge(bootstrap, (snapshot) => {
    if (snapshot && Array.isArray(snapshot.nodes)) {
      state.catalog = snapshot;
      notify("catalog");
    }
  });
  initWorkspaceDialog(workspaceCfg);
  initWorldMapInteractions();
  initHudForms();
  initNodeStudio(() => loadOperationalData());

  renderCommandCard({
    setView: setViewMode,
    refresh: async () => {
      await triggerBrainRefresh();
      await loadOperationalData();
    },
  });

  if (window.location.pathname === "/world-map") {
    state.viewMode = "world_map_3d";
  } else if (window.location.pathname === "/map-2d") {
    state.viewMode = "world_map_2d";
  }

  subscribe(() => renderAllViews());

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

  openEventsStream(
    () => loadOperationalData(),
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
