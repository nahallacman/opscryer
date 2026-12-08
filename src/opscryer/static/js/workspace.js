/* SPDX-License-Identifier: Apache-2.0 */
/* Workspace layout loadout presets and panel visibility controller */

import { notify, state } from "./state.js";

const STORAGE_KEY = "opscryer_v2_layout_panels";

export function applyWorkspacePanels() {
  const grid = document.querySelector(".workspace-grid");
  const treePanel = document.getElementById("panel-dataset-tree");
  const drawerPanel = document.getElementById("panel-tactical-drawer");
  const consolePanel = document.getElementById("panel-rts-console");

  const showTree = state.activePanels.dataset_tree !== false;
  const showDrawer = state.activePanels.tactical_drawer !== false;
  const showConsole = state.activePanels.rts_console !== false;

  if (treePanel) treePanel.classList.toggle("is-hidden", !showTree);
  if (drawerPanel) drawerPanel.classList.toggle("is-hidden", !showDrawer);
  if (consolePanel) consolePanel.classList.toggle("is-hidden", !showConsole);
  if (grid) {
    grid.classList.toggle("hide-tree", !showTree);
    grid.classList.toggle("hide-drawer", !showDrawer);
  }
}

function loadSavedPanels(config) {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object") {
        state.activePanels = { ...state.activePanels, ...parsed };
        return;
      }
    }
  } catch {
    // Storage disabled inside restricted iframes; use config defaults.
  }
  const def = config?.default_loadout?.panels;
  if (def && typeof def === "object") {
    state.activePanels.dataset_tree = def.dataset_tree !== false;
    state.activePanels.tactical_drawer = def.tactical_drawer !== false;
    state.activePanels.rts_console = def.rts_console !== false;
  }
}

function persistPanels() {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(state.activePanels));
  } catch {
    // Ignore restricted storage errors.
  }
}

export function initWorkspaceDialog(config) {
  state.workspaceConfig = config;
  loadSavedPanels(config);
  applyWorkspacePanels();

  const dialog = document.getElementById("dialog-workspace-layout");
  const btnOpen = document.getElementById("btn-workspace-layout");
  const btnClose = document.getElementById("btn-close-layout");
  const btnReset = document.getElementById("btn-reset-layout");
  const presetSelect = document.getElementById("layout-preset-select");
  const togglesBox = document.getElementById("layout-panels-toggles");

  if (!dialog || !presetSelect || !togglesBox) return;

  const presets = config?.presets || {};
  presetSelect.replaceChildren(
    ...Object.entries(presets).map(([pid, spec]) => {
      const opt = document.createElement("option");
      opt.value = pid;
      opt.textContent = spec.label || pid;
      return opt;
    }),
  );

  function renderPanelToggles() {
    const entries = [
      ["dataset_tree", "Dataset Tree Sidebar"],
      ["tactical_drawer", "Tactical Inspector Drawer"],
      ["rts_console", "RTS Bottom Console"],
    ];
    togglesBox.replaceChildren(
      ...entries.map(([key, label]) => {
        const wrap = document.createElement("label");
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = state.activePanels[key] !== false;
        cb.addEventListener("change", () => {
          state.activePanels[key] = cb.checked;
          persistPanels();
          applyWorkspacePanels();
          notify("layout");
        });
        wrap.append(cb, document.createTextNode(` ${label}`));
        return wrap;
      }),
    );
  }

  presetSelect.addEventListener("change", () => {
    const chosen = presets[presetSelect.value]?.panels || {};
    state.activePanels.dataset_tree = chosen.dataset_tree !== false;
    state.activePanels.tactical_drawer = chosen.tactical_drawer !== false;
    state.activePanels.rts_console = chosen.rts_console !== false;
    persistPanels();
    applyWorkspacePanels();
    renderPanelToggles();
    notify("layout");
  });

  btnOpen?.addEventListener("click", () => {
    renderPanelToggles();
    dialog.showModal();
  });
  btnClose?.addEventListener("click", () => dialog.close());
  btnReset?.addEventListener("click", () => {
    state.activePanels = { dataset_tree: true, tactical_drawer: true, rts_console: true };
    persistPanels();
    applyWorkspacePanels();
    renderPanelToggles();
    notify("layout");
  });
}
