/* SPDX-License-Identifier: Apache-2.0 */
/* Compatibility facade preserving legacy workspace layout imports while delegating to widget_shell.js */

import { notify, state } from "./state.js";
import {
  applyFeatureSet,
  applyWidgetLayout,
  initWidgetShell,
  resetToOrgDefault,
  setWidgetEnabled,
} from "./widget_shell.js";

export function applyWorkspacePanels() {
  applyWidgetLayout();
}

export function initWorkspaceDialog(config) {
  initWidgetShell(config);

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
      ["dataset_sidebar", "Dataset Tree Sidebar"],
      ["tactical_drawer", "Technical Inspector Drawer"],
      ["bottom_console", "Bottom Tactical Console"],
    ];
    togglesBox.replaceChildren(
      ...entries.map(([key, label]) => {
        const wrap = document.createElement("label");
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = Boolean(state.widgetPrefs[key]?.enabled);
        cb.addEventListener("change", () => setWidgetEnabled(key, cb.checked));
        wrap.append(cb, document.createTextNode(` ${label}`));
        return wrap;
      }),
    );
  }

  presetSelect.addEventListener("change", () => {
    applyFeatureSet(presetSelect.value);
    renderPanelToggles();
  });

  btnOpen?.addEventListener("click", () => {
    renderPanelToggles();
    dialog.showModal();
  });
  btnClose?.addEventListener("click", () => dialog.close());
  btnReset?.addEventListener("click", () => {
    resetToOrgDefault();
    renderPanelToggles();
    notify("layout");
  });
}
