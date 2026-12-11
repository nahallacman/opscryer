/* SPDX-License-Identifier: Apache-2.0 */
/* Node Studio dialog for inspecting and creating custom Unit Archetypes */

import { fetchUnitTypes, saveUnitType } from "./api.js";
import { state } from "./state.js";

function renderTypesList() {
  const listEl = document.getElementById("studio-types-list");
  if (!listEl) return;
  const types = state.unitTypes || {};
  const chips = Object.values(types).map((spec) => {
    const badge = document.createElement("span");
    badge.className = "badge-pill";
    badge.textContent = `${spec.display_name || spec.type_id} (${spec.type_id})`;
    return badge;
  });
  listEl.replaceChildren(...chips);
}

export function initNodeStudio(onSaved) {
  const dialog = document.getElementById("dialog-node-studio");
  const btnOpen = document.getElementById("btn-node-studio");
  const btnClose = document.getElementById("btn-close-node-studio");
  const form = document.getElementById("node-studio-form");
  const statusEl = document.getElementById("studio-status");

  if (!dialog || !form) return;

  btnOpen?.addEventListener("click", async () => {
    try {
      const resp = await fetchUnitTypes();
      state.unitTypes = resp.unit_types || {};
      renderTypesList();
    } catch (err) {
      if (statusEl) statusEl.textContent = `Load error: ${err.message}`;
    }
    dialog.showModal();
  });

  btnClose?.addEventListener("click", () => dialog.close());

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const payload = {
      type_id: document.getElementById("studio-type-id")?.value.trim() || "",
      display_name: document.getElementById("studio-display-name")?.value.trim() || "",
      color_primary: document.getElementById("studio-primary-color")?.value || "#38BDF8",
      color_accent: document.getElementById("studio-accent-color")?.value || "#F59E0B",
      custom_svg: document.getElementById("studio-custom-svg")?.value.trim() || undefined,
    };
    try {
      await saveUnitType(payload);
      const refreshed = await fetchUnitTypes();
      state.unitTypes = refreshed.unit_types || {};
      renderTypesList();
      if (statusEl) statusEl.textContent = `Saved unit type '${payload.type_id}'.`;
      if (typeof onSaved === "function") onSaved();
    } catch (err) {
      if (statusEl) statusEl.textContent = `Validation error: ${err.message}`;
    }
  });
}
