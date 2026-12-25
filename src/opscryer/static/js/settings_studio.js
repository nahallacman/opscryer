/* SPDX-License-Identifier: Apache-2.0 */
/* 4-Tab In-GUI Settings & Customization Menu (Feature Sets, Widgets & Slots, Appearance, Ops) */

import { state, notify } from "./state.js";
import {
  applyFeatureSet,
  applyThemeAndDensity,
  deleteCustomProfile,
  exportPrefsJson,
  getRegisteredWidgets,
  importPrefsJson,
  moveWidgetToSlot,
  persistWorkspacePrefs,
  reorderWidget,
  resetToOrgDefault,
  saveCustomProfile,
  setWidgetEnabled,
} from "./widget_shell.js";

const THEMES = [
  { id: "command_dark", name: "Command Dark", desc: "Layered slate cockpit with crisp 6-color anomaly tokens." },
  { id: "tactical_rts", name: "Tactical RTS HUD", desc: "Deep obsidian command frame with phosphor cyan/amber accents." },
  { id: "daylight_noc", name: "Daylight NOC", desc: "High-contrast light palette tuned for bright rooms and projectors." },
];

const TAB_PAIRS = [
  ["tab-settings-profiles", "panel-settings-profiles"],
  ["tab-settings-widgets", "panel-settings-widgets"],
  ["tab-settings-appearance", "panel-settings-appearance"],
  ["tab-settings-ops", "panel-settings-ops"],
];

let initialized = false;

function wireLightDismissFallback(dialog) {
  if (!dialog || "closedBy" in HTMLDialogElement.prototype) return;
  dialog.addEventListener("click", (event) => {
    if (event.target !== dialog) return;
    const rect = dialog.getBoundingClientRect();
    const inside = (
      rect.top <= event.clientY
      && event.clientY <= rect.top + rect.height
      && rect.left <= event.clientX
      && event.clientX <= rect.left + rect.width
    );
    if (!inside) dialog.close();
  });
}

function selectSettingsTab(targetTabId) {
  for (const [tabId, panelId] of TAB_PAIRS) {
    const tab = document.getElementById(tabId);
    const panel = document.getElementById(panelId);
    const isActive = tabId === targetTabId;
    if (tab) {
      tab.setAttribute("aria-selected", isActive ? "true" : "false");
      tab.tabIndex = isActive ? 0 : -1;
    }
    if (panel) {
      panel.hidden = !isActive;
    }
  }
}

function renderProfilesTab() {
  const grid = document.getElementById("settings-profiles-grid");
  const statusEl = document.getElementById("settings-org-status");
  if (statusEl) {
    const src = state.workspaceConfig?.default_loadout?.source || "builtin_default";
    const orgPreset = state.workspaceConfig?.default_loadout?.preset || "rapid_ops";
    statusEl.textContent = `Active: ${state.activeProfileId} · Org default: ${orgPreset} (${src})`;
  }
  if (!grid) return;

  const builtIns = Object.values(state.workspaceConfig?.presets || {});
  const customs = Object.values(state.customProfiles || {});
  const orderedBuiltIns = [
    ...builtIns.filter((p) => ["rapid_ops", "high_info", "deep_sre", "tactical_rts", "arch_explorer"].includes(p.preset_id)),
    ...builtIns.filter((p) => !["rapid_ops", "high_info", "deep_sre", "tactical_rts", "arch_explorer"].includes(p.preset_id)),
  ];

  const makeCard = (spec, isCustom = false) => {
    const id = spec.preset_id;
    const card = document.createElement("article");
    card.className = `profile-card${state.activeProfileId === id ? " is-active" : ""}`;

    const title = document.createElement("div");
    title.className = "profile-card-title";
    const strong = document.createElement("strong");
    strong.textContent = spec.label || id;
    const badge = document.createElement("span");
    badge.className = "badge-pill";
    badge.textContent = isCustom ? "Custom" : (spec.default_view || "view");
    title.append(strong, badge);

    const desc = document.createElement("p");
    desc.className = "muted-text";
    desc.textContent = spec.description || "";

    const actions = document.createElement("div");
    actions.className = "panel-actions";
    const btnApply = document.createElement("button");
    btnApply.type = "button";
    btnApply.className = state.activeProfileId === id ? "btn-primary" : "btn-secondary";
    btnApply.textContent = state.activeProfileId === id ? "Active" : "Apply";
    btnApply.addEventListener("click", () => {
      applyFeatureSet(id);
      renderSettingsContents();
    });
    actions.append(btnApply);

    if (isCustom) {
      const btnDel = document.createElement("button");
      btnDel.type = "button";
      btnDel.className = "btn-xs";
      btnDel.textContent = "Delete";
      btnDel.addEventListener("click", () => {
        deleteCustomProfile(id);
        renderProfilesTab();
      });
      actions.append(btnDel);
    }

    card.append(title, desc, actions);
    return card;
  };

  grid.replaceChildren(
    ...orderedBuiltIns.map((p) => makeCard(p, false)),
    ...customs.map((p) => makeCard(p, true)),
  );
}

function renderWidgetsTab() {
  const list = document.getElementById("settings-widgets-list");
  if (!list) return;

  const widgets = getRegisteredWidgets();
  const byCat = new Map();
  for (const w of widgets) {
    const cat = w.category || "custom";
    if (!byCat.has(cat)) byCat.set(cat, []);
    byCat.get(cat).push(w);
  }

  const catLabels = {
    top_rows: "Top Bar & Ribbons",
    docks: "Primary Docks",
    debugging: "Rapid Ops Debugging Widgets",
    bottom_console: "Bottom Tactical Console",
    custom: "Custom Registered Widgets",
  };

  const sections = [];
  for (const [cat, items] of byCat.entries()) {
    const sec = document.createElement("div");
    sec.className = "settings-widget-group";
    const heading = document.createElement("h3");
    heading.textContent = catLabels[cat] || cat;
    sec.append(heading);

    items.sort((a, b) => (state.widgetPrefs[a.id]?.order ?? 0) - (state.widgetPrefs[b.id]?.order ?? 0));
    for (const w of items) {
      const pref = state.widgetPrefs[w.id] || { enabled: true, slot: w.default_slot, order: 0 };
      const row = document.createElement("div");
      row.className = "widget-setting-row";

      const left = document.createElement("label");
      left.className = "widget-setting-toggle";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = Boolean(pref.enabled);
      cb.addEventListener("change", () => {
        setWidgetEnabled(w.id, cb.checked);
        renderProfilesTab();
      });
      const textWrap = document.createElement("span");
      textWrap.className = "widget-setting-text";
      const nm = document.createElement("strong");
      nm.textContent = w.label;
      const ds = document.createElement("span");
      ds.className = "muted-text";
      ds.textContent = w.description || "";
      textWrap.append(nm, ds);
      left.append(cb, textWrap);

      const controls = document.createElement("div");
      controls.className = "widget-setting-controls";
      if (Array.isArray(w.allowed_slots) && w.allowed_slots.length > 1) {
        const sel = document.createElement("select");
        sel.className = "ctrl-select";
        sel.setAttribute("aria-label", `Dock slot for ${w.label}`);
        for (const sl of w.allowed_slots) {
          const opt = document.createElement("option");
          opt.value = sl;
          opt.textContent = sl.replace("_", " ");
          opt.selected = pref.slot === sl;
          sel.append(opt);
        }
        sel.addEventListener("change", () => {
          moveWidgetToSlot(w.id, sel.value);
          renderWidgetsTab();
        });
        controls.append(sel);
      }

      const upBtn = document.createElement("button");
      upBtn.type = "button";
      upBtn.className = "btn-xs";
      upBtn.textContent = "↑";
      upBtn.title = "Move earlier";
      upBtn.addEventListener("click", () => {
        reorderWidget(w.id, -1);
        renderWidgetsTab();
      });

      const dnBtn = document.createElement("button");
      dnBtn.type = "button";
      dnBtn.className = "btn-xs";
      dnBtn.textContent = "↓";
      dnBtn.title = "Move later";
      dnBtn.addEventListener("click", () => {
        reorderWidget(w.id, 1);
        renderWidgetsTab();
      });

      controls.append(upBtn, dnBtn);
      row.append(left, controls);
      sec.append(row);
    }
    sections.push(sec);
  }
  list.replaceChildren(...sections);
}

function renderAppearanceTab() {
  const themeGrid = document.getElementById("settings-themes-grid");
  if (themeGrid) {
    themeGrid.replaceChildren(
      ...THEMES.map((t) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = `theme-card${state.theme === t.id ? " is-active" : ""}`;
        const strong = document.createElement("strong");
        strong.textContent = t.name;
        const p = document.createElement("span");
        p.className = "muted-text";
        p.textContent = t.desc;
        btn.append(strong, p);
        btn.addEventListener("click", () => {
          state.theme = t.id;
          persistWorkspacePrefs();
          applyThemeAndDensity();
          renderAppearanceTab();
          notify("theme");
        });
        return btn;
      }),
    );
  }

  const densSel = document.getElementById("settings-density-select");
  if (densSel) densSel.value = state.density || "comfortable";
  const viewSel = document.getElementById("settings-default-view-select");
  if (viewSel) viewSel.value = state.defaultView || "layer_boxes";
  const rmCb = document.getElementById("settings-reduced-motion");
  if (rmCb) rmCb.checked = Boolean(state.reducedMotion);
}

function renderOpsTab() {
  const autoTriage = document.getElementById("settings-auto-triage");
  if (autoTriage) autoTriage.checked = Boolean(state.autoTriageOnCritical);
  const sseMode = document.getElementById("settings-sse-mode");
  if (sseMode) sseMode.value = state.sseMode || "delta";
  const adapterSel = document.getElementById("settings-adapter-select");
  if (adapterSel) adapterSel.value = state.adapter || "mock_dev";
  const upEl = document.getElementById("settings-upstream-status");
  if (upEl) {
    const bs = state.brainStatus;
    if (!bs) {
      upEl.textContent = `Adapter: ${state.adapter} · Truth error: ${state.truthError || "None"}`;
    } else {
      upEl.textContent = `Mode: ${bs.mode} · Connected: ${bs.connected ? "Yes" : "No"} · HTTP: ${bs.upstream_status ?? "n/a"}`;
    }
  }
}

export function renderSettingsContents() {
  renderProfilesTab();
  renderWidgetsTab();
  renderAppearanceTab();
  renderOpsTab();
}

export function openSettingsStudio(tabId = "tab-settings-profiles") {
  const dialog = document.getElementById("dialog-settings");
  if (!dialog) return;
  renderSettingsContents();
  selectSettingsTab(tabId);
  if (!dialog.open) dialog.showModal();
}

export function initSettingsStudio({ setView, onAdapterChange, onPollClusterOps, onOpenSignIn } = {}) {
  if (initialized) return;
  initialized = true;

  const dialog = document.getElementById("dialog-settings");
  wireLightDismissFallback(dialog);

  document.getElementById("btn-settings")?.addEventListener("click", () => openSettingsStudio());
  document.getElementById("btn-close-settings")?.addEventListener("click", () => dialog?.close());
  document.getElementById("btn-settings-reset")?.addEventListener("click", () => {
    resetToOrgDefault();
    renderSettingsContents();
  });

  // Wire ARIA tablist click + keyboard arrow navigation.
  const tabEls = TAB_PAIRS.map(([tabId]) => document.getElementById(tabId)).filter(Boolean);
  tabEls.forEach((tab, idx) => {
    tab.addEventListener("click", () => selectSettingsTab(tab.id));
    tab.addEventListener("keydown", (ev) => {
      let nextIdx = -1;
      if (ev.key === "ArrowRight") nextIdx = (idx + 1) % tabEls.length;
      else if (ev.key === "ArrowLeft") nextIdx = (idx - 1 + tabEls.length) % tabEls.length;
      else if (ev.key === "Home") nextIdx = 0;
      else if (ev.key === "End") nextIdx = tabEls.length - 1;
      if (nextIdx >= 0) {
        ev.preventDefault();
        selectSettingsTab(tabEls[nextIdx].id);
        tabEls[nextIdx].focus();
      }
    });
  });

  document.getElementById("settings-save-profile-form")?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const input = document.getElementById("settings-profile-name");
    const name = input?.value.trim() || "";
    if (!name) return;
    saveCustomProfile(name);
    if (input) input.value = "";
    renderProfilesTab();
  });

  const ioBox = document.getElementById("settings-json-io");
  const ioStatus = document.getElementById("settings-io-status");
  document.getElementById("btn-settings-export")?.addEventListener("click", () => {
    if (ioBox) ioBox.value = exportPrefsJson();
    if (ioStatus) ioStatus.textContent = "Exported current layout JSON.";
  });
  document.getElementById("btn-settings-import")?.addEventListener("click", () => {
    try {
      importPrefsJson(ioBox?.value || "");
      renderSettingsContents();
      if (ioStatus) ioStatus.textContent = "Imported layout JSON.";
    } catch (err) {
      if (ioStatus) ioStatus.textContent = `Import failed: ${err.message}`;
    }
  });

  document.getElementById("settings-density-select")?.addEventListener("change", (ev) => {
    state.density = ev.target.value;
    persistWorkspacePrefs();
    applyThemeAndDensity();
  });
  document.getElementById("settings-default-view-select")?.addEventListener("change", (ev) => {
    state.defaultView = ev.target.value;
    persistWorkspacePrefs();
    if (typeof setView === "function") setView(state.defaultView);
  });
  document.getElementById("settings-reduced-motion")?.addEventListener("change", (ev) => {
    state.reducedMotion = Boolean(ev.target.checked);
    persistWorkspacePrefs();
    applyThemeAndDensity();
  });
  document.getElementById("settings-auto-triage")?.addEventListener("change", (ev) => {
    state.autoTriageOnCritical = Boolean(ev.target.checked);
    persistWorkspacePrefs();
  });
  document.getElementById("settings-sse-mode")?.addEventListener("change", (ev) => {
    state.sseMode = ev.target.value;
    persistWorkspacePrefs();
  });
  document.getElementById("settings-adapter-select")?.addEventListener("change", (ev) => {
    if (typeof onAdapterChange === "function") onAdapterChange(ev.target.value);
  });
  document.getElementById("btn-settings-open-signin")?.addEventListener("click", () => {
    dialog?.close();
    if (typeof onOpenSignIn === "function") onOpenSignIn();
  });
  document.getElementById("btn-settings-poll-ops")?.addEventListener("click", () => {
    if (typeof onPollClusterOps === "function") onPollClusterOps();
  });
}
