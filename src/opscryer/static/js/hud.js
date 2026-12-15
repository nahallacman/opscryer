/* SPDX-License-Identifier: Apache-2.0 */
/* HUD banners, 7-level ribbons, 6-color strip, tactical drawer, and 3x3 RTS command card */

import { askAdvisor, findShortestPath, searchGraph } from "./api.js";
import { buildCurrentDeepLink, getSelectedNode, notify, selectNode, state } from "./state.js";
import { adjustWorldMapZoom, resetWorldMapCamera } from "./world_map_canvas.js";

export function renderStatusBanners() {
  const truthEl = document.getElementById("banner-truth");
  const authEl = document.getElementById("banner-auth");
  const sseEl = document.getElementById("banner-sse");
  const srcEl = document.getElementById("banner-sources");

  if (truthEl) {
    if (state.truthError) {
      truthEl.textContent = state.truthError;
    } else {
      const mode = state.bootstrap?.ui_mode || "builtin";
      truthEl.textContent = `Truth: Adapter=${state.adapter} | UI=${mode}`;
    }
  }
  if (authEl) {
    const count = Object.keys(state.delegatedTokens || {}).length;
    authEl.textContent = count > 0
      ? `Auth: Delegated (${count} provider${count > 1 ? "s" : ""})`
      : "Auth: Local Session";
  }
  if (sseEl) {
    sseEl.textContent = `Stream: ${state.sseStatus}`;
  }
  if (srcEl) {
    const sources = state.sources?.sources || [];
    srcEl.textContent = `Sources: ${sources.length} (${state.sources?.total_nodes ?? 0} nodes)`;
  }
}

export function renderLevelsRibbon() {
  const ribbon = document.getElementById("levels-ribbon");
  const strip = document.getElementById("tactical-strip");
  if (!ribbon || !strip) return;

  const levels = Array.isArray(state.levels?.levels) ? state.levels.levels : [];
  const breakdown = state.levels?.global_breakdown || {};
  const levelBtns = levels.map((lvl) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "ribbon-pill";
    if (state.activeLevelFilter === lvl.id) {
      btn.classList.add("is-active");
    }
    const count = breakdown[lvl.id]?.count ?? lvl.global_count ?? 0;
    btn.textContent = `${lvl.icon || ""} ${lvl.short_label || lvl.label || lvl.id}: ${count}`;
    btn.addEventListener("click", () => {
      state.activeLevelFilter = state.activeLevelFilter === lvl.id ? null : lvl.id;
      notify("visibility");
    });
    return btn;
  });
  ribbon.replaceChildren(...levelBtns);

  const tactical = state.levels?.tactical_status_counts || {};
  const dots = Object.entries(tactical).map(([color, count]) => {
    const span = document.createElement("span");
    span.className = "tactical-dot";
    span.textContent = `${color.toUpperCase()}: ${count}`;
    return span;
  });
  strip.replaceChildren(...dots);
}

export function renderTacticalDrawer(actions = {}) {
  const badge = document.getElementById("selected-node-badge");
  const details = document.getElementById("tactical-details");
  const vitals = document.getElementById("console-vitals-body");
  const node = getSelectedNode();

  if (badge) {
    badge.textContent = node ? node.id : "None";
  }
  if (!details || !vitals) return;

  if (!node) {
    const p = document.createElement("p");
    p.className = "muted-text";
    p.textContent = "Select a node on the map, layer boxes, or dataset tree.";
    details.replaceChildren(p);
    vitals.textContent = "Select a unit to inspect telemetry.";
    return;
  }

  const title = document.createElement("strong");
  title.textContent = node.label || node.id;
  const meta = document.createElement("div");
  meta.className = "panel-meta";
  meta.textContent = `domain=${node.domain} | kind=${node.kind}`;
  const summary = document.createElement("p");
  summary.className = "muted-text";
  summary.textContent = node.summary || "No summary recorded.";

  const quickBar = document.createElement("div");
  quickBar.className = "focus-actions";
  if (typeof actions.setView === "function") {
    const delveBtn = document.createElement("button");
    delveBtn.type = "button";
    delveBtn.className = "btn-xs";
    delveBtn.textContent = "Delve Relations";
    delveBtn.addEventListener("click", () => actions.setView("local_links"));
    quickBar.append(delveBtn);
  }
  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "btn-xs";
  copyBtn.textContent = "Copy Link";
  copyBtn.addEventListener("click", async () => {
    const url = buildCurrentDeepLink({ node: node.id });
    try {
      await navigator.clipboard.writeText(url);
      copyBtn.textContent = "Copied!";
      window.setTimeout(() => { copyBtn.textContent = "Copy Link"; }, 1400);
    } catch {
      copyBtn.textContent = "Ready";
    }
  });
  quickBar.append(copyBtn);

  details.replaceChildren(title, meta, summary, quickBar);

  vitals.textContent = `${node.label || node.id} | domain=${node.domain} | children=${(node.drilldown_children || []).length}`;
}

export function renderCommandCard(actions) {
  const grid = document.getElementById("command-card-grid");
  if (!grid) return;
  const cmds = [
    ["2D Map", () => actions.setView("world_map_2d")],
    ["3D Map", () => actions.setView("world_map_3d")],
    ["Boxes", () => actions.setView("layer_boxes")],
    ["Links", () => actions.setView("local_links")],
    ["Zoom +", () => adjustWorldMapZoom(1.18)],
    ["Zoom -", () => adjustWorldMapZoom(0.84)],
    ["Fit", () => resetWorldMapCamera()],
    ["Clear", () => { state.activeLevelFilter = null; notify("visibility"); }],
    ["Sync", () => actions.refresh()],
  ];

  grid.replaceChildren(
    ...cmds.map(([label, handler]) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "cmd-btn";
      btn.textContent = label;
      btn.addEventListener("click", handler);
      return btn;
    }),
  );
}

export function initHudForms() {
  const finderForm = document.getElementById("fast-finder-form");
  const finderInput = document.getElementById("fast-finder-input");
  const resultsBar = document.getElementById("finder-results-bar");

  finderForm?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const q = finderInput?.value.trim() || "";
    if (!q || !resultsBar) return;
    try {
      const res = await searchGraph(q, state.adapter);
      const hits = Array.isArray(res.results) ? res.results : [];
      state.searchHits = hits;
      const pills = hits.slice(0, 6).map((hit) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "ribbon-pill";
        btn.textContent = hit.label || hit.id;
        btn.addEventListener("click", () => selectNode(hit.id));
        return btn;
      });
      if (!pills.length) {
        const none = document.createElement("span");
        none.className = "panel-meta";
        none.textContent = "No BM25 matches.";
        resultsBar.replaceChildren(none);
      } else {
        resultsBar.replaceChildren(...pills);
      }
    } catch (err) {
      resultsBar.textContent = `Search blocked: ${err.message}`;
    }
  });

  const pathForm = document.getElementById("path-finder-form");
  const pathOut = document.getElementById("path-finder-output");
  pathForm?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const src = document.getElementById("path-source-input")?.value.trim() || "";
    const dst = document.getElementById("path-target-input")?.value.trim() || "";
    if (!src || !dst || !pathOut) return;
    try {
      const res = await findShortestPath(src, dst, state.adapter);
      pathOut.textContent = res.path_found
        ? `Hops: ${res.hop_count}\n${res.ascii_lineage}`
        : "No path found between specified nodes.";
    } catch (err) {
      pathOut.textContent = `Error: ${err.message}`;
    }
  });

  const advisorForm = document.getElementById("advisor-form");
  const advisorOut = document.getElementById("advisor-output");
  advisorForm?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const q = document.getElementById("advisor-input")?.value.trim() || "";
    if (!q || !advisorOut) return;
    try {
      const res = await askAdvisor(q, state.adapter);
      advisorOut.textContent = res.answer || "No advisor response.";
    } catch (err) {
      advisorOut.textContent = `Airlock: ${err.message}`;
    }
  });
}
