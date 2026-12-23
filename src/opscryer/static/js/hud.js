/* SPDX-License-Identifier: Apache-2.0 */
/* HUD banners, 7-level ribbons, 6-color strip, tactical drawer, and 3x3 RTS command card */

import { askAdvisor, fetchEscalationTraces, findShortestPath, searchGraph } from "./api.js";
import { buildCurrentDeepLink, getSelectedNode, notify, selectNode, state } from "./state.js";
import { adjustWorldMapZoom, resetWorldMapCamera } from "./world_map_canvas.js";

const copyTimers = new WeakMap();
let copyHandlerWired = false;
let lastCopyMessage = "";

function reportCopyResult(button, ok) {
  const tip = button.nextElementSibling;
  if (!tip) return;
  window.clearTimeout(copyTimers.get(button));
  button.removeAttribute("data-copied");
  button.removeAttribute("data-failed");
  let message = ok ? "Copied" : "Copy failed";
  if (message === lastCopyMessage) {
    message += "\u00A0";
  }
  lastCopyMessage = message;
  tip.textContent = "";
  void button.offsetWidth;
  button.setAttribute(ok ? "data-copied" : "data-failed", "");
  window.requestAnimationFrame(() => {
    tip.textContent = message;
  });
  copyTimers.set(
    button,
    window.setTimeout(() => {
      button.removeAttribute("data-copied");
      button.removeAttribute("data-failed");
      tip.textContent = "";
    }, 2000),
  );
}

async function copyFromElement(button, target) {
  const text = target ? String(target.textContent || "").trim() : "";
  if (!text) return;
  try {
    if (!navigator.clipboard?.writeText) {
      throw new Error("Clipboard API unavailable");
    }
    await navigator.clipboard.writeText(text);
    reportCopyResult(button, true);
  } catch {
    reportCopyResult(button, false);
  }
}

function wireCopyCommands() {
  if (copyHandlerWired) return;
  copyHandlerWired = true;
  if ("CommandEvent" in window) {
    document.addEventListener(
      "command",
      (ev) => {
        if (ev.command === "--copy") {
          copyFromElement(ev.source, ev.target);
        }
      },
      true,
    );
  } else {
    document.addEventListener("click", (ev) => {
      if (ev.defaultPrevented) return;
      const btn = ev.target?.closest?.('button[command="--copy"]');
      if (!btn) return;
      const targetId = btn.getAttribute("commandfor");
      const target = targetId ? document.getElementById(targetId) : null;
      if (target) {
        copyFromElement(btn, target);
      }
    });
  }
}

function resolveTraceBadgeMeta(trace) {
  if (trace?.fail_closed) {
    return ["FAIL-CLOSED", "badge-fail-closed"];
  }
  if (trace?.next_action === "escalate_frontier_planner") {
    return ["FAIL-UP", "badge-fail-up"];
  }
  if (trace?.next_action === "notify_human_blocked") {
    return ["BLOCKED", "badge-blocked"];
  }
  return ["OK", "badge-ok"];
}

export function renderEscalationReplayPanel() {
  const listEl = document.getElementById("escalation-trace-list");
  const badgeEl = document.getElementById("trace-count-badge");
  const statusEl = document.getElementById("trace-replay-status");
  if (!listEl) return;

  const traces = Array.isArray(state.escalationTraces) ? state.escalationTraces : [];
  if (badgeEl) {
    badgeEl.textContent = String(traces.length);
  }
  if (statusEl && state.traceError) {
    statusEl.textContent = state.traceError;
  }

  if (!traces.length) {
    const empty = document.createElement("p");
    empty.className = "muted-text";
    empty.textContent = "No offline escalation traces recorded.";
    listEl.replaceChildren(empty);
    return;
  }

  const cards = traces.map((trace, idx) => {
    const details = document.createElement("details");
    details.className = "trace-item";

    const summary = document.createElement("summary");
    const [badgeText, badgeCls] = resolveTraceBadgeMeta(trace);
    const badge = document.createElement("span");
    badge.className = `trace-badge ${badgeCls}`;
    badge.textContent = badgeText;

    const actionSpan = document.createElement("span");
    actionSpan.className = "trace-action-label";
    actionSpan.textContent = String(trace.next_action || "unknown");

    const idSpan = document.createElement("span");
    idSpan.className = "trace-id-label";
    idSpan.textContent = String(trace.trace_id || `trace-${idx + 1}`);
    summary.append(badge, actionSpan, idSpan);

    const body = document.createElement("div");
    body.className = "trace-item-body";

    const meta = document.createElement("div");
    meta.className = "panel-meta";
    const offlineLabel = trace.air_gap_offline ? "yes" : "no";
    meta.textContent = `route=${trace.route_source || "unknown"} | tier=${trace.target_tier || "human"} | zone=${trace.env_zone || "unknown"} | rank=${trace.classification_rank ?? 0} | offline=${offlineLabel}`;
    body.append(meta);

    const steps = Array.isArray(trace.replay_steps) ? trace.replay_steps : [];
    if (steps.length > 0) {
      const ol = document.createElement("ol");
      ol.className = "trace-steps";
      for (const step of steps) {
        const li = document.createElement("li");
        const stepTitle = document.createElement("span");
        stepTitle.textContent = `#${step.step ?? "?"} ${step.node || "step"} -> ${step.outcome || "ok"} [${step.badge || "ok"}]`;
        li.append(stepTitle);
        if (step.detail) {
          const detail = document.createElement("div");
          detail.className = "trace-step-detail";
          detail.textContent = String(step.detail);
          li.append(detail);
        }
        ol.append(li);
      }
      body.append(ol);
    }

    if (trace.mermaid) {
      const codeId = `trace-mermaid-${idx}`;
      const bar = document.createElement("div");
      bar.className = "trace-mermaid-bar";
      const label = document.createElement("span");
      label.className = "panel-meta";
      label.textContent = "Mermaid stateDiagram-v2";

      const copyWrap = document.createElement("span");
      copyWrap.className = "copy";
      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn-xs copy-button";
      copyBtn.setAttribute("command", "--copy");
      copyBtn.setAttribute("commandfor", codeId);
      copyBtn.setAttribute("aria-label", `Copy Mermaid diagram for ${trace.trace_id || idx + 1}`);
      copyBtn.textContent = "Copy Mermaid";
      const tip = document.createElement("span");
      tip.className = "tip";
      tip.setAttribute("role", "status");
      copyWrap.append(copyBtn, tip);
      bar.append(label, copyWrap);

      const pre = document.createElement("pre");
      pre.className = "trace-mermaid";
      const codeEl = document.createElement("code");
      codeEl.id = codeId;
      codeEl.textContent = String(trace.mermaid);
      pre.append(codeEl);
      body.append(bar, pre);
    }

    details.append(summary, body);
    return details;
  });

  listEl.replaceChildren(...cards);
}

export async function loadEscalationTraces({ announce = false } = {}) {
  const statusEl = document.getElementById("trace-replay-status");
  try {
    const res = await fetchEscalationTraces({
      limit: 25,
      failClosedOnly: Boolean(state.traceFailClosedOnly),
    });
    state.escalationTraces = Array.isArray(res?.traces) ? res.traces : [];
    state.traceError = "";
    if (announce && statusEl) {
      const count = state.escalationTraces.length;
      const mode = state.traceFailClosedOnly ? "fail-closed " : "";
      statusEl.textContent = `Loaded ${count} ${mode}trace${count === 1 ? "" : "s"}.`;
    } else if (statusEl && !state.traceError) {
      statusEl.textContent = "";
    }
  } catch (err) {
    state.traceError = `Trace replay unavailable: ${err?.message || "error"}`;
  }
  renderEscalationReplayPanel();
}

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

  const traceFilter = document.getElementById("trace-filter-fail-closed");
  traceFilter?.addEventListener("change", (ev) => {
    state.traceFailClosedOnly = Boolean(ev.target.checked);
    loadEscalationTraces({ announce: true });
  });

  const traceRefresh = document.getElementById("btn-refresh-traces");
  traceRefresh?.addEventListener("click", () => {
    loadEscalationTraces({ announce: true });
  });

  wireCopyCommands();
}
