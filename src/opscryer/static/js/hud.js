/* SPDX-License-Identifier: Apache-2.0 */
/* HUD banners, 7-level & 6-color ribbons, rich 1-click Inspector, Auth Sign-In, and [Q-C] Command Card */

import {
  askAdvisor,
  fetchEscalationTraces,
  findShortestPath,
  persistSessionDelegatedToken,
  searchGraph,
} from "./api.js";
import {
  buildCurrentDeepLink,
  classifyClientTacticalStatus,
  extractRealNodeLinks,
  getAllActiveWarnings,
  getAnchoredAlerts,
  getSelectedNode,
  notify,
  selectNode,
  setActivePathTrace,
  state,
  TACTICAL_META,
} from "./state.js";

const copyTimers = new WeakMap();
let copyHandlerWired = false;
let lastCopyMessage = "";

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

function makeSafeActionLink(rawUrl, label) {
  if (!rawUrl) return null;
  try {
    const parsed = new URL(String(rawUrl));
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:" && parsed.protocol !== "obsidian:") {
      return null;
    }
    const a = document.createElement("a");
    a.className = "action-anchor";
    a.href = parsed.href;
    a.textContent = label;
    if (parsed.protocol !== "obsidian:") {
      a.target = "_blank";
      a.rel = "noopener noreferrer";
    }
    return a;
  } catch {
    return null;
  }
}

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
  if (trace?.fail_closed) return ["FAIL-CLOSED", "badge-fail-closed"];
  if (trace?.next_action === "escalate_frontier_planner") return ["FAIL-UP", "badge-fail-up"];
  if (trace?.next_action === "notify_human_blocked") return ["BLOCKED", "badge-blocked"];
  return ["OK", "badge-ok"];
}

export function renderEscalationReplayPanel() {
  const listEl = document.getElementById("escalation-trace-list");
  const badgeEl = document.getElementById("trace-count-badge");
  const statusEl = document.getElementById("trace-replay-status");
  if (!listEl) return;

  const traces = Array.isArray(state.escalationTraces) ? state.escalationTraces : [];
  if (badgeEl) badgeEl.textContent = String(traces.length);
  if (statusEl && state.traceError) statusEl.textContent = state.traceError;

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
    } else if (statusEl) {
      statusEl.textContent = "";
    }
  } catch (err) {
    state.traceError = `Trace replay unavailable: ${err?.message || "error"}`;
  }
  renderEscalationReplayPanel();
}

export function renderWarningsAndObjectives({ onJumpToNode } = {}) {
  const warnList = document.getElementById("warnings-list");
  const objList = document.getElementById("objectives-list");
  const countBadge = document.getElementById("warnings-count-badge");
  const leftBadge = document.getElementById("left-rail-alert-badge");
  const tabWarn = document.getElementById("btn-rail-tab-warnings");
  const tabObj = document.getElementById("btn-rail-tab-objectives");

  const warnings = getAllActiveWarnings();
  const gitopsDegraded = (state.gitopsSignals?.items || []).filter((item) =>
    ["degraded", "critical", "warning", "error"].includes(String(item.status || "").toLowerCase()),
  );
  const objectives = [];
  for (const item of gitopsDegraded.slice(0, 12)) {
    objectives.push({
      id: item.id,
      title: item.label || item.id,
      meta: `GitOps · ${String(item.status || "degraded").toUpperCase()}`,
      severity: String(item.status || "degraded").toLowerCase() === "critical" ? "critical" : "degraded",
      targetId: item.id,
    });
  }
  const nodes = Array.isArray(state.catalog?.nodes) ? state.catalog.nodes : [];
  for (const n of nodes) {
    if (String(n.kind || "").toLowerCase() === "runbook" && objectives.length < 18) {
      objectives.push({
        id: n.id,
        title: n.label || n.id,
        meta: "Runbook Playbook",
        severity: "info",
        targetId: n.id,
      });
    }
  }

  const totalAlerts = warnings.length;
  if (countBadge) countBadge.textContent = String(totalAlerts);
  if (leftBadge) {
    leftBadge.textContent = String(totalAlerts);
    leftBadge.classList.toggle("is-hidden", totalAlerts === 0);
  }

  const showObjectives = state.leftRailTab === "objectives";
  warnList?.classList.toggle("is-hidden", showObjectives);
  objList?.classList.toggle("is-hidden", !showObjectives);
  tabWarn?.classList.toggle("is-active", !showObjectives);
  tabWarn?.setAttribute("aria-pressed", !showObjectives ? "true" : "false");
  tabObj?.classList.toggle("is-active", showObjectives);
  tabObj?.setAttribute("aria-pressed", showObjectives ? "true" : "false");

  if (warnList) {
    if (!warnings.length) {
      const ok = document.createElement("p");
      ok.className = "muted-text rail-empty-msg";
      ok.textContent = "Zero active warnings anchored on real hosts or services.";
      warnList.replaceChildren(ok);
    } else {
      warnList.replaceChildren(
        ...warnings.slice(0, 25).map((w) => {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = `objective-row sev-${w.severity}`;
          btn.title = w.summary || w.title;

          const dot = document.createElement("span");
          dot.className = `status-dot status-bg-${w.severity === "critical" ? "red" : (w.severity === "degraded" ? "orange" : "yellow")}`;
          const textWrap = document.createElement("div");
          textWrap.className = "objective-text";
          const titleEl = document.createElement("span");
          titleEl.className = "objective-title";
          titleEl.textContent = w.title;
          const subEl = document.createElement("span");
          subEl.className = "objective-meta";
          subEl.textContent = `↳ ${w.anchorLabel}${w.summary ? ` · ${w.summary.slice(0, 48)}` : ""}`;
          textWrap.append(titleEl, subEl);
          btn.append(dot, textWrap);
          btn.addEventListener("click", () => {
            if (w.anchorNodeId) {
              if (onJumpToNode) onJumpToNode(w.anchorNodeId, { openInspector: true });
              else selectNode(w.anchorNodeId);
            }
          });
          return btn;
        }),
      );
    }
  }

  if (objList) {
    if (!objectives.length) {
      const empty = document.createElement("p");
      empty.className = "muted-text rail-empty-msg";
      empty.textContent = "All pipelines synced. No active objectives queued.";
      objList.replaceChildren(empty);
    } else {
      objList.replaceChildren(
        ...objectives.slice(0, 20).map((o) => {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "objective-row";
          const dot = document.createElement("span");
          dot.className = `status-dot status-bg-${o.severity === "critical" ? "red" : (o.severity === "degraded" ? "orange" : "blue")}`;
          const textWrap = document.createElement("div");
          textWrap.className = "objective-text";
          const titleEl = document.createElement("span");
          titleEl.className = "objective-title";
          titleEl.textContent = o.title;
          const subEl = document.createElement("span");
          subEl.className = "objective-meta";
          subEl.textContent = o.meta;
          textWrap.append(titleEl, subEl);
          btn.append(dot, textWrap);
          btn.addEventListener("click", () => {
            if (o.targetId) {
              if (onJumpToNode) onJumpToNode(o.targetId, { openInspector: true });
              else selectNode(o.targetId);
            }
          });
          return btn;
        }),
      );
    }
  }
}

export function renderStatusBanners() {
  const truthEl = document.getElementById("banner-truth");
  const authEl = document.getElementById("banner-auth");
  const signInBtn = document.getElementById("btn-banner-signin");
  const alertSignInBtn = document.getElementById("btn-alert-signin");
  const sseEl = document.getElementById("banner-sse");
  const ssePendingBtn = document.getElementById("btn-sse-pending");
  const srcEl = document.getElementById("banner-sources");
  const statusDot = document.getElementById("status-pill-dot");
  const statusText = document.getElementById("status-pill-text");
  const alertStrip = document.getElementById("status-alert-strip");
  const alertText = document.getElementById("status-alert-text");

  if (truthEl) {
    if (state.truthError) {
      truthEl.textContent = state.truthError;
      truthEl.className = "banner-pill banner-warn";
    } else {
      const mode = state.bootstrap?.ui_mode || "builtin";
      truthEl.textContent = `Truth: Adapter=${state.adapter} | UI=${mode}`;
      truthEl.className = "banner-pill banner-info";
    }
  }
  const tokenCount = Object.keys(state.delegatedTokens || {}).length;
  const needsAuth = Boolean(state.authRequired || /401|403|authentication required|auth_required/i.test(state.truthError || ""));
  if (authEl) {
    if (needsAuth) {
      authEl.textContent = "Auth: Sign-In Required";
      authEl.className = "banner-pill banner-warn";
    } else if (tokenCount > 0) {
      authEl.textContent = `Auth: Delegated (${tokenCount})`;
      authEl.className = "banner-pill banner-ok";
    } else {
      authEl.textContent = "Auth: Local Session";
      authEl.className = "banner-pill banner-neutral";
    }
  }
  if (signInBtn) {
    signInBtn.classList.toggle("is-hidden", !needsAuth && !state.brainStatus?.brain_url_configured);
  }
  if (alertSignInBtn) {
    alertSignInBtn.classList.toggle("is-hidden", !needsAuth);
  }
  if (sseEl) {
    sseEl.textContent = `Stream: ${state.sseStatus}${state.sseMode !== "delta" ? ` (${state.sseMode})` : ""}`;
  }
  if (ssePendingBtn) {
    ssePendingBtn.classList.toggle("is-hidden", !state.pendingSseNotice);
    if (state.pendingSseNotice) ssePendingBtn.textContent = state.pendingSseNotice;
  }
  if (srcEl) {
    const sources = state.sources?.sources || [];
    srcEl.textContent = `Sources: ${sources.length} (${state.sources?.total_nodes ?? 0} nodes)`;
  }

  // Update sleek single-pill status indicator and show inline strip ONLY when action is needed.
  if (statusDot && statusText) {
    if (state.truthError || needsAuth) {
      statusDot.className = "status-dot status-bg-orange";
      statusText.textContent = needsAuth ? "Auth" : "Offline";
    } else if (state.adapter === "live_brain" || state.adapter === "live_omnibus") {
      statusDot.className = "status-dot status-bg-green";
      statusText.textContent = "Live";
    } else {
      statusDot.className = "status-dot status-bg-blue";
      statusText.textContent = "Demo";
    }
  }
  if (alertStrip && alertText) {
    const hasAlert = Boolean(state.truthError || needsAuth || state.pendingSseNotice);
    alertStrip.classList.toggle("is-hidden", !hasAlert);
    if (state.truthError) alertText.textContent = state.truthError;
    else if (needsAuth) alertText.textContent = "Authentication required for Live Omnibus API.";
    else if (state.pendingSseNotice) alertText.textContent = state.pendingSseNotice;
    else alertText.textContent = "";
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
  const filterBtns = TACTICAL_META.map((spec) => {
    const count = tactical[spec.id] ?? 0;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `tactical-filter-pill status-pill-${spec.id}`;
    const isActive = state.activeStatusFilter === spec.id;
    if (isActive) btn.classList.add("is-active");
    btn.setAttribute("aria-pressed", isActive ? "true" : "false");
    btn.title = `Filter ${spec.label} nodes (hotkey ${spec.hotkey})`;

    const dot = document.createElement("span");
    dot.className = `status-dot status-bg-${spec.id}`;
    const txt = document.createElement("span");
    txt.textContent = `[${spec.hotkey}] ${spec.label}: ${count}`;
    btn.append(dot, txt);
    btn.addEventListener("click", () => {
      state.activeStatusFilter = isActive ? null : spec.id;
      notify("visibility");
    });
    return btn;
  });
  strip.replaceChildren(...filterBtns);
}

function renderUnitVitalsConsole(node) {
  const vitals = document.getElementById("console-vitals-body");
  if (!vitals) return;
  if (!node) {
    vitals.textContent = "Select a sector, service, or host to inspect live telemetry & anchored alerts.";
    return;
  }
  const status = classifyClientTacticalStatus(node);
  const level = state.levels?.node_levels?.[node.id] || `L${node.level_index ?? 0}`;
  const childCount = Array.isArray(node.drilldown_children) ? node.drilldown_children.length : 0;
  const anchoredCount = getAnchoredAlerts(node.id).length;
  let metricText = node.specs || (node.metadata?.http_status ? `HTTP ${node.metadata.http_status}` : "Nominal");
  if (anchoredCount > 0) {
    metricText = `${anchoredCount} anchored alert${anchoredCount === 1 ? "" : "s"}`;
  } else if (typeof node.test_results?.passed === "number") {
    metricText = `${node.test_results.passed} pass / ${node.test_results.failed || 0} fail`;
  } else if (typeof node.rts_ai_unit_telemetry?.hardware_utilization?.cpu_percent === "number") {
    metricText = `CPU ${node.rts_ai_unit_telemetry.hardware_utilization.cpu_percent}%`;
  }

  const slots = [
    ["Unit", node.label || node.id],
    ["Status", status.toUpperCase()],
    ["Domain / Level", `${node.domain || "core"} · ${level}`],
    ["Children", childCount > 0 ? `${childCount} inside` : "Leaf"],
    ["Health / Alerts", metricText],
    ["Source", node.metadata?.repo || node.metadata?.vault_name || node.source_system || node.id],
  ];

  const grid = document.createElement("div");
  grid.className = "vitals-slots-grid";
  for (const [k, v] of slots) {
    const cell = document.createElement("div");
    cell.className = "vitals-slot";
    const keyEl = document.createElement("span");
    keyEl.className = "vitals-slot-label";
    keyEl.textContent = k;
    const valEl = document.createElement("span");
    valEl.className = k === "Status" ? `vitals-slot-value status-text-${status}` : "vitals-slot-value";
    valEl.textContent = String(v);
    valEl.title = String(v);
    cell.append(keyEl, valEl);
    grid.append(cell);
  }
  vitals.replaceChildren(grid);
}

function makeSubAccordion(titleText, countText, openDefault, contentEls) {
  const det = document.createElement("details");
  det.className = "inspector-sub-accordion";
  if (openDefault) det.open = true;
  const sum = document.createElement("summary");
  sum.className = "inspector-sub-summary";
  const lbl = document.createElement("span");
  lbl.textContent = titleText;
  sum.append(lbl);
  if (countText) {
    const badge = document.createElement("span");
    badge.className = "panel-meta";
    badge.textContent = countText;
    sum.append(badge);
  }
  const body = document.createElement("div");
  body.className = "inspector-sub-body";
  body.append(...contentEls);
  det.append(sum, body);
  return det;
}

function collectRelatedDocsAndPipelines(nodeId) {
  const edges = Array.isArray(state.catalog?.edges) ? state.catalog.edges : [];
  const nodes = Array.isArray(state.catalog?.nodes) ? state.catalog.nodes : [];
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const related = [];
  const seen = new Set();
  for (const e of edges) {
    const otherId = e.source === nodeId ? e.target : (e.target === nodeId ? e.source : null);
    if (!otherId || seen.has(otherId)) continue;
    const other = byId.get(otherId);
    if (!other) continue;
    const low = `${other.id} ${other.kind || ""}`.toLowerCase();
    if (
      low.includes("runbook")
      || low.includes("doc:")
      || low.includes("obsidian-note:")
      || low.includes("knowledge_article")
      || low.includes("pipeline")
      || low.includes("operational_process")
    ) {
      seen.add(otherId);
      related.push({ node: other, relation: e.relation || "related" });
    }
  }
  return related.slice(0, 12);
}

export function renderTacticalDrawer(actions = {}) {
  const badge = document.getElementById("selected-node-badge");
  const details = document.getElementById("tactical-details");
  const node = getSelectedNode();

  if (badge) badge.textContent = node ? node.id : "None";
  renderUnitVitalsConsole(node);
  if (!details) return;

  if (!node) {
    const p = document.createElement("p");
    p.className = "muted-text";
    p.textContent = "Select a sector, service, host, or warning to inspect telemetry, anchored alerts, and real deep links.";
    details.replaceChildren(p);
    return;
  }

  const status = classifyClientTacticalStatus(node);
  const level = state.levels?.node_levels?.[node.id] || `L${node.level_index ?? 0}`;
  const childCount = Array.isArray(node.drilldown_children) ? node.drilldown_children.length : 0;
  const anchored = getAnchoredAlerts(node.id);
  const realLinks = extractRealNodeLinks(node);
  const relatedDocs = collectRelatedDocsAndPipelines(node.id);

  const head = document.createElement("div");
  head.className = "inspector-head";
  const title = document.createElement("strong");
  title.className = "inspector-title";
  title.textContent = node.label || node.id;
  const badgeRow = document.createElement("div");
  badgeRow.className = "inspector-badge-row";
  const stBadge = document.createElement("span");
  stBadge.className = `status-pill status-bg-${status}`;
  stBadge.textContent = status.toUpperCase();
  badgeRow.append(stBadge);
  const mlsRank = node.classification_rank ?? node.mls?.rank ?? node.mls_label?.rank ?? node.mls?.classification_rank;
  if (typeof mlsRank === "number" && mlsRank > 0) {
    const mlsPill = document.createElement("span");
    mlsPill.className = "mls-inline-pill";
    mlsPill.textContent = `MLS L${mlsRank}`;
    badgeRow.append(mlsPill);
  }
  head.append(title, badgeRow);

  const meta = document.createElement("div");
  meta.className = "panel-meta";
  meta.textContent = `${node.domain || "core"} · ${node.kind || "node"} · ${level}`;

  const summary = document.createElement("p");
  summary.className = "muted-text inspector-summary";
  summary.textContent = node.summary || node.metadata?.relative_path || "No summary recorded.";

  const blocks = [head, meta, summary];

  // Quick Navigation Actions
  const quickBar = document.createElement("div");
  quickBar.className = "focus-actions";
  if (childCount > 0 && typeof actions.onDive === "function") {
    const diveBtn = document.createElement("button");
    diveBtn.type = "button";
    diveBtn.className = "btn-xs btn-dive";
    diveBtn.textContent = `Dive (${childCount}) [Q]`;
    diveBtn.addEventListener("click", () => actions.onDive(node.id));
    quickBar.append(diveBtn);
  }
  if (typeof actions.setView === "function") {
    const delveBtn = document.createElement("button");
    delveBtn.type = "button";
    delveBtn.className = "btn-xs";
    delveBtn.textContent = "Relations";
    delveBtn.addEventListener("click", () => actions.setView("local_links"));
    quickBar.append(delveBtn);

    const mapBtn = document.createElement("button");
    mapBtn.type = "button";
    mapBtn.className = "btn-xs";
    mapBtn.textContent = "2D Map";
    mapBtn.addEventListener("click", () => actions.jumpToMap?.(node.id));
    quickBar.append(mapBtn);
  }

  const traceBtn = document.createElement("button");
  traceBtn.type = "button";
  traceBtn.className = "btn-xs";
  traceBtn.textContent = "Trace";
  traceBtn.addEventListener("click", () => {
    const srcEl = document.getElementById("path-source-input");
    const dstEl = document.getElementById("path-target-input");
    const pathAcc = document.getElementById("panel-shortest-path");
    if (pathAcc) pathAcc.open = true;
    if (srcEl) srcEl.value = node.id;
    dstEl?.focus();
  });
  quickBar.append(traceBtn);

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
  blocks.push(quickBar);

  // Collapsible 1: Anchored Alerts (expanded when present)
  if (anchored.length > 0) {
    const alertEls = anchored.map((a) => {
      const row = document.createElement("div");
      row.className = "inspector-alert-row";
      const sev = document.createElement("span");
      sev.className = `status-pill status-bg-${a.severity === "critical" ? "red" : (a.severity === "degraded" ? "orange" : "yellow")}`;
      sev.textContent = a.severity.toUpperCase();
      const txt = document.createElement("div");
      txt.className = "inspector-alert-text";
      const st = document.createElement("strong");
      st.textContent = a.title;
      const sm = document.createElement("div");
      sm.className = "panel-meta";
      sm.textContent = a.summary || `Source: ${a.source}`;
      txt.append(st, sm);
      row.append(sev, txt);
      return row;
    });
    blocks.push(makeSubAccordion("Anchored Alerts", `${anchored.length}`, true, alertEls));
  }

  // Collapsible 2: Verified Control-Plane & Deep Links
  if (realLinks.all.length > 0) {
    const linksWrap = document.createElement("div");
    linksWrap.className = "focus-actions";
    for (const lnk of realLinks.all) {
      const a = makeSafeActionLink(lnk.url, `${lnk.label} ↗`);
      if (a) {
        a.title = lnk.url;
        linksWrap.append(a);
      }
    }
    blocks.push(makeSubAccordion("Deep Links & Control Planes", `${realLinks.all.length}`, true, [linksWrap]));
  }

  // Collapsible 3: Related Runbooks, Docs & Pipelines
  if (relatedDocs.length > 0) {
    const docRows = relatedDocs.map(({ node: rn, relation }) => {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "ops-mini-row is-clickable";
      const lbl = document.createElement("span");
      lbl.className = "ops-mini-label";
      lbl.textContent = rn.label || rn.id;
      const tag = document.createElement("span");
      tag.className = "badge-pill";
      tag.textContent = String(relation).replace(/_/g, " ");
      row.append(lbl, tag);
      row.addEventListener("click", () => selectNode(rn.id));
      return row;
    });
    blocks.push(makeSubAccordion("Related Docs, Runbooks & Pipelines", `${relatedDocs.length}`, false, docRows));
  }

  // Collapsible 4: Telemetry, Tests, Steps & Source Snippet
  const techEls = [];
  if (node.test_results && typeof node.test_results === "object") {
    const tr = node.test_results;
    const tb = document.createElement("div");
    tb.className = "inspector-metric-box";
    tb.textContent = `Tests: ${tr.passed ?? 0} passed · ${tr.failed ?? 0} failed · ${tr.errors ?? 0} errors (${tr.verification_state || "RECORDED"})`;
    techEls.push(tb);
  } else if (node.rts_ai_unit_telemetry && typeof node.rts_ai_unit_telemetry === "object") {
    const hu = node.rts_ai_unit_telemetry.hardware_utilization || {};
    const cr = node.rts_ai_unit_telemetry.compute_routing || {};
    const aiBox = document.createElement("div");
    aiBox.className = "inspector-metric-box";
    aiBox.textContent = `Model: ${cr.active_model || "local"} · CPU ${hu.cpu_percent ?? 0}% · GPU ${hu.gpu_util_percent ?? 0}% · RAM ${hu.ram_used_gib ?? 0} GiB`;
    techEls.push(aiBox);
  } else if (node.specs) {
    const spBox = document.createElement("div");
    spBox.className = "inspector-metric-box";
    spBox.textContent = String(node.specs);
    techEls.push(spBox);
  }
  if (node.metadata?.http_status) {
    const hp = document.createElement("div");
    hp.className = "inspector-metric-box";
    hp.textContent = `Probe HTTP ${node.metadata.http_status}${node.metadata.probe_url ? ` · ${node.metadata.probe_url}` : ""}`;
    techEls.push(hp);
  }
  if (Array.isArray(node.steps) && node.steps.length > 0) {
    const ol = document.createElement("ol");
    ol.className = "inspector-steps";
    for (const step of node.steps.slice(0, 6)) {
      const li = document.createElement("li");
      li.textContent = String(step);
      ol.append(li);
    }
    techEls.push(ol);
  }
  const cliText = node.cli_control_cmd || node.metadata?.relative_path || node.source_path || "";
  if (cliText) {
    const codeId = "inspector-cli-snippet";
    const cliRow = document.createElement("div");
    cliRow.className = "trace-mermaid-bar";
    const pre = document.createElement("code");
    pre.id = codeId;
    pre.className = "inspector-cli-code";
    pre.textContent = String(cliText);
    const copyWrap = document.createElement("span");
    copyWrap.className = "copy";
    const cBtn = document.createElement("button");
    cBtn.type = "button";
    cBtn.className = "btn-xs copy-button";
    cBtn.setAttribute("command", "--copy");
    cBtn.setAttribute("commandfor", codeId);
    cBtn.textContent = "Copy";
    const tip = document.createElement("span");
    tip.className = "tip";
    tip.setAttribute("role", "status");
    copyWrap.append(cBtn, tip);
    cliRow.append(pre, copyWrap);
    techEls.push(cliRow);
  }
  if (techEls.length > 0) {
    blocks.push(makeSubAccordion("Telemetry & Source Path", "", false, techEls));
  }

  details.replaceChildren(...blocks);
}

export function renderCommandCard(actions) {
  const grid = document.getElementById("command-card-grid");
  if (!grid) return;
  const cmds = [
    ["Q", "Dive", () => actions.diveSelected?.()],
    ["W", "Ascend", () => actions.ascendLayer?.()],
    ["E", "Triage", () => actions.toggleTriage?.()],
    ["A", "Boxes", () => actions.setView("layer_boxes")],
    ["S", "2D Map", () => actions.setView("world_map_2d")],
    ["D", "3D Map", () => actions.setView("world_map_3d")],
    ["Z", "Links", () => actions.setView("local_links")],
    ["X", "Clear", () => actions.clearFilters?.()],
    ["C", "Sync", () => actions.refresh()],
  ];

  grid.replaceChildren(
    ...cmds.map(([hotkey, label, handler]) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "cmd-btn";
      const k = document.createElement("kbd");
      k.className = "cmd-hotkey";
      k.textContent = hotkey;
      const t = document.createElement("span");
      t.textContent = label;
      btn.append(k, t);
      btn.addEventListener("click", handler);
      return btn;
    }),
  );
}

export function openAuthSignInDialog() {
  const dialog = document.getElementById("dialog-auth-signin");
  const statusEl = document.getElementById("auth-signin-status");
  if (!dialog) return;
  const count = Object.keys(state.delegatedTokens || {}).length;
  if (statusEl) {
    statusEl.textContent = count > 0
      ? `Active delegated token stored in sessionStorage (${count} provider).`
      : (state.truthError || "No delegated token set.");
  }
  if (!dialog.open) dialog.showModal();
}

export function initHudForms(hooks = {}) {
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
        btn.addEventListener("click", () => (hooks.jumpToNode ? hooks.jumpToNode(hit.id) : selectNode(hit.id)));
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
      setActivePathTrace(res);
      pathOut.textContent = res.path_found
        ? `Hops: ${res.hop_count}\n${res.ascii_lineage}`
        : "No path found between specified nodes.";
    } catch (err) {
      pathOut.textContent = `Error: ${err.message}`;
    }
  });

  document.getElementById("btn-clear-path")?.addEventListener("click", () => {
    setActivePathTrace(null);
    if (pathOut) pathOut.textContent = "";
  });

  const advisorForm = document.getElementById("advisor-form");
  const advisorOut = document.getElementById("advisor-output");
  const citationsBox = document.getElementById("advisor-citations");
  advisorForm?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const q = document.getElementById("advisor-input")?.value.trim() || "";
    if (!q || !advisorOut) return;
    try {
      const res = await askAdvisor(q, state.adapter);
      advisorOut.textContent = res.answer || "No advisor response.";
      if (citationsBox) {
        const matches = Array.isArray(res.matches) ? res.matches : [];
        citationsBox.replaceChildren(
          ...matches.slice(0, 6).map((m) => {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "ribbon-pill";
            btn.textContent = `→ ${m.label || m.id}`;
            btn.addEventListener("click", () => (hooks.jumpToNode ? hooks.jumpToNode(m.id) : selectNode(m.id)));
            return btn;
          }),
        );
      }
    } catch (err) {
      advisorOut.textContent = `Airlock: ${err.message}`;
      citationsBox?.replaceChildren();
    }
  });

  const traceFilter = document.getElementById("trace-filter-fail-closed");
  traceFilter?.addEventListener("change", (ev) => {
    state.traceFailClosedOnly = Boolean(ev.target.checked);
    loadEscalationTraces({ announce: true });
  });
  document.getElementById("btn-refresh-traces")?.addEventListener("click", () => {
    loadEscalationTraces({ announce: true });
  });

  // Delegated Auth Sign-In Dialog
  const authDialog = document.getElementById("dialog-auth-signin");
  wireLightDismissFallback(authDialog);
  document.getElementById("btn-banner-signin")?.addEventListener("click", () => openAuthSignInDialog());
  document.getElementById("btn-alert-signin")?.addEventListener("click", () => openAuthSignInDialog());
  document.getElementById("btn-close-auth-signin")?.addEventListener("click", () => authDialog?.close());
  document.getElementById("btn-auth-signin-clear")?.addEventListener("click", () => {
    persistSessionDelegatedToken("default", "");
    state.authRequired = false;
    authDialog?.close();
    hooks.onAuthUpdated?.();
  });
  document.getElementById("auth-signin-form")?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const provider = document.getElementById("auth-provider-input")?.value.trim() || "default";
    const token = document.getElementById("auth-token-input")?.value.trim() || "";
    persistSessionDelegatedToken(provider, token);
    const tokInput = document.getElementById("auth-token-input");
    if (tokInput) tokInput.value = "";
    state.authRequired = false;
    authDialog?.close();
    hooks.onAuthUpdated?.();
  });

  wireCopyCommands();
}
