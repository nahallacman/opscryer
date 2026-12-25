/* SPDX-License-Identifier: Apache-2.0 */
/* Service Launch Bar, Pulsing Anomaly Beacon, and Concise Truth-First Telemetry Chips */

import {
  computeAnomalySummary,
  getAllActiveWarnings,
  isLiveOmnibusMode,
  isOfflineFixturePayload,
  selectNode,
  state,
} from "./state.js";

function isSafeNavHref(rawHref) {
  if (typeof rawHref !== "string") return false;
  const trimmed = rawHref.trim();
  if (!trimmed) return false;
  if (trimmed.startsWith("/") && !trimmed.startsWith("//")) return true;
  try {
    const parsed = new URL(trimmed);
    return (parsed.protocol === "http:" || parsed.protocol === "https:") && !parsed.username && !parsed.password;
  } catch {
    return false;
  }
}

export function renderServiceNavBar() {
  const nav = document.getElementById("service-nav-bar");
  if (!nav) return;
  const links = Array.isArray(state.navLinks) ? state.navLinks : [];
  const valid = links.filter((item) => item && item.label && isSafeNavHref(item.href));
  if (!valid.length) {
    nav.replaceChildren();
    return;
  }

  const anchors = valid.map((item) => {
    const a = document.createElement("a");
    a.className = "service-nav-pill";
    a.href = item.href;
    a.textContent = String(item.label).slice(0, 24);
    if (!String(item.href).startsWith("/")) {
      a.target = "_blank";
      a.rel = "noopener noreferrer";
    }
    return a;
  });
  nav.replaceChildren(...anchors);
}

export function renderAnomalyBeacon() {
  const btn = document.getElementById("btn-triage-beacon");
  const txt = document.getElementById("triage-beacon-text");
  const inlineBtn = document.getElementById("btn-triage-toggle-inline");
  const leftBadge = document.getElementById("left-rail-alert-badge");
  const summary = computeAnomalySummary();

  if (btn) {
    btn.classList.toggle("is-alerting", summary.totalAlerts > 0);
    btn.classList.toggle("is-active", Boolean(state.triageFocusMode));
    btn.setAttribute("aria-pressed", state.triageFocusMode ? "true" : "false");
    btn.title = state.triageFocusMode
      ? "Exit Triage Focus Mode (T / Esc)"
      : `${summary.critical} critical, ${summary.degraded} degraded, ${summary.hotspots} anchored warnings, ${summary.gitopsDegraded} OutOfSync — click or press T`;
  }
  if (txt) {
    if (state.triageFocusMode) {
      txt.textContent = `Triage · ${summary.totalAlerts}`;
    } else if (summary.totalAlerts > 0) {
      txt.textContent = `${summary.totalAlerts} Alert${summary.totalAlerts === 1 ? "" : "s"}`;
    } else {
      txt.textContent = "Nominal";
    }
  }
  if (inlineBtn) {
    inlineBtn.classList.toggle("is-active", Boolean(state.triageFocusMode));
    inlineBtn.textContent = state.triageFocusMode ? "Triage ON [T]" : "Triage [T]";
  }
  if (leftBadge) {
    const wc = getAllActiveWarnings().length;
    leftBadge.textContent = String(wc);
    leftBadge.classList.toggle("is-hidden", wc === 0);
  }
}

function openCurrencyPopover(title, meta, rows, onPick) {
  const pop = document.getElementById("currency-popover");
  const titleEl = document.getElementById("currency-popover-title");
  const metaEl = document.getElementById("currency-popover-meta");
  const listEl = document.getElementById("currency-popover-list");
  if (!pop || !titleEl || !listEl) return;

  titleEl.textContent = title;
  if (metaEl) metaEl.textContent = meta || "";

  if (!rows.length) {
    const p = document.createElement("p");
    p.className = "muted-text";
    p.textContent = "No detailed items recorded.";
    listEl.replaceChildren(p);
    return;
  }

  const els = rows.map((row) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "popover-row";
    const lbl = document.createElement("span");
    lbl.textContent = row.label || "Item";
    const val = document.createElement("span");
    val.className = "panel-meta";
    val.textContent = row.value || "";
    btn.append(lbl, val);
    btn.addEventListener("click", () => {
      if (typeof pop.hidePopover === "function") {
        try { pop.hidePopover(); } catch { /* ignore */ }
      }
      if (row.target_id) onPick?.(row.target_id);
    });
    return btn;
  });
  listEl.replaceChildren(...els);
}

export function renderCurrenciesBar(container, currencies, { onJumpToNode } = {}) {
  renderServiceNavBar();
  renderAnomalyBeacon();
  if (!container) return;
  if (!currencies || typeof currencies !== "object") {
    container.replaceChildren();
    return;
  }

  const nodes = Array.isArray(state.catalog?.nodes) ? state.catalog.nodes : [];
  const warnings = getAllActiveWarnings();
  const gitopsItems = Array.isArray(state.gitopsSignals?.items) ? state.gitopsSignals.items : [];
  const liveClusterOk = Boolean(state.clusterHealth && !(isLiveOmnibusMode() && isOfflineFixturePayload(state.clusterHealth)));

  const chips = [
    {
      label: "Nodes",
      value: String(currencies.node_count ?? nodes.length),
      meta: `${nodes.length} real graph entities`,
      rows: nodes.slice(0, 12).map((n) => ({ label: n.label || n.id, value: n.kind || "node", target_id: n.id })),
    },
    {
      label: "Links",
      value: String(currencies.edge_count ?? (state.catalog?.edges?.length || 0)),
      meta: "Directed relations",
      rows: warnings.slice(0, 6).map((w) => ({ label: w.title, value: w.anchorLabel, target_id: w.anchorNodeId })),
    },
    {
      label: "GitOps",
      value: String(state.gitopsSignals?.sync_status || "Synced"),
      meta: `${state.gitopsSignals?.degraded_count ?? 0} degraded`,
      warn: Number(state.gitopsSignals?.degraded_count || 0) > 0,
      rows: gitopsItems.slice(0, 8).map((g) => ({ label: g.label || g.id, value: g.status || "healthy", target_id: g.id })),
    },
  ];

  if (liveClusterOk) {
    const readyNodes = state.clusterHealth.ready_node_count ?? currencies.ready_nodes ?? 0;
    const totalNodes = state.clusterHealth.node_count ?? currencies.total_nodes ?? 0;
    const podRestarts = state.clusterHealth.total_restarts ?? currencies.pod_restarts ?? 0;
    const hotspotCount = currencies.hotspot_count ?? (state.clusterHealth.hotspots?.length || 0);
    const clusterStatus = String(state.clusterHealth.status || currencies.cluster_status || "healthy").toUpperCase();
    chips.splice(1, 0, {
      label: "K8s",
      value: `${readyNodes}/${totalNodes}`,
      meta: `${clusterStatus} · ${podRestarts} restarts · ${hotspotCount} hotspots`,
      warn: Number(podRestarts) > 0 || Number(hotspotCount) > 0,
      rows: (state.clusterHealth.hotspots || []).map((h) => ({
        label: h.name || h.pod || "Hotspot",
        value: `${h.restarts ?? 0} restarts`,
        target_id: h.node_id || "",
      })),
    });
  }

  const pickFn = (targetId) => {
    if (onJumpToNode) onJumpToNode(targetId);
    else selectNode(targetId);
  };

  container.replaceChildren(
    ...chips.map((spec) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `currency-chip${spec.warn ? " is-warn" : ""}`;
      btn.setAttribute("popovertarget", "currency-popover");

      const lbl = document.createElement("span");
      lbl.className = "currency-label";
      lbl.textContent = spec.label;
      const val = document.createElement("span");
      val.className = "currency-value";
      val.textContent = spec.value;
      btn.append(lbl, val);
      btn.addEventListener("click", () => openCurrencyPopover(`${spec.label} Breakdown`, spec.meta, spec.rows || [], pickFn));
      return btn;
    }),
  );
}
