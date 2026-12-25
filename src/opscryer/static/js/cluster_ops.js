/* SPDX-License-Identifier: Apache-2.0 */
/* Live Cluster Health, /nodes Hardware Metrics, Observability Alerts & GitOps Sync (Truth-First) */

import {
  fetchLiveClusterGitops,
  fetchLiveClusterHealth,
  fetchNodesHardwareMetrics,
  fetchObservabilitySignals,
} from "./api.js";
import { renderAnomalyBeacon, renderCurrenciesBar } from "./currencies.js";
import { isLiveOmnibusMode, isOfflineFixturePayload, notify, reconcileAnchoredAlerts, state } from "./state.js";

function makeRow(titleText, badgeText, badgeClass = "", onClick = null) {
  const row = onClick ? document.createElement("button") : document.createElement("div");
  if (onClick) {
    row.type = "button";
    row.addEventListener("click", onClick);
  }
  row.className = `ops-mini-row${onClick ? " is-clickable" : ""}`;
  const lbl = document.createElement("span");
  lbl.className = "ops-mini-label";
  lbl.textContent = titleText;
  const badge = document.createElement("span");
  badge.className = `badge-pill ${badgeClass}`.trim();
  badge.textContent = badgeText;
  row.append(lbl, badge);
  return row;
}

export function renderClusterOpsWidget({ onJumpToNode } = {}) {
  const body = document.getElementById("cluster-ops-body");
  const statusEl = document.getElementById("cluster-ops-status");
  if (!body) return;

  const sections = [];
  const liveOmnibus = isLiveOmnibusMode();

  // 1. Cluster Health & Hotspots (never show offline fixture numbers as live cluster state)
  const healthSec = document.createElement("div");
  healthSec.className = "ops-sub-section";
  const hTitle = document.createElement("div");
  hTitle.className = "ops-sub-title";
  hTitle.textContent = "Cluster Health";
  healthSec.append(hTitle);

  const health = state.clusterHealth;
  if (!health) {
    healthSec.append(makeRow("Cluster health not polled", "IDLE"));
  } else if (liveOmnibus && isOfflineFixturePayload(health)) {
    healthSec.append(makeRow("Direct kubectl feed disconnected", "OFFLINE", "status-bg-blue"));
  } else {
    healthSec.append(
      makeRow(
        `Nodes ${health.ready_node_count ?? 0}/${health.node_count ?? 0} · Restarts ${health.total_restarts ?? 0}`,
        String(health.status || "healthy").toUpperCase(),
        health.status === "healthy" ? "status-bg-green" : (health.status === "critical" ? "status-bg-red" : "status-bg-orange"),
      ),
    );
    const liveNodes = Array.isArray(health.nodes) ? health.nodes : [];
    for (const kn of liveNodes) {
      const ready = String(kn.status || "").toLowerCase() === "ready";
      healthSec.append(
        makeRow(
          `${kn.name}${kn.cpu_capacity ? ` (${kn.cpu_capacity}c/${Math.round(kn.memory_capacity_gi || 0)}G)` : ""}`,
          String(kn.status || "UNKNOWN").toUpperCase(),
          ready ? "status-bg-green" : "status-bg-red",
        ),
      );
    }
    const hotspots = Array.isArray(health.hotspots) ? health.hotspots : [];
    const seenGroups = new Map();
    for (const hs of hotspots) {
      if (hs.reason === "NodeNotReady") continue;
      const gKey = `${hs.namespace || ""}/${hs.component || hs.name || "pod"}`;
      if (!seenGroups.has(gKey)) seenGroups.set(gKey, { sample: hs, count: 0, maxRestarts: 0 });
      const rec = seenGroups.get(gKey);
      rec.count += 1;
      rec.maxRestarts = Math.max(rec.maxRestarts, Number(hs.restarts || 0));
    }
    const groupedPods = Array.from(seenGroups.values()).slice(0, 5);
    for (const rec of groupedPods) {
      const hs = rec.sample;
      const label = rec.count > 1 ? `${hs.component || hs.name} (${rec.count} pods)` : (hs.name || hs.pod || "Hotspot");
      const badge = rec.maxRestarts > 0 ? `${rec.maxRestarts}r` : String(hs.phase || hs.reason || "WARN").slice(0, 12).toUpperCase();
      healthSec.append(
        makeRow(
          label,
          badge,
          hs.severity === "critical" ? "status-bg-red" : "status-bg-orange",
          hs.node_id ? () => onJumpToNode?.(hs.node_id) : null,
        ),
      );
    }
  }
  sections.push(healthSec);

  // 2. /nodes Hardware Metrics
  const hwSec = document.createElement("div");
  hwSec.className = "ops-sub-section";
  const hwTitle = document.createElement("div");
  hwTitle.className = "ops-sub-title";
  hwTitle.textContent = "Hardware Nodes (/nodes)";
  hwSec.append(hwTitle);

  const hw = state.nodesHardware;
  if (!hw) {
    hwSec.append(makeRow("Hardware exporter not polled", "IDLE"));
  } else if (hw.status !== "OK") {
    const row = makeRow("Prometheus exporter not configured", "OFFLINE", "status-bg-blue");
    row.title = hw.reason || "OPSCRYER_PROMETHEUS_URL is not configured";
    hwSec.append(row);
  } else {
    for (const node of (hw.nodes || []).slice(0, 6)) {
      hwSec.append(
        makeRow(
          `${node.instance} (${node.job})`,
          node.up ? "UP" : "DOWN",
          node.up ? "status-bg-green" : "status-bg-red",
        ),
      );
    }
  }
  sections.push(hwSec);

  // 3. GitOps & CI Drift (derived from real graph catalog)
  const goSec = document.createElement("div");
  goSec.className = "ops-sub-section";
  const goTitle = document.createElement("div");
  goTitle.className = "ops-sub-title";
  goTitle.textContent = "GitOps & Pipelines";
  goSec.append(goTitle);

  const go = state.gitopsSignals;
  if (!go) {
    goSec.append(makeRow("GitOps signals idle", "IDLE"));
  } else {
    const syncStatus = String(go.sync_status || "Synced");
    goSec.append(
      makeRow(
        `${go.tracked_pipelines ?? 0} tracked · ${go.degraded_count ?? 0} degraded`,
        syncStatus.toUpperCase(),
        syncStatus === "Synced" ? "status-bg-green" : "status-bg-orange",
      ),
    );
    const degradedItems = (go.items || []).filter(
      (item) => ["degraded", "critical", "warning", "error"].includes(String(item.status || "").toLowerCase()),
    );
    for (const item of degradedItems.slice(0, 4)) {
      goSec.append(
        makeRow(
          item.label || item.id,
          String(item.status).toUpperCase(),
          "status-bg-orange",
          item.id ? () => onJumpToNode?.(item.id) : null,
        ),
      );
    }
  }
  sections.push(goSec);

  // 4. Observability Signals
  const obs = state.observabilitySignals;
  if (obs) {
    const obsSec = document.createElement("div");
    obsSec.className = "ops-sub-section";
    const obsTitle = document.createElement("div");
    obsTitle.className = "ops-sub-title";
    obsTitle.textContent = "Observability Alerts";
    obsSec.append(obsTitle);
    if (liveOmnibus && isOfflineFixturePayload(obs)) {
      obsSec.append(makeRow("Direct Prometheus/Loki offline", "OFFLINE", "status-bg-blue"));
    } else {
      const alertsCount = Array.isArray(obs.active_alerts) ? obs.active_alerts.length : Array.isArray(obs.alerts) ? obs.alerts.length : Number(obs.alert_count || 0);
      obsSec.append(
        makeRow(
          `Source: ${obs.source_mode || obs.availability || "live"}`,
          `${alertsCount} alerts`,
          alertsCount > 0 ? "status-bg-red" : "status-bg-green",
        ),
      );
    }
    sections.push(obsSec);
  }

  body.replaceChildren(...sections);
  if (statusEl) {
    const now = new Date().toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit" });
    statusEl.textContent = now;
  }
}

export async function refreshClusterOps({ onJumpToNode } = {}) {
  const statusEl = document.getElementById("cluster-ops-status");
  if (statusEl) statusEl.textContent = "Polling…";
  const useLive = isLiveOmnibusMode();
  const [healthRes, hwRes, obsRes, goRes] = await Promise.allSettled([
    fetchLiveClusterHealth(useLive),
    fetchNodesHardwareMetrics(),
    fetchObservabilitySignals(useLive),
    fetchLiveClusterGitops(state.adapter),
  ]);
  if (healthRes.status === "fulfilled") state.clusterHealth = healthRes.value;
  if (hwRes.status === "fulfilled") state.nodesHardware = hwRes.value;
  if (obsRes.status === "fulfilled") state.observabilitySignals = obsRes.value;
  if (goRes.status === "fulfilled") state.gitopsSignals = goRes.value;
  reconcileAnchoredAlerts();
  renderCurrenciesBar(document.getElementById("currencies-bar"), state.currencies, { onJumpToNode });
  notify("cluster_ops");
}
