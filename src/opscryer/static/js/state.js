/* SPDX-License-Identifier: Apache-2.0 */
/* Reactive client state store with Alert Anchoring, Real Deep-Link Extraction & Perspective Filtering */

const listeners = new Set();

export const TACTICAL_META = [
  { id: "red", label: "Critical", hotkey: "1", color: "#ef4444" },
  { id: "orange", label: "Degraded", hotkey: "2", color: "#f97316" },
  { id: "blue", label: "Stalled", hotkey: "3", color: "#3b82f6" },
  { id: "purple", label: "Locked", hotkey: "4", color: "#a855f7" },
  { id: "yellow", label: "Warning", hotkey: "5", color: "#eab308" },
  { id: "green", label: "Nominal", hotkey: "6", color: "#22c55e" },
];

export const state = {
  bootstrap: null,
  adapter: "mock_dev",
  viewMode: "layer_boxes",
  perspective: "all",
  defaultView: "layer_boxes",
  theme: "command_dark",
  density: "comfortable",
  reducedMotion: false,
  layoutMode2d: "domain_grid",
  layoutMode3d: "unit_type",
  catalog: { nodes: [], edges: [] },
  sources: null,
  levels: null,
  datasetTree: null,
  visibleNodeIds: new Set(),
  selectedNodeId: null,
  linkDepth: 2,
  linkRelationFilter: "",
  exploreHistory: [],
  activeLevelFilter: null,
  activeStatusFilter: null,
  triageFocusMode: false,
  autoTriageOnCritical: false,
  sseMode: "delta",
  pendingSseNotice: "",
  layerFocusId: null,
  layerBreadcrumbs: [],
  activePathNodes: [],
  activePathEdges: [],
  pathPickSourceId: null,
  worldMap2d: null,
  worldMap3d: null,
  unitTypes: {},
  currencies: null,
  clusterHealth: null,
  nodesHardware: null,
  observabilitySignals: null,
  gitopsSignals: null,
  brainStatus: null,
  brainScopes: null,
  authRequired: false,
  navLinks: [],
  workspaceConfig: null,
  activeProfileId: "rapid_ops",
  customProfiles: {},
  widgetPrefs: {},
  activePanels: {
    dataset_tree: false,
    tactical_drawer: false,
    rts_console: true,
  },
  delegatedTokens: Object.create(null),
  hostOrigin: null,
  searchHits: [],
  escalationTraces: [],
  traceFailClosedOnly: false,
  traceError: "",
  sseStatus: "Idle",
  truthError: "",
  anchoredAlertsByNodeId: new Map(),
  allWarnings: [],
  leftRailTab: "warnings",
};

export function subscribe(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function notify(topic = "all") {
  for (const fn of listeners) {
    fn(state, topic);
  }
}

export function isLiveOmnibusMode() {
  return state.adapter === "live_brain" || state.adapter === "live_omnibus";
}

export function isOfflineFixturePayload(payload) {
  if (!payload || typeof payload !== "object") return true;
  const mode = String(payload.source_mode || payload.availability || "").trim().toLowerCase();
  return mode === "offline_fixture" || mode === "offline_fallback" || mode === "unavailable_no_exporter";
}

export function isStandaloneAlertNode(node) {
  if (!node || typeof node !== "object") return false;
  const id = String(node.id || "").toLowerCase();
  const kind = String(node.kind || "").toLowerCase();
  const label = String(node.label || "").trim();
  if (kind === "alert" || kind === "prometheus_alert" || kind === "firing_alert") return true;
  if (id.startsWith("obs-alert:") || id.startsWith("alert:") || id.startsWith("alert-")) return true;
  if (/^ALERT\s*\[/i.test(label)) return true;
  const tags = Array.isArray(node.tags) ? node.tags.map((t) => String(t).toLowerCase()) : [];
  if (tags.includes("alert") && !tags.includes("anchored-service") && !node.drilldown_children?.length) {
    return kind !== "service" && kind !== "kubernetes_deployment" && kind !== "physical_hardware";
  }
  return false;
}

export function isSafeLinkUrl(rawUrl) {
  if (!rawUrl) return null;
  try {
    const parsed = new URL(String(rawUrl));
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:" && parsed.protocol !== "obsidian:") {
      return null;
    }
    return parsed.href;
  } catch {
    return null;
  }
}

function inferLinkSystemLabel(url, explicitLabel = "", explicitSystem = "") {
  if (explicitLabel && explicitLabel !== "Link" && explicitLabel !== "Open" && explicitLabel !== "Control Plane") {
    return explicitLabel;
  }
  const sys = String(explicitSystem || "").toLowerCase();
  const lowUrl = String(url || "").toLowerCase();
  if (lowUrl.startsWith("obsidian:")) return "Obsidian";
  if (sys === "grafana" || lowUrl.includes("grafana")) {
    return lowUrl.includes("/d/") ? "Dashboard" : "Grafana";
  }
  if (sys === "argocd" || lowUrl.includes("argocd")) return "ArgoCD";
  if (sys === "gitlab" || lowUrl.includes("gitlab")) {
    if (lowUrl.includes("/pipelines")) return "Pipeline";
    if (lowUrl.includes("/merge_requests")) return "MRs";
    if (lowUrl.includes("/-/blob/")) return "File";
    return "GitLab";
  }
  if (sys === "github" || lowUrl.includes("github.com")) return "GitHub";
  if (sys === "prometheus" || lowUrl.includes("prometheus")) return "Prometheus";
  if (sys === "vault" || lowUrl.includes("openbao") || lowUrl.includes("vault")) return "OpenBao";
  if (sys === "sso" || lowUrl.includes("auth.")) return "SSO";
  if (sys === "metrics") return "Metrics";
  return explicitLabel || "Open";
}

function categorizeLink(url, label, system) {
  const hay = `${url} ${label} ${system}`.toLowerCase();
  if (url.startsWith("obsidian:")) return "obsidian";
  if (hay.includes("pipeline") || hay.includes("/-/jobs") || hay.includes("argocd") || hay.includes("cicd")) {
    return "pipelines";
  }
  if (hay.includes("/-/blob/") || hay.includes("runbook") || hay.includes(".md") || hay.includes("/knowledge/")) {
    return "docs";
  }
  return "control_plane";
}

export function extractRealNodeLinks(node) {
  const all = [];
  const seen = new Set();
  const push = (rawUrl, rawLabel = "", rawSystem = "") => {
    const url = isSafeLinkUrl(rawUrl);
    if (!url || seen.has(url)) return;
    seen.add(url);
    const label = inferLinkSystemLabel(url, rawLabel, rawSystem);
    const category = categorizeLink(url, label, rawSystem);
    all.push({ url, label, system: rawSystem || category, category });
  };

  if (Array.isArray(node?.control_plane_urls)) {
    for (const item of node.control_plane_urls) {
      if (typeof item === "string") push(item);
      else if (item && typeof item === "object") push(item.url, item.label || "", item.system || "");
    }
  }

  // Synthesize exact GitLab blob URL only when primary_url is a real Git repo and relative_path exists.
  const relPath = String(node?.metadata?.relative_path || "").replace(/^\/+/, "");
  const primary = isSafeLinkUrl(node?.primary_url);
  if (primary && relPath && /gitlab|github/i.test(primary) && !/\/-\/(?:blob|tree)\//i.test(primary) && !/\/blob\//i.test(primary)) {
    const encodedPath = relPath.split("/").map((seg) => encodeURIComponent(seg)).join("/");
    const repoBase = primary.replace(/\/+$/, "");
    const blobUrl = /github\.com/i.test(repoBase)
      ? `${repoBase}/blob/main/${encodedPath}`
      : `${repoBase}/-/blob/main/${encodedPath}`;
    const extLabel = relPath.endsWith(".md") ? "Doc File" : "Source File";
    push(blobUrl, extLabel, "gitlab");
  }

  if (primary) push(primary);
  if (node?.metadata?.local_uri) push(node.metadata.local_uri, "Obsidian", "obsidian");
  if (node?.metadata?.probe_url && /^https?:\/\//i.test(String(node.metadata.probe_url)) && !/\.svc\.cluster\.local/i.test(String(node.metadata.probe_url))) {
    push(node.metadata.probe_url, "Health Probe", "probe");
  }

  return {
    all,
    control_plane: all.filter((l) => l.category === "control_plane"),
    pipelines: all.filter((l) => l.category === "pipelines"),
    docs: all.filter((l) => l.category === "docs"),
    obsidian: all.filter((l) => l.category === "obsidian"),
  };
}

function findBestAnchorNode(realNodes, alert) {
  if (!realNodes.length || !alert) return null;
  const directId = String(alert.anchor_node_id || alert.node_id || "").trim();
  if (directId) {
    const exact = realNodes.find((n) => n.id === directId);
    if (exact) return exact;
  }

  const hintRaw = `${alert.service || ""} ${alert.target || ""} ${alert.instance || ""} ${alert.node || ""} ${alert.pod || ""} ${alert.job || ""} ${alert.name || ""}`
    .toLowerCase();
  const tokens = hintRaw.split(/[^a-z0-9]+/).filter((t) => t.length >= 3 && !["alert", "warning", "critical", "target", "down", "pod", "svc", "default", "cluster", "local", "http", "https"].includes(t));

  let best = null;
  let bestScore = 0;
  for (const n of realNodes) {
    const hayId = String(n.id || "").toLowerCase();
    const hayLbl = String(n.label || "").toLowerCase();
    const haySum = String(n.summary || "").toLowerCase();
    const hayNs = String(n.metadata?.namespace || "").toLowerCase();
    let score = 0;
    const isHw = n.kind === "physical_hardware" || n.kind === "hardware_node" || n.domain === "hardware_topology";
    const isInfra = isHw || n.kind === "service" || n.kind === "kubernetes_deployment" || n.domain === "deployments_k8s";
    for (const tok of tokens) {
      if (hayId === tok || hayLbl === tok) score += 24;
      else if (hayId.includes(tok)) score += 12;
      else if (hayLbl.includes(tok)) score += 10;
      else if (hayNs && hayNs === tok) score += 6;
      else if (haySum.includes(tok) && tok.length >= 6) score += 4;
    }
    if (score > 0 && isHw) score += 8;
    else if (score > 0 && isInfra) score += 4;
    if (score > bestScore) {
      bestScore = score;
      best = n;
    }
  }
  return bestScore >= 8 ? best : null;
}

export function reconcileAnchoredAlerts() {
  const nodes = Array.isArray(state.catalog?.nodes) ? state.catalog.nodes : [];
  const realNodes = nodes.filter((n) => !isStandaloneAlertNode(n));
  const alertMap = new Map();
  const warnings = [];
  const seenKeys = new Set();

  const recordWarning = (entry, anchorNode) => {
    const normTitle = String(entry.title || entry.id || "Warning").trim();
    const anchorId = anchorNode?.id || entry.anchor_node_id || "";
    const dedupKey = `${normTitle.toLowerCase()}|${anchorId}`;
    if (seenKeys.has(dedupKey)) return;
    seenKeys.add(dedupKey);

    const sevRaw = String(entry.severity || "warning").toLowerCase();
    const severity = ["critical", "error", "red"].includes(sevRaw)
      ? "critical"
      : ["degraded", "high", "orange"].includes(sevRaw)
        ? "degraded"
        : "warning";

    const item = {
      id: String(entry.id || dedupKey),
      title: normTitle,
      severity,
      summary: String(entry.summary || ""),
      source: String(entry.source || "graph"),
      anchorNodeId: anchorId,
      anchorLabel: anchorNode ? String(anchorNode.label || anchorNode.id) : String(entry.service || entry.target || "Cluster"),
      anchorKind: anchorNode ? String(anchorNode.kind || "") : "",
    };
    warnings.push(item);
    if (anchorId) {
      const list = alertMap.get(anchorId) || [];
      list.push(item);
      alertMap.set(anchorId, list);
    }
  };

  // 1. Alerts already attached directly on real nodes.
  for (const n of realNodes) {
    if (Array.isArray(n.attached_alerts)) {
      for (const a of n.attached_alerts) {
        if (a && typeof a === "object") {
          recordWarning({ id: a.id, title: a.id || a.title, severity: a.severity, summary: a.summary, source: "attached" }, n);
        }
      }
    }
  }

  // 2. Standalone alert nodes emitted by upstream (never shown as graph nodes — anchored instead).
  for (const n of nodes) {
    if (!isStandaloneAlertNode(n)) continue;
    const anchor = findBestAnchorNode(realNodes, {
      id: n.id,
      service: n.metadata?.service || n.metadata?.target || n.metadata?.instance || n.label,
      node_id: n.metadata?.anchor_node_id || n.metadata?.node_id,
    });
    const cleanTitle = String(n.label || n.id).replace(/^ALERT\s*\[[^\]]+\]:\s*/i, "").trim();
    recordWarning(
      {
        id: n.id,
        title: cleanTitle,
        severity: n.severity || n.status || "warning",
        summary: n.summary || "",
        source: n.source_system || "alert",
      },
      anchor,
    );
  }

  // 3. Top-level catalog.active_alerts.
  if (Array.isArray(state.catalog?.active_alerts)) {
    for (const a of state.catalog.active_alerts) {
      if (!a || typeof a !== "object") continue;
      const anchor = findBestAnchorNode(realNodes, a);
      recordWarning({ id: a.id, title: a.id || a.alertname || "Alert", severity: a.severity, summary: a.summary, source: "active_alerts" }, anchor);
    }
  }

  // 4. Live observability alerts (skip fake offline_fixture alerts when running against real Omnibus).
  const obsAlerts = state.observabilitySignals?.alerts || state.observabilitySignals?.active_alerts || [];
  if (Array.isArray(obsAlerts) && !(isLiveOmnibusMode() && isOfflineFixturePayload(state.observabilitySignals))) {
    for (const a of obsAlerts) {
      if (!a || typeof a !== "object") continue;
      const anchor = findBestAnchorNode(realNodes, a);
      recordWarning({ id: a.id, title: a.id || a.alertname || "Alert", severity: a.severity, summary: a.summary, source: "prometheus" }, anchor);
    }
  }

  // 5. Live cluster hotspots (skip fake offline_fixture hotspots when running against real Omnibus).
  const hotspots = state.clusterHealth?.hotspots || [];
  if (Array.isArray(hotspots) && !(isLiveOmnibusMode() && isOfflineFixturePayload(state.clusterHealth))) {
    for (const hs of hotspots) {
      if (!hs || typeof hs !== "object") continue;
      const anchor = findBestAnchorNode(realNodes, hs);
      recordWarning(
        {
          id: hs.id || hs.pod || hs.name,
          title: hs.reason || hs.name || "Cluster Hotspot",
          severity: hs.severity || "degraded",
          summary: `${hs.name || hs.pod || ""} (${hs.restarts ?? 0} restarts)`.trim(),
          source: "kubernetes",
        },
        anchor,
      );
    }
  }

  const order = { critical: 0, degraded: 1, warning: 2 };
  warnings.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));
  state.anchoredAlertsByNodeId = alertMap;
  state.allWarnings = warnings;
}

export function getAnchoredAlerts(nodeId) {
  return state.anchoredAlertsByNodeId?.get(nodeId) || [];
}

export function getAllActiveWarnings() {
  return Array.isArray(state.allWarnings) ? state.allWarnings : [];
}

export function classifyClientTacticalStatus(node) {
  if (!node || typeof node !== "object") return "blue";
  const anchored = getAnchoredAlerts(node.id);
  if (anchored.some((a) => a.severity === "critical")) return "red";
  if (anchored.some((a) => a.severity === "degraded")) return "orange";
  if (state.levels?.node_levels && node.id && state.levels.tactical_status_by_id?.[node.id]) {
    const serverSt = state.levels.tactical_status_by_id[node.id];
    if (anchored.some((a) => a.severity === "warning") && serverSt === "green") return "yellow";
    return serverSt;
  }
  if (
    node.mls_redacted
    || node.opaqued
    || node.locked
    || (typeof node.classification_rank === "number" && node.classification_rank >= 20)
  ) {
    return "purple";
  }
  const severity = String(node.severity || node.status || "").trim().toLowerCase();
  const bhState = String(node.rts_ai_unit_telemetry?.behavioral_health?.state || "").trim().toLowerCase();
  const tr = node.test_results;
  if (tr && typeof tr === "object") {
    const failed = Number(tr.failed || 0);
    const errors = Number(tr.errors || 0);
    const passed = Number(tr.passed || 0);
    if (failed > 0 || errors > 0) return "red";
    if (passed > 0) return "green";
    return "blue";
  }
  if (
    node.alert === true
    || ["critical", "error", "failed", "down", "crashloopbackoff", "unhealthy"].includes(severity)
    || ["critical", "alert", "failed"].includes(bhState)
  ) {
    return "red";
  }
  if (["degraded", "novel", "anomaly", "high"].includes(severity) || bhState === "degraded") {
    return "orange";
  }
  if (["pending", "stalled", "progressing", "offline", "unavailable", "unknown", "cached", "unverified", "not_run"].includes(severity)) {
    return "blue";
  }
  const rawCpu = node.metrics?.cpu_pct ?? node.metrics?.cpu_percent;
  const cpuPct = typeof rawCpu === "number" && Number.isFinite(rawCpu) ? rawCpu : null;
  if (["warn", "warning", "medium"].includes(severity) || anchored.some((a) => a.severity === "warning") || (cpuPct !== null && cpuPct >= 70)) {
    return "yellow";
  }
  return "green";
}

export function isNodeAnomalous(node) {
  const status = classifyClientTacticalStatus(node);
  return status === "red" || status === "orange" || status === "blue" || status === "yellow";
}

export function matchesPerspective(node, perspective = state.perspective) {
  if (!perspective || perspective === "all") return true;
  if (!node || typeof node !== "object") return false;
  const domain = String(node.domain || "").toLowerCase();
  const kind = String(node.kind || "").toLowerCase();
  const id = String(node.id || "").toLowerCase();
  if (perspective === "infra") {
    return (
      domain === "deployments_k8s"
      || domain === "hardware_topology"
      || domain === "observability"
      || ["service", "kubernetes_deployment", "physical_hardware", "hardware_node", "storage_pool"].includes(kind)
      || id.startsWith("k8s-")
      || id.startsWith("probe-")
      || id.startsWith("hw-")
      || id.startsWith("node:")
    );
  }
  if (perspective === "org") {
    return (
      domain === "company_org"
      || domain === "processes_workflows"
      || domain === "knowledge_base"
      || ["company_root", "company_team", "engineering_project", "runbook", "knowledge_article", "operational_process", "skill", "repository"].includes(kind)
      || id.startsWith("doc:")
      || id.startsWith("obsidian-note:")
      || id.startsWith("runbook:")
      || id.startsWith("skill:")
      || id.startsWith("repo:")
    );
  }
  if (perspective === "alerts") {
    const st = classifyClientTacticalStatus(node);
    return getAnchoredAlerts(node.id).length > 0 || st === "red" || st === "orange" || st === "yellow";
  }
  return true;
}

export function computeAnomalySummary() {
  const rawNodes = Array.isArray(state.catalog?.nodes) ? state.catalog.nodes : [];
  const nodes = rawNodes.filter((n) => !isStandaloneAlertNode(n));
  let critical = 0;
  let degraded = 0;
  let stalled = 0;
  let locked = 0;
  let warning = 0;
  let nominal = 0;
  for (const n of nodes) {
    const s = classifyClientTacticalStatus(n);
    if (s === "red") critical += 1;
    else if (s === "orange") degraded += 1;
    else if (s === "blue") stalled += 1;
    else if (s === "purple") locked += 1;
    else if (s === "yellow") warning += 1;
    else nominal += 1;
  }
  const warningsCount = getAllActiveWarnings().length;
  const gitopsDegraded = Number(state.gitopsSignals?.degraded_count || 0);
  const totalAlerts = Math.max(critical + degraded + gitopsDegraded, warningsCount);
  return {
    critical,
    degraded,
    stalled,
    locked,
    warning,
    nominal,
    hotspots: warningsCount,
    gitopsDegraded,
    totalAlerts,
  };
}

export function getRealCatalogNodes() {
  const nodes = Array.isArray(state.catalog?.nodes) ? state.catalog.nodes : [];
  return nodes.filter((n) => !isStandaloneAlertNode(n));
}

export function getVisibleNodes() {
  return getRealCatalogNodes().filter((node) => {
    if (state.visibleNodeIds.size > 0 && !state.visibleNodeIds.has(node.id)) {
      return false;
    }
    if (!matchesPerspective(node)) {
      return false;
    }
    if (state.activeLevelFilter && state.levels?.node_levels) {
      if (state.levels.node_levels[node.id] !== state.activeLevelFilter) {
        return false;
      }
    }
    if (state.activeStatusFilter) {
      if (classifyClientTacticalStatus(node) !== state.activeStatusFilter) {
        return false;
      }
    }
    return true;
  });
}

export function getSelectedNode() {
  if (!state.selectedNodeId) return null;
  const nodes = Array.isArray(state.catalog?.nodes) ? state.catalog.nodes : [];
  return nodes.find((n) => n.id === state.selectedNodeId) || null;
}

export function selectNode(nodeId) {
  const nextId = nodeId || null;
  state.selectedNodeId = nextId;
  if (nextId) {
    const prev = state.exploreHistory[state.exploreHistory.length - 1];
    if (prev !== nextId) {
      state.exploreHistory = [...state.exploreHistory.slice(-11), nextId];
    }
  }
  notify("selection");
}

export function setActivePathTrace(pathResult) {
  if (!pathResult || !pathResult.path_found) {
    state.activePathNodes = [];
    state.activePathEdges = [];
  } else {
    const ids = Array.isArray(pathResult.path_node_ids)
      ? pathResult.path_node_ids
      : Array.isArray(pathResult.path)
        ? pathResult.path.map((item) => (typeof item === "string" ? item : item?.id)).filter(Boolean)
        : [];
    state.activePathNodes = ids;
    const edgePairs = [];
    for (let i = 0; i < ids.length - 1; i += 1) {
      edgePairs.push(`${ids[i]}|${ids[i + 1]}`);
      edgePairs.push(`${ids[i + 1]}|${ids[i]}`);
    }
    state.activePathEdges = edgePairs;
  }
  notify("path");
}

export function buildCurrentDeepLink(overrides = {}) {
  const params = new URLSearchParams();
  const nodeId = overrides.node ?? state.selectedNodeId ?? "";
  const view = overrides.view ?? state.viewMode ?? "layer_boxes";
  const depth = overrides.depth ?? state.linkDepth ?? 2;
  const relation = overrides.relation ?? state.linkRelationFilter ?? "";
  if (nodeId) params.set("node", nodeId);
  if (view) params.set("view", view);
  if (depth) params.set("depth", String(depth));
  if (relation) params.set("relation", relation);
  if (overrides.pathTo) params.set("path_to", overrides.pathTo);
  return `${window.location.origin}/explore?${params.toString()}`;
}
