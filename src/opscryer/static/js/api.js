/* SPDX-License-Identifier: Apache-2.0 */
/* Same-origin fetch client, session-scoped delegated auth, and SSE helper for OpsCryer v2 API */

import { state } from "./state.js";

const SESSION_TOKEN_KEY = "opscryer_delegated_token_v1";

export function hydrateSessionDelegatedToken() {
  try {
    const raw = window.sessionStorage.getItem(SESSION_TOKEN_KEY);
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && typeof parsed.provider === "string" && typeof parsed.token === "string") {
      const map = Object.create(null);
      map[parsed.provider] = parsed.token;
      state.delegatedTokens = map;
    }
  } catch {
    // Ignore restricted sessionStorage inside sandboxed iframes.
  }
}

export function persistSessionDelegatedToken(provider, token) {
  const cleanProvider = String(provider || "default").trim() || "default";
  const cleanToken = String(token || "").trim();
  const map = Object.create(null);
  if (cleanToken) {
    map[cleanProvider] = cleanToken;
  }
  state.delegatedTokens = map;
  try {
    if (cleanToken) {
      window.sessionStorage.setItem(SESSION_TOKEN_KEY, JSON.stringify({ provider: cleanProvider, token: cleanToken }));
    } else {
      window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
    }
  } catch {
    // Ignore restricted sessionStorage.
  }
}

function buildAuthHeaders(isJsonPost = false) {
  const headers = { Accept: "application/json" };
  if (isJsonPost) {
    headers["Content-Type"] = "application/json";
  }
  const tokens = state.delegatedTokens || {};
  const providers = Object.keys(tokens);
  if (providers.length > 0) {
    headers["X-OpsCryer-Delegated-Token"] = tokens[providers[0]];
  }
  return headers;
}

async function fetchJson(path, options = {}) {
  const resp = await fetch(path, {
    credentials: "same-origin",
    ...options,
    headers: {
      ...buildAuthHeaders(options.method === "POST"),
      ...(options.headers || {}),
    },
  });
  const text = await resp.text();
  let parsed = {};
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }
  }
  if (!resp.ok) {
    const err = new Error(parsed.detail || parsed.error || `HTTP ${resp.status}`);
    err.status = resp.status;
    err.payload = parsed;
    throw err;
  }
  return parsed;
}

export function fetchBootstrap() {
  return fetchJson("/api/v1/ui/bootstrap");
}

export function fetchCatalog(adapter = "") {
  const qs = adapter ? `?adapter=${encodeURIComponent(adapter)}` : "";
  return fetchJson(`/api/v1/graph/catalog${qs}`);
}

export function fetchSources() {
  return fetchJson("/api/v1/graph/sources");
}

export function fetchLevels(adapter = "", nodeId = "") {
  const params = new URLSearchParams();
  if (adapter) params.set("adapter", adapter);
  if (nodeId) params.set("node_id", nodeId);
  const qs = params.toString();
  return fetchJson(`/api/v1/graph/levels${qs ? `?${qs}` : ""}`);
}

export function fetchDrilldown(nodeId, adapter = "") {
  const params = new URLSearchParams({ node_id: nodeId });
  if (adapter) params.set("adapter", adapter);
  return fetchJson(`/api/v1/graph/drilldown?${params.toString()}`);
}

export function fetchDatasetTree(adapter = "") {
  const qs = adapter ? `?adapter=${encodeURIComponent(adapter)}` : "";
  return fetchJson(`/api/v1/datasets/tree${qs}`);
}

export function fetchWorldMap2d(mode = "domain_grid", adapter = "") {
  const params = new URLSearchParams({ mode });
  if (adapter) params.set("adapter", adapter);
  return fetchJson(`/api/v1/world-map-2d/layout?${params.toString()}`);
}

export function fetchWorldMap3d(mode = "unit_type", adapter = "") {
  const params = new URLSearchParams({ mode });
  if (adapter) params.set("adapter", adapter);
  return fetchJson(`/api/v1/world-map/layout?${params.toString()}`);
}

export function fetchCurrencies(adapter = "") {
  const qs = adapter ? `?adapter=${encodeURIComponent(adapter)}` : "";
  return fetchJson(`/api/v1/live-cluster-currencies${qs}`);
}

export function fetchLiveClusterHealth(live = false) {
  return fetchJson(`/api/v1/live-cluster-health${live ? "?live=true" : ""}`);
}

export function fetchNodesHardwareMetrics() {
  return fetchJson("/api/v1/nodes/hardware-metrics");
}

export function fetchObservabilitySignals(live = false) {
  return fetchJson(`/api/v1/observability-signals${live ? "?live=true" : ""}`);
}

export function fetchLiveClusterGitops(adapter = "") {
  const qs = adapter ? `?adapter=${encodeURIComponent(adapter)}` : "";
  return fetchJson(`/api/v1/live-cluster-gitops${qs}`);
}

export function fetchBrainStatus() {
  return fetchJson("/api/v1/brain/status");
}

export function fetchBrainScopes() {
  return fetchJson("/api/v1/brain/scopes");
}

export function fetchWorkspaceConfig() {
  return fetchJson("/api/v1/workspace/config");
}

export function fetchUnitTypes() {
  return fetchJson("/api/v1/world-map/unit-types");
}

export function saveUnitType(payload) {
  return fetchJson("/api/v1/world-map/unit-types", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function searchGraph(query, adapter = "") {
  const params = new URLSearchParams({ q: query, limit: "12" });
  if (adapter) params.set("adapter", adapter);
  return fetchJson(`/api/v1/graph/search?${params.toString()}`);
}

export function findShortestPath(source, target, adapter = "") {
  const params = new URLSearchParams({ source, target });
  if (adapter) params.set("adapter", adapter);
  return fetchJson(`/api/v1/graph/shortest-path?${params.toString()}`);
}

export function fetchNeighborhood(nodeId, { depth = 2, direction = "both", relation = "", adapter = "" } = {}) {
  const params = new URLSearchParams({ node_id: nodeId, depth: String(depth), direction });
  if (relation) params.set("relation", relation);
  if (adapter) params.set("adapter", adapter);
  return fetchJson(`/api/v1/graph/neighborhood?${params.toString()}`);
}

export function askAdvisor(question, adapter = "") {
  const params = new URLSearchParams({ q: question });
  if (adapter) params.set("adapter", adapter);
  return fetchJson(`/api/v1/live-cluster-ask?${params.toString()}`);
}

export function triggerBrainRefresh() {
  return fetchJson("/api/v1/brain/refresh", {
    method: "POST",
    body: JSON.stringify({ scope: "all" }),
  });
}

export function fetchEscalationTraces({ limit = 50, failClosedOnly = false, nextAction = "" } = {}) {
  const params = new URLSearchParams({ limit: String(limit) });
  if (failClosedOnly) params.set("fail_closed_only", "true");
  if (nextAction) params.set("next_action", nextAction);
  return fetchJson(`/api/v1/traces/escalation?${params.toString()}`);
}

export function fetchEscalationTraceDetail(traceId) {
  return fetchJson(`/api/v1/traces/escalation/${encodeURIComponent(traceId)}`);
}

export function fetchControlTowerOverview({ status = "", tier = "", harness = "", limit = 100 } = {}) {
  const params = new URLSearchParams({ limit: String(limit) });
  if (status) params.set("status", status);
  if (tier) params.set("tier", tier);
  if (harness) params.set("harness", harness);
  return fetchJson(`/api/v1/control-tower/overview?${params.toString()}`);
}

export function setControlTowerJobState(jobId, enabled, reason = "") {
  return fetchJson(`/api/v1/control-tower/jobs/${encodeURIComponent(jobId)}/state`, {
    method: "POST",
    body: JSON.stringify({ enabled: Boolean(enabled), reason }),
  });
}

export function triggerControlTowerJob(jobId, { dryRun = true, requestedTier = "", force = false, reason = "" } = {}) {
  return fetchJson(`/api/v1/control-tower/jobs/${encodeURIComponent(jobId)}/trigger`, {
    method: "POST",
    body: JSON.stringify({
      dry_run: Boolean(dryRun),
      requested_tier: requestedTier,
      force: Boolean(force),
      reason,
    }),
  });
}

export function openEventsStream(onEvent, onStatus) {
  if (typeof EventSource === "undefined") {
    onStatus("Unsupported");
    return null;
  }
  const es = new EventSource("/api/v1/events/stream");
  es.onopen = () => onStatus("Connected");
  es.onerror = () => onStatus("Reconnecting");
  es.onmessage = (evt) => {
    try {
      onEvent(JSON.parse(evt.data));
    } catch {
      // Ignore heartbeat or non-JSON comment frames.
    }
  };
  return es;
}
