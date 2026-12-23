/* SPDX-License-Identifier: Apache-2.0 */
/* Same-origin fetch client and SSE subscription helper for OpsCryer v2 API */

import { state } from "./state.js";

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
