/* SPDX-License-Identifier: Apache-2.0 */
/* Reactive client state store for OpsCryer v2 zero-build ESM UI */

const listeners = new Set();

export const state = {
  bootstrap: null,
  adapter: "mock_dev",
  viewMode: "world_map_2d",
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
  worldMap2d: null,
  worldMap3d: null,
  unitTypes: {},
  currencies: null,
  workspaceConfig: null,
  activePanels: {
    dataset_tree: true,
    tactical_drawer: true,
    rts_console: true,
  },
  delegatedTokens: {},
  hostOrigin: null,
  searchHits: [],
  escalationTraces: [],
  traceFailClosedOnly: false,
  traceError: "",
  sseStatus: "Idle",
  truthError: "",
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

export function getVisibleNodes() {
  const nodes = Array.isArray(state.catalog?.nodes) ? state.catalog.nodes : [];
  return nodes.filter((node) => {
    if (state.visibleNodeIds.size > 0 && !state.visibleNodeIds.has(node.id)) {
      return false;
    }
    if (state.activeLevelFilter && state.levels?.node_levels) {
      return state.levels.node_levels[node.id] === state.activeLevelFilter;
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

export function buildCurrentDeepLink(overrides = {}) {
  const params = new URLSearchParams();
  const nodeId = overrides.node ?? state.selectedNodeId ?? "";
  const view = overrides.view ?? state.viewMode ?? "local_links";
  const depth = overrides.depth ?? state.linkDepth ?? 2;
  const relation = overrides.relation ?? state.linkRelationFilter ?? "";
  if (nodeId) params.set("node", nodeId);
  if (view) params.set("view", view);
  if (depth) params.set("depth", String(depth));
  if (relation) params.set("relation", relation);
  if (overrides.pathTo) params.set("path_to", overrides.pathTo);
  return `${window.location.origin}/explore?${params.toString()}`;
}
