/* SPDX-License-Identifier: Apache-2.0 */
/* O(1) DFS-interval bitmask Dataset Tree sidebar controller with non-destructive SSE refresh */

import { notify, selectNode, state } from "./state.js";
import { focusNodeOnCanvas } from "./world_map_canvas.js";

let leafMask = new Uint8Array(0);
const collapsedIds = new Set();
let filterText = "";
let filterWired = false;

function getTreeItems() {
  const tree = state.datasetTree;
  if (Array.isArray(tree?.tree_nodes)) return tree.tree_nodes;
  if (Array.isArray(tree?.nodes)) return tree.nodes;
  return [];
}

function rebuildVisibleSet() {
  const tree = state.datasetTree;
  const leafIds = Array.isArray(tree?.leaf_graph_ids) ? tree.leaf_graph_ids : [];
  const next = new Set();
  for (let i = 0; i < leafIds.length; i += 1) {
    if (leafMask[i] === 1) {
      next.add(leafIds[i]);
    }
  }
  state.visibleNodeIds = next;
}

function updateStatsLabel(matchedCount = null) {
  const stats = document.getElementById("dataset-tree-stats");
  if (!stats) return;
  const total = leafMask.length;
  let visible = 0;
  for (let i = 0; i < total; i += 1) {
    if (leafMask[i] === 1) visible += 1;
  }
  stats.textContent = filterText && matchedCount !== null
    ? `${matchedCount} matched (${visible} / ${total} visible)`
    : `${visible} / ${total} visible`;
}

function setRange(start, end, val) {
  const lo = Math.max(0, start);
  const hi = Math.min(leafMask.length, end);
  for (let i = lo; i < hi; i += 1) {
    leafMask[i] = val;
  }
  rebuildVisibleSet();
  renderDatasetTree();
  notify("visibility");
}

function ensureFilterInputWired() {
  if (filterWired) return;
  const input = document.getElementById("dataset-tree-filter");
  if (!input) return;
  filterWired = true;
  input.addEventListener("input", () => {
    filterText = input.value.trim().toLowerCase();
    renderDatasetTree();
  });
}

export function loadDatasetTree(treePayload) {
  state.datasetTree = treePayload;
  const initMask = Array.isArray(treePayload?.initial_mask) ? treePayload.initial_mask : [];
  leafMask = Uint8Array.from(initMask.map((v) => (v ? 1 : 0)));
  collapsedIds.clear();
  const items = getTreeItems();
  if (initMask.length > 30) {
    for (const item of items) {
      if (item.node_kind === "level_group") {
        collapsedIds.add(item.id);
      }
    }
  }
  ensureFilterInputWired();
  rebuildVisibleSet();
  renderDatasetTree();
}

export function refreshDatasetTreePreservingState(treePayload) {
  // Preserve user collapse state and hidden leaf toggles across live SSE refreshes.
  const prevVisible = new Set(state.visibleNodeIds);
  const hadMask = leafMask.length > 0;
  const prevCollapsed = new Set(collapsedIds);
  state.datasetTree = treePayload;
  const leafIds = Array.isArray(treePayload?.leaf_graph_ids) ? treePayload.leaf_graph_ids : [];
  const initMask = Array.isArray(treePayload?.initial_mask) ? treePayload.initial_mask : [];
  leafMask = Uint8Array.from(
    leafIds.map((gid, idx) => (hadMask ? (prevVisible.has(gid) ? 1 : 0) : (initMask[idx] ? 1 : 0))),
  );
  collapsedIds.clear();
  const validIds = new Set(getTreeItems().map((it) => it.id));
  for (const cid of prevCollapsed) {
    if (validIds.has(cid)) collapsedIds.add(cid);
  }
  ensureFilterInputWired();
  rebuildVisibleSet();
  renderDatasetTree();
}

export function setAllTreeVisible(visible) {
  leafMask.fill(visible ? 1 : 0);
  rebuildVisibleSet();
  renderDatasetTree();
  notify("visibility");
}

export function renderDatasetTree() {
  ensureFilterInputWired();
  const container = document.getElementById("dataset-tree-container");
  if (!container) return;
  const items = getTreeItems();
  if (!items.length) {
    const empty = document.createElement("p");
    empty.className = "muted-text";
    empty.textContent = "No nodes loaded in dataset tree.";
    container.replaceChildren(empty);
    updateStatsLabel();
    return;
  }

  const byId = new Map(items.map((n) => [n.id, n]));

  if (state.selectedNodeId) {
    const selLeaf = items.find((n) => n.graph_node_id === state.selectedNodeId);
    let cursor = selLeaf?.parent_id;
    while (cursor && byId.has(cursor)) {
      collapsedIds.delete(cursor);
      cursor = byId.get(cursor).parent_id;
    }
  }

  const matchingAncestors = new Set();
  if (filterText) {
    for (const item of items) {
      const hay = `${item.label || ""} ${item.graph_node_id || ""}`.toLowerCase();
      if (hay.includes(filterText)) {
        matchingAncestors.add(item.id);
        let p = item.parent_id;
        while (p && byId.has(p)) {
          matchingAncestors.add(p);
          p = byId.get(p).parent_id;
        }
      }
    }
  }

  function isHiddenByCollapse(item) {
    if (filterText) return false;
    let p = item.parent_id;
    while (p && byId.has(p)) {
      if (collapsedIds.has(p)) return true;
      p = byId.get(p).parent_id;
    }
    return false;
  }

  const rows = [];
  for (const item of items) {
    if (filterText && !matchingAncestors.has(item.id)) continue;
    if (isHiddenByCollapse(item)) continue;

    const row = document.createElement("div");
    const depth = Math.min(3, Math.max(0, Number(item.depth || 0)));
    row.className = `tree-row tree-depth-${depth}`;
    if (item.graph_node_id && item.graph_node_id === state.selectedNodeId) {
      row.classList.add("is-selected");
    }

    const hasChildren = Array.isArray(item.children_ids) && item.children_ids.length > 0;
    if (hasChildren) {
      const toggle = document.createElement("button");
      toggle.type = "button";
      toggle.className = "tree-toggle";
      toggle.textContent = collapsedIds.has(item.id) && !filterText ? "▸" : "▾";
      toggle.setAttribute("aria-label", collapsedIds.has(item.id) ? "Expand" : "Collapse");
      toggle.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (collapsedIds.has(item.id)) collapsedIds.delete(item.id);
        else collapsedIds.add(item.id);
        renderDatasetTree();
      });
      row.append(toggle);
    }

    const cb = document.createElement("input");
    cb.type = "checkbox";
    let ones = 0;
    const total = Math.max(0, item.dfs_out - item.dfs_in);
    for (let i = item.dfs_in; i < item.dfs_out; i += 1) {
      if (leafMask[i] === 1) ones += 1;
    }
    cb.checked = total > 0 && ones === total;
    cb.indeterminate = ones > 0 && ones < total;
    cb.addEventListener("change", (ev) => {
      ev.stopPropagation();
      setRange(item.dfs_in, item.dfs_out, cb.checked ? 1 : 0);
    });

    const label = document.createElement("span");
    label.className = "tree-label";
    const countSuffix = hasChildren ? ` (${item.leaf_count ?? total})` : "";
    label.textContent = `${item.icon ? `${item.icon} ` : ""}${item.label}${countSuffix}`;

    row.append(cb, label);
    if (item.graph_node_id) {
      row.addEventListener("click", (ev) => {
        selectNode(item.graph_node_id);
        if (ev.target !== cb && ev.detail >= 2 && (state.viewMode === "world_map_2d" || state.viewMode === "world_map_3d")) {
          focusNodeOnCanvas(item.graph_node_id);
        }
      });
      row.addEventListener("dblclick", (ev) => {
        if (ev.target === cb) return;
        selectNode(item.graph_node_id);
        if (state.viewMode === "world_map_2d" || state.viewMode === "world_map_3d") {
          focusNodeOnCanvas(item.graph_node_id);
        }
      });
    } else if (hasChildren) {
      row.addEventListener("click", () => {
        if (collapsedIds.has(item.id)) collapsedIds.delete(item.id);
        else collapsedIds.add(item.id);
        renderDatasetTree();
      });
    }
    rows.push(row);
  }

  if (!rows.length) {
    const empty = document.createElement("p");
    empty.className = "muted-text";
    empty.textContent = `No nodes matching "${filterText}".`;
    container.replaceChildren(empty);
  } else {
    container.replaceChildren(...rows);
  }
  const matchedLeaves = filterText
    ? items.filter((n) => n.graph_node_id && matchingAncestors.has(n.id)).length
    : null;
  updateStatsLabel(matchedLeaves);
}
