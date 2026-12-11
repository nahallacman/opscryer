/* SPDX-License-Identifier: Apache-2.0 */
/* O(1) DFS-interval bitmask Dataset Tree sidebar controller */

import { notify, selectNode, state } from "./state.js";

let leafMask = new Uint8Array(0);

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

function updateStatsLabel() {
  const stats = document.getElementById("dataset-tree-stats");
  if (!stats) return;
  const total = leafMask.length;
  let visible = 0;
  for (let i = 0; i < total; i += 1) {
    if (leafMask[i] === 1) visible += 1;
  }
  stats.textContent = `${visible} / ${total} visible`;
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

export function loadDatasetTree(treePayload) {
  state.datasetTree = treePayload;
  const initMask = Array.isArray(treePayload?.initial_mask) ? treePayload.initial_mask : [];
  leafMask = Uint8Array.from(initMask.map((v) => (v ? 1 : 0)));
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
  const container = document.getElementById("dataset-tree-container");
  if (!container) return;
  const nodes = Array.isArray(state.datasetTree?.nodes) ? state.datasetTree.nodes : [];

  const rows = nodes.map((item) => {
    const row = document.createElement("div");
    const depth = Math.min(3, Math.max(0, Number(item.depth || 0)));
    row.className = `tree-row tree-depth-${depth}`;
    if (item.graph_node_id && item.graph_node_id === state.selectedNodeId) {
      row.classList.add("is-selected");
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
    label.textContent = `${item.icon ? `${item.icon} ` : ""}${item.label}`;

    row.append(cb, label);
    if (item.graph_node_id) {
      row.addEventListener("click", () => selectNode(item.graph_node_id));
    }
    return row;
  });

  container.replaceChildren(...rows);
  updateStatsLabel();
}
