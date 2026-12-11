/* SPDX-License-Identifier: Apache-2.0 */
/* Domain-grouped Layer Boxes viewport renderer */

import { getVisibleNodes, selectNode, state } from "./state.js";

export function renderLayerBoxes() {
  const grid = document.getElementById("layer-boxes-grid");
  if (!grid) return;

  const nodes = getVisibleNodes();
  const byDomain = new Map();
  for (const node of nodes) {
    const dom = String(node.domain || "operations");
    if (!byDomain.has(dom)) byDomain.set(dom, []);
    byDomain.get(dom).push(node);
  }

  const boxes = [...byDomain.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([domain, items]) => {
    const box = document.createElement("section");
    box.className = "domain-box";

    const header = document.createElement("div");
    header.className = "domain-box-title";
    const nameEl = document.createElement("span");
    nameEl.textContent = domain.replace(/_/g, " ").toUpperCase();
    const countEl = document.createElement("span");
    countEl.textContent = String(items.length);
    header.append(nameEl, countEl);
    box.append(header);

    for (const item of items) {
      const card = document.createElement("article");
      card.className = "node-card";
      if (item.id === state.selectedNodeId) {
        card.classList.add("is-selected");
      }

      const cardHdr = document.createElement("div");
      cardHdr.className = "node-card-header";
      const lbl = document.createElement("span");
      lbl.textContent = item.label || item.id;
      const kind = document.createElement("span");
      kind.className = "panel-meta";
      kind.textContent = item.kind || "node";
      cardHdr.append(lbl, kind);

      const sum = document.createElement("div");
      sum.className = "node-card-summary";
      sum.textContent = item.summary || "";

      card.append(cardHdr, sum);
      card.addEventListener("click", () => selectNode(item.id));
      box.append(card);
    }
    return box;
  });

  grid.replaceChildren(...boxes);
}
