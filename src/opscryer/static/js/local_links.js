/* SPDX-License-Identifier: Apache-2.0 */
/* 3-Column Local Links (Inbound / Focus / Outbound) explorer */

import { getSelectedNode, selectNode, state } from "./state.js";

function makeLinkListItem(node, relation) {
  const li = document.createElement("li");
  const card = document.createElement("div");
  card.className = "node-card";

  const hdr = document.createElement("div");
  hdr.className = "node-card-header";
  const lbl = document.createElement("span");
  lbl.textContent = node.label || node.id;
  const rel = document.createElement("span");
  rel.className = "panel-meta";
  rel.textContent = relation;
  hdr.append(lbl, rel);

  const sub = document.createElement("div");
  sub.className = "node-card-summary";
  sub.textContent = `${node.domain || ""} / ${node.kind || ""}`;

  card.append(hdr, sub);
  card.addEventListener("click", () => selectNode(node.id));
  li.append(card);
  return li;
}

export function renderLocalLinks() {
  const inboundEl = document.getElementById("links-inbound");
  const focusEl = document.getElementById("links-focus");
  const outboundEl = document.getElementById("links-outbound");
  if (!inboundEl || !focusEl || !outboundEl) return;

  const nodes = Array.isArray(state.catalog?.nodes) ? state.catalog.nodes : [];
  const edges = Array.isArray(state.catalog?.edges) ? state.catalog.edges : [];
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const focused = getSelectedNode() || nodes[0] || null;

  if (!focused) {
    inboundEl.replaceChildren();
    outboundEl.replaceChildren();
    const empty = document.createElement("p");
    empty.className = "muted-text";
    empty.textContent = "No nodes available in the active catalog.";
    focusEl.replaceChildren(empty);
    return;
  }

  const title = document.createElement("strong");
  title.textContent = focused.label || focused.id;
  const meta = document.createElement("div");
  meta.className = "panel-meta";
  meta.textContent = `${focused.id} | ${focused.domain} | ${focused.kind}`;
  const summary = document.createElement("p");
  summary.className = "muted-text";
  summary.textContent = focused.summary || "No summary provided.";
  focusEl.replaceChildren(title, meta, summary);

  const inItems = [];
  const outItems = [];
  for (const edge of edges) {
    if (edge.target === focused.id && byId.has(edge.source)) {
      inItems.push(makeLinkListItem(byId.get(edge.source), edge.relation || "links_to"));
    }
    if (edge.source === focused.id && byId.has(edge.target)) {
      outItems.push(makeLinkListItem(byId.get(edge.target), edge.relation || "links_to"));
    }
  }
  for (const childId of focused.drilldown_children || []) {
    if (byId.has(childId)) {
      outItems.push(makeLinkListItem(byId.get(childId), "contains"));
    }
  }

  inboundEl.replaceChildren(...inItems);
  outboundEl.replaceChildren(...outItems);
}
