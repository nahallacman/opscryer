/* SPDX-License-Identifier: Apache-2.0 */
/* Multi-Hop Relations Explorer (Inbound / Focus / Outbound) with depth, filters, and deep links */

import { buildCurrentDeepLink, getSelectedNode, notify, selectNode, state } from "./state.js";
import { focusNodeOnCanvas } from "./world_map_canvas.js";

function collectNormalizedEdges(nodes, edges, byId) {
  const all = [];
  const seen = new Set();
  for (const edge of edges) {
    const src = edge.source;
    const dst = edge.target;
    const rel = edge.relation || "links_to";
    const key = `${src}|${dst}|${rel}`;
    if (byId.has(src) && byId.has(dst) && !seen.has(key)) {
      seen.add(key);
      all.push({ source: src, target: dst, relation: rel });
    }
  }
  for (const node of nodes) {
    for (const cid of node.drilldown_children || []) {
      const key = `${node.id}|${cid}|contains`;
      if (byId.has(cid) && !seen.has(key)) {
        seen.add(key);
        all.push({ source: node.id, target: cid, relation: "contains" });
      }
    }
  }
  return all;
}

function bfsNeighbors(startId, adj, nextField, maxDepth, byId) {
  const visited = new Map([[startId, 0]]);
  const relsByNode = new Map();
  const queue = [[startId, 0]];
  while (queue.length > 0) {
    const [cur, dist] = queue.shift();
    if (dist >= maxDepth) continue;
    for (const edge of adj.get(cur) || []) {
      const nxt = edge[nextField];
      if (nxt === startId || !byId.has(nxt)) continue;
      if (!relsByNode.has(nxt)) relsByNode.set(nxt, new Set());
      relsByNode.get(nxt).add(edge.relation);
      if (!visited.has(nxt)) {
        visited.set(nxt, dist + 1);
        queue.push([nxt, dist + 1]);
      }
    }
  }
  const results = [];
  for (const [nid, hop] of visited.entries()) {
    if (hop > 0) {
      results.push({
        hop,
        relations: Array.from(relsByNode.get(nid) || []).sort(),
        node: byId.get(nid),
      });
    }
  }
  results.sort((a, b) => a.hop - b.hop || String(a.node.id).localeCompare(String(b.node.id)));
  return results;
}

function makeLinkListItem(entry) {
  const { node, hop, relations } = entry;
  const li = document.createElement("li");
  const card = document.createElement("div");
  card.className = "node-card";

  const hdr = document.createElement("div");
  hdr.className = "node-card-header";
  const left = document.createElement("span");
  const hopTag = document.createElement("span");
  hopTag.className = "hop-badge";
  hopTag.textContent = `H${hop}`;
  left.append(hopTag, document.createTextNode(node.label || node.id));

  const rel = document.createElement("span");
  rel.className = "panel-meta";
  rel.textContent = relations.join(", ") || "links_to";
  hdr.append(left, rel);

  const sub = document.createElement("div");
  sub.className = "node-card-summary";
  sub.textContent = `${node.domain || ""} / ${node.kind || ""} • ${node.id}`;

  card.append(hdr, sub);
  card.addEventListener("click", () => selectNode(node.id));
  li.append(card);
  return li;
}

function makeSafeActionLink(rawUrl, label) {
  if (!rawUrl) return null;
  try {
    const parsed = new URL(String(rawUrl));
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:" && parsed.protocol !== "obsidian:") {
      return null;
    }
    const a = document.createElement("a");
    a.className = "action-anchor";
    a.href = parsed.href;
    a.textContent = label;
    if (parsed.protocol !== "obsidian:") {
      a.target = "_blank";
      a.rel = "noopener noreferrer";
    }
    return a;
  } catch {
    return null;
  }
}

export function renderLocalLinks(actions = {}) {
  const inboundEl = document.getElementById("links-inbound");
  const focusEl = document.getElementById("links-focus");
  const outboundEl = document.getElementById("links-outbound");
  const depthEl = document.getElementById("links-depth-controls");
  const filterEl = document.getElementById("links-relation-filters");
  const crumbsEl = document.getElementById("links-breadcrumbs");
  const inHeading = document.getElementById("links-inbound-heading");
  const outHeading = document.getElementById("links-outbound-heading");
  if (!inboundEl || !focusEl || !outboundEl) return;

  const nodes = Array.isArray(state.catalog?.nodes) ? state.catalog.nodes : [];
  const edges = Array.isArray(state.catalog?.edges) ? state.catalog.edges : [];
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const focused = getSelectedNode() || nodes[0] || null;
  const maxDepth = Math.max(1, Math.min(4, Number(state.linkDepth || 2)));

  if (depthEl) {
    const lbl = document.createElement("span");
    lbl.className = "panel-meta";
    lbl.textContent = "Depth:";
    const depthBtns = [1, 2, 3, 4].map((d) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `ribbon-pill${maxDepth === d ? " is-active" : ""}`;
      btn.textContent = `${d}-Hop`;
      btn.addEventListener("click", () => {
        state.linkDepth = d;
        notify("links");
      });
      return btn;
    });
    depthEl.replaceChildren(lbl, ...depthBtns);
  }

  if (crumbsEl) {
    const trail = (state.exploreHistory || []).filter((id) => byId.has(id));
    if (trail.length > 0) {
      const lbl = document.createElement("span");
      lbl.className = "panel-meta";
      lbl.textContent = "Trail:";
      const parts = [lbl];
      trail.forEach((id, idx) => {
        if (idx > 0) {
          const sep = document.createElement("span");
          sep.className = "panel-meta";
          sep.textContent = "→";
          parts.push(sep);
        }
        const n = byId.get(id);
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = `ribbon-pill${focused && focused.id === id ? " is-active" : ""}`;
        btn.textContent = n?.label || id;
        btn.addEventListener("click", () => selectNode(id));
        parts.push(btn);
      });
      crumbsEl.replaceChildren(...parts);
    } else {
      crumbsEl.replaceChildren();
    }
  }

  if (!focused) {
    inboundEl.replaceChildren();
    outboundEl.replaceChildren();
    const empty = document.createElement("p");
    empty.className = "muted-text";
    empty.textContent = "No nodes available in the active catalog.";
    focusEl.replaceChildren(empty);
    return;
  }

  const allEdges = collectNormalizedEdges(nodes, edges, byId);
  const availableRels = Array.from(new Set(allEdges.map((e) => e.relation))).sort();
  const activeRel = (state.linkRelationFilter || "").trim().toLowerCase();

  if (filterEl) {
    const lbl = document.createElement("span");
    lbl.className = "panel-meta";
    lbl.textContent = "Relation:";
    const chips = ["", ...availableRels].map((relName) => {
      const btn = document.createElement("button");
      btn.type = "button";
      const isSelected = activeRel === relName.toLowerCase();
      btn.className = `ribbon-pill${isSelected ? " is-active" : ""}`;
      btn.textContent = relName || "All";
      btn.addEventListener("click", () => {
        state.linkRelationFilter = relName;
        notify("links");
      });
      return btn;
    });
    filterEl.replaceChildren(lbl, ...chips);
  }

  const outAdj = new Map();
  const inAdj = new Map();
  for (const e of allEdges) {
    if (activeRel && e.relation.toLowerCase() !== activeRel) continue;
    if (!outAdj.has(e.source)) outAdj.set(e.source, []);
    if (!inAdj.has(e.target)) inAdj.set(e.target, []);
    outAdj.get(e.source).push(e);
    inAdj.get(e.target).push(e);
  }

  const inboundEntries = bfsNeighbors(focused.id, inAdj, "source", maxDepth, byId);
  const outboundEntries = bfsNeighbors(focused.id, outAdj, "target", maxDepth, byId);

  if (inHeading) inHeading.textContent = `Inbound (${inboundEntries.length} within ${maxDepth}h)`;
  if (outHeading) outHeading.textContent = `Outbound & Drilldown (${outboundEntries.length} within ${maxDepth}h)`;

  const title = document.createElement("strong");
  title.textContent = focused.label || focused.id;
  const meta = document.createElement("div");
  meta.className = "panel-meta";
  meta.textContent = `${focused.id} | ${focused.domain} | ${focused.kind}`;
  const summary = document.createElement("p");
  summary.className = "muted-text";
  summary.textContent = focused.summary || "No summary provided.";

  const actionRow = document.createElement("div");
  actionRow.className = "focus-actions";

  if (typeof actions.setView === "function") {
    const btn2d = document.createElement("button");
    btn2d.type = "button";
    btn2d.className = "btn-xs";
    btn2d.textContent = "2D Map";
    btn2d.addEventListener("click", () => {
      if (state.selectedNodeId !== focused.id) {
        selectNode(focused.id);
      }
      actions.setView("world_map_2d");
      focusNodeOnCanvas(focused.id);
    });
    const btn3d = document.createElement("button");
    btn3d.type = "button";
    btn3d.className = "btn-xs";
    btn3d.textContent = "3D Map";
    btn3d.addEventListener("click", () => {
      if (state.selectedNodeId !== focused.id) {
        selectNode(focused.id);
      }
      actions.setView("world_map_3d");
      focusNodeOnCanvas(focused.id);
    });
    actionRow.append(btn2d, btn3d);
  }

  const traceBtn = document.createElement("button");
  traceBtn.type = "button";
  traceBtn.className = "btn-xs";
  traceBtn.textContent = "Set Path Source";
  traceBtn.addEventListener("click", () => {
    const srcInput = document.getElementById("path-source-input");
    if (srcInput) {
      srcInput.value = focused.id;
      srcInput.focus();
    }
  });
  actionRow.append(traceBtn);

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "btn-xs";
  copyBtn.textContent = "Copy Deep Link";
  copyBtn.addEventListener("click", async () => {
    const url = buildCurrentDeepLink({ node: focused.id, view: "local_links", depth: maxDepth });
    try {
      await navigator.clipboard.writeText(url);
      copyBtn.textContent = "Copied!";
      window.setTimeout(() => { copyBtn.textContent = "Copy Deep Link"; }, 1400);
    } catch {
      copyBtn.textContent = "Link Ready";
    }
  });
  actionRow.append(copyBtn);

  const obsLink = makeSafeActionLink(focused.metadata?.local_uri, "Open in Obsidian");
  if (obsLink) actionRow.append(obsLink);
  const extLink = makeSafeActionLink(focused.primary_url, "Open Source");
  if (extLink) actionRow.append(extLink);

  focusEl.replaceChildren(title, meta, summary, actionRow);
  inboundEl.replaceChildren(...inboundEntries.map(makeLinkListItem));
  outboundEl.replaceChildren(...outboundEntries.map(makeLinkListItem));
}
