/* SPDX-License-Identifier: Apache-2.0 */
/* Encapsulated L0-L4 Layer Boxes with Real Omnibus Auto-Grouping, Anchored Alerts & Verified Deep Links */

import {
  classifyClientTacticalStatus,
  extractRealNodeLinks,
  getAnchoredAlerts,
  getRealCatalogNodes,
  getVisibleNodes,
  notify,
  selectNode,
  state,
} from "./state.js";

const STATUS_SEVERITY_ORDER = { red: 0, orange: 1, yellow: 2, blue: 3, purple: 4, green: 5 };
const LAYER_LABELS = { 0: "Sectors", 1: "Systems", 2: "Services", 3: "Docs/Runbooks", 4: "Hardware" };

let activeDepthFilter = null;
let lastHierarchy = { byId: new Map(), rootIds: [], childrenById: new Map(), isGrouped: false };

function worstStatus(statuses) {
  let best = "green";
  let bestRank = STATUS_SEVERITY_ORDER.green;
  for (const s of statuses) {
    const r = STATUS_SEVERITY_ORDER[s] ?? 9;
    if (r < bestRank) {
      bestRank = r;
      best = s;
    }
  }
  return best;
}

function classifySectorForNode(node) {
  const id = String(node.id || "").toLowerCase();
  const kind = String(node.kind || "").toLowerCase();
  const domain = String(node.domain || "").toLowerCase();
  const src = String(node.source_system || "").toLowerCase();

  if (kind === "physical_hardware" || kind === "hardware_node" || kind === "storage_pool" || domain === "hardware_topology" || id.startsWith("hw-") || id.startsWith("node:")) {
    return ["sector:hardware", "Bare-Metal Hardware & Storage", "▣", 4, "Physical nodes, GPUs, ZFS storage pools, and network topology."];
  }
  if (src === "http_probes" || id.startsWith("probe-") || kind === "service" && domain === "deployments_k8s" && (node.control_plane_urls?.length || node.metadata?.http_status)) {
    return ["sector:services", "Live Services & Probes", "◉", 2, "Monitored control-plane services, HTTP health probes, and Grafana/ArgoCD links."];
  }
  if (domain === "deployments_k8s" && src !== "obsidian_vault" && !id.startsWith("obsidian-note:") && !id.startsWith("doc:") && !id.startsWith("runbook:")) {
    return ["sector:k8s", "Kubernetes & Deployments", "⬢", 2, "Cluster workloads, namespaces, Ingress routes, and GitOps-managed apps."];
  }
  if (kind === "runbook" || id.startsWith("runbook:")) {
    return ["sector:runbooks", "Runbooks & Recovery Playbooks", "⚡", 3, "Actionable disaster recovery, upgrade, and operational incident runbooks."];
  }
  if (src === "obsidian_vault" || id.startsWith("obsidian-note:")) {
    return ["sector:obsidian", "Obsidian Knowledge Vault", "◈", 3, "Personal vault notes with direct obsidian:// links and wikilink edges."];
  }
  if (kind === "company_root" || kind === "company_team" || kind === "engineering_project" || domain === "company_org") {
    return ["sector:org", "Organization, Teams & Projects", "◆", 1, "Ownership hierarchy, teams, repositories, and engineering projects."];
  }
  return ["sector:docs", "Repos, Pipelines & Docs", "▤", 3, "CI/CD workflows, ADRs, AI skills, and repository architecture documentation."];
}

function deriveSubgroupForNode(sectorId, node) {
  const meta = node.metadata || {};
  const rel = String(meta.relative_path || "").replace(/\\/g, "/");
  if (sectorId === "sector:obsidian") {
    const folder = rel.includes("/") ? rel.split("/")[0] : "Root Notes";
    const vault = meta.vault_name || "Vault";
    return [`grp:obsidian:${vault}:${folder}`, `${folder}`, `${vault} folder`];
  }
  if (sectorId === "sector:docs") {
    const repo = meta.repo || String(node.source_system || "docs");
    const layer = meta.layer ? `${repo} (${meta.layer})` : repo;
    return [`grp:docs:${repo}:${meta.layer || "main"}`, layer, "Repository documentation & skills"];
  }
  if (sectorId === "sector:k8s") {
    const ns = meta.namespace || (String(node.id).startsWith("k8s-deploy-") ? String(node.id).split("-")[2] : "cluster");
    return [`grp:k8s:${ns}`, `Namespace: ${ns}`, "Kubernetes workloads"];
  }
  return null;
}

function computeRelatedDocCount(nodeId) {
  const edges = Array.isArray(state.catalog?.edges) ? state.catalog.edges : [];
  let count = 0;
  for (const e of edges) {
    const other = e.source === nodeId ? e.target : (e.target === nodeId ? e.source : null);
    if (!other) continue;
    const low = String(other).toLowerCase();
    if (low.startsWith("doc:") || low.startsWith("runbook:") || low.startsWith("obsidian-note:") || low.includes("pipeline")) {
      count += 1;
    }
  }
  return count;
}

function makeVirtualContainer(id, label, icon, levelIdx, summary, childIds, realById) {
  const statuses = [];
  let alertCount = 0;
  let linkCount = 0;
  for (const cid of childIds) {
    const c = realById.get(cid);
    if (!c) continue;
    if (c._isVirtualContainer) {
      statuses.push(c._status || "green");
      alertCount += Number(c._alertCount || 0);
      linkCount += Number(c._linkCount || 0);
    } else {
      statuses.push(classifyClientTacticalStatus(c));
      alertCount += getAnchoredAlerts(cid).length;
      linkCount += extractRealNodeLinks(c).all.length;
    }
  }
  return {
    id,
    label,
    kind: "virtual_sector",
    domain: "hierarchy",
    level_index: levelIdx,
    summary,
    drilldown_children: childIds,
    _isVirtualContainer: true,
    _icon: icon,
    _status: worstStatus(statuses),
    _alertCount: alertCount,
    _linkCount: linkCount,
    _totalLeafCount: childIds.reduce((acc, cid) => {
      const c = realById.get(cid);
      return acc + (c?._isVirtualContainer ? Number(c._totalLeafCount || 0) : 1);
    }, 0),
  };
}

function buildHierarchyIndex(allRealNodes, visibleIdsSet) {
  const byId = new Map(allRealNodes.map((n) => [n.id, n]));
  const childrenById = new Map();
  let nodesWithChildren = 0;
  for (const n of allRealNodes) {
    const kids = Array.isArray(n.drilldown_children)
      ? n.drilldown_children.filter((cid) => cid !== n.id && byId.has(cid))
      : [];
    if (kids.length > 0) nodesWithChildren += 1;
    childrenById.set(n.id, kids);
  }

  // If the catalog already carries a rich curated hierarchy (small or structured), use it directly.
  if (allRealNodes.length <= 36 || nodesWithChildren >= Math.max(4, Math.floor(allRealNodes.length * 0.15))) {
    const explicitRoots = allRealNodes.filter(
      (n) => n.level_index === 0 || n.kind === "company_root" || n.id === "root-company" || n.id === "cluster-home",
    );
    let rootIds = explicitRoots.map((n) => n.id);
    if (!rootIds.length) {
      const hasParent = new Set();
      for (const kids of childrenById.values()) {
        for (const cid of kids) hasParent.add(cid);
      }
      rootIds = allRealNodes.filter((n) => !hasParent.has(n.id)).map((n) => n.id);
    }
    return { byId, rootIds, childrenById, isGrouped: false };
  }

  // Real Omnibus catalogs (100s of nodes) auto-group into clean L0 -> L1 -> L2..L4 drilldown containers.
  const activeNodes = visibleIdsSet.size > 0
    ? allRealNodes.filter((n) => visibleIdsSet.has(n.id))
    : allRealNodes;

  const sectorBuckets = new Map();
  const sectorMeta = new Map();
  for (const n of activeNodes) {
    const [sid, sLabel, sIcon, sLevel, sSummary] = classifySectorForNode(n);
    if (!sectorBuckets.has(sid)) {
      sectorBuckets.set(sid, []);
      sectorMeta.set(sid, { label: sLabel, icon: sIcon, level: sLevel, summary: sSummary });
    }
    sectorBuckets.get(sid).push(n);
  }

  const sectorOrder = [
    "sector:services",
    "sector:k8s",
    "sector:hardware",
    "sector:runbooks",
    "sector:org",
    "sector:docs",
    "sector:obsidian",
  ];

  const rootIds = [];
  for (const sid of sectorOrder) {
    const items = sectorBuckets.get(sid);
    if (!items || !items.length) continue;
    const meta = sectorMeta.get(sid);

    let directChildIds = [];
    if (items.length > 14) {
      const subgroups = new Map();
      const ungroupable = [];
      for (const item of items) {
        const sg = deriveSubgroupForNode(sid, item);
        if (!sg) {
          ungroupable.push(item.id);
          continue;
        }
        const [gid, gLabel, gSummary] = sg;
        if (!subgroups.has(gid)) subgroups.set(gid, { label: gLabel, summary: gSummary, ids: [] });
        subgroups.get(gid).ids.push(item.id);
      }
      if (subgroups.size >= 2) {
        const sortedGroups = Array.from(subgroups.entries()).sort((a, b) => b[1].ids.length - a[1].ids.length);
        for (const [gid, g] of sortedGroups) {
          const gNode = makeVirtualContainer(gid, g.label, meta.icon, 1, `${g.ids.length} items · ${g.summary}`, g.ids, byId);
          byId.set(gid, gNode);
          childrenById.set(gid, g.ids);
          directChildIds.push(gid);
        }
        directChildIds.push(...ungroupable);
      } else {
        directChildIds = items.map((x) => x.id);
      }
    } else {
      directChildIds = items.map((x) => x.id);
    }

    const sectorNode = makeVirtualContainer(sid, meta.label, meta.icon, 0, meta.summary, directChildIds, byId);
    byId.set(sid, sectorNode);
    childrenById.set(sid, directChildIds);
    rootIds.push(sid);
  }

  return { byId, rootIds, childrenById, isGrouped: true };
}

function resolveArchetype(node) {
  if (node?._isVirtualContainer) {
    return { archetype_title: `${node._totalLeafCount} entities`, crest_icon: node._icon || "◈", vital_pct: null };
  }
  const map = state.catalog?.object_archetypes || {};
  return map[node?.kind] || {
    archetype_title: String(node?.kind || "Node").replace(/_/g, " "),
    crest_icon: "◆",
    vital_pct: null,
  };
}

function computeVitalPct(node) {
  if (node?._isVirtualContainer) return null;
  const arch = resolveArchetype(node);
  if (typeof node?.metrics?.cpu_pct === "number") {
    return Math.max(5, Math.min(100, Math.round(100 - node.metrics.cpu_pct * 0.6)));
  }
  if (typeof node?.test_results?.passed === "number" && (node.test_results.passed + (node.test_results.failed || 0)) > 0) {
    const total = node.test_results.passed + Number(node.test_results.failed || 0) + Number(node.test_results.errors || 0);
    return Math.round((node.test_results.passed / total) * 100);
  }
  if (typeof node?.rts_ai_unit_telemetry?.behavioral_health?.sla_utilization_pct === "number") {
    return Math.max(10, Math.min(100, Math.round(100 - node.rts_ai_unit_telemetry.behavioral_health.sla_utilization_pct * 0.4)));
  }
  return typeof arch.vital_pct === "number" ? arch.vital_pct : null;
}

export function diveIntoLayerBox(nodeId) {
  const { byId, childrenById } = lastHierarchy;
  const node = byId.get(nodeId);
  if (!node) return false;
  const children = childrenById.get(nodeId) || [];
  if (!children.length) {
    selectNode(nodeId);
    return false;
  }
  activeDepthFilter = null;
  if (state.layerFocusId && state.layerFocusId !== nodeId) {
    state.layerBreadcrumbs = [...state.layerBreadcrumbs, state.layerFocusId];
  } else if (!state.layerFocusId) {
    state.layerBreadcrumbs = [];
  }
  state.layerFocusId = nodeId;
  if (!node._isVirtualContainer) selectNode(nodeId);
  notify("layers");
  return true;
}

export function ascendLayerBox() {
  activeDepthFilter = null;
  if (!state.layerFocusId) return false;
  if (state.layerBreadcrumbs.length > 0) {
    const next = state.layerBreadcrumbs[state.layerBreadcrumbs.length - 1];
    state.layerBreadcrumbs = state.layerBreadcrumbs.slice(0, -1);
    state.layerFocusId = next;
    const n = lastHierarchy.byId.get(next);
    if (n && !n._isVirtualContainer) selectNode(next);
    else notify("layers");
  } else {
    state.layerFocusId = null;
    state.selectedNodeId = null;
    notify("selection");
  }
  return true;
}

export function resetLayerBoxesToRoot() {
  activeDepthFilter = null;
  state.layerFocusId = null;
  state.layerBreadcrumbs = [];
  state.selectedNodeId = null;
  notify("selection");
}

function renderDepthRail(allNodes) {
  const rail = document.getElementById("layer-depth-rail");
  if (!rail) return;
  const counts = new Map();
  for (const n of allNodes) {
    const lvl = typeof n.level_index === "number" ? n.level_index : 2;
    counts.set(lvl, (counts.get(lvl) || 0) + 1);
  }
  const levels = Array.from(counts.keys()).sort((a, b) => a - b);
  rail.replaceChildren(
    ...levels.map((lvl) => {
      const btn = document.createElement("button");
      btn.type = "button";
      const isAct = activeDepthFilter === lvl;
      btn.className = `depth-pill${isAct ? " is-active" : ""}`;
      btn.textContent = `L${lvl} ${LAYER_LABELS[lvl] || ""}: ${counts.get(lvl)}`;
      btn.title = `Show all L${lvl} ${LAYER_LABELS[lvl] || "nodes"}`;
      btn.addEventListener("click", () => {
        activeDepthFilter = isAct ? null : lvl;
        if (activeDepthFilter !== null) {
          state.layerFocusId = null;
          state.layerBreadcrumbs = [];
        }
        renderLayerBoxes();
      });
      return btn;
    }),
  );
}

function renderBreadcrumbs(byId, depth) {
  const crumbsEl = document.getElementById("layer-boxes-breadcrumbs");
  const metaEl = document.getElementById("layer-boxes-meta");
  const ascendBtn = document.getElementById("btn-layer-ascend");
  const rootBtn = document.getElementById("btn-layer-root");
  const hasNav = Boolean(state.layerFocusId || activeDepthFilter !== null);
  if (ascendBtn) ascendBtn.disabled = !state.layerFocusId;
  if (rootBtn) rootBtn.disabled = !hasNav;
  if (metaEl) {
    const focusNode = state.layerFocusId ? byId.get(state.layerFocusId) : null;
    if (activeDepthFilter !== null) {
      metaEl.textContent = `Slice: L${activeDepthFilter} ${LAYER_LABELS[activeDepthFilter] || ""}`;
    } else if (focusNode) {
      const total = focusNode._totalLeafCount ?? (focusNode.drilldown_children?.length || 1);
      metaEl.textContent = `${focusNode.label || focusNode.id} (${total})`;
    } else {
      metaEl.textContent = lastHierarchy.isGrouped ? "L0 Real Sectors" : "L0 Root";
    }
  }
  if (!crumbsEl) return;

  const trail = [];
  const home = document.createElement("button");
  home.type = "button";
  home.className = `ribbon-pill${!state.layerFocusId && activeDepthFilter === null ? " is-active" : ""}`;
  home.textContent = "L0 Root";
  home.addEventListener("click", () => resetLayerBoxesToRoot());
  trail.push(home);

  const ancestors = [...state.layerBreadcrumbs];
  if (state.layerFocusId) ancestors.push(state.layerFocusId);
  ancestors.forEach((id, idx) => {
    const sep = document.createElement("span");
    sep.className = "panel-meta";
    sep.textContent = "›";
    trail.push(sep);

    const n = byId.get(id);
    const fullName = n?.label || id;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `ribbon-pill crumb-btn${idx === ancestors.length - 1 ? " is-active" : ""}`;
    btn.textContent = String(fullName);
    btn.title = String(fullName);
    btn.addEventListener("click", () => {
      activeDepthFilter = null;
      state.layerBreadcrumbs = ancestors.slice(0, idx);
      state.layerFocusId = id;
      if (n && !n._isVirtualContainer) selectNode(id);
      notify("layers");
    });
    trail.push(btn);
  });

  crumbsEl.replaceChildren(...trail);
}

function makeEncapsulatedCard(node, byId, childrenById) {
  const isContainer = Boolean(node._isVirtualContainer);
  const status = isContainer ? (node._status || "green") : classifyClientTacticalStatus(node);
  const arch = resolveArchetype(node);
  const childrenIds = childrenById.get(node.id) || [];
  const vitalPct = computeVitalPct(node);
  const levelNum = typeof node.level_index === "number" ? node.level_index : 2;
  const anchoredCount = isContainer ? Number(node._alertCount || 0) : getAnchoredAlerts(node.id).length;
  const docCount = isContainer ? 0 : computeRelatedDocCount(node.id);
  const realLinks = isContainer ? { all: [] } : extractRealNodeLinks(node);

  const card = document.createElement("article");
  card.className = `encap-box status-border-${status}${isContainer ? " is-sector-box" : ""}`;
  if (node.id === state.selectedNodeId) card.classList.add("is-selected");
  if (state.triageFocusMode && status === "green" && anchoredCount === 0) card.classList.add("is-dimmed");

  const head = document.createElement("div");
  head.className = "encap-head";
  const crestWrap = document.createElement("div");
  crestWrap.className = "encap-crest-wrap";
  const crest = document.createElement("span");
  crest.className = `encap-crest status-bg-${status}`;
  crest.textContent = arch.crest_icon || "◆";
  const titleWrap = document.createElement("div");
  titleWrap.className = "encap-title-wrap";
  const title = document.createElement("div");
  title.className = "encap-title";
  title.textContent = node.label || node.id;
  title.title = node.label || node.id;
  const sub = document.createElement("div");
  sub.className = "panel-meta";
  sub.textContent = isContainer
    ? `L${levelNum} · ${node._totalLeafCount} entities${node._linkCount ? ` · ${node._linkCount} links` : ""}`
    : `L${levelNum} · ${arch.archetype_title || node.kind}${node.metadata?.repo ? ` · ${node.metadata.repo}` : ""}`;
  titleWrap.append(title, sub);
  crestWrap.append(crest, titleWrap);

  const badgeCol = document.createElement("div");
  badgeCol.className = "encap-badges";
  if (anchoredCount > 0) {
    const alertPill = document.createElement("span");
    alertPill.className = "status-pill status-bg-red";
    alertPill.textContent = `${anchoredCount} alert${anchoredCount === 1 ? "" : "s"}`;
    badgeCol.append(alertPill);
  } else {
    const stPill = document.createElement("span");
    stPill.className = `status-pill status-bg-${status}`;
    stPill.textContent = status.toUpperCase();
    badgeCol.append(stPill);
  }
  if (childrenIds.length > 0 && !isContainer) {
    const childPill = document.createElement("span");
    childPill.className = "badge-pill";
    childPill.textContent = `${childrenIds.length} sub`;
    badgeCol.append(childPill);
  }
  head.append(crestWrap, badgeCol);

  const summary = document.createElement("p");
  summary.className = "encap-summary";
  summary.textContent = node.summary || node.metadata?.relative_path || "Click to inspect telemetry and deep links.";

  card.append(head, summary);

  if (vitalPct !== null) {
    const meterWrap = document.createElement("div");
    meterWrap.className = "encap-meter-wrap";
    const meter = document.createElement("progress");
    meter.className = `encap-meter status-progress-${status}`;
    meter.max = 100;
    meter.value = vitalPct;
    meter.setAttribute("aria-label", `${node.label || node.id} health ${vitalPct}%`);
    const pctLabel = document.createElement("span");
    pctLabel.className = "panel-meta";
    pctLabel.textContent = `${vitalPct}%`;
    meterWrap.append(meter, pctLabel);
    card.append(meterWrap);
  }

  if (childrenIds.length > 0) {
    const preview = document.createElement("div");
    preview.className = "encap-children-preview";
    for (const cid of childrenIds.slice(0, 4)) {
      const childNode = byId.get(cid);
      const chipStatus = childNode?._isVirtualContainer ? (childNode._status || "green") : classifyClientTacticalStatus(childNode);
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = `encap-child-chip status-chip-border-${chipStatus}`;
      chip.textContent = String(childNode?.label || cid);
      chip.title = `Open ${childNode?.label || cid}`;
      chip.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (childNode && (childrenById.get(cid)?.length || 0) > 0) {
          diveIntoLayerBox(cid);
        } else {
          selectNode(cid);
        }
      });
      preview.append(chip);
    }
    if (childrenIds.length > 4) {
      const more = document.createElement("span");
      more.className = "panel-meta";
      more.textContent = `+${childrenIds.length - 4}`;
      preview.append(more);
    }
    card.append(preview);
  }

  const footer = document.createElement("div");
  footer.className = "encap-footer";
  const linkGroup = document.createElement("div");
  linkGroup.className = "encap-link-group";
  for (const lnk of realLinks.all.slice(0, 3)) {
    const a = document.createElement("a");
    a.className = "encap-ext-link";
    a.href = lnk.url;
    a.textContent = `${lnk.label} ↗`;
    a.title = lnk.url;
    if (!lnk.url.startsWith("obsidian:")) {
      a.target = "_blank";
      a.rel = "noopener noreferrer";
    }
    a.addEventListener("click", (ev) => ev.stopPropagation());
    linkGroup.append(a);
  }
  if (docCount > 0 && realLinks.all.length < 3) {
    const docTag = document.createElement("span");
    docTag.className = "panel-meta";
    docTag.textContent = `${docCount} doc${docCount === 1 ? "" : "s"}`;
    linkGroup.append(docTag);
  }
  footer.append(linkGroup);

  if (childrenIds.length > 0) {
    const diveBtn = document.createElement("button");
    diveBtn.type = "button";
    diveBtn.className = "btn-xs btn-dive";
    diveBtn.textContent = isContainer ? "Explore ›" : "Dive [Q] ›";
    diveBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      diveIntoLayerBox(node.id);
    });
    footer.append(diveBtn);
  }
  card.append(footer);

  card.addEventListener("click", () => {
    if (isContainer) {
      diveIntoLayerBox(node.id);
    } else {
      selectNode(node.id);
    }
  });
  card.addEventListener("dblclick", () => {
    if (childrenIds.length > 0) diveIntoLayerBox(node.id);
  });
  return card;
}

export function renderLayerBoxes() {
  const grid = document.getElementById("layer-boxes-grid");
  if (!grid) return;

  const allRealNodes = getRealCatalogNodes();
  const visibleNodes = getVisibleNodes();
  const visibleSet = new Set(visibleNodes.map((n) => n.id));
  const hasFilter = Boolean(state.activeLevelFilter || state.activeStatusFilter || (state.perspective && state.perspective !== "all"));

  lastHierarchy = buildHierarchyIndex(allRealNodes, hasFilter ? visibleSet : new Set());
  const { byId, rootIds, childrenById } = lastHierarchy;

  if (state.layerFocusId && !byId.has(state.layerFocusId)) {
    state.layerFocusId = null;
    state.layerBreadcrumbs = [];
  }

  renderDepthRail(allRealNodes);
  const depth = state.layerFocusId ? state.layerBreadcrumbs.length + 1 : 0;
  renderBreadcrumbs(byId, depth);

  let displayNodes = [];
  if (activeDepthFilter !== null) {
    displayNodes = visibleNodes.filter((n) => (typeof n.level_index === "number" ? n.level_index : 2) === activeDepthFilter);
  } else if (state.layerFocusId) {
    const parent = byId.get(state.layerFocusId);
    const childIds = (childrenById.get(state.layerFocusId) || []).filter((cid) => {
      const child = byId.get(cid);
      return child?._isVirtualContainer || visibleSet.size === 0 || visibleSet.has(cid);
    });
    displayNodes = childIds.map((cid) => byId.get(cid)).filter(Boolean);
    if (!displayNodes.length && parent) displayNodes = [parent];
  } else if (hasFilter && !lastHierarchy.isGrouped) {
    displayNodes = visibleNodes;
  } else {
    displayNodes = rootIds.map((id) => byId.get(id)).filter(Boolean);
    if (displayNodes.length === 1 && !displayNodes[0]._isVirtualContainer) {
      const rootNode = displayNodes[0];
      const l1 = (childrenById.get(rootNode.id) || []).map((cid) => byId.get(cid)).filter(Boolean);
      if (l1.length > 0) displayNodes = [rootNode, ...l1];
    }
  }

  if (state.triageFocusMode) {
    displayNodes = [...displayNodes].sort((a, b) => {
      const sa = STATUS_SEVERITY_ORDER[a._isVirtualContainer ? (a._status || "green") : classifyClientTacticalStatus(a)] ?? 9;
      const sb = STATUS_SEVERITY_ORDER[b._isVirtualContainer ? (b._status || "green") : classifyClientTacticalStatus(b)] ?? 9;
      return sa - sb;
    });
  }

  if (!displayNodes.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state-box";
    const msg = document.createElement("p");
    msg.className = "muted-text";
    msg.textContent = state.perspective === "alerts"
      ? "Zero active alerts anchored on real hosts or services."
      : "No sectors or entities match the active filters.";
    empty.append(msg);
    grid.replaceChildren(empty);
    return;
  }

  grid.replaceChildren(...displayNodes.map((n) => makeEncapsulatedCard(n, byId, childrenById)));
}
