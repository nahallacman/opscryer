/* SPDX-License-Identifier: Apache-2.0 */
/* Instant [/] & Ctrl+K Command Palette with fuzzy ranking, Vault-ref provenance search, and camera fly-to */

import { searchGraph } from "./api.js";
import { classifyClientTacticalStatus, notify, selectNode, state } from "./state.js";

let initialized = false;
let activeIndex = 0;
let currentItems = [];
let debounceTimer = null;

function wireLightDismissFallback(dialog) {
  if (!dialog || "closedBy" in HTMLDialogElement.prototype) return;
  dialog.addEventListener("click", (event) => {
    if (event.target !== dialog) return;
    const rect = dialog.getBoundingClientRect();
    const inside = (
      rect.top <= event.clientY
      && event.clientY <= rect.top + rect.height
      && rect.left <= event.clientX
      && event.clientX <= rect.left + rect.width
    );
    if (!inside) dialog.close();
  });
}

function scoreMatch(text, query) {
  if (!query) return 10;
  const hay = String(text || "").toLowerCase();
  if (hay === query) return 100;
  if (hay.startsWith(query)) return 80;
  if (hay.includes(query)) return 55;
  const tokens = query.split(/\s+/).filter(Boolean);
  let hit = 0;
  for (const tok of tokens) {
    if (hay.includes(tok)) hit += 1;
  }
  return hit > 0 ? Math.round((hit / tokens.length) * 40) : 0;
}

function buildActionItems(query, hooks) {
  const actions = [
    { kind: "action", badge: "ACTION", label: "Toggle Triage Focus Mode [T]", sub: "Dim healthy nodes and spotlight anomalies", run: () => hooks.toggleTriage?.() },
    { kind: "action", badge: "VIEW", label: "Switch to Encapsulated Layer Boxes [A]", sub: "Default L0-L4 drilldown view", run: () => hooks.setView?.("layer_boxes") },
    { kind: "action", badge: "VIEW", label: "Switch to 2D Tactical Map [S]", sub: "HiDPI blast-radius and shortest-path canvas", run: () => hooks.setView?.("world_map_2d") },
    { kind: "action", badge: "VIEW", label: "Switch to 2.5D/3D World Map [D]", sub: "Elevated architectural topology view", run: () => hooks.setView?.("world_map_3d") },
    { kind: "action", badge: "VIEW", label: "Switch to 3-Column Links [Z]", sub: "Inbound/Focus/Outbound multi-hop explorer", run: () => hooks.setView?.("local_links") },
    { kind: "action", badge: "SETTINGS", label: "Open Workspace Settings [,]", sub: "Feature sets, widgets, themes, and live feeds", run: () => hooks.openSettings?.() },
    { kind: "action", badge: "OPS", label: "Poll Live Cluster & Hardware Ops", sub: "Refresh hotspots, /nodes, and GitOps sync", run: () => hooks.pollClusterOps?.() },
    { kind: "action", badge: "OPS", label: "Clear Active Filters [X]", sub: "Reset 6-color status, level, and path filters", run: () => hooks.clearFilters?.() },
    { kind: "action", badge: "OPS", label: "Open Control Tower", sub: "Traffic, scope leases, and job orchestration", run: () => document.getElementById("btn-control-tower")?.click() },
  ];
  return actions
    .map((a) => ({ ...a, score: scoreMatch(`${a.label} ${a.sub}`, query) }))
    .filter((a) => (query ? a.score > 0 : true));
}

function buildCandidates(query, serverHits = [], hooks = {}) {
  const includeGeneric = Boolean(document.getElementById("cmd-scope-generic")?.checked);
  const includeSecrets = Boolean(document.getElementById("cmd-scope-secrets")?.checked);
  const nodes = Array.isArray(state.catalog?.nodes) ? state.catalog.nodes : [];
  const items = [];

  if (includeGeneric) {
    const serverBoost = new Set(serverHits.map((h) => h.id));
    for (const node of nodes) {
      const hay = `${node.id} ${node.label || ""} ${node.domain || ""} ${node.kind || ""} ${node.summary || ""}`;
      let score = scoreMatch(hay, query);
      if (serverBoost.has(node.id)) score += 35;
      const st = classifyClientTacticalStatus(node);
      if (st === "red") score += 28;
      else if (st === "orange") score += 20;
      else if (st === "yellow") score += 8;
      if (query && score <= 0) continue;
      if (!query && st !== "red" && st !== "orange" && items.length >= 10) continue;
      items.push({
        kind: "node",
        nodeId: node.id,
        status: st,
        badge: st.toUpperCase(),
        label: node.label || node.id,
        sub: `${node.domain || ""} · ${node.kind || ""} · ${node.id}`,
        score,
        run: () => hooks.jumpToNode?.(node.id),
      });
    }
  }

  if (includeSecrets) {
    for (const node of nodes) {
      const refs = Array.isArray(node.secret_refs) ? node.secret_refs : [];
      const hasSecretHint = refs.length > 0 || /secret|vault|openbao|oidc|token|credential/i.test(`${node.id} ${node.label || ""} ${node.summary || ""}`);
      if (!hasSecretHint) continue;
      const refText = refs.length ? refs.join(", ") : "vault-ref policy node (zero plaintext values)";
      const score = scoreMatch(`${node.id} ${node.label || ""} ${refText}`, query) + 15;
      if (query && score <= 15) continue;
      items.push({
        kind: "secret",
        nodeId: node.id,
        badge: "VAULT-REF",
        label: node.label || node.id,
        sub: refText,
        score,
        run: () => hooks.jumpToNode?.(node.id),
      });
    }
  }

  items.push(...buildActionItems(query, hooks));
  items.sort((a, b) => b.score - a.score);
  return items.slice(0, 18);
}

function renderResults() {
  const box = document.getElementById("cmd-palette-results");
  if (!box) return;
  if (!currentItems.length) {
    const empty = document.createElement("p");
    empty.className = "muted-text";
    empty.textContent = "No matching nodes, Vault references, or commands.";
    box.replaceChildren(empty);
    return;
  }

  const rows = currentItems.map((item, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.role = "option";
    btn.className = `palette-item${idx === activeIndex ? " is-active" : ""}`;
    btn.setAttribute("aria-selected", idx === activeIndex ? "true" : "false");

    const badge = document.createElement("span");
    badge.className = `palette-badge${item.status ? ` status-bg-${item.status}` : ""}`;
    badge.textContent = item.badge;

    const text = document.createElement("span");
    text.className = "palette-item-text";
    const strong = document.createElement("strong");
    strong.textContent = item.label;
    const sub = document.createElement("span");
    sub.className = "muted-text";
    sub.textContent = item.sub || "";
    text.append(strong, sub);

    btn.append(badge, text);
    btn.addEventListener("mouseenter", () => {
      activeIndex = idx;
      for (let i = 0; i < box.children.length; i += 1) {
        box.children[i].classList.toggle("is-active", i === idx);
        box.children[i].setAttribute("aria-selected", i === idx ? "true" : "false");
      }
    });
    btn.addEventListener("click", () => {
      document.getElementById("dialog-command-palette")?.close();
      item.run();
    });
    return btn;
  });
  box.replaceChildren(...rows);
}

export function openCommandPalette(initialQuery = "") {
  const dialog = document.getElementById("dialog-command-palette");
  const input = document.getElementById("cmd-palette-input");
  if (!dialog || !input) return;
  if (!dialog.open) dialog.showModal();
  if (initialQuery) input.value = initialQuery;
  input.focus();
  input.select();
  input.dispatchEvent(new Event("input", { bubbles: true }));
}

export function initCommandPalette(hooks = {}) {
  if (initialized) return;
  initialized = true;

  const dialog = document.getElementById("dialog-command-palette");
  const input = document.getElementById("cmd-palette-input");
  const btnOpen = document.getElementById("btn-command-palette");
  const btnClose = document.getElementById("btn-close-palette");
  if (!dialog || !input) return;

  wireLightDismissFallback(dialog);

  const refresh = (serverHits = []) => {
    const q = input.value.trim().toLowerCase();
    currentItems = buildCandidates(q, serverHits, hooks);
    activeIndex = 0;
    renderResults();
  };

  btnOpen?.addEventListener("click", () => openCommandPalette());
  btnClose?.addEventListener("click", () => dialog.close());
  document.getElementById("cmd-scope-generic")?.addEventListener("change", () => refresh());
  document.getElementById("cmd-scope-secrets")?.addEventListener("change", () => refresh());

  input.addEventListener("input", () => {
    refresh();
    window.clearTimeout(debounceTimer);
    const q = input.value.trim();
    if (q.length >= 2 && document.getElementById("cmd-scope-generic")?.checked) {
      debounceTimer = window.setTimeout(async () => {
        try {
          const res = await searchGraph(q, state.adapter);
          refresh(Array.isArray(res?.results) ? res.results : []);
        } catch {
          // Keep instant client-side matches on airlock or transient failure.
        }
      }, 160);
    }
  });

  input.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      if (currentItems.length) {
        activeIndex = (activeIndex + 1) % currentItems.length;
        renderResults();
      }
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      if (currentItems.length) {
        activeIndex = (activeIndex - 1 + currentItems.length) % currentItems.length;
        renderResults();
      }
    } else if (ev.key === "Enter") {
      if (currentItems[activeIndex]) {
        ev.preventDefault();
        dialog.close();
        currentItems[activeIndex].run();
      }
    }
  });

  // Fallback helper for direct selection from external modules.
  if (!hooks.jumpToNode) {
    hooks.jumpToNode = (id) => {
      selectNode(id);
      notify("selection");
    };
  }
}
