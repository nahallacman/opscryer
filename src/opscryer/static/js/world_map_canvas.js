/* SPDX-License-Identifier: Apache-2.0 */
/* HiDPI 2D / 2.5D-3D Canvas with Vector Unit Archetypes, Custom SVGs, Semantic LOD & Hull-Safe Framing */

import { findShortestPath } from "./api.js";
import {
  classifyClientTacticalStatus,
  getAnchoredAlerts,
  isStandaloneAlertNode,
  matchesPerspective,
  selectNode,
  setActivePathTrace,
  state,
} from "./state.js";

const camera = {
  zoom: 1.0,
  panX: 0,
  panY: 0,
  dragging: false,
  movedDist: 0,
  lastX: 0,
  lastY: 0,
  miniDragging: false,
  cssW: 1080,
  cssH: 560,
  miniCssW: 210,
  miniCssH: 92,
};

let screenNodes = [];
let lastMinimapBounds = null;
let lastFitMetrics = null;
let hoveredNodeId = null;
let resizeObs = null;

const STATUS_COLORS = {
  nominal: "#22c55e",
  healthy: "#22c55e",
  green: "#22c55e",
  warning: "#eab308",
  yellow: "#eab308",
  degraded: "#f97316",
  orange: "#f97316",
  critical: "#ef4444",
  alert: "#ef4444",
  red: "#ef4444",
  purple: "#a855f7",
  unknown: "#3b82f6",
  blue: "#3b82f6",
};

function projectPoint(node, is3d) {
  if (!is3d) return { x: Number(node.x || 0), y: Number(node.y || 0), z: 0 };
  const wx = Number(node.wx || 0);
  const wy = Number(node.wy || 0);
  const wz = Number(node.wz || 0);
  return {
    x: (wx - wy) * 0.78,
    y: (wx + wy) * 0.42 - wz * 0.85,
    gx: (wx - wy) * 0.78,
    gy: (wx + wy) * 0.42,
    z: wz,
  };
}

function getActiveLayoutNodes(is3d) {
  const layout = is3d ? state.worldMap3d : state.worldMap2d;
  const rawNodes = Array.isArray(layout?.nodes) ? layout.nodes : [];
  const catalogById = new Map((state.catalog?.nodes || []).map((n) => [n.id, n]));
  return rawNodes.filter((n) => {
    const catNode = catalogById.get(n.id) || n;
    if (isStandaloneAlertNode(catNode)) return false;
    if (!matchesPerspective(catNode)) return false;
    if (state.visibleNodeIds.size > 0 && !state.visibleNodeIds.has(n.id)) return false;
    if (state.activeLevelFilter && state.levels?.node_levels && state.levels.node_levels[n.id] !== state.activeLevelFilter) {
      return false;
    }
    if (state.activeStatusFilter) {
      if (classifyClientTacticalStatus(catNode) !== state.activeStatusFilter) return false;
    }
    return true;
  });
}

function projectNodesWithBounds(nodes, is3d, layout) {
  const catalogById = new Map((state.catalog?.nodes || []).map((n) => [n.id, n]));
  const projected = nodes.map((node) => {
    const p = projectPoint(node, is3d);
    const catNode = catalogById.get(node.id) || node;
    const status = classifyClientTacticalStatus(catNode);
    const color = STATUS_COLORS[status] || "#38bdf8";
    return {
      node,
      catNode,
      id: node.id,
      px: p.x,
      py: p.y,
      gx: p.gx ?? p.x,
      gy: p.gy ?? p.y,
      pz: p.z,
      status,
      color,
    };
  });

  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  for (const pt of projected) {
    if (pt.px < minX) minX = pt.px;
    if (pt.px > maxX) maxX = pt.px;
    if (pt.py < minY) minY = pt.py;
    if (pt.py > maxY) maxY = pt.py;
  }

  // Include 2D region hulls in fit bounds so outer borders never clip on initial load.
  if (!is3d && Array.isArray(layout?.regions)) {
    for (const reg of layout.regions) {
      const rx = Number(reg.x || 0);
      const ry = Number(reg.y || 0);
      const rw = Number(reg.width || 0);
      const rh = Number(reg.height || 0);
      minX = Math.min(minX, rx);
      maxX = Math.max(maxX, rx + rw);
      minY = Math.min(minY, ry);
      maxY = Math.max(maxY, ry + rh);
    }
  }
  return { projected, minX, maxX, minY, maxY };
}

function syncCanvasResolution() {
  const canvas = document.getElementById("world-map-canvas");
  const container = document.getElementById("view-world-map");
  if (canvas && container) {
    const rect = container.getBoundingClientRect();
    if (rect.width >= 80 && rect.height >= 80) {
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      camera.cssW = Math.round(rect.width);
      camera.cssH = Math.round(rect.height);
      const wantW = Math.round(camera.cssW * dpr);
      const wantH = Math.round(camera.cssH * dpr);
      if (canvas.width !== wantW || canvas.height !== wantH) {
        canvas.width = wantW;
        canvas.height = wantH;
      }
      canvas.getContext("2d")?.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
  }
  const mini = document.getElementById("minimap-canvas");
  if (mini) {
    const mRect = mini.getBoundingClientRect();
    if (mRect.width >= 60 && mRect.height >= 40) {
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      camera.miniCssW = Math.round(mRect.width);
      camera.miniCssH = Math.round(mRect.height);
      const mw = Math.round(camera.miniCssW * dpr);
      const mh = Math.round(camera.miniCssH * dpr);
      if (mini.width !== mw || mini.height !== mh) {
        mini.width = mw;
        mini.height = mh;
      }
      mini.getContext("2d")?.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
  }
}

function computeProjectionMetrics(is3d) {
  const layout = is3d ? state.worldMap3d : state.worldMap2d;
  const nodes = getActiveLayoutNodes(is3d);
  if (!nodes.length) return null;
  const { projected, minX, maxX, minY, maxY } = projectNodesWithBounds(nodes, is3d, layout);
  const padX = 96;
  const padY = 84;
  const scaleX = (camera.cssW - padX) / Math.max(120, maxX - minX);
  const scaleY = (camera.cssH - padY) / Math.max(120, maxY - minY);
  const fitScale = Math.min(scaleX, scaleY);
  const midX = (minX + maxX) / 2;
  const midY = (minY + maxY) / 2;
  return { projected, minX, maxX, minY, maxY, fitScale, midX, midY };
}

function drawPolygonShape(ctx, cx, cy, sides, r, rot = -Math.PI / 2) {
  ctx.beginPath();
  for (let i = 0; i < sides; i += 1) {
    const ang = rot + (i * Math.PI * 2) / sides;
    const x = cx + Math.cos(ang) * r;
    const y = cy + Math.sin(ang) * r;
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  }
  ctx.closePath();
}

function drawVectorArchetype(ctx, sx, sy, size, unitTypeSpec, statusColor, isSel, isOnPath, isHover, fallbackKind = "") {
  const scale = size / 64;
  ctx.save();
  ctx.translate(sx - size / 2, sy - size / 2);
  ctx.scale(scale, scale);

  const svgSpec = unitTypeSpec?.svg_spec;
  const tid = String(unitTypeSpec?.type_id || "").toLowerCase();
  const kind = String(fallbackKind || "").toLowerCase();

  if (svgSpec && Array.isArray(svgSpec.primitives) && svgSpec.primitives.length > 0) {
    for (const prim of svgSpec.primitives) {
      ctx.beginPath();
      if (prim.tag === "circle") ctx.arc(prim.cx, prim.cy, prim.r, 0, Math.PI * 2);
      else if (prim.tag === "rect") ctx.rect(prim.x, prim.y, prim.w, prim.h);
      else if (prim.tag === "ellipse") ctx.ellipse(prim.cx, prim.cy, prim.rx, prim.ry, 0, 0, Math.PI * 2);
      else if (prim.tag === "line") { ctx.moveTo(prim.x1, prim.y1); ctx.lineTo(prim.x2, prim.y2); }
      else if (prim.tag === "path" && typeof Path2D !== "undefined") {
        const p2d = new Path2D(prim.d);
        if (prim.fill && prim.fill !== "none") { ctx.fillStyle = prim.fill; ctx.fill(p2d); }
        if (prim.stroke && prim.stroke !== "none") { ctx.strokeStyle = prim.stroke; ctx.lineWidth = prim.stroke_width || 2; ctx.stroke(p2d); }
        continue;
      }
      if (prim.fill && prim.fill !== "none") { ctx.fillStyle = prim.fill; ctx.fill(); }
      if (prim.stroke && prim.stroke !== "none") { ctx.strokeStyle = prim.stroke; ctx.lineWidth = prim.stroke_width || 2; ctx.stroke(); }
    }
  } else if (tid === "citadel_root" || kind === "company_root") {
    // 8-point Command Citadel
    drawPolygonShape(ctx, 32, 32, 8, 28, Math.PI / 8);
    ctx.fillStyle = "#08203a"; ctx.fill(); ctx.strokeStyle = "#38bdf8"; ctx.lineWidth = 3.2; ctx.stroke();
    drawPolygonShape(ctx, 32, 32, 4, 13, 0);
    ctx.fillStyle = "#f59e0b"; ctx.fill();
  } else if (tid === "guild_team" || kind === "company_team") {
    // Shield / Emblem
    ctx.beginPath();
    ctx.moveTo(32, 6); ctx.lineTo(54, 16); ctx.lineTo(50, 42); ctx.lineTo(32, 58); ctx.lineTo(14, 42); ctx.lineTo(10, 16); ctx.closePath();
    ctx.fillStyle = "#0f1e3a"; ctx.fill(); ctx.strokeStyle = "#60a5fa"; ctx.lineWidth = 3; ctx.stroke();
    drawPolygonShape(ctx, 32, 31, 3, 12, -Math.PI / 2);
    ctx.fillStyle = "#60a5fa"; ctx.fill();
  } else if (tid === "forge_project" || kind === "engineering_project") {
    // Beveled Square Project Module
    ctx.beginPath();
    if (typeof ctx.roundRect === "function") ctx.roundRect(10, 10, 44, 44, 8);
    else ctx.rect(10, 10, 44, 44);
    ctx.fillStyle = "#1e1035"; ctx.fill(); ctx.strokeStyle = "#a855f7"; ctx.lineWidth = 3; ctx.stroke();
    drawPolygonShape(ctx, 32, 32, 4, 12, 0);
    ctx.fillStyle = "#c084fc"; ctx.fill();
  } else if (tid === "ai_construct" || kind === "ai_agent_unit") {
    // Orbital AI Core
    ctx.beginPath(); ctx.arc(32, 32, 26, 0, Math.PI * 2);
    ctx.fillStyle = "#052e16"; ctx.fill(); ctx.strokeStyle = "#22c55e"; ctx.lineWidth = 2.8; ctx.stroke();
    ctx.beginPath(); ctx.ellipse(32, 32, 22, 9, 0.65, 0, Math.PI * 2);
    ctx.strokeStyle = "#86efac"; ctx.lineWidth = 2; ctx.stroke();
    ctx.beginPath(); ctx.arc(32, 32, 7.5, 0, Math.PI * 2);
    ctx.fillStyle = "#22c55e"; ctx.fill();
  } else if (tid === "knowledge_tome" || kind === "knowledge_article") {
    // Tall Document / Runbook Blueprint
    ctx.beginPath();
    if (typeof ctx.roundRect === "function") ctx.roundRect(14, 8, 36, 48, 5);
    else ctx.rect(14, 8, 36, 48);
    ctx.fillStyle = "#0c4a6e"; ctx.fill(); ctx.strokeStyle = "#38bdf8"; ctx.lineWidth = 2.8; ctx.stroke();
    ctx.strokeStyle = "#bae6fd"; ctx.lineWidth = 2.6;
    ctx.beginPath(); ctx.moveTo(22, 22); ctx.lineTo(42, 22); ctx.moveTo(22, 32); ctx.lineTo(42, 32); ctx.moveTo(22, 42); ctx.lineTo(35, 42); ctx.stroke();
  } else if (tid === "codex_process" || kind === "operational_process") {
    // Horizontal Workflow Pill
    ctx.beginPath();
    if (typeof ctx.roundRect === "function") ctx.roundRect(6, 16, 52, 32, 16);
    else ctx.rect(6, 16, 52, 32);
    ctx.fillStyle = "#042f2e"; ctx.fill(); ctx.strokeStyle = "#14b8a6"; ctx.lineWidth = 3; ctx.stroke();
    drawPolygonShape(ctx, 32, 32, 3, 9, 0);
    ctx.fillStyle = "#5eead4"; ctx.fill();
  } else if (tid === "compute_reactor" || kind === "physical_hardware") {
    // Diamond Hardware / Compute Blade
    drawPolygonShape(ctx, 32, 32, 4, 28, 0);
    ctx.fillStyle = "#271705"; ctx.fill(); ctx.strokeStyle = "#f59e0b"; ctx.lineWidth = 3; ctx.stroke();
    ctx.beginPath(); ctx.arc(32, 32, 10, 0, Math.PI * 2);
    ctx.fillStyle = "#fbbf24"; ctx.fill();
  } else if (tid === "k8s_nexus" || kind === "kubernetes_deployment" || kind === "kubernetes_service") {
    // Hexagon K8s Workload
    drawPolygonShape(ctx, 32, 32, 6, 26, -Math.PI / 2);
    ctx.fillStyle = "#082f49"; ctx.fill(); ctx.strokeStyle = "#06b6d4"; ctx.lineWidth = 3; ctx.stroke();
    ctx.beginPath(); ctx.arc(32, 32, 10, 0, Math.PI * 2);
    ctx.fillStyle = "#22d3ee"; ctx.fill();
  } else {
    drawPolygonShape(ctx, 32, 32, 6, 23, -Math.PI / 2);
    ctx.fillStyle = "#0f172a"; ctx.fill(); ctx.strokeStyle = statusColor; ctx.lineWidth = 3; ctx.stroke();
  }

  // Outer status / selection highlight ring (only on selection, path, or hover so silhouettes shine!)
  if (isSel || isOnPath || isHover) {
    ctx.beginPath();
    ctx.arc(32, 32, 31, 0, Math.PI * 2);
    ctx.strokeStyle = isSel ? "#ffffff" : (isOnPath ? "#22c55e" : "#f8fafc");
    ctx.lineWidth = isSel ? 3.2 : 2.2;
    ctx.stroke();
  }
  ctx.restore();
}

export function resetWorldMapCamera() {
  camera.zoom = 1.0;
  camera.panX = 0;
  camera.panY = 0;
  renderWorldMap();
}

export function adjustWorldMapZoom(factor, anchorX = null, anchorY = null) {
  const prevZoom = camera.zoom;
  const nextZoom = Math.max(0.35, Math.min(3.5, prevZoom * factor));
  if (anchorX !== null && anchorY !== null && prevZoom > 0) {
    const ratio = nextZoom / prevZoom;
    const dx = anchorX - camera.cssW / 2 - camera.panX;
    const dy = anchorY - camera.cssH / 2 - camera.panY;
    camera.panX -= dx * (ratio - 1);
    camera.panY -= dy * (ratio - 1);
  }
  camera.zoom = nextZoom;
  renderWorldMap();
}

export function focusNodeOnCanvas(nodeId) {
  if (!nodeId) return;
  syncCanvasResolution();
  const is3d = state.viewMode === "world_map_3d";
  const metrics = computeProjectionMetrics(is3d);
  if (!metrics) return;
  const target = metrics.projected.find((pt) => pt.id === nodeId);
  if (!target) return;
  if (metrics.projected.length > 40) camera.zoom = Math.max(camera.zoom, 1.4);
  const baseScale = metrics.fitScale * camera.zoom;
  camera.panX = -(target.px - metrics.midX) * baseScale;
  camera.panY = -(target.py - metrics.midY) * baseScale;
  renderWorldMap();
}

function hitTestNode(cssX, cssY) {
  let best = null;
  let bestDist = 26;
  for (const item of screenNodes) {
    const d = Math.hypot(item.sx - cssX, item.sy - cssY);
    if (d < bestDist) {
      bestDist = d;
      best = item;
    }
  }
  return best;
}

function updateTooltip(hit, clientX, clientY) {
  const tip = document.getElementById("canvas-tooltip");
  const container = document.getElementById("view-world-map");
  if (!tip || !container) return;
  if (!hit) {
    tip.classList.add("is-hidden");
    return;
  }
  const rect = container.getBoundingClientRect();
  const left = Math.min(rect.width - 260, Math.max(8, clientX - rect.left + 14));
  const top = Math.min(rect.height - 64, Math.max(8, clientY - rect.top + 14));
  tip.style.left = `${left}px`;
  tip.style.top = `${top}px`;
  tip.textContent = `${hit.node.label || hit.id} [${hit.status.toUpperCase()}] — Click: Inspect · Shift+Click: Path · DblClick: Dive`;
  tip.classList.remove("is-hidden");
}

function panFromMinimap(ev, actions) {
  if (!lastMinimapBounds) return;
  const mini = document.getElementById("minimap-canvas");
  if (!mini) return;
  const rect = mini.getBoundingClientRect();
  if (!rect.width || !rect.height) return;
  const normX = Math.max(0, Math.min(1, (ev.clientX - rect.left - 10) / Math.max(1, camera.miniCssW - 20)));
  const normY = Math.max(0, Math.min(1, (ev.clientY - rect.top - 10) / Math.max(1, camera.miniCssH - 20)));
  const worldX = lastMinimapBounds.minX + normX * lastMinimapBounds.spanX;
  const worldY = lastMinimapBounds.minY + normY * lastMinimapBounds.spanY;

  if (state.viewMode !== "world_map_2d" && state.viewMode !== "world_map_3d") {
    if (typeof actions.setView === "function") actions.setView("world_map_2d");
    else state.viewMode = "world_map_2d";
  }
  const metrics = computeProjectionMetrics(state.viewMode === "world_map_3d");
  if (!metrics) return;
  const baseScale = metrics.fitScale * camera.zoom;
  camera.panX = -(worldX - metrics.midX) * baseScale;
  camera.panY = -(worldY - metrics.midY) * baseScale;
  renderWorldMap();
}

export function initWorldMapInteractions(actions = {}) {
  const canvas = document.getElementById("world-map-canvas");
  const container = document.getElementById("view-world-map");
  if (!canvas) return;

  if (container && typeof ResizeObserver !== "undefined" && !resizeObs) {
    resizeObs = new ResizeObserver(() => {
      if (state.viewMode === "world_map_2d" || state.viewMode === "world_map_3d") {
        syncCanvasResolution();
        renderWorldMap();
      }
    });
    resizeObs.observe(container);
  }

  canvas.addEventListener("pointerdown", (ev) => {
    camera.dragging = true;
    camera.movedDist = 0;
    camera.lastX = ev.clientX;
    camera.lastY = ev.clientY;
  });

  window.addEventListener("pointermove", (ev) => {
    if (camera.miniDragging) {
      panFromMinimap(ev, actions);
      return;
    }
    if (camera.dragging) {
      const dx = ev.clientX - camera.lastX;
      const dy = ev.clientY - camera.lastY;
      camera.movedDist += Math.hypot(dx, dy);
      camera.panX += dx;
      camera.panY += dy;
      camera.lastX = ev.clientX;
      camera.lastY = ev.clientY;
      renderWorldMap();
      return;
    }
    if (state.viewMode === "world_map_2d" || state.viewMode === "world_map_3d") {
      const rect = canvas.getBoundingClientRect();
      if (ev.clientX >= rect.left && ev.clientX <= rect.right && ev.clientY >= rect.top && ev.clientY <= rect.bottom) {
        const hit = hitTestNode(ev.clientX - rect.left, ev.clientY - rect.top);
        const nextHover = hit ? hit.id : null;
        if (nextHover !== hoveredNodeId) {
          hoveredNodeId = nextHover;
          canvas.style.cursor = hoveredNodeId ? "pointer" : "grab";
          renderWorldMap();
        }
        updateTooltip(hit, ev.clientX, ev.clientY);
      } else {
        updateTooltip(null, 0, 0);
      }
    }
  });

  window.addEventListener("pointerup", () => {
    camera.dragging = false;
    camera.miniDragging = false;
  });

  canvas.addEventListener("wheel", (ev) => {
    ev.preventDefault();
    const rect = canvas.getBoundingClientRect();
    adjustWorldMapZoom(ev.deltaY < 0 ? 1.14 : 0.88, ev.clientX - rect.left, ev.clientY - rect.top);
  }, { passive: false });

  canvas.addEventListener("click", async (ev) => {
    if (camera.movedDist > 5) {
      camera.movedDist = 0;
      return;
    }
    const rect = canvas.getBoundingClientRect();
    const hit = hitTestNode(ev.clientX - rect.left, ev.clientY - rect.top);
    if (!hit) return;

    if (ev.shiftKey && state.selectedNodeId && state.selectedNodeId !== hit.id) {
      const srcEl = document.getElementById("path-source-input");
      const dstEl = document.getElementById("path-target-input");
      const outEl = document.getElementById("path-finder-output");
      if (srcEl) srcEl.value = state.selectedNodeId;
      if (dstEl) dstEl.value = hit.id;
      try {
        const res = await findShortestPath(state.selectedNodeId, hit.id, state.adapter);
        setActivePathTrace(res);
        if (outEl) {
          outEl.textContent = res.path_found
            ? `Hops: ${res.hop_count}\n${res.ascii_lineage}`
            : `No path between ${state.selectedNodeId} and ${hit.id}.`;
        }
      } catch (err) {
        if (outEl) outEl.textContent = `Trace error: ${err.message}`;
      }
      renderWorldMap();
      return;
    }
    selectNode(hit.id);
  });

  canvas.addEventListener("dblclick", (ev) => {
    const rect = canvas.getBoundingClientRect();
    const hit = hitTestNode(ev.clientX - rect.left, ev.clientY - rect.top);
    if (!hit) return;
    selectNode(hit.id);
    actions.onDive?.(hit.id);
  });

  const mini = document.getElementById("minimap-canvas");
  if (mini) {
    mini.style.cursor = "crosshair";
    mini.addEventListener("pointerdown", (ev) => {
      camera.miniDragging = true;
      panFromMinimap(ev, actions);
    });
  }
}

function drawMinimap(projected, minX, maxX, minY, maxY, is3d) {
  const mini = document.getElementById("minimap-canvas");
  if (!mini) return;
  const ctx = mini.getContext("2d");
  if (!ctx) return;

  const w = camera.miniCssW;
  const h = camera.miniCssH;
  ctx.clearRect(0, 0, w, h);
  const spanX = Math.max(1, maxX - minX);
  const spanY = Math.max(1, maxY - minY);
  lastMinimapBounds = { minX, maxX, minY, maxY, spanX, spanY, is3d };

  for (const pt of projected) {
    const mx = 10 + ((pt.px - minX) / spanX) * (w - 20);
    const my = 10 + ((pt.py - minY) / spanY) * (h - 20);
    ctx.fillStyle = pt.id === state.selectedNodeId ? "#ffffff" : pt.color;
    ctx.beginPath();
    ctx.arc(mx, my, pt.id === state.selectedNodeId ? 3.5 : 2.3, 0, Math.PI * 2);
    ctx.fill();
  }

  if (lastFitMetrics && (state.viewMode === "world_map_2d" || state.viewMode === "world_map_3d")) {
    const baseScale = lastFitMetrics.fitScale * camera.zoom;
    if (baseScale > 0) {
      const viewLeft = lastFitMetrics.midX + (-camera.cssW / 2 - camera.panX) / baseScale;
      const viewRight = lastFitMetrics.midX + (camera.cssW / 2 - camera.panX) / baseScale;
      const viewTop = lastFitMetrics.midY + (-camera.cssH / 2 - camera.panY) / baseScale;
      const viewBottom = lastFitMetrics.midY + (camera.cssH / 2 - camera.panY) / baseScale;
      const rx = 10 + ((viewLeft - minX) / spanX) * (w - 20);
      const ry = 10 + ((viewTop - minY) / spanY) * (h - 20);
      const rw = ((viewRight - viewLeft) / spanX) * (w - 20);
      const rh = ((viewBottom - viewTop) / spanY) * (h - 20);
      ctx.strokeStyle = "rgba(56, 189, 248, 0.85)";
      ctx.lineWidth = 1.2;
      ctx.strokeRect(rx, ry, Math.max(8, rw), Math.max(6, rh));
    }
  }
}

export function renderMinimapPreview() {
  syncCanvasResolution();
  const is3d = state.viewMode === "world_map_3d";
  const layout = is3d ? state.worldMap3d : state.worldMap2d;
  const nodes = getActiveLayoutNodes(is3d);
  if (!nodes.length) {
    lastMinimapBounds = null;
    document.getElementById("minimap-canvas")?.getContext("2d")?.clearRect(0, 0, camera.miniCssW, camera.miniCssH);
    return;
  }
  const { projected, minX, maxX, minY, maxY } = projectNodesWithBounds(nodes, is3d, layout);
  drawMinimap(projected, minX, maxX, minY, maxY, is3d);
}

function drawRegionHulls(ctx, layout, is3d, metrics, baseScale) {
  const hulls = is3d ? (layout?.territories || []) : (layout?.regions || []);
  if (!Array.isArray(hulls) || !hulls.length) return;
  const cxOffset = camera.cssW / 2 + camera.panX;
  const cyOffset = camera.cssH / 2 + camera.panY;

  ctx.save();
  for (const reg of hulls) {
    if (is3d) {
      const rx = cxOffset + (Number(reg.cx || 0) - metrics.midX) * baseScale;
      const ry = cyOffset + (Number(reg.cy || 0) - metrics.midY) * baseScale;
      const rad = Math.max(30, Number(reg.radius || 90) * baseScale * 0.72);
      ctx.fillStyle = "rgba(8, 22, 42, 0.48)";
      ctx.strokeStyle = reg.color || "rgba(56, 189, 248, 0.35)";
      ctx.lineWidth = 1.3;
      ctx.beginPath();
      ctx.ellipse(rx, ry, rad, rad * 0.56, 0, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = "rgba(226, 232, 240, 0.85)";
      ctx.font = "700 10px sans-serif";
      ctx.textAlign = "center";
      ctx.fillText(String(reg.label || "").toUpperCase(), rx, ry - rad * 0.56 - 6);
    } else {
      const rx = cxOffset + (Number(reg.x || 0) - metrics.midX) * baseScale;
      const ry = cyOffset + (Number(reg.y || 0) - metrics.midY) * baseScale;
      const rw = Number(reg.width || 200) * baseScale;
      const rh = Number(reg.height || 140) * baseScale;
      ctx.fillStyle = "rgba(11, 20, 38, 0.55)";
      ctx.strokeStyle = reg.accent || "rgba(56, 189, 248, 0.42)";
      ctx.lineWidth = 1.3;
      ctx.beginPath();
      if (typeof ctx.roundRect === "function") ctx.roundRect(rx, ry, rw, rh, 8);
      else ctx.rect(rx, ry, rw, rh);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = "rgba(226, 232, 240, 0.82)";
      ctx.font = "700 10px sans-serif";
      ctx.textAlign = "left";
      ctx.fillText(String(reg.label || "").replace(/_/g, " ").toUpperCase(), rx + 10, ry + 15);
    }
  }
  ctx.restore();
}

export function renderWorldMap() {
  const canvas = document.getElementById("world-map-canvas");
  if (!canvas) return;
  syncCanvasResolution();
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const is3d = state.viewMode === "world_map_3d";
  const layout = is3d ? state.worldMap3d : state.worldMap2d;
  const unitTypes = state.worldMap3d?.unit_types || layout?.unit_types || state.unitTypes || {};
  const utByNodeId = new Map((state.worldMap3d?.nodes || []).map((n) => [n.id, n.unit_type]));
  const metrics = computeProjectionMetrics(is3d);
  lastFitMetrics = metrics;
  ctx.clearRect(0, 0, camera.cssW, camera.cssH);

  // Subtle tactical coordinate grid backdrop.
  ctx.save();
  ctx.fillStyle = "rgba(56, 189, 248, 0.11)";
  for (let gx = 16; gx < camera.cssW; gx += 32) {
    for (let gy = 16; gy < camera.cssH; gy += 32) ctx.fillRect(gx, gy, 1.5, 1.5);
  }
  ctx.restore();

  const hudPill = document.getElementById("canvas-hud-pill");
  if (!metrics) {
    screenNodes = [];
    lastMinimapBounds = null;
    if (hudPill) hudPill.textContent = `${Math.round(camera.zoom * 100)}% · 0 units`;
    ctx.fillStyle = "#94a3b8";
    ctx.font = "14px sans-serif";
    ctx.fillText("No visible graph nodes match current filters.", 24, 36);
    return;
  }

  const { projected, minX, maxX, minY, maxY, fitScale, midX, midY } = metrics;
  const baseScale = fitScale * camera.zoom;
  const lod = camera.zoom < 0.65 ? "radar" : (camera.zoom > 1.4 ? "blueprint" : "tactical");
  if (hudPill) {
    hudPill.textContent = `${Math.round(camera.zoom * 100)}% · ${projected.length} units · ${lod.toUpperCase()}`;
  }

  drawRegionHulls(ctx, layout, is3d, metrics, baseScale);

  const byId = new Map();
  screenNodes = projected.map((pt) => {
    const sx = camera.cssW / 2 + (pt.px - midX) * baseScale + camera.panX;
    const sy = camera.cssH / 2 + (pt.py - midY) * baseScale + camera.panY;
    const gsx = camera.cssW / 2 + (pt.gx - midX) * baseScale + camera.panX;
    const gsy = camera.cssH / 2 + (pt.gy - midY) * baseScale + camera.panY;
    const entry = { ...pt, sx, sy, gsx, gsy };
    byId.set(pt.id, entry);
    return entry;
  });

  // In 2.5D/3D view, draw subtle vertical elevation drop-lines anchoring units to the ground plane.
  if (is3d) {
    ctx.save();
    ctx.strokeStyle = "rgba(56, 189, 248, 0.22)";
    ctx.setLineDash([3, 3]);
    ctx.lineWidth = 1;
    for (const pt of screenNodes) {
      if (Math.abs(pt.gsy - pt.sy) > 4) {
        ctx.beginPath();
        ctx.moveTo(pt.sx, pt.sy);
        ctx.lineTo(pt.gsx, pt.gsy);
        ctx.stroke();
        ctx.fillStyle = "rgba(56, 189, 248, 0.3)";
        ctx.beginPath();
        ctx.arc(pt.gsx, pt.gsy, 2, 0, Math.PI * 2);
        ctx.fill();
      }
    }
    ctx.restore();
  }

  const pathNodes = new Set(state.activePathNodes || []);
  const pathEdges = new Set(state.activePathEdges || []);
  const connectedToSelection = new Set();

  const edges = Array.isArray(layout?.edges) ? layout.edges : [];
  for (const edge of edges) {
    let src = null;
    let dst = null;
    if (Array.isArray(edge)) {
      const rawNodes = layout.nodes || [];
      src = byId.get(rawNodes[edge[0]]?.id);
      dst = byId.get(rawNodes[edge[1]]?.id);
    } else if (edge && typeof edge === "object") {
      src = byId.get(edge.source);
      dst = byId.get(edge.target);
    }
    if (!src || !dst) continue;
    const isPathEdge = pathEdges.has(`${src.id}|${dst.id}`);
    const isInbound = state.selectedNodeId && dst.id === state.selectedNodeId;
    const isOutbound = state.selectedNodeId && src.id === state.selectedNodeId;
    if (isInbound || isOutbound) {
      connectedToSelection.add(src.id);
      connectedToSelection.add(dst.id);
    }

    ctx.save();
    if (isPathEdge) {
      ctx.strokeStyle = "#22c55e";
      ctx.lineWidth = 3.2;
    } else if (isOutbound) {
      ctx.strokeStyle = "rgba(249, 115, 22, 0.92)";
      ctx.lineWidth = 2.4;
    } else if (isInbound) {
      ctx.strokeStyle = "rgba(56, 189, 248, 0.92)";
      ctx.lineWidth = 2.4;
    } else {
      ctx.strokeStyle = state.triageFocusMode ? "rgba(148, 163, 184, 0.1)" : "rgba(148, 163, 184, 0.28)";
      ctx.lineWidth = 1.1;
    }
    ctx.beginPath();
    ctx.moveTo(src.sx, src.sy);
    ctx.lineTo(dst.sx, dst.sy);
    ctx.stroke();

    if (isPathEdge || isInbound || isOutbound) {
      const angle = Math.atan2(dst.sy - src.sy, dst.sx - src.sx);
      const ax = dst.sx - Math.cos(angle) * 20;
      const ay = dst.sy - Math.sin(angle) * 20;
      ctx.fillStyle = ctx.strokeStyle;
      ctx.beginPath();
      ctx.moveTo(ax, ay);
      ctx.lineTo(ax - Math.cos(angle - 0.45) * 7, ay - Math.sin(angle - 0.45) * 7);
      ctx.lineTo(ax - Math.cos(angle + 0.45) * 7, ay - Math.sin(angle + 0.45) * 7);
      ctx.closePath();
      ctx.fill();
    }
    ctx.restore();
  }

  for (const pt of screenNodes) {
    const isSel = pt.id === state.selectedNodeId;
    const isHover = pt.id === hoveredNodeId;
    const isNeighbor = connectedToSelection.has(pt.id);
    const isOnPath = pathNodes.has(pt.id);
    const dimmed = state.triageFocusMode && pt.status === "green" && !isSel && !isNeighbor && !isOnPath;

    ctx.save();
    ctx.globalAlpha = dimmed ? 0.2 : 1.0;

    if (pt.status === "red" || pt.status === "orange") {
      ctx.beginPath();
      ctx.strokeStyle = pt.status === "red" ? "rgba(239, 68, 68, 0.45)" : "rgba(249, 115, 22, 0.42)";
      ctx.lineWidth = 4;
      ctx.arc(pt.sx, pt.sy, isSel ? 26 : 21, 0, Math.PI * 2);
      ctx.stroke();
    }

    const denseMap = screenNodes.length > 80;
    const showFullIcon = (!denseMap && lod !== "radar") || camera.zoom >= 1.25 || isSel || isHover || isOnPath || isNeighbor;
    const showLabel = !denseMap || camera.zoom >= 1.25 || isSel || isHover || isOnPath || isNeighbor;

    if (!showFullIcon) {
      ctx.beginPath();
      ctx.fillStyle = pt.color;
      ctx.arc(pt.sx, pt.sy, pt.status === "red" || pt.status === "orange" ? 6.5 : 4.2, 0, Math.PI * 2);
      ctx.fill();
      if (isSel) {
        ctx.strokeStyle = "#ffffff";
        ctx.lineWidth = 1.6;
        ctx.stroke();
      }
    } else {
      const utKey = pt.node.unit_type || utByNodeId.get(pt.id) || "";
      const spec = unitTypes[utKey] || null;
      const drawSize = isSel ? 38 : (lod === "blueprint" ? 36 : 30);
      drawVectorArchetype(ctx, pt.sx, pt.sy, drawSize, spec, pt.color, isSel, isOnPath, isHover, pt.node.kind);

      const anchored = getAnchoredAlerts(pt.id);
      if (anchored.length > 0) {
        const pipX = pt.sx + drawSize * 0.42;
        const pipY = pt.sy - drawSize * 0.42;
        ctx.fillStyle = anchored.some((a) => a.severity === "critical") ? "#ef4444" : "#f59e0b";
        ctx.beginPath();
        ctx.arc(pipX, pipY, 7, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = "#020617";
        ctx.font = "bold 9px sans-serif";
        ctx.textAlign = "center";
        ctx.fillText(String(anchored.length), pipX, pipY + 3);
      }

      if (showLabel) {
        // Show crisp label in tactical & blueprint LOD (or when selected/alerting).
        ctx.fillStyle = isSel ? "#ffffff" : "#e2e8f0";
        ctx.font = isSel ? "bold 11px sans-serif" : "10.5px sans-serif";
        ctx.textAlign = "center";
        ctx.fillText(String(pt.node.label || pt.id).slice(0, 24), pt.sx, pt.sy + drawSize * 0.5 + 13);
      }

      // Blueprint LOD adds inline mini vital bar + level tag.
      if (lod === "blueprint") {
        const vital = Number(pt.node.vital_pct ?? 95);
        const bw = 42;
        ctx.fillStyle = "rgba(15, 23, 42, 0.85)";
        ctx.fillRect(pt.sx - bw / 2, pt.sy + drawSize * 0.5 + 17, bw, 4);
        ctx.fillStyle = pt.color;
        ctx.fillRect(pt.sx - bw / 2, pt.sy + drawSize * 0.5 + 17, (bw * Math.max(5, Math.min(100, vital))) / 100, 4);
      }
    }
    ctx.restore();
  }

  drawMinimap(projected, minX, maxX, minY, maxY, is3d);
}
