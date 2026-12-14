/* SPDX-License-Identifier: Apache-2.0 */
/* Interactive 2D and 2.5D/3D HTML5 Canvas World Map and Minimap renderer */

import { selectNode, state } from "./state.js";

const camera = { zoom: 1.0, panX: 0, panY: 0, dragging: false, lastX: 0, lastY: 0 };
let screenNodes = [];
let lastMinimapBounds = null;

const STATUS_COLORS = {
  nominal: "#22c55e",
  healthy: "#22c55e",
  green: "#22c55e",
  warning: "#f59e0b",
  yellow: "#f59e0b",
  degraded: "#f97316",
  orange: "#f97316",
  critical: "#ef4444",
  alert: "#ef4444",
  red: "#ef4444",
  purple: "#a855f7",
  unknown: "#38bdf8",
  blue: "#38bdf8",
};

function projectPoint(node, is3d) {
  if (!is3d) {
    return { x: Number(node.x || 0), y: Number(node.y || 0) };
  }
  const wx = Number(node.wx || 0);
  const wy = Number(node.wy || 0);
  const wz = Number(node.wz || 0);
  // Isometric 2.5D projection anchored onto world coordinates.
  return {
    x: (wx - wy) * 0.78,
    y: (wx + wy) * 0.42 - wz * 0.85,
  };
}

function getActiveLayoutNodes(is3d) {
  const layout = is3d ? state.worldMap3d : state.worldMap2d;
  const rawNodes = Array.isArray(layout?.nodes) ? layout.nodes : [];
  return rawNodes.filter((n) => state.visibleNodeIds.size === 0 || state.visibleNodeIds.has(n.id));
}

function projectNodesWithBounds(nodes, is3d) {
  const projected = nodes.map((node) => {
    const p = projectPoint(node, is3d);
    const color = STATUS_COLORS[node.tactical_status || node.status || "nominal"] || "#38bdf8";
    return { node, id: node.id, px: p.x, py: p.y, color };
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
  return { projected, minX, maxX, minY, maxY };
}

function computeProjectionMetrics(canvas, is3d) {
  const nodes = getActiveLayoutNodes(is3d);
  if (!nodes.length) return null;
  const { projected, minX, maxX, minY, maxY } = projectNodesWithBounds(nodes, is3d);
  const scaleX = (canvas.width - 140) / Math.max(120, maxX - minX);
  const scaleY = (canvas.height - 120) / Math.max(120, maxY - minY);
  const fitScale = Math.min(scaleX, scaleY);
  const midX = (minX + maxX) / 2;
  const midY = (minY + maxY) / 2;
  return { projected, minX, maxX, minY, maxY, fitScale, midX, midY };
}

export function resetWorldMapCamera() {
  camera.zoom = 1.0;
  camera.panX = 0;
  camera.panY = 0;
  renderWorldMap();
}

export function adjustWorldMapZoom(factor) {
  camera.zoom = Math.max(0.35, Math.min(3.0, camera.zoom * factor));
  renderWorldMap();
}

export function focusNodeOnCanvas(nodeId) {
  if (!nodeId) return;
  const canvas = document.getElementById("world-map-canvas");
  if (!canvas) return;
  const is3d = state.viewMode === "world_map_3d";
  const metrics = computeProjectionMetrics(canvas, is3d);
  if (!metrics) return;
  const target = metrics.projected.find((pt) => pt.id === nodeId);
  if (!target) return;

  // Reset zoom above the dense-label cutoff (1.35) when focusing a node in large catalogs.
  if (metrics.projected.length > 40) {
    camera.zoom = 1.4;
  }
  const baseScale = metrics.fitScale * camera.zoom;
  camera.panX = -(target.px - metrics.midX) * baseScale;
  camera.panY = -(target.py - metrics.midY) * baseScale;
  renderWorldMap();
}

export function initWorldMapInteractions(actions = {}) {
  const canvas = document.getElementById("world-map-canvas");
  if (!canvas) return;

  canvas.addEventListener("pointerdown", (ev) => {
    camera.dragging = true;
    camera.lastX = ev.clientX;
    camera.lastY = ev.clientY;
  });

  window.addEventListener("pointermove", (ev) => {
    if (!camera.dragging) return;
    camera.panX += ev.clientX - camera.lastX;
    camera.panY += ev.clientY - camera.lastY;
    camera.lastX = ev.clientX;
    camera.lastY = ev.clientY;
    renderWorldMap();
  });

  window.addEventListener("pointerup", () => {
    camera.dragging = false;
  });

  canvas.addEventListener("wheel", (ev) => {
    ev.preventDefault();
    adjustWorldMapZoom(ev.deltaY < 0 ? 1.12 : 0.89);
  }, { passive: false });

  canvas.addEventListener("click", (ev) => {
    const rect = canvas.getBoundingClientRect();
    const cx = ((ev.clientX - rect.left) / rect.width) * canvas.width;
    const cy = ((ev.clientY - rect.top) / rect.height) * canvas.height;
    let best = null;
    let bestDist = 26;
    for (const item of screenNodes) {
      const d = Math.hypot(item.sx - cx, item.sy - cy);
      if (d < bestDist) {
        bestDist = d;
        best = item.id;
      }
    }
    if (best) {
      selectNode(best);
    }
  });

  const mini = document.getElementById("minimap-canvas");
  if (mini) {
    mini.style.cursor = "pointer";
    mini.addEventListener("click", (ev) => {
      if (!lastMinimapBounds) return;
      const rect = mini.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      const mx = ((ev.clientX - rect.left) / rect.width) * mini.width;
      const my = ((ev.clientY - rect.top) / rect.height) * mini.height;
      const usableW = Math.max(1, mini.width - 20);
      const usableH = Math.max(1, mini.height - 20);
      const normX = Math.max(0, Math.min(1, (mx - 10) / usableW));
      const normY = Math.max(0, Math.min(1, (my - 10) / usableH));
      const worldX = lastMinimapBounds.minX + normX * lastMinimapBounds.spanX;
      const worldY = lastMinimapBounds.minY + normY * lastMinimapBounds.spanY;

      // Switch into 2D map view if clicking the minimap while Layer Boxes or Local Links is active.
      if (state.viewMode !== "world_map_2d" && state.viewMode !== "world_map_3d") {
        if (typeof actions.setView === "function") {
          actions.setView("world_map_2d");
        } else {
          state.viewMode = "world_map_2d";
        }
      }

      const is3d = state.viewMode === "world_map_3d";
      const metrics = computeProjectionMetrics(canvas, is3d);
      if (!metrics) return;
      const baseScale = metrics.fitScale * camera.zoom;
      camera.panX = -(worldX - metrics.midX) * baseScale;
      camera.panY = -(worldY - metrics.midY) * baseScale;
      renderWorldMap();
    });
  }
}

function drawMinimap(projected, minX, maxX, minY, maxY, is3d) {
  const mini = document.getElementById("minimap-canvas");
  if (!mini) return;
  const ctx = mini.getContext("2d");
  if (!ctx) return;

  ctx.clearRect(0, 0, mini.width, mini.height);
  const spanX = Math.max(1, maxX - minX);
  const spanY = Math.max(1, maxY - minY);
  lastMinimapBounds = { minX, maxX, minY, maxY, spanX, spanY, is3d };
  for (const pt of projected) {
    const mx = 10 + ((pt.px - minX) / spanX) * (mini.width - 20);
    const my = 10 + ((pt.py - minY) / spanY) * (mini.height - 20);
    ctx.fillStyle = pt.id === state.selectedNodeId ? "#ffffff" : pt.color;
    ctx.beginPath();
    ctx.arc(mx, my, pt.id === state.selectedNodeId ? 4 : 2.5, 0, Math.PI * 2);
    ctx.fill();
  }
}

export function renderMinimapPreview() {
  const is3d = state.viewMode === "world_map_3d";
  const nodes = getActiveLayoutNodes(is3d);
  if (!nodes.length) {
    lastMinimapBounds = null;
    const mini = document.getElementById("minimap-canvas");
    mini?.getContext("2d")?.clearRect(0, 0, mini.width, mini.height);
    return;
  }
  const { projected, minX, maxX, minY, maxY } = projectNodesWithBounds(nodes, is3d);
  drawMinimap(projected, minX, maxX, minY, maxY, is3d);
}

export function renderWorldMap() {
  const canvas = document.getElementById("world-map-canvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const is3d = state.viewMode === "world_map_3d";
  const layout = is3d ? state.worldMap3d : state.worldMap2d;
  const metrics = computeProjectionMetrics(canvas, is3d);
  ctx.clearRect(0, 0, canvas.width, canvas.height);

  if (!metrics) {
    screenNodes = [];
    lastMinimapBounds = null;
    const mini = document.getElementById("minimap-canvas");
    mini?.getContext("2d")?.clearRect(0, 0, mini.width, mini.height);
    ctx.fillStyle = "#94a3b8";
    ctx.font = "14px sans-serif";
    ctx.fillText("No visible graph nodes in current filter.", 24, 36);
    return;
  }

  const { projected, minX, maxX, minY, maxY, fitScale, midX, midY } = metrics;
  const baseScale = fitScale * camera.zoom;

  const byId = new Map();
  screenNodes = projected.map((pt) => {
    const sx = canvas.width / 2 + (pt.px - midX) * baseScale + camera.panX;
    const sy = canvas.height / 2 + (pt.py - midY) * baseScale + camera.panY;
    const entry = { ...pt, sx, sy };
    byId.set(pt.id, entry);
    return entry;
  });

  // Draw edges cleanly underneath unit nodes, highlighting edges attached to the selected node.
  const edges = Array.isArray(layout?.edges) ? layout.edges : [];
  const connectedToSelection = new Set();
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
    if (src && dst) {
      const isHighlight = state.selectedNodeId && (src.id === state.selectedNodeId || dst.id === state.selectedNodeId);
      if (isHighlight) {
        connectedToSelection.add(src.id);
        connectedToSelection.add(dst.id);
      }
      ctx.strokeStyle = isHighlight ? "rgba(56, 189, 248, 0.85)" : "rgba(148, 163, 184, 0.25)";
      ctx.lineWidth = isHighlight ? 2.2 : 1.1;
      ctx.beginPath();
      ctx.moveTo(src.sx, src.sy);
      ctx.lineTo(dst.sx, dst.sy);
      ctx.stroke();
    }
  }

  // Draw nodes with tactical status rings; keep dense graphs readable by showing labels when zoomed or focused.
  const dense = screenNodes.length > 40 && camera.zoom < 1.35;
  for (const pt of screenNodes) {
    const isSel = pt.id === state.selectedNodeId;
    const isNeighbor = connectedToSelection.has(pt.id);
    ctx.beginPath();
    ctx.fillStyle = isSel ? "#0284c7" : "#0f172a";
    ctx.strokeStyle = isSel ? "#ffffff" : (isNeighbor ? "#38bdf8" : pt.color);
    ctx.lineWidth = isSel ? 3.2 : (isNeighbor ? 2.4 : 1.8);
    ctx.arc(pt.sx, pt.sy, isSel ? 13 : (dense ? 7 : 11), 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();

    if (!dense || isSel || isNeighbor) {
      ctx.fillStyle = isSel ? "#ffffff" : "#e2e8f0";
      ctx.font = isSel ? "bold 11px sans-serif" : "11px sans-serif";
      ctx.textAlign = "center";
      ctx.fillText(String(pt.node.label || pt.id).slice(0, 26), pt.sx, pt.sy + (dense ? 18 : 24));
    }
  }

  drawMinimap(projected, minX, maxX, minY, maxY, is3d);
}
