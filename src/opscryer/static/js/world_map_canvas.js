/* SPDX-License-Identifier: Apache-2.0 */
/* Interactive 2D and 2.5D/3D HTML5 Canvas World Map and Minimap renderer */

import { selectNode, state } from "./state.js";

const camera = { zoom: 1.0, panX: 0, panY: 0, dragging: false, lastX: 0, lastY: 0 };
let screenNodes = [];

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

export function initWorldMapInteractions() {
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
}

function drawMinimap(projected, minX, maxX, minY, maxY) {
  const mini = document.getElementById("minimap-canvas");
  if (!mini) return;
  const ctx = mini.getContext("2d");
  if (!ctx) return;

  ctx.clearRect(0, 0, mini.width, mini.height);
  const spanX = Math.max(1, maxX - minX);
  const spanY = Math.max(1, maxY - minY);
  for (const pt of projected) {
    const mx = 10 + ((pt.px - minX) / spanX) * (mini.width - 20);
    const my = 10 + ((pt.py - minY) / spanY) * (mini.height - 20);
    ctx.fillStyle = pt.id === state.selectedNodeId ? "#ffffff" : pt.color;
    ctx.beginPath();
    ctx.arc(mx, my, pt.id === state.selectedNodeId ? 4 : 2.5, 0, Math.PI * 2);
    ctx.fill();
  }
}

export function renderWorldMap() {
  const canvas = document.getElementById("world-map-canvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const is3d = state.viewMode === "world_map_3d";
  const layout = is3d ? state.worldMap3d : state.worldMap2d;
  const nodes = getActiveLayoutNodes(is3d);
  ctx.clearRect(0, 0, canvas.width, canvas.height);

  if (!nodes.length) {
    screenNodes = [];
    ctx.fillStyle = "#94a3b8";
    ctx.font = "14px sans-serif";
    ctx.fillText("No visible graph nodes in current filter.", 24, 36);
    return;
  }

  const projected = nodes.map((node) => {
    const p = projectPoint(node, is3d);
    const color = STATUS_COLORS[node.tactical_status || node.status || "nominal"] || "#38bdf8";
    return { node, id: node.id, px: p.x, py: p.y, color };
  });

  const xs = projected.map((p) => p.px);
  const ys = projected.map((p) => p.py);
  const minX = Math.min(...xs);
  const maxX = Math.max(...xs);
  const minY = Math.min(...ys);
  const maxY = Math.max(...ys);

  const scaleX = (canvas.width - 140) / Math.max(120, maxX - minX);
  const scaleY = (canvas.height - 120) / Math.max(120, maxY - minY);
  const baseScale = Math.min(scaleX, scaleY) * camera.zoom;
  const midX = (minX + maxX) / 2;
  const midY = (minY + maxY) / 2;

  const byId = new Map();
  screenNodes = projected.map((pt) => {
    const sx = canvas.width / 2 + (pt.px - midX) * baseScale + camera.panX;
    const sy = canvas.height / 2 + (pt.py - midY) * baseScale + camera.panY;
    const entry = { ...pt, sx, sy };
    byId.set(pt.id, entry);
    return entry;
  });

  // Draw edges cleanly underneath unit nodes.
  ctx.strokeStyle = "rgba(148, 163, 184, 0.35)";
  ctx.lineWidth = 1.4;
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
    if (src && dst) {
      ctx.beginPath();
      ctx.moveTo(src.sx, src.sy);
      ctx.lineTo(dst.sx, dst.sy);
      ctx.stroke();
    }
  }

  // Draw nodes with tactical status rings and labels.
  for (const pt of screenNodes) {
    const isSel = pt.id === state.selectedNodeId;
    ctx.beginPath();
    ctx.fillStyle = "#0f172a";
    ctx.strokeStyle = isSel ? "#ffffff" : pt.color;
    ctx.lineWidth = isSel ? 3.2 : 2.0;
    ctx.arc(pt.sx, pt.sy, isSel ? 15 : 12, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();

    ctx.fillStyle = "#e2e8f0";
    ctx.font = isSel ? "bold 11px sans-serif" : "11px sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(String(pt.node.label || pt.id).slice(0, 26), pt.sx, pt.sy + 26);
  }

  drawMinimap(projected, minX, maxX, minY, maxY);
}
