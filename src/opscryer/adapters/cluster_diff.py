# SPDX-License-Identifier: Apache-2.0
"""Cluster health summarization and graph catalog diffing."""

from __future__ import annotations

from typing import Any


def normalize_pod_health(pod: dict[str, Any]) -> str:
    """Map a Kubernetes pod record to healthy, degraded, or critical."""
    phase = str(pod.get("phase") or "Unknown")
    restarts = int(pod.get("restarts", 0) or 0)
    ready = bool(pod.get("ready"))
    if phase in ("Failed", "CrashLoopBackOff", "Unknown"):
        return "critical"
    if phase == "Pending" or not ready or restarts >= 3:
        return "degraded"
    return "healthy"


def summarize_live_cluster_health(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Compute aggregate node/pod health counts and incident hotspots from a snapshot."""
    nodes = [n for n in snapshot.get("nodes", []) if isinstance(n, dict)]
    pods = [p for p in snapshot.get("pods", []) if isinstance(p, dict)]

    ready_nodes = sum(1 for n in nodes if str(n.get("status") or "").lower() == "ready")
    pod_counts = {"healthy": 0, "degraded": 0, "critical": 0}
    hotspots: list[dict[str, Any]] = []
    total_restarts = 0

    for pod in pods:
        health = normalize_pod_health(pod)
        pod_counts[health] += 1
        restarts = int(pod.get("restarts", 0) or 0)
        total_restarts += restarts
        if health != "healthy":
            hotspots.append(
                {
                    "name": str(pod.get("name") or "pod"),
                    "namespace": str(pod.get("namespace") or "default"),
                    "severity": health,
                    "phase": str(pod.get("phase") or "Unknown"),
                    "restarts": restarts,
                }
            )

    overall = "healthy"
    if ready_nodes < len(nodes) or pod_counts["critical"] > 0:
        overall = "critical"
    elif pod_counts["degraded"] > 0:
        overall = "degraded"

    return {
        "cluster_name": str(snapshot.get("cluster_name") or "opscryer-cluster"),
        "source_mode": str(snapshot.get("source_mode") or "offline_fixture"),
        "collected_at": str(snapshot.get("collected_at") or ""),
        "status": overall,
        "node_count": len(nodes),
        "ready_node_count": ready_nodes,
        "pod_count": len(pods),
        "healthy_pods": pod_counts["healthy"],
        "degraded_pods": pod_counts["degraded"],
        "critical_pods": pod_counts["critical"],
        "total_restarts": total_restarts,
        "hotspots": hotspots,
    }


def compute_catalog_diff(
    baseline_catalog: dict[str, Any],
    current_catalog: dict[str, Any],
) -> dict[str, Any]:
    """Compute added, removed, and status-changed nodes between two graph catalogs."""
    base_nodes = {
        str(n.get("id")): n
        for n in baseline_catalog.get("nodes", [])
        if isinstance(n, dict) and n.get("id")
    }
    curr_nodes = {
        str(n.get("id")): n
        for n in current_catalog.get("nodes", [])
        if isinstance(n, dict) and n.get("id")
    }

    added = sorted(set(curr_nodes) - set(base_nodes))
    removed = sorted(set(base_nodes) - set(curr_nodes))
    changed: list[dict[str, Any]] = []
    for nid in sorted(set(curr_nodes) & set(base_nodes)):
        old_status = str(base_nodes[nid].get("status") or "healthy")
        new_status = str(curr_nodes[nid].get("status") or "healthy")
        if old_status != new_status:
            changed.append({"id": nid, "from_status": old_status, "to_status": new_status})

    return {
        "added_node_ids": added,
        "removed_node_ids": removed,
        "status_changes": changed,
        "drift_count": len(added) + len(removed) + len(changed),
    }


__all__ = [
    "compute_catalog_diff",
    "normalize_pod_health",
    "summarize_live_cluster_health",
]
