# SPDX-License-Identifier: Apache-2.0
"""Read-only Kubernetes cluster snapshot harvester with deterministic offline fallback."""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import json
import shutil
import subprocess
from typing import Any

from opscryer.core.contract import CONTRACT_VERSION
from opscryer.security.sanitizer import sanitize_telemetry


HARVESTER_SCHEMA_VERSION = "2.0"

OFFLINE_CLUSTER_SNAPSHOT: dict[str, Any] = {
    "schema_version": HARVESTER_SCHEMA_VERSION,
    "source_mode": "offline_fixture",
    "cluster_name": "opscryer-demo-cluster",
    "collected_at": "2026-01-01T00:00:00Z",
    "nodes": [
        {
            "name": "worker-node-01",
            "status": "Ready",
            "roles": ["control-plane", "worker"],
            "cpu_capacity": "8",
            "memory_capacity_gi": 32.0,
        },
        {
            "name": "worker-node-02",
            "status": "Ready",
            "roles": ["worker"],
            "cpu_capacity": "8",
            "memory_capacity_gi": 32.0,
        },
    ],
    "pods": [
        {
            "name": "api-gateway-7d9c4",
            "namespace": "edge",
            "node": "worker-node-01",
            "phase": "Running",
            "ready": True,
            "restarts": 0,
            "component": "api-gateway",
        },
        {
            "name": "orders-service-6f8b2",
            "namespace": "commerce",
            "node": "worker-node-01",
            "phase": "Running",
            "ready": True,
            "restarts": 0,
            "component": "orders-service",
        },
        {
            "name": "payments-worker-5c4d1",
            "namespace": "commerce",
            "node": "worker-node-02",
            "phase": "Running",
            "ready": True,
            "restarts": 1,
            "component": "payments-worker",
        },
        {
            "name": "postgres-primary-0",
            "namespace": "data",
            "node": "worker-node-02",
            "phase": "Running",
            "ready": True,
            "restarts": 0,
            "component": "postgres-primary",
        },
        {
            "name": "prometheus-server-0",
            "namespace": "observability",
            "node": "worker-node-01",
            "phase": "Running",
            "ready": True,
            "restarts": 0,
            "component": "prometheus-server",
        },
    ],
    "services": [
        {"name": "api-gateway", "namespace": "edge", "type": "ClusterIP", "ports": [8080]},
        {"name": "orders-service", "namespace": "commerce", "type": "ClusterIP", "ports": [8081]},
        {"name": "postgres-primary", "namespace": "data", "type": "ClusterIP", "ports": [5432]},
    ],
}


def _run_kubectl_json(args: list[str], *, timeout: float = 4.0) -> dict[str, Any] | None:
    kubectl = shutil.which("kubectl")
    if not kubectl:
        return None
    # Restrict strictly to read-only `get` invocations without shell interpolation.
    if not args or args[0] != "get":
        raise ValueError("k8s_harvester permits read-only kubectl get commands only")
    try:
        proc = subprocess.run(
            [kubectl, *args, "-o", "json"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        parsed = json.loads(proc.stdout)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _parse_memory_gi(raw_mem: str) -> float:
    text = str(raw_mem or "").strip()
    if text.endswith("Ki"):
        try:
            return round(float(text[:-2]) / (1024.0 * 1024.0), 2)
        except ValueError:
            return 0.0
    if text.endswith("Mi"):
        try:
            return round(float(text[:-2]) / 1024.0, 2)
        except ValueError:
            return 0.0
    if text.endswith("Gi"):
        try:
            return round(float(text[:-2]), 2)
        except ValueError:
            return 0.0
    return 0.0


def harvest_cluster_snapshot(
    *,
    live: bool = False,
    timeout: float = 4.0,
    namespace: str = "",
) -> dict[str, Any]:
    """Harvest a sanitized read-only cluster snapshot, falling back cleanly offline."""
    if not live:
        return copy.deepcopy(OFFLINE_CLUSTER_SNAPSHOT)

    nodes_raw = _run_kubectl_json(["get", "nodes"], timeout=timeout)
    pod_args = ["get", "pods", "-n", namespace] if namespace else ["get", "pods", "-A"]
    pods_raw = _run_kubectl_json(pod_args, timeout=timeout)
    svc_args = ["get", "services", "-n", namespace] if namespace else ["get", "services", "-A"]
    svcs_raw = _run_kubectl_json(svc_args, timeout=timeout)

    if nodes_raw is None and pods_raw is None:
        fallback = copy.deepcopy(OFFLINE_CLUSTER_SNAPSHOT)
        fallback["source_mode"] = "offline_fallback"
        fallback["fallback_reason"] = "kubectl_unavailable_or_unreachable"
        return fallback

    nodes: list[dict[str, Any]] = []
    for item in (nodes_raw or {}).get("items", []):
        if not isinstance(item, dict):
            continue
        meta = item.get("metadata", {}) or {}
        status_obj = item.get("status", {}) or {}
        labels = meta.get("labels", {}) or {}
        conditions = status_obj.get("conditions", []) or []
        ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conditions if isinstance(c, dict))
        roles = [
            k.split("/", 1)[1]
            for k in labels
            if isinstance(k, str) and k.startswith("node-role.kubernetes.io/")
        ] or ["worker"]
        cap = status_obj.get("capacity", {}) or {}
        nodes.append(
            {
                "name": str(meta.get("name") or "unknown-node"),
                "status": "Ready" if ready else "NotReady",
                "roles": sorted(roles),
                "cpu_capacity": str(cap.get("cpu") or "0"),
                "memory_capacity_gi": _parse_memory_gi(str(cap.get("memory") or "")),
            }
        )

    pods: list[dict[str, Any]] = []
    for item in (pods_raw or {}).get("items", []):
        if not isinstance(item, dict):
            continue
        meta = item.get("metadata", {}) or {}
        spec = item.get("spec", {}) or {}
        status_obj = item.get("status", {}) or {}
        statuses = status_obj.get("containerStatuses", []) or []
        restarts = sum(int(cs.get("restartCount", 0) or 0) for cs in statuses if isinstance(cs, dict))
        ready = bool(statuses) and all(bool(cs.get("ready")) for cs in statuses if isinstance(cs, dict))
        labels = meta.get("labels", {}) or {}
        component = str(labels.get("app.kubernetes.io/name") or labels.get("app") or meta.get("name") or "pod")
        pods.append(
            {
                "name": str(meta.get("name") or "unknown-pod"),
                "namespace": str(meta.get("namespace") or "default"),
                "node": str(spec.get("nodeName") or "unscheduled"),
                "phase": str(status_obj.get("phase") or "Unknown"),
                "ready": ready,
                "restarts": restarts,
                "component": component,
            }
        )

    services: list[dict[str, Any]] = []
    for item in (svcs_raw or {}).get("items", []):
        if not isinstance(item, dict):
            continue
        meta = item.get("metadata", {}) or {}
        spec = item.get("spec", {}) or {}
        ports = [int(p.get("port", 0)) for p in (spec.get("ports") or []) if isinstance(p, dict) and p.get("port")]
        services.append(
            {
                "name": str(meta.get("name") or "unknown-svc"),
                "namespace": str(meta.get("namespace") or "default"),
                "type": str(spec.get("type") or "ClusterIP"),
                "ports": ports,
            }
        )

    snapshot = {
        "schema_version": HARVESTER_SCHEMA_VERSION,
        "source_mode": "live_kubectl",
        "cluster_name": "live-kubernetes-cluster",
        "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "nodes": nodes,
        "pods": pods,
        "services": services,
    }
    return sanitize_telemetry(snapshot)


def snapshot_to_spatial_graph(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Convert a cluster snapshot into a SpatialGraphContract v1 graph catalog."""
    graph_nodes: list[dict[str, Any]] = []
    graph_edges: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for node in snapshot.get("nodes", []):
        if not isinstance(node, dict):
            continue
        nid = f"k8s-node:{node.get('name', 'node')}"
        if nid in seen_ids:
            continue
        seen_ids.add(nid)
        ready = str(node.get("status") or "").lower() == "ready"
        graph_nodes.append(
            {
                "id": nid,
                "label": str(node.get("name") or nid),
                "kind": "physical_hardware",
                "domain": "hardware_topology",
                "status": "healthy" if ready else "critical",
                "summary": f"Kubernetes node ({','.join(node.get('roles', ['worker']))})",
                "primary_url": f"https://cluster.example.org/nodes/{node.get('name', 'node')}",
                "drilldown_children": [],
                "tags": ["kubernetes", "node"],
                "source_system": "opscryer-k8s-harvester",
                "meta": {
                    "cpu_capacity": node.get("cpu_capacity"),
                    "memory_capacity_gi": node.get("memory_capacity_gi"),
                },
            }
        )

    for pod in snapshot.get("pods", []):
        if not isinstance(pod, dict):
            continue
        ns = str(pod.get("namespace") or "default")
        name = str(pod.get("name") or "pod")
        pid = f"k8s-pod:{ns}/{name}"
        if pid in seen_ids:
            continue
        seen_ids.add(pid)
        phase = str(pod.get("phase") or "Unknown")
        restarts = int(pod.get("restarts", 0) or 0)
        ready = bool(pod.get("ready"))
        if phase not in ("Running", "Succeeded"):
            status = "critical"
        elif not ready or restarts >= 3:
            status = "degraded"
        else:
            status = "healthy"
        graph_nodes.append(
            {
                "id": pid,
                "label": name,
                "kind": "kubernetes_deployment",
                "domain": "deployments_k8s",
                "status": status,
                "summary": f"Pod {name} in namespace {ns} ({phase}, restarts={restarts})",
                "primary_url": f"https://cluster.example.org/namespaces/{ns}/pods/{name}",
                "drilldown_children": [],
                "tags": ["kubernetes", "pod", ns, str(pod.get("component") or "")],
                "source_system": "opscryer-k8s-harvester",
                "meta": {"namespace": ns, "phase": phase, "restarts": restarts, "ready": ready},
            }
        )
        host_id = f"k8s-node:{pod.get('node', '')}"
        if host_id in seen_ids:
            graph_edges.append({"source": pid, "target": host_id, "relation": "runs_on"})

    return {
        "schema_version": CONTRACT_VERSION,
        "title": f"Kubernetes Snapshot ({snapshot.get('cluster_name', 'cluster')})",
        "nodes": graph_nodes,
        "edges": graph_edges,
        "node_count": len(graph_nodes),
        "edge_count": len(graph_edges),
        "meta": {
            "source_mode": snapshot.get("source_mode", "offline_fixture"),
            "collected_at": snapshot.get("collected_at", ""),
        },
    }


__all__ = [
    "HARVESTER_SCHEMA_VERSION",
    "OFFLINE_CLUSTER_SNAPSHOT",
    "harvest_cluster_snapshot",
    "snapshot_to_spatial_graph",
]
