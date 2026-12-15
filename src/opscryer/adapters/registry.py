# SPDX-License-Identifier: Apache-2.0
"""Environment adapter registry, IaC graph importers, live currencies, GitOps signals, and advisor."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
import threading
from typing import Any, Mapping

from opscryer.adapters.cluster_diff import summarize_live_cluster_health
from opscryer.adapters.k8s_harvester import harvest_cluster_snapshot, snapshot_to_spatial_graph
from opscryer.adapters.prom_loki import get_observability_signals_report, signals_to_graph
from opscryer.core.contract import CONTRACT_VERSION, build_standalone_rts_currencies, load_default_demo_catalog
from opscryer.core.graph_engine import KnowledgeGraphEngine
from opscryer.security.airlock import evaluate_code_search_airlock
from opscryer.security.sanitizer import sanitize_telemetry


class BaseEnvironmentAdapter(ABC):
    """Abstract base interface for OpsCryer environment data-source adapters."""

    profile_id: str = "base"
    display_name: str = "Base Adapter"
    description: str = ""
    capabilities: tuple[str, ...] = ("graph",)

    @abstractmethod
    def load_catalog(self, *, live: bool = False) -> dict[str, Any]:
        """Return a SpatialGraphContract v1 graph catalog for this environment."""

    def descriptor(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "display_name": self.display_name,
            "description": self.description,
            "capabilities": list(self.capabilities),
        }


class MockDevEnvironmentAdapter(BaseEnvironmentAdapter):
    """Deterministic air-gapped demo catalog adapter for development and CI."""

    profile_id = "mock_dev"
    display_name = "Standalone Demo Catalog"
    description = "Zero-network built-in SpatialGraphContract v1 reference catalog."
    capabilities = ("graph", "search", "world_map", "dataset_tree")

    def load_catalog(self, *, live: bool = False) -> dict[str, Any]:
        return load_default_demo_catalog()


class PrometheusLokiEnvironmentAdapter(BaseEnvironmentAdapter):
    """Observability adapter projecting Prometheus/Loki golden signals into a graph."""

    profile_id = "prometheus_loki"
    display_name = "Prometheus & Loki Signals"
    description = "Golden signals, active alerts, and log error counts projected to SpatialGraphContract v1."
    capabilities = ("graph", "observability", "alerts")

    def load_catalog(self, *, live: bool = False) -> dict[str, Any]:
        report = get_observability_signals_report(live=live)
        return signals_to_graph(report)


class KubernetesProductionAdapter(BaseEnvironmentAdapter):
    """Read-only Kubernetes harvester adapter with offline fallback."""

    profile_id = "kubernetes_production"
    display_name = "Kubernetes Read-Only Harvester"
    description = "Harvests nodes, pods, and services via read-only kubectl with offline fixture fallback."
    capabilities = ("graph", "k8s", "health", "drift")

    def load_catalog(self, *, live: bool = False) -> dict[str, Any]:
        snapshot = harvest_cluster_snapshot(live=live)
        return snapshot_to_spatial_graph(snapshot)


_REGISTRY_LOCK = threading.Lock()
_ADAPTERS: dict[str, BaseEnvironmentAdapter] = {
    "mock_dev": MockDevEnvironmentAdapter(),
    "prometheus_loki": PrometheusLokiEnvironmentAdapter(),
    "kubernetes_production": KubernetesProductionAdapter(),
}


def register_environment_adapter(adapter: BaseEnvironmentAdapter) -> None:
    """Register or replace an environment adapter profile."""
    if not isinstance(adapter, BaseEnvironmentAdapter):
        raise TypeError("adapter must inherit from BaseEnvironmentAdapter")
    with _REGISTRY_LOCK:
        _ADAPTERS[adapter.profile_id] = adapter


def get_environment_adapter(profile_id: str) -> BaseEnvironmentAdapter:
    """Resolve a registered environment adapter by profile_id."""
    key = str(profile_id or "mock_dev").strip()
    with _REGISTRY_LOCK:
        if key not in _ADAPTERS:
            raise KeyError(f"Unknown environment adapter profile: {key!r}")
        return _ADAPTERS[key]


def list_environment_adapters() -> list[dict[str, Any]]:
    """List descriptors for all registered environment adapters."""
    with _REGISTRY_LOCK:
        return [adapter.descriptor() for _, adapter in sorted(_ADAPTERS.items())]


def build_adapter_compatibility_catalog() -> dict[str, Any]:
    """Build the environment adapter capability and compatibility payload."""
    adapters = list_environment_adapters()
    return {
        "schema_version": "2.0",
        "default_profile": "mock_dev",
        "adapters": adapters,
        "count": len(adapters),
    }


def convert_docker_compose_to_graph(compose_doc: Mapping[str, Any]) -> dict[str, Any]:
    """Convert a parsed docker-compose mapping into a SpatialGraphContract v1 catalog."""
    services = compose_doc.get("services", {}) if isinstance(compose_doc, Mapping) else {}
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    if isinstance(services, Mapping):
        for name, spec in services.items():
            if not isinstance(spec, Mapping):
                spec = {}
            nid = f"compose:{name}"
            nodes.append(
                {
                    "id": nid,
                    "label": str(name),
                    "kind": "kubernetes_deployment",
                    "domain": "deployments_k8s",
                    "status": "healthy",
                    "summary": f"Compose service ({spec.get('image', 'build')})",
                    "primary_url": f"https://compose.example.org/services/{name}",
                    "drilldown_children": [],
                    "tags": ["docker-compose"],
                    "source_system": "docker-compose",
                }
            )
            deps = spec.get("depends_on", [])
            dep_names = list(deps.keys()) if isinstance(deps, Mapping) else list(deps) if isinstance(deps, list) else []
            for dep in dep_names:
                edges.append({"source": nid, "target": f"compose:{dep}", "relation": "depends_on"})
    return {
        "schema_version": CONTRACT_VERSION,
        "title": "Docker Compose Topology",
        "nodes": nodes,
        "edges": edges,
        "node_count": len(nodes),
        "edge_count": len(edges),
    }


def convert_terraform_resources_to_graph(state_doc: Mapping[str, Any]) -> dict[str, Any]:
    """Convert a Terraform state/plan resource list into a SpatialGraphContract v1 catalog."""
    resources = state_doc.get("resources", []) if isinstance(state_doc, Mapping) else []
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen: set[str] = set()
    for res in resources:
        if not isinstance(res, Mapping):
            continue
        r_type = str(res.get("type") or "resource")
        r_name = str(res.get("name") or "unnamed")
        nid = f"tf:{r_type}.{r_name}"
        if nid in seen:
            continue
        seen.add(nid)
        nodes.append(
            {
                "id": nid,
                "label": f"{r_type}.{r_name}",
                "kind": "physical_hardware",
                "domain": "hardware_topology",
                "status": "healthy",
                "summary": f"Terraform resource {r_type}.{r_name}",
                "primary_url": f"https://iac.example.org/terraform/{r_type}/{r_name}",
                "drilldown_children": [],
                "tags": ["terraform", r_type],
                "source_system": "terraform",
            }
        )
        for dep in res.get("depends_on", []) or []:
            if isinstance(dep, str) and dep.strip():
                edges.append({"source": nid, "target": f"tf:{dep.strip()}", "relation": "depends_on"})
    return {
        "schema_version": CONTRACT_VERSION,
        "title": "Terraform Infrastructure Topology",
        "nodes": nodes,
        "edges": edges,
        "node_count": len(nodes),
        "edge_count": len(edges),
    }


def build_enriched_live_currencies(
    catalog: dict[str, Any],
    *,
    health_summary: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute top-bar operational currencies enriched with cluster health metrics."""
    rts_currencies = build_standalone_rts_currencies()
    health = (
        dict(health_summary)
        if isinstance(health_summary, Mapping)
        else summarize_live_cluster_health(harvest_cluster_snapshot(live=False))
    )
    return {
        "rts_currencies": rts_currencies,
        "node_count": len(catalog.get("nodes", [])),
        "edge_count": len(catalog.get("edges", [])),
        "cluster_status": health.get("status", "healthy"),
        "ready_nodes": health.get("ready_node_count", 0),
        "total_nodes": health.get("node_count", 0),
        "pod_restarts": health.get("total_restarts", 0),
        "hotspot_count": len(health.get("hotspots", [])),
    }


def derive_live_gitops_and_ci_signals(catalog: dict[str, Any]) -> dict[str, Any]:
    """Derive generic GitOps sync and CI health signals strictly from graph catalog nodes."""
    nodes = [n for n in catalog.get("nodes", []) if isinstance(n, dict)]
    cicd_nodes = [
        n
        for n in nodes
        if str(n.get("domain") or "").lower() in ("processes_workflows", "deployments_k8s", "ci_cd", "operations")
    ]
    degraded = [
        n
        for n in cicd_nodes
        if str(n.get("status") or "healthy").lower() in ("degraded", "critical", "warning", "error")
    ]
    return {
        "schema_version": "2.0",
        "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "sync_status": "OutOfSync" if degraded else "Synced",
        "tracked_pipelines": len(cicd_nodes),
        "degraded_count": len(degraded),
        "items": [
            {
                "id": str(n.get("id") or ""),
                "label": str(n.get("label") or n.get("id") or ""),
                "domain": str(n.get("domain") or "processes_workflows"),
                "status": str(n.get("status") or "healthy"),
                "summary": str(n.get("summary") or ""),
            }
            for n in cicd_nodes[:25]
        ],
    }


def answer_operational_question(
    question: str,
    catalog: dict[str, Any],
    *,
    limit: int = 6,
) -> dict[str, Any]:
    """Answer an operational topology question strictly via BM25 graph lookup under airlock."""
    if isinstance(limit, bool) or type(limit) is not int:
        raise ValueError("limit must be an integer")
    bounded_limit = max(1, min(20, limit))

    airlock = evaluate_code_search_airlock(question, catalog)
    if airlock.get("airlock_blocked"):
        return {
            "status": "blocked_by_airlock",
            "reason": airlock.get("reason", "airlock_blocked"),
            "question": "",
            "matches": [],
            "answer": "Query rejected by OpsCryer code-search airlock policy.",
        }

    engine = KnowledgeGraphEngine(catalog, allow_empty=True)
    results = engine.search(str(question), limit=bounded_limit)
    matches = results.get("results", [])
    if not matches:
        answer = "No matching topology nodes were found for that operational query."
    else:
        top = matches[0]
        names = ", ".join(str(item.get("label") or item.get("id")) for item in matches[:4])
        answer = (
            f"Top match: {top.get('label', top.get('id'))} ({top.get('domain')}). "
            f"Related nodes: {names}."
        )
    return sanitize_telemetry(
        {
            "status": "ok",
            "question": question,
            "match_count": len(matches),
            "matches": matches,
            "escalation_paths": airlock.get("escalation_paths", []),
            "answer": answer,
        }
    )


__all__ = [
    "BaseEnvironmentAdapter",
    "KubernetesProductionAdapter",
    "MockDevEnvironmentAdapter",
    "PrometheusLokiEnvironmentAdapter",
    "answer_operational_question",
    "build_adapter_compatibility_catalog",
    "build_enriched_live_currencies",
    "convert_docker_compose_to_graph",
    "convert_terraform_resources_to_graph",
    "derive_live_gitops_and_ci_signals",
    "get_environment_adapter",
    "list_environment_adapters",
    "register_environment_adapter",
]
