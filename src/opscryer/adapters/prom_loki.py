# SPDX-License-Identifier: Apache-2.0
"""Prometheus and Loki observability signal adapter with sanitized offline fixtures."""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import json
import os
import urllib.parse
import urllib.request
from typing import Any

from opscryer.adapters.omnibus_proxy import validate_upstream_url
from opscryer.adapters.http_client import urlopen_with_retry
from opscryer.core.contract import CONTRACT_VERSION
from opscryer.security.sanitizer import sanitize_telemetry


OBSERVABILITY_SCHEMA_VERSION = "2.0"

OFFLINE_OBSERVABILITY_FIXTURE: dict[str, Any] = {
    "schema_version": OBSERVABILITY_SCHEMA_VERSION,
    "source_mode": "offline_fixture",
    "collected_at": "2026-01-01T00:00:00Z",
    "golden_signals": {
        "api-gateway": {"latency_p95_ms": 28.4, "error_rate_pct": 0.12, "rps": 412.0, "saturation_pct": 34.0, "status": "healthy"},
        "orders-service": {"latency_p95_ms": 46.2, "error_rate_pct": 0.25, "rps": 190.5, "saturation_pct": 41.0, "status": "healthy"},
        "payments-worker": {"latency_p95_ms": 142.8, "error_rate_pct": 1.85, "rps": 64.0, "saturation_pct": 68.0, "status": "degraded"},
        "postgres-primary": {"latency_p95_ms": 11.3, "error_rate_pct": 0.0, "rps": 620.0, "saturation_pct": 52.0, "status": "healthy"},
    },
    "alerts": [
        {
            "id": "alert-payments-latency",
            "service": "payments-worker",
            "severity": "warning",
            "summary": "p95 latency above 120ms threshold on payments-worker",
        }
    ],
    "log_error_counts": {
        "api-gateway": 2,
        "orders-service": 4,
        "payments-worker": 19,
        "postgres-primary": 0,
    },
}


def _validate_observability_url(url: str) -> bool:
    try:
        validate_upstream_url(url)
    except ValueError:
        return False
    return True


def query_sanitized_observability_signals(
    *,
    prometheus_url: str | None = None,
    loki_url: str | None = None,
    live: bool = False,
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Fetch golden signals and recent error counts from Prometheus/Loki or offline fixture."""
    if not live:
        return sanitize_telemetry(copy.deepcopy(OFFLINE_OBSERVABILITY_FIXTURE))

    prom = (prometheus_url if prometheus_url is not None else os.environ.get("OPSCRYER_PROMETHEUS_URL", "")).strip()
    loki = (loki_url if loki_url is not None else os.environ.get("OPSCRYER_LOKI_URL", "")).strip()

    golden_signals: dict[str, dict[str, Any]] = {}
    alerts: list[dict[str, Any]] = []
    log_errors: dict[str, int] = {}
    live_ok = False

    if prom and _validate_observability_url(prom):
        try:
            url = f"{prom.rstrip('/')}/api/v1/alerts"
            req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
            status, _, body = urlopen_with_retry(req, timeout=timeout, max_retries=1)
            if status == 200:
                live_ok = True
                parsed = json.loads(body.decode("utf-8"))
                for item in (parsed.get("data", {}) or {}).get("alerts", [])[:50]:
                    if not isinstance(item, dict):
                        continue
                    labels = item.get("labels", {}) or {}
                    annotations = item.get("annotations", {}) or {}
                    alerts.append(
                        {
                            "id": str(labels.get("alertname") or "alert"),
                            "service": str(labels.get("service") or labels.get("job") or "cluster"),
                            "severity": str(labels.get("severity") or "warning"),
                            "summary": str(annotations.get("summary") or labels.get("alertname") or "Active alert"),
                        }
                    )
        except Exception:
            pass

    if loki and _validate_observability_url(loki):
        try:
            params = urllib.parse.urlencode({"query": 'sum by (app) (count_over_time({level="error"}[5m]))'})
            url = f"{loki.rstrip('/')}/loki/api/v1/query?{params}"
            req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
            status, _, body = urlopen_with_retry(req, timeout=timeout, max_retries=1)
            if status == 200:
                live_ok = True
                parsed = json.loads(body.decode("utf-8"))
                for row in (parsed.get("data", {}) or {}).get("result", [])[:50]:
                    if not isinstance(row, dict):
                        continue
                    metric = row.get("metric", {}) or {}
                    val = row.get("value", [0, "0"])
                    svc = str(metric.get("app") or metric.get("service") or "unknown")
                    try:
                        log_errors[svc] = int(float(val[1]))
                    except (ValueError, IndexError, TypeError):
                        log_errors[svc] = 0
        except Exception:
            pass

    if not live_ok:
        fallback = copy.deepcopy(OFFLINE_OBSERVABILITY_FIXTURE)
        fallback["source_mode"] = "offline_fallback"
        return sanitize_telemetry(fallback)

    return sanitize_telemetry(
        {
            "schema_version": OBSERVABILITY_SCHEMA_VERSION,
            "source_mode": "live_prom_loki",
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "golden_signals": golden_signals,
            "alerts": alerts,
            "log_error_counts": log_errors,
        }
    )


def get_observability_signals_report(*, live: bool = False) -> dict[str, Any]:
    """Return structured observability report with summary KPIs."""
    raw = query_sanitized_observability_signals(live=live)
    signals = raw.get("golden_signals", {}) or {}
    degraded = [svc for svc, stats in signals.items() if isinstance(stats, dict) and stats.get("status") != "healthy"]
    total_log_errors = sum(int(v or 0) for v in (raw.get("log_error_counts") or {}).values())
    return {
        **raw,
        "summary": {
            "tracked_services": len(signals),
            "degraded_services": degraded,
            "active_alert_count": len(raw.get("alerts", [])),
            "recent_log_error_total": total_log_errors,
        },
    }


def signals_to_graph(report: dict[str, Any]) -> dict[str, Any]:
    """Project observability golden signals into SpatialGraphContract v1 nodes with alerts anchored to real services."""
    nodes: list[dict[str, Any]] = []
    nodes_by_svc: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    for svc, stats in (report.get("golden_signals") or {}).items():
        if not isinstance(stats, dict):
            continue
        node = {
            "id": f"obs-svc:{svc}",
            "label": str(svc),
            "kind": "kubernetes_deployment",
            "domain": "deployments_k8s",
            "status": str(stats.get("status") or "healthy"),
            "summary": f"p95={stats.get('latency_p95_ms', 0)}ms, err={stats.get('error_rate_pct', 0)}%",
            "primary_url": f"https://observability.example.org/services/{svc}",
            "drilldown_children": [],
            "attached_alerts": [],
            "tags": ["observability", "golden-signals"],
            "source_system": "opscryer-prom-loki",
            "meta": dict(stats),
        }
        nodes.append(node)
        nodes_by_svc[str(svc)] = node

    active_alerts: list[dict[str, Any]] = []
    severity_rank = {"healthy": 0, "info": 1, "warning": 2, "degraded": 3, "critical": 4}
    for alert in report.get("alerts", []):
        if not isinstance(alert, dict):
            continue
        svc = str(alert.get("service") or "cluster").strip() or "cluster"
        sev = str(alert.get("severity") or "warning").strip().lower()
        alert_entry = {
            "id": str(alert.get("id") or "alert"),
            "service": svc,
            "severity": sev,
            "summary": str(alert.get("summary") or "Active observability alert"),
            "anchor_node_id": f"obs-svc:{svc}",
        }
        active_alerts.append(alert_entry)
        anchor = nodes_by_svc.get(svc)
        if anchor is None:
            anchor = {
                "id": f"obs-svc:{svc}",
                "label": svc,
                "kind": "kubernetes_deployment",
                "domain": "deployments_k8s",
                "status": "critical" if sev == "critical" else "degraded",
                "summary": alert_entry["summary"],
                "primary_url": f"https://observability.example.org/services/{svc}",
                "drilldown_children": [],
                "attached_alerts": [],
                "tags": ["observability", "anchored-service"],
                "source_system": "opscryer-prom-loki",
            }
            nodes.append(anchor)
            nodes_by_svc[svc] = anchor
        anchor.setdefault("attached_alerts", []).append(alert_entry)
        mapped = "critical" if sev == "critical" else "degraded" if sev in ("error", "high", "warning", "degraded") else "healthy"
        if severity_rank.get(mapped, 0) > severity_rank.get(str(anchor.get("status") or "healthy").lower(), 0):
            anchor["status"] = mapped

    return {
        "schema_version": CONTRACT_VERSION,
        "title": "Observability Signals Graph",
        "nodes": nodes,
        "edges": edges,
        "active_alerts": active_alerts,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "meta": {"source_mode": report.get("source_mode", "offline_fixture")},
    }


__all__ = [
    "OBSERVABILITY_SCHEMA_VERSION",
    "OFFLINE_OBSERVABILITY_FIXTURE",
    "get_observability_signals_report",
    "query_sanitized_observability_signals",
    "signals_to_graph",
]
