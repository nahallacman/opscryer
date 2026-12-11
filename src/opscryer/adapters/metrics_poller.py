# SPDX-License-Identifier: Apache-2.0
"""Live cluster/hardware metrics polling and Prometheus exposition registry."""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import json
import os
import threading
import time
import urllib.parse
import urllib.request
from typing import Any

from opscryer.adapters.http_client import urlopen_with_retry
from opscryer.adapters.k8s_harvester import harvest_cluster_snapshot
from opscryer.security.sanitizer import sanitize_telemetry


_METRICS_CACHE_LOCK = threading.Lock()
_METRICS_CACHE: dict[str, Any] = {"expires_at": 0.0, "payload": None}


def clear_live_metrics_cache() -> None:
    """Clear the cached live cluster metrics payload."""
    with _METRICS_CACHE_LOCK:
        _METRICS_CACHE["expires_at"] = 0.0
        _METRICS_CACHE["payload"] = None


def poll_live_cluster_metrics(
    *,
    live: bool = False,
    ttl_seconds: float = 15.0,
    timeout: float = 4.0,
    force_refresh: bool = False,
) -> dict[str, Any]:
    """Poll cluster pod/node metrics with short-lived caching and truthful availability status."""
    now = time.monotonic()
    with _METRICS_CACHE_LOCK:
        if not force_refresh and _METRICS_CACHE["payload"] is not None and now < float(_METRICS_CACHE["expires_at"]):
            return copy.deepcopy(_METRICS_CACHE["payload"])

    snapshot = harvest_cluster_snapshot(live=live, timeout=timeout)
    nodes = [n for n in snapshot.get("nodes", []) if isinstance(n, dict)]
    pods = [p for p in snapshot.get("pods", []) if isinstance(p, dict)]

    by_namespace: dict[str, dict[str, int]] = {}
    for pod in pods:
        ns = str(pod.get("namespace") or "default")
        bucket = by_namespace.setdefault(ns, {"pods": 0, "ready": 0, "restarts": 0})
        bucket["pods"] += 1
        if pod.get("ready"):
            bucket["ready"] += 1
        bucket["restarts"] += int(pod.get("restarts", 0) or 0)

    payload = sanitize_telemetry(
        {
            "source_mode": snapshot.get("source_mode", "offline_fixture"),
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "node_count": len(nodes),
            "pod_count": len(pods),
            "namespaces": by_namespace,
            "availability": "LIVE" if snapshot.get("source_mode") == "live_kubectl" else "OFFLINE_FIXTURE",
        }
    )

    with _METRICS_CACHE_LOCK:
        _METRICS_CACHE["payload"] = copy.deepcopy(payload)
        _METRICS_CACHE["expires_at"] = now + max(1.0, float(ttl_seconds))
    return payload


def _is_safe_prom_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    if parsed.username or parsed.password:
        return False
    # Block cloud metadata service IPs from SSRF pivots.
    if parsed.hostname.strip().lower() in ("169.254.169.254", "metadata.google.internal", "100.100.100.200"):
        return False
    return True


def poll_live_nodes_hardware_metrics(
    *,
    prometheus_url: str | None = None,
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Query node hardware exporter telemetry or report UNAVAILABLE_NO_EXPORTER truthfully."""
    target_url = (prometheus_url if prometheus_url is not None else os.environ.get("OPSCRYER_PROMETHEUS_URL", "")).strip()
    if not target_url:
        return {
            "status": "UNAVAILABLE_NO_EXPORTER",
            "reason": "OPSCRYER_PROMETHEUS_URL is not configured",
            "nodes": [],
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }

    if not _is_safe_prom_url(target_url):
        return {
            "status": "UNAVAILABLE_NO_EXPORTER",
            "reason": "Prometheus URL failed SSRF/safety validation",
            "nodes": [],
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }

    query_url = f"{target_url.rstrip('/')}/api/v1/query?{urllib.parse.urlencode({'query': 'up'})}"
    req = urllib.request.Request(query_url, headers={"Accept": "application/json"}, method="GET")
    try:
        status, _, body = urlopen_with_retry(req, timeout=timeout, max_retries=1)
        if status != 200:
            raise ValueError(f"Unexpected HTTP {status}")
        data = json.loads(body.decode("utf-8"))
        results = data.get("data", {}).get("result", []) if isinstance(data, dict) else []
        nodes: list[dict[str, Any]] = []
        for row in results[:64]:
            if not isinstance(row, dict):
                continue
            metric = row.get("metric", {}) or {}
            value = row.get("value", [0, "0"])
            nodes.append(
                {
                    "instance": str(metric.get("instance") or metric.get("node") or "unknown"),
                    "job": str(metric.get("job") or "node-exporter"),
                    "up": str(value[1]) == "1" if isinstance(value, list) and len(value) > 1 else False,
                }
            )
        return sanitize_telemetry(
            {
                "status": "OK" if nodes else "UNAVAILABLE_NO_EXPORTER",
                "reason": "" if nodes else "No node exporter series returned",
                "nodes": nodes,
                "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }
        )
    except Exception:
        return {
            "status": "UNAVAILABLE_NO_EXPORTER",
            "reason": "Node exporter metrics endpoint unreachable",
            "nodes": [],
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }


class MetricsRegistry:
    """Thread-safe Prometheus text-format counters and gauges for OpsCryer."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._gauges: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}

    def inc_counter(self, name: str, labels: dict[str, str] | None = None, amount: float = 1.0) -> None:
        key = (str(name), tuple(sorted((str(k), str(v)) for k, v in (labels or {}).items())))
        with self._lock:
            self._counters[key] = self._counters.get(key, 0.0) + float(amount)

    def set_gauge(self, name: str, value: float, labels: dict[str, str] | None = None) -> None:
        key = (str(name), tuple(sorted((str(k), str(v)) for k, v in (labels or {}).items())))
        with self._lock:
            self._gauges[key] = float(value)

    def snapshot(self) -> tuple[dict[tuple[str, tuple[tuple[str, str], ...]], float], dict[tuple[str, tuple[tuple[str, str], ...]], float]]:
        with self._lock:
            return dict(self._counters), dict(self._gauges)

    def reset(self) -> None:
        with self._lock:
            self._counters.clear()
            self._gauges.clear()


_DEFAULT_REGISTRY = MetricsRegistry()


def get_default_registry() -> MetricsRegistry:
    """Return the process-wide OpsCryer Prometheus metrics registry."""
    return _DEFAULT_REGISTRY


def record_http_request(method: str, path: str, status_code: int, duration_seconds: float = 0.0) -> None:
    """Record an HTTP request counter and last latency gauge."""
    labels = {
        "method": str(method or "GET").upper(),
        "path": str(path or "/")[:64],
        "status": str(int(status_code)),
    }
    _DEFAULT_REGISTRY.inc_counter("opscryer_http_requests_total", labels, 1.0)
    _DEFAULT_REGISTRY.set_gauge("opscryer_http_last_duration_seconds", max(0.0, float(duration_seconds)), {"path": labels["path"]})


def _escape_label_value(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def format_prometheus_text(registry: MetricsRegistry | None = None) -> str:
    """Render counters and gauges in Prometheus 0.0.4 text exposition format."""
    reg = registry or _DEFAULT_REGISTRY
    counters, gauges = reg.snapshot()
    lines: list[str] = [
        "# HELP opscryer_up OpsCryer server health status (1=up).",
        "# TYPE opscryer_up gauge",
        "opscryer_up 1",
    ]
    seen_types: set[str] = {"opscryer_up"}

    for metric_type, store in (("counter", counters), ("gauge", gauges)):
        for (name, label_items), value in sorted(store.items()):
            if name not in seen_types:
                lines.append(f"# TYPE {name} {metric_type}")
                seen_types.add(name)
            if label_items:
                lbl_str = ",".join(f'{k}="{_escape_label_value(v)}"' for k, v in label_items)
                lines.append(f"{name}{{{lbl_str}}} {value:g}")
            else:
                lines.append(f"{name} {value:g}")
    return "\n".join(lines) + "\n"


def generate_latest_metrics() -> str:
    """Return latest Prometheus text exposition payload from the default registry."""
    return format_prometheus_text(_DEFAULT_REGISTRY)


__all__ = [
    "MetricsRegistry",
    "clear_live_metrics_cache",
    "format_prometheus_text",
    "generate_latest_metrics",
    "get_default_registry",
    "poll_live_cluster_metrics",
    "poll_live_nodes_hardware_metrics",
    "record_http_request",
]
