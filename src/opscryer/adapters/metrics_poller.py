# SPDX-License-Identifier: Apache-2.0
"""Live cluster/hardware metrics polling and Prometheus exposition registry."""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import json
import math
import os
import re
import threading
import time
import urllib.parse
import urllib.request
from typing import Any, Mapping

from opscryer.adapters.omnibus_proxy import validate_upstream_url
from opscryer.adapters.http_client import urlopen_with_retry
from opscryer.adapters.k8s_harvester import harvest_cluster_snapshot
from opscryer.security.sanitizer import sanitize_telemetry


MAX_SERIES = 512
_METRIC_NAME_RE = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*$")
_LABEL_KEY_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_KNOWN_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_KNOWN_EXACT_ROUTES = frozenset(
    {
        "/",
        "/world-map",
        "/map-2d",
        "/explore",
        "/openapi.json",
        "/healthz",
        "/readyz",
        "/metrics",
        "/api/v1/ui/bootstrap",
        "/api/v1/contract",
        "/api/v1/graph/catalog",
        "/api/v1/graph/sources",
        "/api/v1/graph/drilldown",
        "/api/v1/graph/neighborhood",
        "/api/v1/graph/shortest-path",
        "/api/v1/graph/search",
        "/api/v1/graph/delta",
        "/api/v1/graph/levels",
        "/api/v1/brain/status",
        "/api/v1/brain/scopes",
        "/api/v1/brain/refresh",
        "/api/v1/brain/dynamic-event",
        "/api/v1/datasets/tree",
        "/api/v1/world-map/layout",
        "/api/v1/world-map/unit-types",
        "/api/v1/world-map-2d/layout",
        "/api/v1/live-metrics",
        "/api/v1/nodes/hardware-metrics",
        "/api/v1/observability-signals",
        "/api/v1/live-cluster-health",
        "/api/v1/live-cluster-currencies",
        "/api/v1/live-cluster-gitops",
        "/api/v1/live-cluster-ask",
        "/api/v1/workspace/config",
        "/api/v1/environment-adapters",
        "/api/v1/events/stream",
        "/api/v1/cast",
        "/api/v1/mcp",
    }
)
_STATIC_ROUTE_PREFIX = "/static/"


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


def _validate_prometheus_url(raw_url: str) -> str:
    """Validate an upstream Prometheus base URL against SSRF, IMDS, trailing dots, and query/fragment smuggling."""
    # Reject ASCII control characters on the raw value before trimming whitespace.
    if any(ord(ch) < 32 or ord(ch) >= 127 for ch in raw_url):
        raise ValueError("Prometheus URL contains disallowed control or non-ASCII characters")
    validated = validate_upstream_url(raw_url)
    parsed = urllib.parse.urlparse(validated)
    # Reject query parameters, fragments, or trailing-dot hostnames on the base exporter URL.
    if parsed.query or parsed.fragment or (parsed.hostname or "").endswith("."):
        raise ValueError("Prometheus base URL must not contain query, fragment, or trailing dot")
    return validated


def poll_live_nodes_hardware_metrics(
    *,
    prometheus_url: str | None = None,
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Query node hardware exporter telemetry or report UNAVAILABLE_NO_EXPORTER truthfully."""
    raw_url = str(prometheus_url if prometheus_url is not None else os.environ.get("OPSCRYER_PROMETHEUS_URL", ""))
    if not raw_url.strip():
        return {
            "status": "UNAVAILABLE_NO_EXPORTER",
            "reason": "OPSCRYER_PROMETHEUS_URL is not configured",
            "nodes": [],
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }

    try:
        target_url = _validate_prometheus_url(raw_url)
    except ValueError:
        return {
            "status": "UNAVAILABLE_NO_EXPORTER",
            "reason": "Prometheus URL failed SSRF/safety validation",
            "nodes": [],
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }

    query_url = f"{target_url.rstrip('/')}/api/v1/query?{urllib.parse.urlencode({'query': 'up'})}"
    req = urllib.request.Request(query_url, headers={"Accept": "application/json"}, method="GET")
    try:
        status, _, body = urlopen_with_retry(req, timeout=timeout, max_retries=1, allow_redirects=False)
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


def _validate_metric_and_labels(
    name: str,
    labels: Mapping[str, str] | None,
) -> tuple[str, tuple[tuple[str, str], ...]]:
    if not isinstance(name, str) or not _METRIC_NAME_RE.fullmatch(name):
        raise ValueError(f"Invalid Prometheus metric name: {name!r}")
    normalized_labels: list[tuple[str, str]] = []
    if labels is not None:
        if not isinstance(labels, Mapping):
            raise ValueError("Metric labels must be a mapping")
        for key, val in labels.items():
            if not isinstance(key, str) or not _LABEL_KEY_RE.fullmatch(key):
                raise ValueError(f"Invalid Prometheus label key: {key!r}")
            normalized_labels.append((key, str(val)))
    normalized_labels.sort()
    return name, tuple(normalized_labels)


class MetricsRegistry:
    """Thread-safe Prometheus text-format counters and gauges with bounded series cardinality."""

    def __init__(self, *, max_series: int = MAX_SERIES) -> None:
        if isinstance(max_series, bool) or type(max_series) is not int or max_series < 1:
            raise ValueError("max_series must be a positive integer")
        self._max_series = max_series
        self._lock = threading.Lock()
        self._counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._gauges: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}

    def _resolve_bounded_key(
        self,
        key: tuple[str, tuple[tuple[str, str], ...]],
        store: dict[tuple[str, tuple[tuple[str, str], ...]], float],
        overflow_name: str,
    ) -> tuple[str, tuple[tuple[str, str], ...]]:
        overflow_key: tuple[str, tuple[tuple[str, str], ...]] = (overflow_name, (("series", "__overflow__"),))
        total_series = len(self._counters) + len(self._gauges)
        reserve = 0 if overflow_key in store else 1
        # Route unseen series keys into a bounded overflow bucket once capacity is reached.
        if (
            key not in store
            and key != overflow_key
            and (
                (self._max_series == 1 and total_series >= 1)
                or (self._max_series > 1 and total_series + reserve >= self._max_series)
            )
        ):
            return overflow_key
        return key

    def inc_counter(self, name: str, labels: Mapping[str, str] | None = None, amount: float = 1.0) -> None:
        key = _validate_metric_and_labels(name, labels)
        delta = float(amount)
        with self._lock:
            target_key = self._resolve_bounded_key(key, self._counters, "__overflow__")
            self._counters[target_key] = self._counters.get(target_key, 0.0) + delta

    def set_gauge(self, name: str, value: float, labels: Mapping[str, str] | None = None) -> None:
        key = _validate_metric_and_labels(name, labels)
        numeric = float(value)
        with self._lock:
            target_key = self._resolve_bounded_key(key, self._gauges, "__overflow_gauge__")
            self._gauges[target_key] = numeric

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


def normalize_http_path(path: str) -> str:
    """Normalize HTTP request paths to known OpsCryer routes or ``__unmatched__`` to bound cardinality."""
    raw = str(path or "/").split("?", 1)[0].split("#", 1)[0].strip()
    if not raw.startswith("/"):
        raw = "/" + raw
    if len(raw) > 1:
        raw = raw.rstrip("/") or "/"
    if raw == "/static" or raw.startswith(_STATIC_ROUTE_PREFIX):
        return "/static/*"
    if raw in _KNOWN_EXACT_ROUTES:
        return raw
    return "__unmatched__"


def record_http_request(method: str, path: str, status_code: int, duration_seconds: float = 0.0) -> None:
    """Record an HTTP request counter and last latency gauge."""
    norm_method = str(method or "GET").strip().upper()
    if norm_method not in _KNOWN_HTTP_METHODS:
        norm_method = "OTHER"
    norm_path = normalize_http_path(path)
    try:
        code_int = int(status_code)
    except (TypeError, ValueError):
        code_int = 0
    norm_status = str(code_int) if 100 <= code_int <= 599 else "unknown"
    try:
        dur = float(duration_seconds)
    except (TypeError, ValueError):
        dur = 0.0
    if not math.isfinite(dur) or dur < 0.0:
        dur = 0.0
    labels = {
        "method": norm_method,
        "path": norm_path,
        "status": norm_status,
    }
    _DEFAULT_REGISTRY.inc_counter("opscryer_http_requests_total", labels, 1.0)
    _DEFAULT_REGISTRY.set_gauge("opscryer_http_last_duration_seconds", dur, {"path": norm_path})


def _escape_label_value(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")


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
    "MAX_SERIES",
    "MetricsRegistry",
    "clear_live_metrics_cache",
    "format_prometheus_text",
    "generate_latest_metrics",
    "get_default_registry",
    "normalize_http_path",
    "poll_live_cluster_metrics",
    "poll_live_nodes_hardware_metrics",
    "record_http_request",
]
