# SPDX-License-Identifier: Apache-2.0
"""SSRF-safe webhook notification dispatcher for degraded clusters and hotspots."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import urllib.request
from typing import Any, Mapping

from opscryer.adapters.omnibus_proxy import validate_upstream_url
from opscryer.adapters.http_client import urlopen_with_retry
from opscryer.security.sanitizer import sanitize_telemetry


def resolve_webhook_url(explicit_url: str = "", environ: Mapping[str, str] | None = None) -> str:
    """Resolve and SSRF-validate an outbound webhook URL."""
    env = environ if environ is not None else os.environ
    raw = str(explicit_url or env.get("OPSCRYER_WEBHOOK_URL") or "").strip()
    if not raw:
        return ""
    return validate_upstream_url(raw)


def build_webhook_payload(
    event_type: str,
    title: str,
    summary: str,
    *,
    severity: str = "warning",
    details: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct a telemetry-sanitized webhook notification payload."""
    payload = {
        "source": "opscryer",
        "event_type": str(event_type or "alert"),
        "severity": str(severity or "warning"),
        "title": str(title or "OpsCryer Notification"),
        "summary": str(summary or ""),
        "details": dict(details or {}),
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    return sanitize_telemetry(payload)


def dispatch_webhook_event(
    payload: Mapping[str, Any],
    *,
    webhook_url: str = "",
    dry_run: bool = False,
    timeout: float = 4.0,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Dispatch a sanitized webhook payload or return a dry-run receipt."""
    sanitized = sanitize_telemetry(dict(payload))
    target = resolve_webhook_url(webhook_url, environ=environ)
    if not target:
        return {"delivered": False, "dry_run": True, "reason": "webhook_url_not_configured", "payload": sanitized}
    if dry_run:
        return {"delivered": False, "dry_run": True, "target": target, "payload": sanitized}

    req = urllib.request.Request(
        target,
        data=json.dumps(sanitized).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        status, _, _ = urlopen_with_retry(req, timeout=timeout, max_retries=1, allow_redirects=False)
        return {"delivered": 200 <= status < 300, "status_code": status, "dry_run": False}
    except Exception:
        return {"delivered": False, "status_code": 0, "dry_run": False, "reason": "delivery_failed"}


def notify_cluster_degraded(
    health_summary: Mapping[str, Any],
    *,
    webhook_url: str = "",
    dry_run: bool = False,
) -> dict[str, Any]:
    """Build and dispatch a cluster degradation alert."""
    cluster = str(health_summary.get("cluster_name") or "opscryer-cluster")
    status = str(health_summary.get("status") or "degraded")
    payload = build_webhook_payload(
        "cluster_degraded",
        f"Cluster {cluster} is {status}",
        f"{health_summary.get('critical_pods', 0)} critical pods, {health_summary.get('degraded_pods', 0)} degraded pods",
        severity="critical" if status == "critical" else "warning",
        details=health_summary,
    )
    return dispatch_webhook_event(payload, webhook_url=webhook_url, dry_run=dry_run)


def notify_hotspot_detected(
    hotspot: Mapping[str, Any],
    *,
    webhook_url: str = "",
    dry_run: bool = False,
) -> dict[str, Any]:
    """Build and dispatch a workload hotspot notification."""
    name = str(hotspot.get("name") or "workload")
    ns = str(hotspot.get("namespace") or "default")
    payload = build_webhook_payload(
        "hotspot_detected",
        f"Hotspot detected: {ns}/{name}",
        f"phase={hotspot.get('phase', 'Unknown')} restarts={hotspot.get('restarts', 0)}",
        severity=str(hotspot.get("severity") or "warning"),
        details=hotspot,
    )
    return dispatch_webhook_event(payload, webhook_url=webhook_url, dry_run=dry_run)


__all__ = [
    "build_webhook_payload",
    "dispatch_webhook_event",
    "notify_cluster_degraded",
    "notify_hotspot_detected",
    "resolve_webhook_url",
]
