# SPDX-License-Identifier: Apache-2.0
"""Merged live cluster poller and continuous watch cycle runner."""

from __future__ import annotations

from datetime import datetime, timezone
import threading
from typing import Any, Callable

from opscryer.adapters.cluster_diff import compute_catalog_diff, summarize_live_cluster_health
from opscryer.adapters.k8s_harvester import harvest_cluster_snapshot, snapshot_to_spatial_graph
from opscryer.core.event_bus import publish_event


def poll_live_cluster_once(*, live: bool = False, timeout: float = 4.0) -> dict[str, Any]:
    """Execute one read-only harvest cycle and return snapshot, graph, and health summary."""
    snapshot = harvest_cluster_snapshot(live=live, timeout=timeout)
    graph = snapshot_to_spatial_graph(snapshot)
    health = summarize_live_cluster_health(snapshot)
    return {
        "snapshot": snapshot,
        "graph": graph,
        "health": health,
        "polled_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def build_live_watch_status_card(
    cycle_result: dict[str, Any],
    diff: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a compact operator status card summarizing the latest watch cycle."""
    health = cycle_result.get("health", {}) if isinstance(cycle_result, dict) else {}
    diff_obj = diff if isinstance(diff, dict) else {"drift_count": 0, "added_node_ids": [], "removed_node_ids": [], "status_changes": []}
    return {
        "title": "OpsCryer Live Watch",
        "cluster_name": str(health.get("cluster_name") or "opscryer-cluster"),
        "status": str(health.get("status") or "healthy"),
        "source_mode": str(health.get("source_mode") or "offline_fixture"),
        "node_count": int(health.get("node_count", 0) or 0),
        "pod_count": int(health.get("pod_count", 0) or 0),
        "drift_count": int(diff_obj.get("drift_count", 0) or 0),
        "hotspots": list(health.get("hotspots", [])),
        "polled_at": str(cycle_result.get("polled_at") or ""),
    }


def run_continuous_watch_cycle(
    previous_graph: dict[str, Any] | None = None,
    *,
    live: bool = False,
    emit_events: bool = True,
) -> dict[str, Any]:
    """Run one watch cycle, compute graph drift against ``previous_graph``, and emit SSE delta."""
    cycle = poll_live_cluster_once(live=live)
    current_graph = cycle["graph"]
    diff = (
        compute_catalog_diff(previous_graph, current_graph)
        if isinstance(previous_graph, dict)
        else {"added_node_ids": [], "removed_node_ids": [], "status_changes": [], "drift_count": 0}
    )
    card = build_live_watch_status_card(cycle, diff)
    if emit_events and diff["drift_count"] > 0:
        publish_event(
            "graph",
            "cluster_drift",
            {
                "cluster_name": card["cluster_name"],
                "status": card["status"],
                "drift_count": diff["drift_count"],
                "status_changes": diff["status_changes"][:20],
            },
        )
    return {
        "cycle": cycle,
        "diff": diff,
        "status_card": card,
    }


class ContinuousClusterPoller:
    """Background daemon polling cluster state on a bounded interval."""

    def __init__(
        self,
        *,
        interval_seconds: float = 30.0,
        live: bool = False,
        on_cycle: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.interval_seconds = max(1.0, float(interval_seconds))
        self.live = bool(live)
        self._on_cycle = on_cycle
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._last_graph: dict[str, Any] | None = None
        self._last_result: dict[str, Any] | None = None

    def step(self) -> dict[str, Any]:
        """Run one synchronous polling cycle and store the latest status card."""
        with self._lock:
            prev = self._last_graph
        result = run_continuous_watch_cycle(prev, live=self.live, emit_events=True)
        with self._lock:
            self._last_graph = result["cycle"]["graph"]
            self._last_result = result
        if self._on_cycle is not None:
            self._on_cycle(result)
        return result

    def last_result(self) -> dict[str, Any] | None:
        with self._lock:
            return self._last_result

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.is_set():
                try:
                    self.step()
                except Exception:
                    pass
                self._stop_event.wait(self.interval_seconds)

        self._thread = threading.Thread(target=_loop, name="opscryer-cluster-poller", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)


__all__ = [
    "ContinuousClusterPoller",
    "build_live_watch_status_card",
    "poll_live_cluster_once",
    "run_continuous_watch_cycle",
]
