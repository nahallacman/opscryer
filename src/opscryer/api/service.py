# SPDX-License-Identifier: Apache-2.0
"""Framework-agnostic OpsCryer v2 service layer enforcing MLS, airlock, and contract invariants."""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading
from typing import Any, Iterator, Mapping

from opscryer import __version__
from opscryer.adapters.omnibus_proxy import (
    LiveTruthSourceUnavailableError,
    fetch_live_omnibus_catalog,
    get_omnibus_api_url,
    is_truth_mode_enabled,
    proxy_omnibus_json_request,
)
from opscryer.adapters.cluster_diff import summarize_live_cluster_health
from opscryer.adapters.k8s_harvester import harvest_cluster_snapshot
from opscryer.adapters.mcp_bridge import handle_mcp_jsonrpc
from opscryer.adapters.metrics_poller import (
    generate_latest_metrics,
    poll_live_cluster_metrics,
    poll_live_nodes_hardware_metrics,
)
from opscryer.adapters.prom_loki import get_observability_signals_report
from opscryer.adapters.registry import (
    answer_operational_question,
    build_adapter_compatibility_catalog,
    build_enriched_live_currencies,
    derive_live_gitops_and_ci_signals,
    get_environment_adapter,
)
from opscryer.adapters.task_cast import dispatch_task_cast
from opscryer.core.archetypes import list_unit_types, upsert_custom_unit_type
from opscryer.core.contract import (
    CONTRACT_VERSION,
    load_default_demo_catalog,
    resolve_external_graph_path,
    validate_spatial_graph_contract,
)
from opscryer.core.control_tower import ControlTowerServiceMixin, ControlTowerStore
from opscryer.core.dataset_tree import PRIMARY_DATASET_ID, build_normalized_dataset_tree
from opscryer.core.escalation_traces import EscalationTraceServiceMixin, EscalationTraceStore
from opscryer.core.event_bus import (
    _DEFAULT_SSE_SLOTS,
    get_delta,
    parse_last_event_id,
    publish_event,
    stream_events_generator,
)
from opscryer.core.graph_engine import KnowledgeGraphEngine
from opscryer.core.layers import analyze_selection_graph_levels
from opscryer.core.layout import (
    build_workspace_config_payload,
    parse_enabled_plugins_env,
    resolve_default_loadout_config,
    sanitize_nav_links_env,
)
from opscryer.core.spatial_2d import build_2d_world_map_layout
from opscryer.core.spatial_3d import build_world_map_layout
from opscryer.security.airlock import evaluate_code_search_airlock
from opscryer.security.mls import (
    filter_gateway_catalog_by_mls,
    filter_gateway_json_payload_by_mls,
    is_sse_chunk_permitted_by_mls,
    resolve_gateway_mls_clearance,
)
from opscryer.security.sanitizer import sanitize_telemetry
from opscryer.ui_host import PluggableUIHost


CORE_GET_ROUTES: tuple[str, ...] = (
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
    "/api/v1/traces/escalation", "/api/v1/control-tower/overview", "/api/v1/control-tower/runs",
)

CORE_POST_ROUTES: tuple[str, ...] = (
    "/api/v1/brain/refresh",
    "/api/v1/brain/dynamic-event",
    "/api/v1/world-map/unit-types",
    "/api/v1/cast",
    "/api/v1/mcp",
    "/api/v1/traces/escalation", "/api/v1/control-tower/jobs", "/api/v1/control-tower/runs",
)


class SSECapacityExceededError(RuntimeError):
    """Raised when concurrent SSE streams exceed MAX_CONCURRENT_SSE_STREAMS."""


class _ManagedSSEStream:
    """Iterator wrapper guaranteeing SSE slot release on close/exhaustion even before first next()."""

    def __init__(self, inner: Iterator[str], release_fn: Any) -> None:
        self._inner = inner
        self._release_fn = release_fn
        self._released = False
        self._lock = threading.Lock()

    def _release_once(self) -> None:
        with self._lock:
            if self._released:
                return
            self._released = True
        self._release_fn()

    def __iter__(self) -> _ManagedSSEStream:
        return self

    def __next__(self) -> bytes:
        try:
            return next(self._inner).encode("utf-8")
        except BaseException:
            self._release_once()
            raise

    def close(self) -> None:
        try:
            close_fn = getattr(self._inner, "close", None)
            if callable(close_fn):
                close_fn()
        finally:
            self._release_once()

    def __del__(self) -> None:
        self._release_once()


class OpsCryerService(EscalationTraceServiceMixin, ControlTowerServiceMixin):
    """Hexagonal application service serving all OpsCryer v2 operational and graph workflows."""

    def __init__(
        self,
        *,
        catalog: dict[str, Any] | None = None,
        ui_host: PluggableUIHost | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._environ = environ
        self.ui_host = ui_host or PluggableUIHost(environ=environ)
        self._custom_catalog = copy.deepcopy(catalog) if isinstance(catalog, dict) else None
        self._dynamic_events: list[dict[str, Any]] = []
        self._trace_store = EscalationTraceStore()
        self._control_tower = ControlTowerStore(environ=environ)

    def _env(self) -> Mapping[str, str]:
        return self._environ if self._environ is not None else os.environ

    def _load_raw_catalog(
        self,
        *,
        adapter_profile: str = "",
        live: bool = False,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if self._custom_catalog is not None and not adapter_profile:
                return copy.deepcopy(self._custom_catalog)

        env = self._env()
        brain_url = get_omnibus_api_url(environ=env)
        # Route default, live_omnibus, and legacy live_brain requests to Omnibus (failing closed in truth mode).
        if brain_url and adapter_profile in ("", "live_omnibus", "live_brain"):
            live_catalog = fetch_live_omnibus_catalog(incoming_headers=headers, environ=env)
            if live_catalog is not None:
                return live_catalog
        if adapter_profile in ("live_omnibus", "live_brain") and not brain_url and is_truth_mode_enabled(env):
            raise LiveTruthSourceUnavailableError(
                "Live Truth Source Unreachable: OPSCRYER_OMNIBUS_API_URL is not configured.",
                status_code=503,
                upstream_status=0,
            )

        ext_path = resolve_external_graph_path(environ=env)
        # Honor explicitly mounted OPSCRYER_GRAPH_FILE even on the default standalone adapter profile.
        if ext_path is not None and Path(ext_path).is_file() and adapter_profile in ("", "mock_dev"):
            try:
                loaded = json.loads(Path(ext_path).read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and isinstance(loaded.get("nodes"), list):
                    return loaded
            except Exception:
                pass
        if adapter_profile and adapter_profile not in ("live_omnibus", "live_brain"):
            adapter = get_environment_adapter(adapter_profile)
            return adapter.load_catalog(live=live)

        return load_default_demo_catalog()

    def get_filtered_catalog(
        self,
        *,
        adapter_profile: str = "",
        live: bool = False,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Return the active SpatialGraphContract v1 catalog strictly filtered by MLS clearance."""
        raw = self._load_raw_catalog(adapter_profile=adapter_profile, live=live, headers=headers)
        return filter_gateway_catalog_by_mls(raw, environ=self._env())

    def set_catalog(self, catalog: dict[str, Any]) -> None:
        """Replace the in-memory graph catalog (used by tests and standalone fixtures)."""
        with self._lock:
            self._custom_catalog = copy.deepcopy(catalog)

    def list_routes(self) -> dict[str, list[str]]:
        return {"GET": list(CORE_GET_ROUTES), "POST": list(CORE_POST_ROUTES)}

    # --- Health, metrics, UI bootstrap, contract ---

    def healthz(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "status": "ok",
            "service": "opscryer",
            "version": __version__,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        git_sha = str(self._env().get("OPSCRYER_GIT_SHA") or self._env().get("GIT_SHA") or "").strip()
        if git_sha:
            payload["git_sha"] = git_sha
        return payload

    def readyz(self) -> dict[str, Any]:
        _, ui_mode = self.ui_host.resolve_root(environ=self._env())
        return {"ready": True, "ui_mode": ui_mode, "contract_version": CONTRACT_VERSION}

    def metrics_text(self) -> str:
        return generate_latest_metrics()

    def ui_bootstrap(self) -> dict[str, Any]:
        return self.ui_host.build_bootstrap_payload(environ=self._env())

    def contract_info(self) -> dict[str, Any]:
        catalog = self.get_filtered_catalog()
        errors = validate_spatial_graph_contract(catalog)
        return {
            "contract_version": CONTRACT_VERSION,
            "valid": len(errors) == 0,
            "node_count": len(catalog.get("nodes", [])),
            "edge_count": len(catalog.get("edges", [])),
            "errors": errors,
        }

    # --- Graph routes ---

    def graph_catalog(
        self,
        *,
        adapter_profile: str = "",
        live: bool = False,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        return self.get_filtered_catalog(adapter_profile=adapter_profile, live=live, headers=headers)

    def graph_sources(self, *, headers: Mapping[str, str] | None = None) -> dict[str, Any]:
        catalog = self.get_filtered_catalog(headers=headers)
        counts: dict[str, int] = {}
        for node in catalog.get("nodes", []):
            src = str(node.get("source_system") or "opscryer-demo")
            counts[src] = counts.get(src, 0) + 1
        return {
            "sources": [{"source_system": k, "node_count": v} for k, v in sorted(counts.items())],
            "total_nodes": len(catalog.get("nodes", [])),
            "brain_connected": bool(get_omnibus_api_url(environ=self._env())),
        }

    def graph_drilldown(self, node_id: str, *, adapter_profile: str = "", headers: Mapping[str, str] | None = None) -> tuple[int, dict[str, Any]]:
        engine = KnowledgeGraphEngine(self.get_filtered_catalog(adapter_profile=adapter_profile, headers=headers), allow_empty=True)
        try:
            return 200, engine.drilldown(node_id)
        except KeyError:
            return 404, {"error": "node_not_found", "node_id": node_id}

    def graph_neighborhood(
        self, node_id: str, *, depth: int = 2, direction: str = "both", relation: str = "",
        adapter_profile: str = "", headers: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        engine = KnowledgeGraphEngine(self.get_filtered_catalog(adapter_profile=adapter_profile, headers=headers), allow_empty=True)
        try:
            return 200, engine.neighborhood(node_id, depth=depth, direction=direction, relation=relation)
        except KeyError:
            return 404, {"error": "node_not_found", "node_id": node_id}
        except ValueError as exc:
            return 400, {"error": str(exc)}

    def graph_shortest_path(self, source: str, target: str, *, adapter_profile: str = "", headers: Mapping[str, str] | None = None) -> tuple[int, dict[str, Any]]:
        if not source or not target:
            return 400, {"error": "source_and_target_required"}
        engine = KnowledgeGraphEngine(self.get_filtered_catalog(adapter_profile=adapter_profile, headers=headers), allow_empty=True)
        return 200, engine.shortest_path(source, target)

    def graph_search(self, query: str, *, limit: int = 20, adapter_profile: str = "", headers: Mapping[str, str] | None = None) -> tuple[int, dict[str, Any]]:
        catalog = self.get_filtered_catalog(adapter_profile=adapter_profile, headers=headers)
        airlock = evaluate_code_search_airlock(query, catalog)
        if airlock.get("reason") == "secret_hunting_blocked":
            return 403, {"error": "airlock_blocked", "reason": "secret_hunting_blocked"}
        engine = KnowledgeGraphEngine(catalog, allow_empty=True)
        return 200, engine.search(str(query), limit=max(1, min(100, int(limit))))

    def graph_delta(self, *, since_seq: int = 0, headers: Mapping[str, str] | None = None) -> dict[str, Any]:
        raw = get_delta(since_seq=parse_last_event_id(since_seq))
        return filter_gateway_json_payload_by_mls(raw, environ=self._env())

    def graph_levels(
        self,
        *,
        node_id: str | None = None,
        adapter_profile: str = "",
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        catalog = self.get_filtered_catalog(adapter_profile=adapter_profile, headers=headers)
        selected = [node_id] if node_id else None
        return analyze_selection_graph_levels(catalog, selected_ids=selected)

    # --- Omnibus / legacy Brain proxy routes ---

    def brain_status(self, *, headers: Mapping[str, str] | None = None) -> dict[str, Any]:
        env = self._env()
        url = get_omnibus_api_url(environ=env)
        if not url:
            return {"connected": False, "mode": "standalone", "brain_url_configured": False}
        # Probe authenticated /api/status so TokenReview/bearer failures are not masked by public /healthz.
        status, body = proxy_omnibus_json_request("/api/status", incoming_headers=headers, environ=env)
        if status == 404:
            status, body = proxy_omnibus_json_request("/healthz", incoming_headers=headers, environ=env)
        return {
            "connected": status == 200,
            "mode": "brain_proxy",
            "brain_url_configured": True,
            "upstream_status": status,
            "upstream": body,
        }

    def brain_scopes(self, *, headers: Mapping[str, str] | None = None) -> dict[str, Any]:
        env = self._env()
        if get_omnibus_api_url(environ=env):
            status, body = proxy_omnibus_json_request("/api/v1/scopes", incoming_headers=headers, environ=env)
            if status == 200:
                return body
        return {"scopes": ["personal", "group", "company"], "mode": "standalone"}

    def brain_refresh(
        self,
        payload: Mapping[str, Any] | None = None,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        env = self._env()
        if get_omnibus_api_url(environ=env):
            return proxy_omnibus_json_request(
                "/api/v1/graph/sources/refresh",
                method="POST",
                payload=payload or {},
                incoming_headers=headers,
                environ=env,
            )
        seq_id = publish_event("graph", "graph_refreshed", {"mode": "standalone"})
        return 200, {"status": "refreshed", "mode": "standalone", "seq_id": seq_id}

    def brain_dynamic_event(
        self,
        payload: Mapping[str, Any],
        *,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if not isinstance(payload, Mapping):
            return 400, {"error": "invalid_event_payload"}
        env = self._env()
        sanitized = sanitize_telemetry(dict(payload))
        if get_omnibus_api_url(environ=env):
            return proxy_omnibus_json_request(
                "/api/v1/graph/dynamic-event",
                method="POST",
                payload=sanitized,
                incoming_headers=headers,
                environ=env,
            )
        event_type = str(sanitized.get("event_type") or "dynamic_observation")
        try:
            seq_id = publish_event("graph", event_type, sanitized)
        except ValueError:
            return 400, {"error": "invalid_event_type"}
        evt = {"seq_id": seq_id, "event_type": event_type, "data": sanitized}
        with self._lock:
            self._dynamic_events.append(evt)
            self._dynamic_events = self._dynamic_events[-100:]
        return 200, {"status": "accepted", "event": evt}

    # --- Spatial, dataset tree, unit types, workspace ---

    def datasets_tree(
        self,
        *,
        adapter_profile: str = "",
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        catalog = self.get_filtered_catalog(adapter_profile=adapter_profile, headers=headers)
        datasets = [
            {
                "dataset_id": PRIMARY_DATASET_ID,
                "label": str(catalog.get("title") or "Active Spatial Graph"),
                "enabled_default": True,
                "nodes": catalog.get("nodes", []),
            }
        ]
        return build_normalized_dataset_tree(datasets)

    def world_map_layout(
        self,
        *,
        mode: str = "unit_type",
        scope: str = "",
        adapter_profile: str = "",
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        catalog = self.get_filtered_catalog(adapter_profile=adapter_profile, headers=headers)
        try:
            return 200, build_world_map_layout(catalog, mode=mode, scope=scope)
        except ValueError as exc:
            return 400, {"error": "invalid_world_map_mode", "detail": str(exc)}

    def world_map_2d_layout(
        self,
        *,
        mode: str = "domain_grid",
        scope: str = "",
        adapter_profile: str = "",
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        catalog = self.get_filtered_catalog(adapter_profile=adapter_profile, headers=headers)
        try:
            return 200, build_2d_world_map_layout(catalog, mode=mode, scope=scope)
        except ValueError as exc:
            return 400, {"error": "invalid_world_map_2d_mode", "detail": str(exc)}

    def world_map_unit_types_list(self) -> dict[str, Any]:
        unit_types = list_unit_types()
        return {"unit_types": unit_types, "count": len(unit_types)}

    def world_map_unit_types_upsert(self, payload: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
        try:
            saved = upsert_custom_unit_type(dict(payload))
        except ValueError as exc:
            return 400, {"error": "invalid_unit_type", "detail": str(exc)}
        return 200, {"status": "saved", "unit_type": saved}

    def workspace_config(self) -> dict[str, Any]:
        env = self._env()
        return build_workspace_config_payload(
            brain_api_enabled=bool(get_omnibus_api_url(environ=env)),
            telemetry_api_enabled=True,
            nav_links=sanitize_nav_links_env(env.get("OPSCRYER_NAV_LINKS_JSON") or env.get("OPSCRYER_NAV_LINKS", "")),
            enabled_plugins=parse_enabled_plugins_env(env.get("OPSCRYER_PLUGINS") or env.get("OPSCRYER_ENABLED_PLUGINS", "")),
            default_loadout=resolve_default_loadout_config(env),
        )

    def environment_adapters(self) -> dict[str, Any]:
        return build_adapter_compatibility_catalog()

    # --- Live observability, cluster health, currencies, gitops, ask ---

    def live_metrics(self, *, live: bool = False) -> dict[str, Any]:
        return poll_live_cluster_metrics(live=live)

    def nodes_hardware_metrics(self) -> dict[str, Any]:
        return poll_live_nodes_hardware_metrics()

    def observability_signals(self, *, live: bool = False) -> dict[str, Any]:
        return get_observability_signals_report(live=live)

    def live_cluster_health(self, *, live: bool = False) -> dict[str, Any]:
        return summarize_live_cluster_health(harvest_cluster_snapshot(live=live))

    def live_cluster_currencies(
        self,
        *,
        adapter_profile: str = "",
        live: bool = False,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        catalog = self.get_filtered_catalog(adapter_profile=adapter_profile, live=live, headers=headers)
        health = self.live_cluster_health(live=live)
        return build_enriched_live_currencies(catalog, health_summary=health)

    def live_cluster_gitops(
        self,
        *,
        adapter_profile: str = "",
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        catalog = self.get_filtered_catalog(adapter_profile=adapter_profile, headers=headers)
        return derive_live_gitops_and_ci_signals(catalog)

    def live_cluster_ask(
        self,
        question: str,
        *,
        adapter_profile: str = "",
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        catalog = self.get_filtered_catalog(adapter_profile=adapter_profile, headers=headers)
        result = answer_operational_question(question, catalog)
        code = 403 if result.get("status") == "blocked_by_airlock" else 200
        return code, result

    # --- Task cast, MCP, SSE stream ---

    def post_cast(
        self,
        payload: Mapping[str, Any],
        *,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        catalog = self.get_filtered_catalog(headers=headers)
        try:
            envelope = dispatch_task_cast(payload, catalog=catalog, environ=self._env())
        except PermissionError as exc:
            return 403, {"error": "cast_forbidden", "detail": str(exc)}
        except ValueError as exc:
            return 400, {"error": "cast_invalid", "detail": str(exc)}
        return 200, envelope

    def post_mcp(
        self,
        payload: Mapping[str, Any],
        *,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        catalog = self.get_filtered_catalog(headers=headers)
        return handle_mcp_jsonrpc(payload, catalog=catalog, environ=self._env())

    def events_stream(
        self,
        *,
        last_event_id: int = 0,
        max_events: int | None = None,
        timeout: float = 0.5,
        headers: Mapping[str, str] | None = None,
    ) -> Iterator[bytes]:
        if not _DEFAULT_SSE_SLOTS.acquire():
            raise SSECapacityExceededError("Maximum concurrent SSE streams reached")
        try:
            safe_last_id = parse_last_event_id(last_event_id)
            viewer_rank, viewer_comps = resolve_gateway_mls_clearance(self._env())
            gen = stream_events_generator(
                since_seq=safe_last_id if safe_last_id > 0 else None,
                max_events=max_events,
                timeout=timeout,
                event_filter=lambda chunk: is_sse_chunk_permitted_by_mls(chunk, viewer_rank, viewer_comps),
            )
            return _ManagedSSEStream(gen, _DEFAULT_SSE_SLOTS.release)
        except BaseException:
            _DEFAULT_SSE_SLOTS.release()
            raise


__all__ = [
    "CORE_GET_ROUTES",
    "CORE_POST_ROUTES",
    "LiveTruthSourceUnavailableError",
    "OpsCryerService",
    "SSECapacityExceededError",
]
