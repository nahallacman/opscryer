# SPDX-License-Identifier: Apache-2.0
"""FastAPI application factory and uvicorn entrypoint for OpsCryer v2."""

# Keep runtime type evaluation enabled so FastAPI resolves local Pydantic/Request annotations inside create_app().
import argparse
import os
import time
from typing import Any, Mapping

from opscryer import __version__
from opscryer.adapters.metrics_poller import record_http_request
from opscryer.api.service import (
    LiveTruthSourceUnavailableError,
    OpsCryerService,
    SSECapacityExceededError,
)
from opscryer.config import configure_logging, load_unified_config
from opscryer.core.event_bus import DEFAULT_RING_BUFFER_CAPACITY, parse_last_event_id
from opscryer.security.headers import (
    MAX_REQUEST_BODY_BYTES,
    build_security_headers,
    is_permitted_gateway_host,
    validate_post_request_security,
)
from opscryer.ui_host import PluggableUIHost, UIAssetError


def create_app(
    service: OpsCryerService | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> Any:
    """Create and configure the OpsCryer v2 FastAPI ASGI application."""
    try:
        from fastapi import FastAPI, Query, Request
        from fastapi.responses import JSONResponse, PlainTextResponse, Response, StreamingResponse
        from pydantic import BaseModel, ConfigDict, Field
    except ImportError as exc:  # pragma: no cover - guarded optional [server] extra
        raise ImportError(
            "OpsCryer HTTP server requires optional server dependencies. "
            "Install with: pip install 'opscryer[server]'"
        ) from exc

    env_override = environ
    svc = service or OpsCryerService(ui_host=PluggableUIHost(environ=env_override), environ=env_override)

    class BrainRefreshRequest(BaseModel):
        model_config = ConfigDict(extra="allow")
        scope: str | None = None

    class DynamicEventRequest(BaseModel):
        model_config = ConfigDict(extra="allow")
        event_type: str = Field(default="dynamic_observation")
        summary: str = Field(default="")

    class UnitTypeUpsertRequest(BaseModel):
        model_config = ConfigDict(extra="allow")
        type_id: str
        display_name: str
        custom_svg: str | None = None
        color_primary: str | None = None
        color_accent: str | None = None

    class TaskCastRequest(BaseModel):
        model_config = ConfigDict(extra="allow")
        target: str
        query: str | None = None
        skill_id: str | None = None
        model_tier: str | None = None
        provider: str | None = None

    class McpJsonRpcRequest(BaseModel):
        model_config = ConfigDict(extra="allow")
        jsonrpc: str = "2.0"
        id: Any = None
        method: str
        params: dict[str, Any] = Field(default_factory=dict)

    class EscalationTraceRequest(BaseModel):
        model_config = ConfigDict(extra="allow")
        schema_version: str = Field(default="meshworks-escalation-trace/v1")

    class ControlTowerJobsSyncRequest(BaseModel):
        model_config = ConfigDict(extra="allow")
        jobs: list[dict[str, Any]] = Field(default_factory=list)

    class ControlTowerJobStateRequest(BaseModel):
        enabled: bool
        reason: str = ""

    class ControlTowerTriggerRequest(BaseModel):
        dry_run: bool = True
        requested_tier: str = ""
        force: bool = False
        reason: str = ""

    class ControlTowerRunIngestRequest(BaseModel):
        model_config = ConfigDict(extra="allow")
        schema_version: str = Field(default="control-tower.run/v1")

    app = FastAPI(
        title="OpsCryer Spatial Operations API",
        version=__version__,
        description="Read-only spatial observability, MLS-enforced graph explorer, and zero-build ESM UI host.",
    )

    def _active_env() -> Mapping[str, str]:
        return env_override if env_override is not None else os.environ

    @app.middleware("http")
    async def security_and_metrics_middleware(request: Request, call_next: Any) -> Response:
        started = time.perf_counter()
        active_env = _active_env()
        host_header = request.headers.get("host", "")
        if not is_permitted_gateway_host(host_header, environ=active_env):
            resp = JSONResponse({"error": "untrusted_host_header"}, status_code=403)
            for k, v in build_security_headers(is_html=False, environ=active_env).items():
                resp.headers.setdefault(k, v)
            return resp

        content_length = request.headers.get("content-length")
        if content_length is not None and content_length.strip():
            cl_clean = content_length.strip()
            if not (cl_clean.isascii() and cl_clean.isdigit()):
                return JSONResponse({"error": "invalid_content_length"}, status_code=400)
            if int(cl_clean) > MAX_REQUEST_BODY_BYTES:
                return JSONResponse({"error": "payload_too_large"}, status_code=413)

        if request.method.upper() == "POST":
            post_ok, post_code, post_reason = validate_post_request_security(dict(request.headers), environ=active_env)
            if not post_ok:
                resp = JSONResponse({"error": post_reason}, status_code=post_code)
                for k, v in build_security_headers(is_html=False, environ=active_env).items():
                    resp.headers.setdefault(k, v)
                return resp
            body_bytes = await request.body()
            if len(body_bytes) > MAX_REQUEST_BODY_BYTES:
                return JSONResponse({"error": "payload_too_large"}, status_code=413)

        try:
            response = await call_next(request)
        except LiveTruthSourceUnavailableError as exc:
            response = JSONResponse(
                {
                    "error": "live_truth_source_unreachable",
                    "detail": str(exc),
                    "upstream_status": exc.upstream_status,
                },
                status_code=exc.status_code,
            )
        except Exception:
            # Redact unhandled exceptions to avoid leaking tracebacks or file paths.
            response = JSONResponse({"error": "internal_server_error"}, status_code=500)

        ct_lower = (response.headers.get("content-type") or "").lower()
        is_html = "text/html" in ct_lower
        is_api_json = "application/json" in ct_lower and request.url.path.startswith("/api/")
        for k, v in build_security_headers(is_html=is_html, is_api_json=is_api_json, environ=active_env).items():
            response.headers.setdefault(k, v)
        record_http_request(request.method, request.url.path, response.status_code, time.perf_counter() - started)
        return response

    def _serve_ui_asset(rel_path: str) -> Response:
        try:
            asset = svc.ui_host.read_asset(rel_path, environ=_active_env())
        except UIAssetError as exc:
            return JSONResponse({"error": str(exc)}, status_code=exc.status_code)
        return Response(content=asset.content, media_type=asset.content_type, headers=asset.headers)

    @app.get("/", include_in_schema=False)
    @app.get("/world-map", include_in_schema=False)
    @app.get("/map-2d", include_in_schema=False)
    @app.get("/explore", include_in_schema=False)
    def ui_entrypoint() -> Response:
        return _serve_ui_asset("index.html")

    @app.get("/static/{asset_path:path}", include_in_schema=False)
    def ui_static_asset(asset_path: str) -> Response:
        return _serve_ui_asset(asset_path)

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return svc.healthz()

    @app.get("/readyz")
    def readyz() -> dict[str, Any]:
        return svc.readyz()

    @app.get("/metrics")
    def metrics() -> PlainTextResponse:
        return PlainTextResponse(svc.metrics_text(), media_type="text/plain; version=0.0.4; charset=utf-8")

    @app.get("/api/v1/ui/bootstrap")
    def ui_bootstrap() -> dict[str, Any]:
        return svc.ui_bootstrap()

    @app.get("/api/v1/contract")
    def contract_info() -> dict[str, Any]:
        return svc.contract_info()

    @app.get("/api/v1/graph/catalog")
    def graph_catalog(request: Request, adapter: str = "", live: bool = False) -> dict[str, Any]:
        return svc.graph_catalog(adapter_profile=adapter, live=live, headers=dict(request.headers))

    @app.get("/api/v1/graph/sources")
    def graph_sources(request: Request) -> dict[str, Any]:
        return svc.graph_sources(headers=dict(request.headers))

    @app.get("/api/v1/graph/drilldown")
    def graph_drilldown(request: Request, node_id: str = Query(...), adapter: str = "") -> JSONResponse:
        code, body = svc.graph_drilldown(node_id, adapter_profile=adapter, headers=dict(request.headers))
        return JSONResponse(body, status_code=code)

    @app.get("/api/v1/graph/neighborhood")
    def graph_neighborhood(
        request: Request,
        node_id: str = Query(...),
        depth: int = 2,
        direction: str = "both",
        relation: str = "",
        adapter: str = "",
    ) -> JSONResponse:
        code, body = svc.graph_neighborhood(
            node_id,
            depth=depth,
            direction=direction,
            relation=relation,
            adapter_profile=adapter,
            headers=dict(request.headers),
        )
        return JSONResponse(body, status_code=code)

    @app.get("/api/v1/graph/shortest-path")
    def graph_shortest_path(request: Request, source: str = "", target: str = "", adapter: str = "") -> JSONResponse:
        code, body = svc.graph_shortest_path(source, target, adapter_profile=adapter, headers=dict(request.headers))
        return JSONResponse(body, status_code=code)

    @app.get("/api/v1/graph/search")
    def graph_search(request: Request, q: str = "", limit: int = 20, adapter: str = "") -> JSONResponse:
        code, body = svc.graph_search(q, limit=limit, adapter_profile=adapter, headers=dict(request.headers))
        return JSONResponse(body, status_code=code)

    @app.get("/api/v1/graph/delta")
    def graph_delta(request: Request, since_seq: int = 0) -> dict[str, Any]:
        return svc.graph_delta(since_seq=since_seq, headers=dict(request.headers))

    @app.get("/api/v1/graph/levels")
    def graph_levels(request: Request, node_id: str = "", adapter: str = "") -> dict[str, Any]:
        return svc.graph_levels(node_id=node_id or None, adapter_profile=adapter, headers=dict(request.headers))

    @app.get("/api/v1/brain/status")
    def brain_status(request: Request) -> dict[str, Any]:
        return svc.brain_status(headers=dict(request.headers))

    @app.get("/api/v1/brain/scopes")
    def brain_scopes(request: Request) -> dict[str, Any]:
        return svc.brain_scopes(headers=dict(request.headers))

    @app.post("/api/v1/brain/refresh")
    def brain_refresh(request: Request, body: BrainRefreshRequest) -> JSONResponse:
        code, res = svc.brain_refresh(body.model_dump(), headers=dict(request.headers))
        return JSONResponse(res, status_code=code)

    @app.post("/api/v1/brain/dynamic-event")
    def brain_dynamic_event(request: Request, body: DynamicEventRequest) -> JSONResponse:
        code, res = svc.brain_dynamic_event(body.model_dump(), headers=dict(request.headers))
        return JSONResponse(res, status_code=code)

    @app.get("/api/v1/datasets/tree")
    def datasets_tree(request: Request, adapter: str = "") -> dict[str, Any]:
        return svc.datasets_tree(adapter_profile=adapter, headers=dict(request.headers))

    @app.get("/api/v1/world-map/layout")
    def world_map_layout(request: Request, mode: str = "unit_type", scope: str = "", adapter: str = "") -> JSONResponse:
        code, body = svc.world_map_layout(mode=mode, scope=scope, adapter_profile=adapter, headers=dict(request.headers))
        return JSONResponse(body, status_code=code)

    @app.get("/api/v1/world-map/unit-types")
    def world_map_unit_types() -> dict[str, Any]:
        return svc.world_map_unit_types_list()

    @app.post("/api/v1/world-map/unit-types")
    def world_map_unit_types_upsert(body: UnitTypeUpsertRequest) -> JSONResponse:
        code, res = svc.world_map_unit_types_upsert(body.model_dump())
        return JSONResponse(res, status_code=code)

    @app.get("/api/v1/world-map-2d/layout")
    def world_map_2d_layout(request: Request, mode: str = "domain_grid", scope: str = "", adapter: str = "") -> JSONResponse:
        code, body = svc.world_map_2d_layout(mode=mode, scope=scope, adapter_profile=adapter, headers=dict(request.headers))
        return JSONResponse(body, status_code=code)

    @app.get("/api/v1/live-metrics")
    def live_metrics(live: bool = False) -> dict[str, Any]:
        return svc.live_metrics(live=live)

    @app.get("/api/v1/nodes/hardware-metrics")
    def nodes_hardware_metrics() -> dict[str, Any]:
        return svc.nodes_hardware_metrics()

    @app.get("/api/v1/observability-signals")
    def observability_signals(live: bool = False) -> dict[str, Any]:
        return svc.observability_signals(live=live)

    @app.get("/api/v1/live-cluster-health")
    def live_cluster_health(live: bool = False) -> dict[str, Any]:
        return svc.live_cluster_health(live=live)

    @app.get("/api/v1/live-cluster-currencies")
    def live_cluster_currencies(request: Request, adapter: str = "", live: bool = False) -> dict[str, Any]:
        return svc.live_cluster_currencies(adapter_profile=adapter, live=live, headers=dict(request.headers))

    @app.get("/api/v1/live-cluster-gitops")
    def live_cluster_gitops(request: Request, adapter: str = "") -> dict[str, Any]:
        return svc.live_cluster_gitops(adapter_profile=adapter, headers=dict(request.headers))

    @app.get("/api/v1/live-cluster-ask")
    def live_cluster_ask(request: Request, q: str = "", adapter: str = "") -> JSONResponse:
        code, res = svc.live_cluster_ask(q, adapter_profile=adapter, headers=dict(request.headers))
        return JSONResponse(res, status_code=code)

    @app.get("/api/v1/workspace/config")
    def workspace_config() -> dict[str, Any]:
        return svc.workspace_config()

    @app.get("/api/v1/environment-adapters")
    def environment_adapters() -> dict[str, Any]:
        return svc.environment_adapters()

    @app.get("/api/v1/events/stream")
    def events_stream(request: Request, max_events: int | None = None) -> Response:
        last_id = parse_last_event_id(request.headers.get("last-event-id", "0"))
        if max_events is not None:
            if max_events < 1:
                return JSONResponse({"error": "invalid_max_events"}, status_code=400)
            max_events = min(max_events, DEFAULT_RING_BUFFER_CAPACITY)
        try:
            gen = svc.events_stream(last_event_id=last_id, max_events=max_events, headers=dict(request.headers))
        except SSECapacityExceededError:
            return JSONResponse({"error": "sse_stream_limit_reached"}, status_code=503)
        return StreamingResponse(gen, media_type="text/event-stream", headers={"Cache-Control": "no-cache"})

    @app.post("/api/v1/cast")
    def post_cast(request: Request, body: TaskCastRequest) -> JSONResponse:
        code, res = svc.post_cast(body.model_dump(), headers=dict(request.headers))
        return JSONResponse(res, status_code=code)

    @app.post("/api/v1/mcp")
    def post_mcp(request: Request, body: McpJsonRpcRequest) -> dict[str, Any]:
        return svc.post_mcp(body.model_dump(), headers=dict(request.headers))

    @app.post("/api/v1/traces/escalation")
    def post_escalation_trace(request: Request, body: EscalationTraceRequest) -> JSONResponse:
        code, res = svc.ingest_escalation_trace(body.model_dump(), headers=dict(request.headers))
        return JSONResponse(res, status_code=code)

    @app.get("/api/v1/traces/escalation")
    def get_escalation_traces(
        request: Request,
        limit: int = 50,
        fail_closed_only: bool = False,
        next_action: str = "",
    ) -> dict[str, Any]:
        return svc.list_escalation_traces(
            limit=limit,
            fail_closed_only=fail_closed_only,
            next_action=next_action,
            headers=dict(request.headers),
        )

    @app.get("/api/v1/traces/escalation/{trace_id}")
    def get_escalation_trace(request: Request, trace_id: str) -> JSONResponse:
        code, res = svc.get_escalation_trace(trace_id, headers=dict(request.headers))
        return JSONResponse(res, status_code=code)

    @app.get("/api/v1/control-tower/overview")
    def get_control_tower_overview(
        request: Request,
        status: str = "",
        tier: str = "",
        harness: str = "",
        limit: int = 100,
    ) -> dict[str, Any]:
        return svc.control_tower_overview(
            status=status, tier=tier, harness=harness, limit=limit, headers=dict(request.headers)
        )

    @app.post("/api/v1/control-tower/jobs")
    def post_control_tower_jobs(request: Request, body: ControlTowerJobsSyncRequest) -> JSONResponse:
        code, res = svc.control_tower_upsert_jobs(body.jobs, headers=dict(request.headers))
        return JSONResponse(res, status_code=code)

    @app.post("/api/v1/control-tower/jobs/{job_id}/state")
    def post_control_tower_job_state(
        request: Request, job_id: str, body: ControlTowerJobStateRequest
    ) -> JSONResponse:
        code, res = svc.control_tower_set_job_state(
            job_id, body.enabled, reason=body.reason, headers=dict(request.headers)
        )
        return JSONResponse(res, status_code=code)

    @app.post("/api/v1/control-tower/jobs/{job_id}/trigger")
    def post_control_tower_job_trigger(
        request: Request, job_id: str, body: ControlTowerTriggerRequest
    ) -> JSONResponse:
        code, res = svc.control_tower_trigger_job(
            job_id,
            dry_run=body.dry_run,
            requested_tier=body.requested_tier,
            force=body.force,
            reason=body.reason,
            headers=dict(request.headers),
        )
        return JSONResponse(res, status_code=code)

    @app.get("/api/v1/control-tower/runs")
    def get_control_tower_runs(
        request: Request,
        status: str = "",
        tier: str = "",
        harness: str = "",
        limit: int = 100,
    ) -> dict[str, Any]:
        return svc.control_tower_list_runs(
            status=status, tier=tier, harness=harness, limit=limit, headers=dict(request.headers)
        )

    @app.post("/api/v1/control-tower/runs")
    def post_control_tower_run(request: Request, body: ControlTowerRunIngestRequest) -> JSONResponse:
        code, res = svc.control_tower_ingest_run(body.model_dump(), headers=dict(request.headers))
        return JSONResponse(res, status_code=code)

    return app


def main(argv: list[str] | None = None) -> int:
    """Run the OpsCryer FastAPI server via uvicorn."""
    parser = argparse.ArgumentParser(description="Start the OpsCryer v2 spatial operations server.")
    parser.add_argument("--host", default=None, help="Bind host (default from config: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default from config: 8088)")
    parser.add_argument("--config", default=None, help="Path to YAML/JSON configuration file")
    args = parser.parse_args(argv)

    cfg = load_unified_config(
        config_path=args.config,
        cli_overrides={"host": args.host, "port": args.port},
    )
    configure_logging(cfg.get("log_level"))

    try:
        import uvicorn
    except ImportError as exc:  # pragma: no cover
        raise SystemExit("uvicorn is required to run opscryer-server. Install with: pip install 'opscryer[server]'") from exc

    host = str(args.host or cfg.get("server", {}).get("host") or "127.0.0.1")
    port = int(args.port or cfg.get("port") or 8088)
    app = create_app()
    uvicorn.run(app, host=host, port=port, log_level=str(cfg.get("log_level") or "info").lower())
    return 0


__all__ = [
    "create_app",
    "main",
]
