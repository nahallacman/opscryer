# SPDX-License-Identifier: Apache-2.0
"""Read-only airlocked Graph MCP (JSON-RPC 2.0) bridge."""

from __future__ import annotations

import math
from typing import Any, Mapping

from opscryer import __version__
from opscryer.adapters.cluster_diff import summarize_live_cluster_health
from opscryer.adapters.k8s_harvester import harvest_cluster_snapshot
from opscryer.core.graph_engine import KnowledgeGraphEngine
from opscryer.core.layers import analyze_selection_graph_levels
from opscryer.security.airlock import evaluate_code_search_airlock
from opscryer.security.mls import filter_gateway_catalog_by_mls
from opscryer.security.sanitizer import sanitize_telemetry


MCP_PROTOCOL_VERSION = "2024-11-05"

READ_ONLY_MCP_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "query_graph",
        "description": "Read-only BM25 search across the MLS-filtered SpatialGraphContract v1 catalog.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "limit": {"type": "integer", "default": 10},
            },
            "required": ["query"],
        },
    },
    {
        "name": "shortest_path",
        "description": "Compute shortest undirected dependency path between two graph node IDs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "source": {"type": "string"},
                "target": {"type": "string"},
            },
            "required": ["source", "target"],
        },
    },
    {
        "name": "graph_levels",
        "description": "Return 7-level architecture breakdown for a selected node or the active catalog.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {"type": "string"},
            },
        },
    },
    {
        "name": "cluster_health",
        "description": "Return sanitized read-only cluster health summary.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
)

_ALLOWED_TOOL_NAMES = frozenset(tool["name"] for tool in READ_ONLY_MCP_TOOLS)


def _rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _rpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": sanitize_telemetry(result),
    }


def handle_mcp_jsonrpc(
    payload: Mapping[str, Any],
    *,
    catalog: Mapping[str, Any],
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Handle a single read-only JSON-RPC 2.0 MCP call under MLS and airlock controls."""
    if not isinstance(payload, Mapping) or payload.get("jsonrpc") != "2.0":
        return _rpc_error(None, -32600, "Invalid JSON-RPC 2.0 request")

    req_id = payload.get("id")
    # JSON-RPC 2.0 id must be a string, finite number, or null (reject bool, NaN/Inf, list, dict).
    if req_id is not None and (
        isinstance(req_id, bool)
        or not isinstance(req_id, (str, int, float))
        or (isinstance(req_id, float) and not math.isfinite(req_id))
    ):
        return _rpc_error(None, -32600, "Invalid JSON-RPC 2.0 request id")

    raw_method = payload.get("method")
    if not isinstance(raw_method, str) or not raw_method.strip():
        return _rpc_error(req_id, -32600, "Invalid JSON-RPC 2.0 method")
    method = raw_method.strip()

    raw_params = payload.get("params")
    if raw_params is not None and not isinstance(raw_params, Mapping):
        return _rpc_error(req_id, -32602, "JSON-RPC 'params' must be an object")
    params = raw_params if isinstance(raw_params, Mapping) else {}

    if method == "initialize":
        return _rpc_result(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "opscryer-readonly-mcp", "version": __version__},
            },
        )
    if method == "ping":
        return _rpc_result(req_id, {"ok": True})
    if method == "tools/list":
        return _rpc_result(req_id, {"tools": list(READ_ONLY_MCP_TOOLS)})

    if method == "tools/call":
        raw_tool_name = params.get("name")
        if not isinstance(raw_tool_name, str) or not raw_tool_name.strip():
            return _rpc_error(req_id, -32602, "tools/call requires a string tool 'name'")
        tool_name = raw_tool_name.strip()
        raw_args = params.get("arguments")
        if raw_args is not None and not isinstance(raw_args, Mapping):
            return _rpc_error(req_id, -32602, "tools/call 'arguments' must be an object")
        args = raw_args if isinstance(raw_args, Mapping) else {}
        if tool_name not in _ALLOWED_TOOL_NAMES:
            return _rpc_error(
                req_id,
                -32001,
                f"Tool '{tool_name}' is blocked by OpsCryer read-only MCP airlock policy",
            )

        filtered_catalog = filter_gateway_catalog_by_mls(dict(catalog), environ=environ)
        engine = KnowledgeGraphEngine(filtered_catalog, allow_empty=True)

        if tool_name == "query_graph":
            raw_query = args.get("query")
            if not isinstance(raw_query, str):
                return _rpc_error(req_id, -32602, "query_graph requires a string 'query'")
            airlock = evaluate_code_search_airlock(raw_query, filtered_catalog)
            if airlock.get("reason") == "secret_hunting_blocked":
                return _rpc_error(req_id, -32002, "Query blocked by secret-hunting airlock")
            raw_limit = args.get("limit", 10)
            if raw_limit is None:
                limit = 10
            elif isinstance(raw_limit, bool) or type(raw_limit) is not int:
                return _rpc_error(req_id, -32602, "query_graph 'limit' must be an integer")
            else:
                limit = max(1, min(50, raw_limit))
            return _rpc_result(req_id, engine.search(raw_query, limit=limit))

        if tool_name == "shortest_path":
            raw_src = args.get("source")
            raw_dst = args.get("target")
            if not isinstance(raw_src, str) or not isinstance(raw_dst, str):
                return _rpc_error(req_id, -32602, "shortest_path requires string 'source' and 'target'")
            src = raw_src.strip()
            dst = raw_dst.strip()
            if not src or not dst:
                return _rpc_error(req_id, -32602, "shortest_path requires 'source' and 'target'")
            return _rpc_result(req_id, engine.shortest_path(src, dst))

        if tool_name == "graph_levels":
            raw_node_id = args.get("node_id")
            if raw_node_id is not None and not isinstance(raw_node_id, str):
                return _rpc_error(req_id, -32602, "graph_levels 'node_id' must be a string")
            node_id = (raw_node_id or "").strip()
            selected = [node_id] if node_id else None
            return _rpc_result(req_id, analyze_selection_graph_levels(filtered_catalog, selected_ids=selected))

        if tool_name == "cluster_health":
            snap = harvest_cluster_snapshot(live=False)
            return _rpc_result(req_id, summarize_live_cluster_health(snap))

    return _rpc_error(req_id, -32601, f"Unsupported MCP method: {method!r}")


__all__ = [
    "MCP_PROTOCOL_VERSION",
    "READ_ONLY_MCP_TOOLS",
    "handle_mcp_jsonrpc",
]
