# SPDX-License-Identifier: Apache-2.0
"""Read-only airlocked Graph MCP (JSON-RPC 2.0) bridge."""

from __future__ import annotations

from typing import Any, Mapping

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
    method = str(payload.get("method") or "").strip()
    params = payload.get("params") if isinstance(payload.get("params"), Mapping) else {}

    if method == "initialize":
        return _rpc_result(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "opscryer-readonly-mcp", "version": "2.0.0"},
            },
        )
    if method == "ping":
        return _rpc_result(req_id, {"ok": True})
    if method == "tools/list":
        return _rpc_result(req_id, {"tools": list(READ_ONLY_MCP_TOOLS)})

    if method == "tools/call":
        tool_name = str(params.get("name") or "").strip()
        args = params.get("arguments") if isinstance(params.get("arguments"), Mapping) else {}
        if tool_name not in _ALLOWED_TOOL_NAMES:
            return _rpc_error(
                req_id,
                -32001,
                f"Tool '{tool_name}' is blocked by OpsCryer read-only MCP airlock policy",
            )

        filtered_catalog = filter_gateway_catalog_by_mls(dict(catalog), environ=environ)
        engine = KnowledgeGraphEngine(filtered_catalog, allow_empty=True)

        if tool_name == "query_graph":
            raw_query = str(args.get("query") or "")
            airlock = evaluate_code_search_airlock(raw_query, filtered_catalog)
            if airlock.get("reason") == "secret_hunting_blocked":
                return _rpc_error(req_id, -32002, "Query blocked by secret-hunting airlock")
            limit = max(1, min(50, int(args.get("limit", 10) or 10)))
            return _rpc_result(req_id, engine.search(raw_query, limit=limit))

        if tool_name == "shortest_path":
            src = str(args.get("source") or "").strip()
            dst = str(args.get("target") or "").strip()
            if not src or not dst:
                return _rpc_error(req_id, -32602, "shortest_path requires 'source' and 'target'")
            return _rpc_result(req_id, engine.shortest_path(src, dst))

        if tool_name == "graph_levels":
            node_id = str(args.get("node_id") or "").strip()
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
