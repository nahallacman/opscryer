# SPDX-License-Identifier: Apache-2.0
"""OpsCryer v2 command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from opscryer import __version__
from opscryer.api.app import main as serve_main
from opscryer.api.service import OpsCryerService
from opscryer.config import dump_sanitized_config, load_unified_config
from opscryer.platform import detect_runtime_capabilities
from opscryer.security.sanitizer import sanitize_telemetry


def _print_json(payload: Any) -> None:
    print(json.dumps(sanitize_telemetry(payload), indent=2, sort_keys=True))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="opscryer", description="OpsCryer v2 spatial operations CLI.")
    parser.add_argument("--version", action="version", version=f"opscryer {__version__}")
    parser.add_argument("--config", default=None, help="Optional YAML/JSON config file path")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("doctor", help="Print sanitized runtime capabilities, config, and contract status")
    sub.add_parser("metrics", help="Print Prometheus text exposition metrics")
    sub.add_parser("routes", help="List core API GET/POST routes")
    sub.add_parser("adapters", help="List available environment adapters")

    p_search = sub.add_parser("search", help="Run airlocked BM25 search against the active graph catalog")
    p_search.add_argument("query", help="Search query")
    p_search.add_argument("--limit", type=int, default=10)
    p_search.add_argument("--adapter", default="")

    p_path = sub.add_parser("path", help="Find shortest undirected path between two graph node IDs")
    p_path.add_argument("source", help="Source node ID")
    p_path.add_argument("target", help="Target node ID")
    p_path.add_argument("--adapter", default="")

    p_serve = sub.add_parser("serve", help="Start the OpsCryer FastAPI + Uvicorn server")
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.config:
        load_unified_config(config_path=args.config)

    service = OpsCryerService()
    cmd = args.command or "doctor"

    if cmd == "doctor":
        _print_json(
            {
                "version": __version__,
                "runtime": detect_runtime_capabilities(),
                "config": dump_sanitized_config(),
                "contract": service.contract_info(),
                "ui_bootstrap": service.ui_bootstrap(),
            }
        )
        return 0

    if cmd == "metrics":
        sys.stdout.write(service.metrics_text())
        return 0

    if cmd == "routes":
        _print_json(service.list_routes())
        return 0

    if cmd == "adapters":
        _print_json(service.environment_adapters())
        return 0

    if cmd == "search":
        code, body = service.graph_search(args.query, limit=args.limit, adapter_profile=args.adapter)
        _print_json(body)
        return 0 if code == 200 else 1

    if cmd == "path":
        code, body = service.graph_shortest_path(args.source, args.target, adapter_profile=args.adapter)
        _print_json(body)
        return 0 if code == 200 else 1

    if cmd == "serve":
        serve_args: list[str] = []
        if args.config:
            serve_args.extend(["--config", args.config])
        if args.host:
            serve_args.extend(["--host", args.host])
        if args.port is not None:
            serve_args.extend(["--port", str(args.port)])
        return serve_main(serve_args)

    parser.print_help()
    return 1


__all__ = ["build_parser", "main"]


if __name__ == "__main__":
    raise SystemExit(main())
