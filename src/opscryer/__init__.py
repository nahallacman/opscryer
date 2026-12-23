# SPDX-License-Identifier: Apache-2.0
"""OpsCryer v2: Spatial Knowledge Graph & Operations Platform."""

from __future__ import annotations

from typing import Any

from opscryer.config import (
    DEFAULT_CONFIG,
    configure_logging,
    dump_sanitized_config,
    get_config_value,
    load_unified_config,
    reset_config,
)
from opscryer.core.contract import CONTRACT_VERSION, DOMAINS, validate_spatial_graph_contract
from opscryer.core.graph_engine import KnowledgeGraphEngine, bm25_search_nodes
from opscryer.platform import (
    PlatformAdapter,
    PosixPlatformAdapter,
    WindowsPlatformAdapter,
    detect_runtime_capabilities,
    get_platform_adapter,
    platform_adapter_override,
)

__version__ = "2.2.0"


def get_package_architecture_map() -> dict[str, Any]:
    """Return a concise map of the OpsCryer v2 single-root package layout."""
    return {
        "package": "opscryer",
        "version": __version__,
        "layout": "src/opscryer",
        "planes": {
            "core": [
                "opscryer.core.contract",
                "opscryer.core.graph_engine",
                "opscryer.core.layers",
                "opscryer.core.dataset_tree",
                "opscryer.core.layout",
                "opscryer.core.spatial_2d",
                "opscryer.core.spatial_3d",
                "opscryer.core.archetypes",
                "opscryer.core.escalation_traces",
                "opscryer.core.event_bus",
            ],
            "security": [
                "opscryer.security.mls",
                "opscryer.security.airlock",
                "opscryer.security.sanitizer",
                "opscryer.security.guardrails",
                "opscryer.security.host_snapshot",
                "opscryer.security.headers",
            ],
            "adapters": [
                "opscryer.adapters.k8s_harvester",
                "opscryer.adapters.cluster_diff",
                "opscryer.adapters.metrics_poller",
                "opscryer.adapters.poller",
                "opscryer.adapters.prom_loki",
                "opscryer.adapters.omnibus_proxy",
                "opscryer.adapters.http_client",
                "opscryer.adapters.webhooks",
                "opscryer.adapters.registry",
                "opscryer.adapters.task_cast",
                "opscryer.adapters.mcp_bridge",
            ],
            "api_and_ui": [
                "opscryer.ui_host",
                "opscryer.api.service",
                "opscryer.api.app",
                "opscryer.cli",
            ],
        },
    }


__all__ = [
    "CONTRACT_VERSION",
    "DEFAULT_CONFIG",
    "DOMAINS",
    "KnowledgeGraphEngine",
    "PlatformAdapter",
    "PosixPlatformAdapter",
    "WindowsPlatformAdapter",
    "__version__",
    "bm25_search_nodes",
    "configure_logging",
    "detect_runtime_capabilities",
    "dump_sanitized_config",
    "get_config_value",
    "get_package_architecture_map",
    "get_platform_adapter",
    "load_unified_config",
    "platform_adapter_override",
    "reset_config",
    "validate_spatial_graph_contract",
]
