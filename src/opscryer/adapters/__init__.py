# SPDX-License-Identifier: Apache-2.0
"""External cluster, observability, Brain proxy, webhook, cast, and MCP adapters."""

from __future__ import annotations

from opscryer.adapters.brain_proxy import (
    MAX_BRAIN_RESPONSE_BYTES,
    extract_brain_delegated_headers,
    get_brain_api_bearer_token,
    get_brain_api_url,
    proxy_brain_json_request,
    validate_upstream_url,
)
from opscryer.adapters.cluster_diff import (
    compute_catalog_diff,
    normalize_pod_health,
    summarize_live_cluster_health,
)
from opscryer.adapters.http_client import (
    CircuitBreaker,
    CircuitOpenError,
    build_opener,
    is_loopback_host,
    is_loopback_url,
    urlopen_with_retry,
)
from opscryer.adapters.k8s_harvester import (
    HARVESTER_SCHEMA_VERSION,
    OFFLINE_CLUSTER_SNAPSHOT,
    harvest_cluster_snapshot,
    snapshot_to_spatial_graph,
)
from opscryer.adapters.mcp_bridge import (
    MCP_PROTOCOL_VERSION,
    READ_ONLY_MCP_TOOLS,
    handle_mcp_jsonrpc,
)
from opscryer.adapters.metrics_poller import (
    MetricsRegistry,
    clear_live_metrics_cache,
    format_prometheus_text,
    generate_latest_metrics,
    get_default_registry,
    poll_live_cluster_metrics,
    poll_live_nodes_hardware_metrics,
    record_http_request,
)
from opscryer.adapters.poller import (
    ContinuousClusterPoller,
    build_live_watch_status_card,
    poll_live_cluster_once,
    run_continuous_watch_cycle,
)
from opscryer.adapters.prom_loki import (
    OBSERVABILITY_SCHEMA_VERSION,
    OFFLINE_OBSERVABILITY_FIXTURE,
    get_observability_signals_report,
    query_sanitized_observability_signals,
    signals_to_graph,
)
from opscryer.adapters.registry import (
    BaseEnvironmentAdapter,
    KubernetesProductionAdapter,
    MockDevEnvironmentAdapter,
    PrometheusLokiEnvironmentAdapter,
    answer_operational_question,
    build_adapter_compatibility_catalog,
    build_enriched_live_currencies,
    convert_docker_compose_to_graph,
    convert_terraform_resources_to_graph,
    derive_live_gitops_and_ci_signals,
    get_environment_adapter,
    list_environment_adapters,
    register_environment_adapter,
)
from opscryer.adapters.task_cast import (
    PUBLIC_ALLOWED_CAST_PROVIDERS,
    dispatch_task_cast,
    list_available_cast_capabilities,
)
from opscryer.adapters.webhooks import (
    build_webhook_payload,
    dispatch_webhook_event,
    notify_cluster_degraded,
    notify_hotspot_detected,
    resolve_webhook_url,
)

__all__ = [
    "BaseEnvironmentAdapter",
    "CircuitBreaker",
    "CircuitOpenError",
    "ContinuousClusterPoller",
    "HARVESTER_SCHEMA_VERSION",
    "KubernetesProductionAdapter",
    "MAX_BRAIN_RESPONSE_BYTES",
    "MCP_PROTOCOL_VERSION",
    "MetricsRegistry",
    "MockDevEnvironmentAdapter",
    "OBSERVABILITY_SCHEMA_VERSION",
    "OFFLINE_CLUSTER_SNAPSHOT",
    "OFFLINE_OBSERVABILITY_FIXTURE",
    "PUBLIC_ALLOWED_CAST_PROVIDERS",
    "PrometheusLokiEnvironmentAdapter",
    "READ_ONLY_MCP_TOOLS",
    "answer_operational_question",
    "build_adapter_compatibility_catalog",
    "build_enriched_live_currencies",
    "build_live_watch_status_card",
    "build_opener",
    "build_webhook_payload",
    "clear_live_metrics_cache",
    "compute_catalog_diff",
    "convert_docker_compose_to_graph",
    "convert_terraform_resources_to_graph",
    "derive_live_gitops_and_ci_signals",
    "dispatch_task_cast",
    "dispatch_webhook_event",
    "extract_brain_delegated_headers",
    "format_prometheus_text",
    "generate_latest_metrics",
    "get_brain_api_bearer_token",
    "get_brain_api_url",
    "get_default_registry",
    "get_environment_adapter",
    "get_observability_signals_report",
    "handle_mcp_jsonrpc",
    "harvest_cluster_snapshot",
    "is_loopback_host",
    "is_loopback_url",
    "list_available_cast_capabilities",
    "list_environment_adapters",
    "normalize_pod_health",
    "notify_cluster_degraded",
    "notify_hotspot_detected",
    "poll_live_cluster_metrics",
    "poll_live_cluster_once",
    "poll_live_nodes_hardware_metrics",
    "proxy_brain_json_request",
    "query_sanitized_observability_signals",
    "record_http_request",
    "register_environment_adapter",
    "resolve_webhook_url",
    "run_continuous_watch_cycle",
    "signals_to_graph",
    "snapshot_to_spatial_graph",
    "summarize_live_cluster_health",
    "urlopen_with_retry",
    "validate_upstream_url",
]
