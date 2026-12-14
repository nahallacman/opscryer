# SPDX-License-Identifier: Apache-2.0
"""Security, MLS lattice filtering, airlock, guardrails, and CSP/HTTP header guards."""

from __future__ import annotations

from opscryer.security.airlock import (
    audit_container_security_context,
    evaluate_code_search_airlock,
    normalize_airlock_query,
)
from opscryer.security.guardrails import (
    ALLOWED_SECRET_REF_SCHEMES,
    REDACTED_MARKER,
    SecretHygieneError,
    UrlCredentialLeakError,
    contains_raw_secret_literal,
    has_rfc3986_url_credentials,
    is_allowed_opaque_secret_ref,
    preserve_opaque_refs_across_telemetry_sanitize,
    sanitize_and_validate_graph_payload,
    sanitize_rfc3986_url,
    sanitize_text_rfc3986_urls,
    validate_secret_ref,
)
from opscryer.security.headers import (
    MAX_REQUEST_BODY_BYTES,
    build_content_security_policy,
    build_security_headers,
    is_permitted_gateway_host,
    resolve_allowed_frame_ancestors,
    validate_post_request_security,
)
from opscryer.security.host_snapshot import (
    HOST_READY_MESSAGE_TYPE,
    HOST_SNAPSHOT_CONTRACT_VERSION,
    HOST_SNAPSHOT_MESSAGE_TYPE,
    HostSnapshotValidationError,
    inspect_host_snapshot,
    is_trusted_host_origin,
    normalize_origin,
    parse_allowed_host_origins,
    validate_and_sanitize_host_snapshot,
)
from opscryer.security.mls import (
    DEFAULT_OMNIBUS_API_URL,
    extract_node_mls,
    filter_gateway_catalog_by_mls,
    filter_gateway_json_payload_by_mls,
    filter_spatial_catalog_by_clearance,
    is_mls_meta_dominated,
    is_sse_chunk_permitted_by_mls,
    resolve_gateway_mls_clearance,
    resolve_lease_request_url,
)
from opscryer.security.sanitizer import sanitize_live_home_telemetry_for_demo, sanitize_telemetry

__all__ = [
    "ALLOWED_SECRET_REF_SCHEMES",
    "DEFAULT_OMNIBUS_API_URL",
    "HOST_READY_MESSAGE_TYPE",
    "HOST_SNAPSHOT_CONTRACT_VERSION",
    "HOST_SNAPSHOT_MESSAGE_TYPE",
    "HostSnapshotValidationError",
    "MAX_REQUEST_BODY_BYTES",
    "REDACTED_MARKER",
    "SecretHygieneError",
    "UrlCredentialLeakError",
    "audit_container_security_context",
    "build_content_security_policy",
    "build_security_headers",
    "contains_raw_secret_literal",
    "evaluate_code_search_airlock",
    "extract_node_mls",
    "filter_gateway_catalog_by_mls",
    "filter_gateway_json_payload_by_mls",
    "filter_spatial_catalog_by_clearance",
    "has_rfc3986_url_credentials",
    "inspect_host_snapshot",
    "is_allowed_opaque_secret_ref",
    "is_mls_meta_dominated",
    "is_permitted_gateway_host",
    "is_sse_chunk_permitted_by_mls",
    "is_trusted_host_origin",
    "normalize_airlock_query",
    "normalize_origin",
    "parse_allowed_host_origins",
    "preserve_opaque_refs_across_telemetry_sanitize",
    "resolve_allowed_frame_ancestors",
    "resolve_gateway_mls_clearance",
    "resolve_lease_request_url",
    "sanitize_and_validate_graph_payload",
    "sanitize_live_home_telemetry_for_demo",
    "sanitize_rfc3986_url",
    "sanitize_telemetry",
    "sanitize_text_rfc3986_urls",
    "validate_and_sanitize_host_snapshot",
    "validate_post_request_security",
    "validate_secret_ref",
]
