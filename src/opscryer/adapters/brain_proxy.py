# SPDX-License-Identifier: Apache-2.0
"""Backwards-compatible shim re-exporting ``opscryer.adapters.omnibus_proxy`` symbols."""

from __future__ import annotations

from opscryer.adapters.omnibus_proxy import (
    LiveTruthSourceUnavailableError,
    MAX_OMNIBUS_RESPONSE_BYTES as MAX_BRAIN_RESPONSE_BYTES,
    extract_omnibus_delegated_headers as extract_brain_delegated_headers,
    fetch_live_omnibus_catalog as fetch_live_brain_catalog,
    get_omnibus_api_bearer_token as get_brain_api_bearer_token,
    get_omnibus_api_url as get_brain_api_url,
    is_truth_mode_enabled,
    proxy_omnibus_json_request as proxy_brain_json_request,
    validate_upstream_url,
)

__all__ = [
    "LiveTruthSourceUnavailableError",
    "MAX_BRAIN_RESPONSE_BYTES",
    "extract_brain_delegated_headers",
    "fetch_live_brain_catalog",
    "get_brain_api_bearer_token",
    "get_brain_api_url",
    "is_truth_mode_enabled",
    "proxy_brain_json_request",
    "validate_upstream_url",
]
