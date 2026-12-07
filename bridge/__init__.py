# SPDX-License-Identifier: Apache-2.0
"""OpsCryer bridge package and OSS graph boundary guardrails."""

from __future__ import annotations

from bridge.oss_guardrails import (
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

__all__ = [
    "ALLOWED_SECRET_REF_SCHEMES",
    "REDACTED_MARKER",
    "SecretHygieneError",
    "UrlCredentialLeakError",
    "contains_raw_secret_literal",
    "has_rfc3986_url_credentials",
    "is_allowed_opaque_secret_ref",
    "preserve_opaque_refs_across_telemetry_sanitize",
    "sanitize_and_validate_graph_payload",
    "sanitize_rfc3986_url",
    "sanitize_text_rfc3986_urls",
    "validate_secret_ref",
]
