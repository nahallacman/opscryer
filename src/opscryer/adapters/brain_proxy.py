# SPDX-License-Identifier: Apache-2.0
"""SSRF-hardened Brain API proxy with token file hot-reload and MLS response filtering."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import threading
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Mapping

from meshworks.security import validate_endpoint_url

from opscryer.adapters.http_client import urlopen_with_retry
from opscryer.security.guardrails import has_rfc3986_url_credentials
from opscryer.security.mls import filter_gateway_json_payload_by_mls


MAX_BRAIN_RESPONSE_BYTES = 4 * 1024 * 1024
_BLOCKED_METADATA_HOSTS = frozenset({"169.254.169.254", "metadata.google.internal", "100.100.100.200"})
_TOKEN_CACHE_LOCK = threading.Lock()
_TOKEN_CACHE: dict[str, Any] = {"path": "", "mtime": 0.0, "token": ""}


class LiveTruthSourceUnavailableError(RuntimeError):
    """Raised in truth mode when the configured Live Brain API cannot supply an authenticated catalog."""

    def __init__(self, message: str, *, status_code: int = 503, upstream_status: int = 0) -> None:
        super().__init__(message)
        self.status_code = int(status_code)
        self.upstream_status = int(upstream_status)


def is_truth_mode_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """Return True iff OPSCRYER_TRUTH_MODE is enabled (fail-closed against synthetic demo substitution)."""
    env = environ if environ is not None else os.environ
    return str(env.get("OPSCRYER_TRUTH_MODE") or "").strip().lower() in {"1", "true", "yes", "on"}


def fetch_live_brain_catalog(
    *,
    incoming_headers: Mapping[str, str] | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any] | None:
    """Fetch the live Brain catalog, failing closed when OPSCRYER_TRUTH_MODE=1."""
    env = environ if environ is not None else os.environ
    status, body = proxy_brain_json_request(
        "/api/v1/graph/catalog",
        incoming_headers=incoming_headers,
        environ=env,
    )
    if status == 200 and isinstance(body, dict) and isinstance(body.get("nodes"), list):
        return body
    if is_truth_mode_enabled(env):
        if status in (401, 403):
            reason = f"Authentication required for Live Brain API access (HTTP {status})"
        else:
            reason = f"Live Brain API returned HTTP {status}"
        raise LiveTruthSourceUnavailableError(
            f"Live Truth Source Unreachable: {reason} — synthetic demo data is NOT substituted "
            "(append ?demo=1 only for offline demo preview).",
            status_code=503,
            upstream_status=status,
        )
    return None


def validate_upstream_url(url: str) -> str:
    """Validate that an upstream Brain URL is safe against SSRF, IMDS, octal/decimal IPs, and embedded credentials."""
    cleaned = str(url or "").strip()
    if not cleaned:
        raise ValueError("Upstream Brain URL is empty")
    if has_rfc3986_url_credentials(cleaned):
        raise ValueError("Upstream Brain URL must not contain embedded credentials")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported upstream scheme: {parsed.scheme!r}")
    # Delegate canonical RFC-1123 host, octal/decimal IPv4, IPv4-mapped IPv6, and AWS IPv6 IMDS checks to meshworks.
    validate_endpoint_url(cleaned)
    host = (parsed.hostname or "").strip().lower().strip("[]").rstrip(".")
    if host in _BLOCKED_METADATA_HOSTS:
        raise ValueError(f"Upstream Brain host '{host}' is blocked by metadata SSRF policy")
    try:
        ip = ipaddress.ip_address(host)
        unwrapped = getattr(ip, "ipv4_mapped", None) or ip
        if str(unwrapped) in _BLOCKED_METADATA_HOSTS or unwrapped.is_link_local or unwrapped.is_unspecified or unwrapped.is_multicast:
            raise ValueError(f"Upstream Brain IP '{host}' is blocked by network policy")
    except ValueError as exc:
        if "blocked by network policy" in str(exc):
            raise
    return cleaned.rstrip("/")


def get_brain_api_url(environ: Mapping[str, str] | None = None) -> str:
    """Resolve configured Omnibus/Brain API base URL, validating it if present."""
    env = environ if environ is not None else os.environ
    raw = str(env.get("OPSCRYER_OMNIBUS_API_URL") or env.get("OPSCRYER_BRAIN_API_URL") or "").strip()
    if not raw:
        return ""
    return validate_upstream_url(raw)


def get_brain_api_bearer_token(environ: Mapping[str, str] | None = None) -> str:
    """Read Omnibus/Brain API bearer token from hot-reloaded token file or environment variable."""
    env = environ if environ is not None else os.environ
    token_file = str(env.get("OPSCRYER_OMNIBUS_API_TOKEN_FILE") or env.get("OPSCRYER_BRAIN_API_TOKEN_FILE") or "").strip()
    if token_file:
        path = Path(token_file)
        if path.is_file():
            mtime = path.stat().st_mtime
            with _TOKEN_CACHE_LOCK:
                if _TOKEN_CACHE["path"] == str(path) and _TOKEN_CACHE["mtime"] == mtime:
                    return str(_TOKEN_CACHE["token"])
            token = path.read_text(encoding="utf-8").strip()
            with _TOKEN_CACHE_LOCK:
                _TOKEN_CACHE["path"] = str(path)
                _TOKEN_CACHE["mtime"] = mtime
                _TOKEN_CACHE["token"] = token
            return token
    return str(env.get("OPSCRYER_OMNIBUS_API_TOKEN") or env.get("OPSCRYER_BRAIN_API_TOKEN") or "").strip()


def extract_brain_delegated_headers(
    incoming_headers: Mapping[str, str] | None,
) -> dict[str, str]:
    """Extract safe delegated OIDC/MLS headers to forward to Brain when authorized."""
    if not incoming_headers:
        return {}
    lowered = {str(k).lower(): str(v).strip() for k, v in incoming_headers.items() if v}
    forwarded: dict[str, str] = {}
    for header_name in ("x-opscryer-delegated-token", "x-forwarded-user", "x-forwarded-groups"):
        if header_name in lowered:
            # Strip control characters to prevent HTTP header injection.
            clean_val = lowered[header_name].replace("\r", "").replace("\n", "")
            if clean_val:
                forwarded[header_name] = clean_val
    return forwarded


def proxy_brain_json_request(
    path: str,
    *,
    method: str = "GET",
    payload: Mapping[str, Any] | None = None,
    query_params: Mapping[str, str] | None = None,
    incoming_headers: Mapping[str, str] | None = None,
    timeout: float = 5.0,
    environ: Mapping[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Proxy a JSON request to the configured Brain API with SSRF & MLS response enforcement."""
    base_url = get_brain_api_url(environ=environ)
    if not base_url:
        return 503, {"error": "brain_not_configured", "detail": "OPSCRYER_BRAIN_API_URL is not set"}

    rel_path = "/" + str(path or "").lstrip("/")
    if ".." in rel_path.split("/"):
        return 400, {"error": "invalid_brain_path"}
    url = f"{base_url}{rel_path}"
    if query_params:
        url = f"{url}?{urllib.parse.urlencode(dict(query_params))}"

    headers: dict[str, str] = {"Accept": "application/json"}
    token = get_brain_api_bearer_token(environ=environ)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    headers.update(extract_brain_delegated_headers(incoming_headers))

    data: bytes | None = None
    verb = str(method or "GET").upper()
    if payload is not None:
        data = json.dumps(dict(payload)).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=verb)
    try:
        status, _, raw_body = urlopen_with_retry(
            req,
            timeout=timeout,
            max_retries=1,
            max_bytes=MAX_BRAIN_RESPONSE_BYTES,
            allow_redirects=False,
        )
    except urllib.error.HTTPError as exc:
        return int(exc.code), {"error": "brain_upstream_http_error", "status": int(exc.code)}
    except Exception:
        return 502, {"error": "brain_upstream_unreachable"}

    try:
        parsed = json.loads(raw_body.decode("utf-8")) if raw_body else {}
    except ValueError:
        return 502, {"error": "brain_invalid_json"}

    if not isinstance(parsed, dict):
        parsed = {"data": parsed}
    filtered = filter_gateway_json_payload_by_mls(parsed, environ=environ)
    return status, filtered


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
