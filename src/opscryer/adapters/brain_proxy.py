# SPDX-License-Identifier: Apache-2.0
"""SSRF-hardened Omnibus/Brain API proxy with token file hot-reload and MLS response filtering."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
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
_MAX_DELEGATED_HEADER_LEN = 4096
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)
_IPV4_THIS_NETWORK = ipaddress.ip_network("0.0.0.0/8")
_IPV6_V4COMPAT_NET = ipaddress.ip_network("::/96")
_IPV6_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")
_IPV6_NAT64_LOCAL_NET = ipaddress.ip_network("64:ff9b:1::/48")
_IPV6_SIIT_NET = ipaddress.ip_network("::ffff:0:0:0/96")
_AWS_IPV6_IMDS = ipaddress.IPv6Address("fd00:ec2::254")
_IPV6_UNSPECIFIED = ipaddress.IPv6Address("::")
_IPV6_LOOPBACK = ipaddress.IPv6Address("::1")
_NUMERIC_OBFUSCATED_IP_RE = re.compile(
    r"^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[0-9]+)(?:\.(?:0[xX][0-9a-fA-F]+|0[0-7]*|[0-9]+)){0,3}$"
)
_ALLOWED_PROXY_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"})
_DELEGATED_TOKEN_HEADERS: tuple[str, ...] = (
    "x-omnibus-delegated-token",
    "x-opscryer-delegated-token",
    "x-brain-delegated-token",
)
_TOKEN_CACHE_LOCK = threading.Lock()
_TOKEN_CACHE: dict[str, Any] = {"path": "", "mtime": 0.0, "token": ""}


class LiveTruthSourceUnavailableError(RuntimeError):
    """Raised in truth mode when the configured Live Omnibus API cannot supply an authenticated catalog."""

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
    """Fetch the live Omnibus/Brain catalog, failing closed when OPSCRYER_TRUTH_MODE=1."""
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
            reason = f"Authentication required for Live Omnibus API access (HTTP {status})"
        else:
            reason = f"Live Omnibus API returned HTTP {status}"
        raise LiveTruthSourceUnavailableError(
            f"Live Truth Source Unreachable: {reason} — synthetic demo data is NOT substituted "
            "(append ?demo=1 only for offline demo preview).",
            status_code=503,
            upstream_status=status,
        )
    return None


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP literal or any IPv6-embedded IPv4 address targets IMDS, link-local, or unspecified ranges."""
    if isinstance(ip_obj, ipaddress.IPv4Address):
        # Block cloud IMDS, RFC 1122 0.0.0.0/8, link-local 169.254/16, multicast, and reserved IPv4 ranges.
        return bool(
            str(ip_obj) in _BLOCKED_METADATA_HOSTS
            or ip_obj in _IPV4_THIS_NETWORK
            or ip_obj.is_link_local
            or ip_obj.is_unspecified
            or ip_obj.is_multicast
            or ip_obj.is_reserved
        )
    # Block AWS IPv6 IMDS, IPv6 link-local fe80::/10, unspecified ::, and multicast ff00::/8.
    if ip_obj == _AWS_IPV6_IMDS or ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
        return True
    embedded_v4: list[ipaddress.IPv4Address] = []
    if ip_obj.ipv4_mapped is not None:
        embedded_v4.append(ip_obj.ipv4_mapped)
    if ip_obj.sixtofour is not None:
        embedded_v4.append(ip_obj.sixtofour)
    if ip_obj.teredo is not None:
        embedded_v4.extend(ip_obj.teredo)
    # Extract tail IPv4 from deprecated v4-compatible (excluding :: and ::1), NAT64, and SIIT prefixes.
    is_v4_compat = ip_obj in _IPV6_V4COMPAT_NET and ip_obj not in (_IPV6_UNSPECIFIED, _IPV6_LOOPBACK)
    if is_v4_compat or ip_obj in _IPV6_NAT64_NET or ip_obj in _IPV6_NAT64_LOCAL_NET or ip_obj in _IPV6_SIIT_NET:
        embedded_v4.append(ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF))
    return any(_is_blocked_ip(v4) for v4 in embedded_v4)


def validate_upstream_url(url: str) -> str:
    """Validate that an upstream Brain URL is safe against SSRF, IMDS, octal/decimal IPs, and embedded credentials."""
    cleaned = str(url or "").strip()
    if not cleaned:
        raise ValueError("Upstream Brain URL is empty")
    # Reject control characters, whitespace, non-ASCII, or backslashes that enable request splitting or parser drift.
    if "\\" in cleaned or any(ch.isspace() or ord(ch) < 32 or ord(ch) >= 127 for ch in cleaned):
        raise ValueError("Upstream Brain URL contains disallowed characters")
    if has_rfc3986_url_credentials(cleaned):
        raise ValueError("Upstream Brain URL must not contain embedded credentials")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported upstream scheme: {parsed.scheme!r}")
    if parsed.fragment:
        raise ValueError("Upstream Brain URL must not contain a fragment")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Upstream Brain URL contains an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Upstream Brain URL port out of valid range")

    host = (parsed.hostname or "").strip().lower().strip("[]").rstrip(".")
    # Reject empty hosts, IPv6 zone IDs/percent-escapes, and known cloud metadata hostnames or subdomains.
    if (
        not host
        or "%" in host
        or host in _BLOCKED_METADATA_HOSTS
        or host.endswith(".metadata.google.internal")
        or host.endswith(".metadata.goog")
    ):
        raise ValueError(f"Upstream Brain host '{host}' is blocked by metadata SSRF policy")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if _is_blocked_ip(ip):
            raise ValueError(f"Upstream Brain IP '{host}' is blocked by network policy")
    elif _NUMERIC_OBFUSCATED_IP_RE.fullmatch(host):
        raise ValueError(f"Upstream Brain host '{host}' uses disallowed numeric/octal/hex IP notation")

    # Delegate canonical RFC-1123 host, octal/decimal IPv4, IPv4-mapped IPv6, and AWS IPv6 IMDS checks to meshworks.
    validate_endpoint_url(cleaned)
    return cleaned.rstrip("/")


def get_brain_api_url(environ: Mapping[str, str] | None = None) -> str:
    """Resolve configured Omnibus API base URL (with legacy Brain fallback), validating it if present."""
    env = environ if environ is not None else os.environ
    raw = str(env.get("OPSCRYER_OMNIBUS_API_URL") or "").strip() or str(env.get("OPSCRYER_BRAIN_API_URL") or "").strip()
    if not raw:
        return ""
    validated = validate_upstream_url(raw)
    if urllib.parse.urlparse(validated).query:
        raise ValueError("Upstream Omnibus/Brain base URL must not contain query parameters")
    return validated


def _sanitize_bearer_token(raw: str) -> str:
    token = str(raw or "").strip()
    # Fail closed on any token containing whitespace or ASCII control/non-ASCII characters.
    if not token or any(ch.isspace() or ord(ch) < 32 or ord(ch) >= 127 for ch in token):
        return ""
    return token


def _read_token_file(token_file: str) -> str | None:
    if not token_file:
        return None
    path = Path(token_file)
    if not path.is_file():
        return None
    mtime = path.stat().st_mtime
    with _TOKEN_CACHE_LOCK:
        if _TOKEN_CACHE["path"] == str(path) and _TOKEN_CACHE["mtime"] == mtime:
            return str(_TOKEN_CACHE["token"])
    token = _sanitize_bearer_token(path.read_text(encoding="utf-8"))
    with _TOKEN_CACHE_LOCK:
        _TOKEN_CACHE["path"] = str(path)
        _TOKEN_CACHE["mtime"] = mtime
        _TOKEN_CACHE["token"] = token
    return token


def get_brain_api_bearer_token(environ: Mapping[str, str] | None = None) -> str:
    """Read Omnibus (or legacy Brain) API bearer token from hot-reloaded token file or env var."""
    env = environ if environ is not None else os.environ
    for file_key, env_key in (
        ("OPSCRYER_OMNIBUS_API_TOKEN_FILE", "OPSCRYER_OMNIBUS_API_TOKEN"),
        ("OPSCRYER_BRAIN_API_TOKEN_FILE", "OPSCRYER_BRAIN_API_TOKEN"),
    ):
        from_file = _read_token_file(str(env.get(file_key) or "").strip())
        if from_file is not None:
            return from_file
        raw_env = str(env.get(env_key) or "")
        if raw_env.strip():
            return _sanitize_bearer_token(raw_env)
    return ""


def _is_safe_delegated_header_value(raw_value: str, *, allow_spaces: bool) -> str | None:
    """Validate an incoming delegated header value; return cleaned value or None on control/CRLF injection."""
    # Reject raw CR/LF/NUL before stripping so trailing CRLF injection attempts fail closed.
    if "\r" in raw_value or "\n" in raw_value or "\x00" in raw_value:
        return None
    cleaned = raw_value.strip()
    if not cleaned or len(cleaned) > _MAX_DELEGATED_HEADER_LEN:
        return None
    for ch in cleaned:
        code = ord(ch)
        if code < 32 or code >= 127:
            return None
        if not allow_spaces and ch.isspace():
            return None
    return cleaned


def extract_brain_delegated_headers(
    incoming_headers: Mapping[str, str] | None,
) -> dict[str, str]:
    """Extract safe delegated OIDC/MLS headers to forward to Omnibus/Brain when authorized."""
    if not incoming_headers:
        return {}
    lowered = {str(k).lower(): str(v) for k, v in incoming_headers.items() if v is not None}
    forwarded: dict[str, str] = {}
    # Resolve delegated token in priority order (Omnibus -> OpsCryer -> legacy Brain); fail closed on injection.
    for token_header in _DELEGATED_TOKEN_HEADERS:
        if token_header in lowered:
            clean_tok = _is_safe_delegated_header_value(lowered[token_header], allow_spaces=False)
            if clean_tok:
                forwarded["x-omnibus-delegated-token"] = clean_tok
                forwarded["x-opscryer-delegated-token"] = clean_tok
                forwarded["x-brain-delegated-token"] = clean_tok
            break
    for header_name in ("x-forwarded-user", "x-forwarded-groups"):
        if header_name in lowered:
            clean_val = _is_safe_delegated_header_value(lowered[header_name], allow_spaces=True)
            if clean_val:
                forwarded[header_name] = clean_val
    return forwarded


def _is_safe_brain_rel_path(rel_path: str) -> bool:
    """Return True iff ``rel_path`` is a clean relative API path with zero traversal, smuggling, or control chars."""
    # Reject raw control chars, whitespace, backslashes, or query/fragment smuggling markers.
    if any(ch in rel_path for ch in ("\\", "?", "#", "@")) or any(
        ch.isspace() or ord(ch) < 32 or ord(ch) >= 127 for ch in rel_path
    ):
        return False
    decoded = rel_path
    for _ in range(3):
        if any(seg in (".", "..") for seg in decoded.split("/")):
            return False
        if "\\" in decoded or any(ord(ch) < 32 or ord(ch) >= 127 for ch in decoded):
            return False
        nxt = urllib.parse.unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    if urllib.parse.unquote(decoded) != decoded:
        return False
    return True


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
    """Proxy a JSON request to the configured Live Omnibus/Brain API with SSRF & MLS response enforcement."""
    base_url = get_brain_api_url(environ=environ)
    if not base_url:
        return 503, {
            "error": "brain_not_configured",
            "detail": "OPSCRYER_OMNIBUS_API_URL (or legacy OPSCRYER_BRAIN_API_URL) is not set for Live Omnibus API access",
        }

    verb = str(method or "GET").strip().upper()
    if verb not in _ALLOWED_PROXY_METHODS:
        return 400, {"error": "invalid_brain_method"}

    rel_path = "/" + str(path or "").lstrip("/")
    if not _is_safe_brain_rel_path(rel_path):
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
