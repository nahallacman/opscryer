# SPDX-License-Identifier: Apache-2.0
"""HTTP gateway Host allowlist, POST CSRF/Bearer guards, and Backstage-ready fail-closed CSP."""

from __future__ import annotations

from collections.abc import Mapping
import hmac
import ipaddress
import os
from typing import Any
from urllib.parse import urlsplit

from opscryer.security.host_snapshot import normalize_origin


MAX_REQUEST_BODY_BYTES = 1_048_576  # 1 MiB strict POST request cap

_PERMITTED_GATEWAY_IP_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
)


def _permitted_host_suffixes(environ: Mapping[str, str] | None = None) -> tuple[str, ...]:
    env = environ if environ is not None else os.environ
    defaults = [".cluster.local", ".internal", ".local"]
    raw_extra = str(env.get("OPSCRYER_ALLOWED_HOST_SUFFIXES", "") or "").strip()
    if raw_extra:
        for item in raw_extra.split(","):
            cleaned = item.strip().lower()
            if cleaned:
                defaults.append(cleaned if cleaned.startswith(".") else f".{cleaned}")
    return tuple(dict.fromkeys(defaults))


def is_permitted_gateway_host(
    raw_host: str,
    *,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """Allow loopback, RFC1918 private IPs, cluster/local DNS suffixes, or configured hosts."""
    env = environ if environ is not None else os.environ
    text = str(raw_host or "").strip()
    if (
        not text
        or any(ch in text for ch in ("@", "/", "?", "#", "\\"))
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in text)
    ):
        return False
    try:
        parsed = urlsplit(f"http://{text}")
        _ = parsed.port
    except ValueError:
        return False
    if parsed.path or parsed.query or parsed.fragment or parsed.username is not None or parsed.password is not None:
        return False
    host_only = (parsed.hostname or "").strip().lower().strip("[]")
    if not host_only or host_only.endswith("."):
        return False
    if host_only == "localhost" or any(
        host_only == suffix.lstrip(".") or host_only.endswith(suffix)
        for suffix in _permitted_host_suffixes(env)
    ):
        return True
    extra_raw = str(env.get("OPSCRYER_ALLOWED_HOSTS", "") or "").strip()
    if extra_raw:
        extra_hosts = {item.strip().lower() for item in extra_raw.split(",") if item.strip()}
        if host_only in extra_hosts:
            return True
    try:
        addr = ipaddress.ip_address(host_only)
    except ValueError:
        return False
    # Permit loopback, RFC1918 IPv4, or IPv6 ULA literals; block public/IMDS/multicast/unspecified.
    return any(addr in net for net in _PERMITTED_GATEWAY_IP_NETWORKS)


def _normalize_host_port(netloc: str, scheme: str = "http") -> str | None:
    text = str(netloc or "").strip()
    if not text or any(ch in text for ch in ("@", "/", "?", "#", "\\")):
        return None
    try:
        parsed = urlsplit(f"{scheme}://{text}")
        port = parsed.port
    except ValueError:
        return None
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return None
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default_port = 443 if scheme.lower() == "https" else 80
    return host if (port is None or port == default_port) else f"{host}:{port}"


def _header_get(headers: Any, name: str) -> str:
    if headers is None:
        return ""
    if hasattr(headers, "get"):
        direct = headers.get(name)
        if direct is not None:
            return str(direct)
        low_direct = headers.get(name.lower())
        if low_direct is not None:
            return str(low_direct)
    if hasattr(headers, "items"):
        target = name.lower()
        for k, v in headers.items():
            if str(k).lower() == target and v is not None:
                return str(v)
    return ""


def _get_api_auth_token(environ: Mapping[str, str] | None = None) -> str:
    env = environ if environ is not None else os.environ
    val = str(env.get("OPSCRYER_API_TOKEN") or "").strip()
    if not val or any(ch in val for ch in ("\r", "\n", "\x00")):
        return ""
    return val


def validate_post_request_security(
    headers: Any,
    *,
    environ: Mapping[str, str] | None = None,
) -> tuple[bool, int, str]:
    """Enforce optional Bearer auth, Sec-Fetch-Site, Origin == Host, and application/json Content-Type."""
    env = environ if environ is not None else os.environ
    authenticated_by_token = False
    expected_token = _get_api_auth_token(env)
    if expected_token:
        raw_auth = _header_get(headers, "Authorization").strip()
        parts = raw_auth.split(None, 1)
        if (
            len(parts) != 2
            or parts[0].lower() != "bearer"
            or not parts[1].strip()
            or not hmac.compare_digest(parts[1].strip().encode("utf-8"), expected_token.encode("utf-8"))
        ):
            return False, 401, "Unauthorized: valid bearer token required"
        authenticated_by_token = True

    fetch_site = _header_get(headers, "Sec-Fetch-Site").strip().lower()
    if fetch_site and fetch_site not in {"same-origin", "none"}:
        return False, 403, "Cross-site POST request blocked"

    host_header = _header_get(headers, "Host").strip()
    origin = _header_get(headers, "Origin").strip()
    referer = _header_get(headers, "Referer").strip()
    require_origin = str(env.get("OPSCRYER_REQUIRE_POST_ORIGIN", "") or "").strip().lower() in {
        "1", "true", "yes", "on"
    }

    if origin:
        if origin.lower() == "null":
            return False, 403, "Null origin POST request blocked"
        try:
            parsed = urlsplit(origin)
            _ = parsed.port
        except ValueError:
            return False, 403, "Malformed Origin header blocked"
        # Reject non-HTTP schemes, credentials, paths/queries, unpermitted hosts, or Origin != Host.
        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.netloc
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
            or not is_permitted_gateway_host(parsed.netloc, environ=env)
        ):
            return False, 403, "Cross-origin POST request blocked"
        if host_header:
            origin_hp = _normalize_host_port(parsed.netloc, parsed.scheme)
            host_hp = _normalize_host_port(host_header, parsed.scheme)
            if not origin_hp or not host_hp or origin_hp != host_hp:
                return False, 403, "Origin/Host mismatch POST request blocked"
    elif referer:
        try:
            parsed_ref = urlsplit(referer)
            _ = parsed_ref.port
        except ValueError:
            return False, 403, "Malformed Referer header blocked"
        if (
            parsed_ref.scheme.lower() not in {"http", "https"}
            or not parsed_ref.netloc
            or parsed_ref.username is not None
            or parsed_ref.password is not None
            or not is_permitted_gateway_host(parsed_ref.netloc, environ=env)
        ):
            return False, 403, "Cross-origin POST request blocked"
        if host_header:
            ref_hp = _normalize_host_port(parsed_ref.netloc, parsed_ref.scheme)
            host_hp = _normalize_host_port(host_header, parsed_ref.scheme)
            if not ref_hp or not host_hp or ref_hp != host_hp:
                return False, 403, "Referer/Host mismatch POST request blocked"
    elif require_origin and not authenticated_by_token:
        return False, 403, "Origin or Referer header required for POST requests"

    if require_origin and fetch_site == "none" and not origin and not authenticated_by_token:
        return False, 403, "Origin header required for POST requests"

    raw_len = _header_get(headers, "Content-Length").strip()
    has_non_empty_body = bool(_header_get(headers, "Transfer-Encoding").strip())
    if raw_len:
        try:
            content_len = int(raw_len)
            if content_len > MAX_REQUEST_BODY_BYTES:
                return False, 413, "Request payload exceeds 1 MiB limit"
            has_non_empty_body = has_non_empty_body or content_len > 0
        except ValueError:
            has_non_empty_body = True

    raw_ct = _header_get(headers, "Content-Type").strip()
    if raw_ct:
        mime = raw_ct.split(";")[0].strip().lower()
        if mime != "application/json":
            return False, 415, "Unsupported Media Type: application/json required"
    elif has_non_empty_body:
        return False, 415, "Unsupported Media Type: application/json required"
    return True, 200, ""


def resolve_allowed_frame_ancestors(
    *,
    environ: Mapping[str, str] | None = None,
) -> tuple[list[str], bool]:
    """Resolve validated CSP ``frame-ancestors`` origins from env, failing closed on any unsafe token.

    Prefers ``OPSCRYER_ALLOWED_FRAME_ANCESTORS`` and falls back to legacy
    ``OPSCRYER_FRAME_ANCESTORS``. Any wildcard (``*``), ``null``, non-HTTP(S)
    scheme, embedded credential, semicolon, or invalid origin causes the entire
    policy to fail closed to ``(["'none'"], False)``.
    """
    env = environ if environ is not None else os.environ
    raw = str(env.get("OPSCRYER_ALLOWED_FRAME_ANCESTORS", "") or "").strip()
    if not raw:
        raw = str(env.get("OPSCRYER_FRAME_ANCESTORS", "") or "").strip()
    if not raw:
        return ["'none'"], False
    if ";" in raw or "*" in raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return ["'none'"], False

    tokens = [tok.strip() for tok in raw.replace(",", " ").split() if tok.strip()]
    if not tokens:
        return ["'none'"], False

    validated: list[str] = []
    for token in tokens:
        low = token.lower()
        if low == "'none'":
            return ["'none'"], False
        if low == "'self'":
            if "'self'" not in validated:
                validated.append("'self'")
            continue
        normalized = normalize_origin(token)
        # Fail closed on the entire directive if ANY configured token is invalid or unsafe.
        if not normalized:
            return ["'none'"], False
        if normalized not in validated:
            validated.append(normalized)
    if not validated:
        return ["'none'"], False
    return validated, True


def build_content_security_policy(
    *,
    is_html: bool = False,
    environ: Mapping[str, str] | None = None,
) -> tuple[str, bool]:
    """Build strict zero-inline CSP header and return ``(csp_value, has_custom_frame_ancestors)``."""
    ancestors, has_custom = resolve_allowed_frame_ancestors(environ=environ)
    frame_directive = "frame-ancestors " + " ".join(ancestors)
    if is_html:
        directives = [
            "default-src 'self'",
            "script-src 'self'",
            "style-src 'self'",
            "img-src 'self' data:",
            "connect-src 'self'",
            "font-src 'self'",
            "object-src 'none'",
            "base-uri 'none'",
            "form-action 'self'",
            frame_directive,
        ]
    else:
        directives = [
            "default-src 'self'",
            "script-src 'none'",
            "style-src 'none'",
            "img-src 'none'",
            "connect-src 'self'",
            "font-src 'none'",
            "object-src 'none'",
            "base-uri 'none'",
            "form-action 'self'",
            frame_directive,
        ]
    return "; ".join(directives), has_custom


def build_security_headers(
    *,
    is_html: bool = False,
    is_api_json: bool = False,
    environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return canonical HTTP security headers; omit X-Frame-Options ONLY when frame-ancestors is configured."""
    csp, has_custom_ancestors = build_content_security_policy(is_html=is_html, environ=environ)
    headers: dict[str, str] = {
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "Content-Security-Policy": csp,
    }
    if not has_custom_ancestors:
        headers["X-Frame-Options"] = "DENY"
    if is_api_json:
        headers["Cache-Control"] = "no-store"
        headers["Vary"] = "Origin, Authorization, X-Brain-Delegated-Tokens"
    return headers


__all__ = [
    "MAX_REQUEST_BODY_BYTES",
    "build_content_security_policy",
    "build_security_headers",
    "is_permitted_gateway_host",
    "resolve_allowed_frame_ancestors",
    "validate_post_request_security",
]
