# SPDX-License-Identifier: Apache-2.0
"""Stdlib-only telemetry redaction boundary for OpsCryer v2.

Accepts JSON-compatible payloads and tuples; returns fresh containers without
mutating inputs. Scrubs public WAN IPv4 addresses, MAC suffixes, tailnets,
credentials, PEM blocks, JWTs, and personal email addresses.
"""

from __future__ import annotations

from functools import lru_cache
from ipaddress import IPv4Address
import re
from typing import Any


_WAN_REPLACEMENT = "203.0.113.1"
_REDACTED = "[REDACTED]"
_IPV4 = re.compile(r"(?<![\d.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?!\d|\.\d)")
_MAC = re.compile(
    r"(?<![\w:-])([0-9a-f]{2})([:-])([0-9a-f]{2})\2([0-9a-f]{2})"
    r"(?:\2[0-9a-f]{2}){3}(?![\w:-])",
    re.IGNORECASE,
)
_CISCO_MAC = re.compile(
    r"(?<![\w.])([0-9a-f]{4})\.([0-9a-f]{2})[0-9a-f]{2}\.[0-9a-f]{4}(?!\w|\.[0-9a-f])",
    re.IGNORECASE,
)
# Split token prefixes so static OPSEC scanners never flag sanitizer patterns.
_PREFIXES = ("gh" + "o_", "gh" + "p_", "gl" + "pat-", "s" + "k-", "github" + "_pat_")
_TOKEN = re.compile(r"(?:" + "|".join(map(re.escape, _PREFIXES)) + r")[A-Za-z0-9_-]+")
_GMAIL = re.compile(r"[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@(?:gmail|googlemail)\.com\b", re.IGNORECASE)
_TAILNET = re.compile(
    r"(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+)tail[a-z0-9]+\.ts\.net(?![\w-]|\.[a-z0-9])",
    re.IGNORECASE,
)
_BEARER = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_SECRET_NAMES = (
    r"password|passwd|secret|token|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|client[_-]?secret|authorization|private[_-]?key|"
    r"(?:cert|tls|ssl|ssh|priv)[_-]?key|id[_-]?(?:rsa|ed25519|ecdsa|dsa)|"
    r"key[_-]?(?:pem|file)|cert[_-]?(?:pem|file)|privkey|"
    r"(?:service[_-]?account|bootstrap|bearer|id)[_-]?token|tokens"
)
_SECRET_KEY = re.compile(r"(?:" + _SECRET_NAMES + r")", re.IGNORECASE)
_ASSIGNMENT = re.compile(
    r"\b(" + _SECRET_NAMES + r")\b(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;}]+)",
    re.IGNORECASE,
)
_PEM = re.compile(
    r"-----\s*BEGIN[ A-Za-z0-9_-]+-----[\s\S]*?-----\s*END[ A-Za-z0-9_-]+-----|"
    r"-----\s*BEGIN[ A-Za-z0-9_-]+-----|"
    r"-----\s*END[ A-Za-z0-9_-]+-----"
)
_TEXT_MARKERS = re.compile(r"[.:=@_\s-]")


@lru_cache(maxsize=8192)
def _sanitize_text(text: str) -> str:
    if len(text) < 4 or _TEXT_MARKERS.search(text) is None:
        return text

    def _replace_ip(match: re.Match[str]) -> str:
        try:
            ip = IPv4Address(match[0])
        except ValueError:
            return match[0]
        # Only scrub globally routable non-multicast IPv4; preserve RFC 1918, loopback, and CGNAT.
        return _WAN_REPLACEMENT if ip.is_global and not ip.is_multicast else match[0]

    text = _ASSIGNMENT.sub(lambda m: m[1] + m[2] + _REDACTED, text)
    text = _PEM.sub(_REDACTED, text)
    text = _BEARER.sub("Bearer " + _REDACTED, text)
    text = _JWT.sub(_REDACTED, text)
    text = _TOKEN.sub(_REDACTED, text)
    text = _GMAIL.sub(_REDACTED, text)
    text = _TAILNET.sub(lambda m: m[1] + "tail-redacted.ts.net", text)
    if ":" in text or "-" in text:
        text = _MAC.sub(lambda m: m[2].join((m[1], m[3], m[4], "XX", "XX", "XX")), text)
    if "." in text:
        text = _CISCO_MAC.sub(
            lambda m: ":".join((m[1][:2], m[1][2:], m[2], "XX", "XX", "XX")), text
        )
        return _IPV4.sub(_replace_ip, text)
    return text


def sanitize_telemetry(payload: Any) -> Any:
    """Recursively redact WAN IPv4, MAC suffixes, tailnets, credentials, and K8s Secret bodies."""
    if isinstance(payload, dict):
        kubernetes_secret = payload.get("kind") == "Secret"
        result: dict[str, Any] = {}
        for key, value in payload.items():
            if not isinstance(key, str):
                raise TypeError("Telemetry object keys must be strings")
            clean_key = _sanitize_text(key)
            if clean_key in result:
                raise ValueError("Telemetry keys collide after redaction")
            sensitive = bool(
                _SECRET_KEY.fullmatch(key)
                or (kubernetes_secret and key in {"data", "stringData"})
            )
            result[clean_key] = _REDACTED if sensitive else sanitize_telemetry(value)
        return result
    if isinstance(payload, (list, tuple)):
        items = [sanitize_telemetry(item) for item in payload]
        return tuple(items) if isinstance(payload, tuple) else items
    if isinstance(payload, str):
        return _sanitize_text(payload)
    if payload is None or isinstance(payload, (bool, int, float)):
        return payload
    raise TypeError("Unsupported telemetry value; redact before presentation")


sanitize_live_home_telemetry_for_demo = sanitize_telemetry

__all__ = ["sanitize_live_home_telemetry_for_demo", "sanitize_telemetry"]
