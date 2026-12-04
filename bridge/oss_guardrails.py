# SPDX-License-Identifier: Apache-2.0
"""OSS architectural guardrails for OpsCryer spatial and topology graphs.

Enforces two non-bypassable invariants before emitting or persisting graph data:
1. RFC-3986 URL Credential Sanitization: strips ``userinfo@`` from remote URLs
   (``http://``, ``https://``, ``git+http(s)://``, ``git://``, credentialed
   ``ssh://``, and database/broker URIs) so credentials never enter graph nodes,
   edges, summaries, or control-plane links.
2. Vault-Ref-Only Graph Secret Hygiene: rejects raw secret literals and allows
   only opaque secret references using approved URI schemes
   (``vault://``, ``openbao://``, ``gitlab-ci-var://``, ``k8s-secret://``).
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit


ALLOWED_SECRET_REF_SCHEMES: tuple[str, ...] = (
    "vault://",
    "openbao://",
    "gitlab-ci-var://",
    "k8s-secret://",
)

REDACTED_MARKER = "[REDACTED]"


class SecretHygieneError(ValueError):
    """Raised when raw secret literals or unsupported secret references appear in a graph."""


class UrlCredentialLeakError(ValueError):
    """Raised when an unsanitized RFC-3986 URL contains embedded userinfo credentials."""


_ALWAYS_STRIP_USERINFO_SCHEMES = frozenset(
    {
        "http",
        "https",
        "git",
        "git+http",
        "git+https",
        "ws",
        "wss",
        "ftp",
        "ftps",
    }
)

_SSH_SCHEMES = frozenset({"ssh", "git+ssh", "sftp"})

_OPAQUE_SECRET_SCHEME_NAMES = frozenset(
    scheme[:-3] for scheme in ALLOWED_SECRET_REF_SCHEMES
)

# Split credential prefixes so static OPSEC scanners never flag guardrail source code.
_RAW_TOKEN_PREFIXES = (
    "gh" + "o_",
    "gh" + "p_",
    "gh" + "u_",
    "gh" + "s_",
    "gh" + "r_",
    "github" + "_pat_",
    "gl" + "pat-",
    "gl" + "ptt-",
    "s" + "k-",
    "hv" + "s.",
    "xox" + "b-",
    "xox" + "p-",
)
_RAW_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:" + "|".join(map(re.escape, _RAW_TOKEN_PREFIXES)) + r")[A-Za-z0-9_.-]{8,}"
)
_AWS_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])" + "AK" + "IA" + r"[0-9A-Z]{16}(?![A-Za-z0-9])"
)
_PEM_KEY_RE = re.compile(
    r"-----" + "BEGIN " + r"(?:[A-Z0-9 ]+ )?" + "PRIVATE " + r"KEY-----"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER_LITERAL_RE = re.compile(r"\bBearer\s+([^\s,;\"']+)", re.IGNORECASE)
_SECRET_ASSIGNMENT_RE = re.compile(
    r"\b(?:password|passwd|client_secret|api_key|access_token|private_key|secret)\b"
    r"\s*[:=]\s*[\"']?([^\s,;\"']+)[\"']?",
    re.IGNORECASE,
)

_EMBEDDED_URI_RE = re.compile(
    r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>]+"
)
_SCP_CREDENTIAL_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])([A-Za-z0-9._-]+:[^\s@/:]+)@([A-Za-z0-9.-]+:[A-Za-z0-9._/-]+)"
)
_TRAILING_PUNCT = ".,;:!?)]}"

_OPAQUE_REF_KEYS = frozenset(
    {
        "secret_ref",
        "vault_ref",
        "openbao_ref",
        "credential_ref",
        "token_ref",
        "api_key_ref",
        "auth_ref",
        "password_ref",
    }
)

_OPAQUE_REF_COLLECTION_KEYS = frozenset(
    {
        "secret_refs",
        "vault_refs",
        "openbao_refs",
        "credential_refs",
    }
)

_STRICT_SECRET_KEYS = frozenset(
    {
        "secret",
        "secrets",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "client_secret",
        "private_key",
        "privkey",
        "bearer_token",
        "id_token",
        "bootstrap_token",
        "service_account_token",
    }
)

_TOKEN_SECRET_KEYS = frozenset(
    {
        "token",
        "tokens",
        "authorization",
    }
)

_URL_KEYS = frozenset(
    {
        "primary_url",
        "web_url",
        "url",
        "remote_url",
        "repo_url",
        "git_url",
        "source_url",
        "clone_url",
        "http_url_to_repo",
        "target_url",
        "homepage",
        "uri",
    }
)

_URL_COLLECTION_KEYS = frozenset(
    {
        "urls",
        "control_plane_urls",
        "remote_urls",
    }
)


def contains_raw_secret_literal(text: str) -> bool:
    """Return True if ``text`` embeds a known raw credential token, key block, or assignment."""
    if not isinstance(text, str) or not text or text == REDACTED_MARKER:
        return False
    if _RAW_TOKEN_RE.search(text) is not None:
        return True
    if _AWS_KEY_RE.search(text) is not None:
        return True
    if _PEM_KEY_RE.search(text) is not None:
        return True
    if _JWT_RE.search(text) is not None:
        return True
    for match in _BEARER_LITERAL_RE.finditer(text):
        candidate = match.group(1)
        if candidate != REDACTED_MARKER and not is_allowed_opaque_secret_ref(candidate):
            return True
    for match in _SECRET_ASSIGNMENT_RE.finditer(text):
        candidate = match.group(1)
        if candidate != REDACTED_MARKER and not is_allowed_opaque_secret_ref(candidate):
            return True
    return False


def is_allowed_opaque_secret_ref(value: Any) -> bool:
    """Return True only for well-formed opaque secret references in approved schemes."""
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped or stripped != value and ("\n" in value or "\r" in value):
        return False
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in stripped):
        return False
    matched_prefix = next(
        (prefix for prefix in ALLOWED_SECRET_REF_SCHEMES if stripped.startswith(prefix)),
        None,
    )
    if matched_prefix is None:
        return False
    remainder = stripped[len(matched_prefix) :]
    if not remainder or remainder.startswith("/"):
        return False
    authority = remainder.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if not authority or "@" in authority:
        return False
    if _RAW_TOKEN_RE.search(stripped) or _AWS_KEY_RE.search(stripped) or _PEM_KEY_RE.search(stripped) or _JWT_RE.search(stripped):
        return False
    return True


def validate_secret_ref(value: Any, *, field_name: str = "secret_ref") -> str:
    """Validate that ``value`` is an approved opaque secret reference; never echo raw secrets."""
    if not is_allowed_opaque_secret_ref(value):
        schemes = ", ".join(ALLOWED_SECRET_REF_SCHEMES)
        raise SecretHygieneError(
            f"Field '{field_name}' must use an opaque secret reference ({schemes}); "
            "raw secret literals and unapproved schemes are forbidden"
        )
    return str(value).strip()


def _validate_hostport(hostport: str) -> None:
    if not hostport or hostport.startswith(":"):
        raise UrlCredentialLeakError("RFC-3986 URL authority is missing a valid host")
    if hostport.startswith("["):
        end_bracket = hostport.find("]")
        if end_bracket <= 1:
            raise UrlCredentialLeakError("RFC-3986 IPv6 URL authority is malformed")


def sanitize_rfc3986_url(url: str) -> str:
    """Strip RFC-3986 ``userinfo@`` credentials from a remote URL while validating opaque refs."""
    if not isinstance(url, str):
        raise TypeError("URL must be a string")
    if not url:
        return url

    stripped = url.strip()
    lowered = stripped.lower()
    for scheme_name in _OPAQUE_SECRET_SCHEME_NAMES:
        if lowered.startswith(f"{scheme_name}://"):
            return validate_secret_ref(stripped, field_name="url")

    if "://" in stripped:
        try:
            parts = urlsplit(stripped)
        except ValueError as exc:
            raise UrlCredentialLeakError("Malformed RFC-3986 URL authority") from exc
        scheme_lower = parts.scheme.lower()
        netloc = parts.netloc
        if "@" in netloc:
            userinfo, _, hostport = netloc.rpartition("@")
            should_strip = False
            if scheme_lower in _ALWAYS_STRIP_USERINFO_SCHEMES:
                should_strip = True
            elif scheme_lower in _SSH_SCHEMES:
                if ":" in userinfo or userinfo != "git":
                    should_strip = True
            else:
                # Database, broker, or custom transport URIs carrying user:pass@ or non-empty userinfo.
                should_strip = True
            if should_strip:
                _validate_hostport(hostport)
                return urlunsplit((parts.scheme, hostport, parts.path, parts.query, parts.fragment))
        return stripped

    # Also scrub SCP-style git URLs that embed a password or token before @host:org/repo.git.
    scp_match = _SCP_CREDENTIAL_RE.fullmatch(stripped)
    if scp_match is not None:
        return f"git@{scp_match.group(2)}"

    return url


def sanitize_text_rfc3986_urls(text: str) -> str:
    """Sanitize all RFC-3986 URLs and credentialed SCP remotes embedded inside freeform text."""
    if not isinstance(text, str) or ("://" not in text and "@" not in text):
        return text

    def _replace_uri(match: re.Match[str]) -> str:
        raw_token = match.group(0)
        core = raw_token.rstrip(_TRAILING_PUNCT)
        trailing = raw_token[len(core) :]
        # Balance closing parens for Markdown links wrapping URLs in parentheses.
        while core.endswith(")") and core.count(")") > core.count("("):
            trailing = ")" + trailing
            core = core[:-1]
        return sanitize_rfc3986_url(core) + trailing

    updated = _EMBEDDED_URI_RE.sub(_replace_uri, text)
    if "@" in updated and ":" in updated:
        updated = _SCP_CREDENTIAL_RE.sub(r"git@\2", updated)
    return updated


def has_rfc3986_url_credentials(text: str) -> bool:
    """Return True if ``text`` contains any RFC-3986 or SCP remote URL with embedded credentials."""
    if not isinstance(text, str) or "@" not in text:
        return False
    try:
        return sanitize_text_rfc3986_urls(text) != text
    except UrlCredentialLeakError:
        return True


def _validate_ref_collection(value: Any, *, field_name: str) -> Any:
    if isinstance(value, (list, tuple)):
        cleaned = [validate_secret_ref(item, field_name=field_name) for item in value]
        return tuple(cleaned) if isinstance(value, tuple) else cleaned
    if isinstance(value, dict):
        return {
            str(k): validate_secret_ref(v, field_name=f"{field_name}.{k}")
            for k, v in value.items()
        }
    raise SecretHygieneError(f"Field '{field_name}' must be a list or mapping of opaque secret references")


def sanitize_and_validate_graph_payload(
    payload: Any,
    *,
    allow_redacted_marker: bool = True,
    strict_token_key: bool = True,
) -> Any:
    """Return a deep-sanitized copy of ``payload`` enforcing URL sanitization and Vault-ref hygiene.

    - Strips ``http(s)://userinfo@host`` (and credentialed git/transport URLs) everywhere.
    - Requires ``*_ref`` secret fields to use ``vault://``, ``openbao://``,
      ``gitlab-ci-var://``, or ``k8s-secret://`` opaque references.
    - Rejects raw secret literals in secret fields or freeform strings.
    """
    if isinstance(payload, dict):
        is_k8s_secret = payload.get("kind") == "Secret"
        out: dict[str, Any] = {}
        for raw_key, raw_val in payload.items():
            if not isinstance(raw_key, str):
                raise TypeError("Graph payload object keys must be strings")
            clean_key = sanitize_text_rfc3986_urls(raw_key)
            key_lower = clean_key.strip().lower()

            if key_lower in _OPAQUE_REF_KEYS:
                out[clean_key] = None if raw_val is None else validate_secret_ref(raw_val, field_name=clean_key)
                continue

            if key_lower in _OPAQUE_REF_COLLECTION_KEYS:
                out[clean_key] = None if raw_val is None else _validate_ref_collection(raw_val, field_name=clean_key)
                continue

            is_secret_field = (
                key_lower in _STRICT_SECRET_KEYS
                or (strict_token_key and key_lower in _TOKEN_SECRET_KEYS)
                or (is_k8s_secret and clean_key in {"data", "stringData"})
            )
            if is_secret_field:
                if allow_redacted_marker and raw_val == REDACTED_MARKER:
                    out[clean_key] = REDACTED_MARKER
                    continue
                if isinstance(raw_val, str) and is_allowed_opaque_secret_ref(raw_val):
                    out[clean_key] = validate_secret_ref(raw_val, field_name=clean_key)
                    continue
                raise SecretHygieneError(
                    f"Raw secret value in field '{clean_key}' is forbidden; "
                    f"use an opaque reference ({', '.join(ALLOWED_SECRET_REF_SCHEMES)})"
                )

            if key_lower in _URL_KEYS and isinstance(raw_val, str):
                sanitized_url = sanitize_rfc3986_url(raw_val)
                if contains_raw_secret_literal(sanitized_url):
                    raise SecretHygieneError(f"Raw secret literal detected in URL field '{clean_key}'")
                out[clean_key] = sanitized_url
                continue

            if key_lower in _URL_COLLECTION_KEYS and isinstance(raw_val, (list, tuple)):
                cleaned_urls = []
                for item in raw_val:
                    if isinstance(item, str):
                        s_url = sanitize_rfc3986_url(item)
                        if contains_raw_secret_literal(s_url):
                            raise SecretHygieneError(f"Raw secret literal detected in URL list '{clean_key}'")
                        cleaned_urls.append(s_url)
                    else:
                        cleaned_urls.append(
                            sanitize_and_validate_graph_payload(
                                item,
                                allow_redacted_marker=allow_redacted_marker,
                                strict_token_key=strict_token_key,
                            )
                        )
                out[clean_key] = tuple(cleaned_urls) if isinstance(raw_val, tuple) else cleaned_urls
                continue

            out[clean_key] = sanitize_and_validate_graph_payload(
                raw_val,
                allow_redacted_marker=allow_redacted_marker,
                strict_token_key=strict_token_key,
            )
        return out

    if isinstance(payload, (list, tuple)):
        items = [
            sanitize_and_validate_graph_payload(
                item,
                allow_redacted_marker=allow_redacted_marker,
                strict_token_key=strict_token_key,
            )
            for item in payload
        ]
        return tuple(items) if isinstance(payload, tuple) else items

    if isinstance(payload, str):
        if payload == REDACTED_MARKER:
            return payload
        if is_allowed_opaque_secret_ref(payload):
            return payload.strip()
        sanitized_str = sanitize_text_rfc3986_urls(payload)
        if contains_raw_secret_literal(sanitized_str):
            raise SecretHygieneError(
                "Raw secret literal detected in graph payload; only opaque secret references are permitted"
            )
        return sanitized_str

    return payload


def preserve_opaque_refs_across_telemetry_sanitize(
    payload: Any,
    sanitizer_fn: Any,
) -> Any:
    """Enforce RFC-3986 URL stripping and Vault-ref secret hygiene around ``telemetry_sanitizer``.

    1. Rejects raw secret literals in ``*_ref`` and strict secret fields immediately.
    2. Strips ``userinfo@`` from URLs before ``sanitizer_fn`` runs so ``user:token@host``
       becomes ``host`` cleanly rather than ``user:[REDACTED]@host``.
    3. Shields approved opaque secret references (``vault://``, ``openbao://``,
       ``gitlab-ci-var://``, ``k8s-secret://``) so ``telemetry_sanitizer`` preserves them.
    """
    shield_map: dict[str, str] = {}
    key_shield_map: dict[str, str] = {}

    def _shield_ref(ref_str: str, field_name: str) -> str:
        validated = validate_secret_ref(ref_str, field_name=field_name)
        placeholder = f"__OPSCRYER_OPAQUE_REF_{len(shield_map)}__"
        shield_map[placeholder] = validated
        return placeholder

    def _shield_key(key_name: str) -> str:
        placeholder = f"__opscryer_opaque_key_{len(key_shield_map)}__"
        key_shield_map[placeholder] = key_name
        return placeholder

    def _prepass(item: Any) -> Any:
        if isinstance(item, dict):
            is_k8s_secret = item.get("kind") == "Secret"
            prepared: dict[str, Any] = {}
            for k, v in item.items():
                if not isinstance(k, str):
                    # Let telemetry_sanitizer raise its canonical TypeError on non-string keys.
                    prepared[k] = v
                    continue
                clean_k = sanitize_text_rfc3986_urls(k)
                k_low = clean_k.strip().lower()
                if k_low in _OPAQUE_REF_KEYS:
                    prepared[_shield_key(clean_k)] = None if v is None else _shield_ref(v, clean_k)
                    continue
                if k_low in _OPAQUE_REF_COLLECTION_KEYS:
                    if v is None:
                        prepared[_shield_key(clean_k)] = None
                    elif isinstance(v, (list, tuple)):
                        vals = [_shield_ref(x, clean_k) for x in v]
                        prepared[_shield_key(clean_k)] = tuple(vals) if isinstance(v, tuple) else vals
                    elif isinstance(v, dict):
                        prepared[_shield_key(clean_k)] = {
                            str(sub_k): _shield_ref(sub_v, f"{clean_k}.{sub_k}")
                            for sub_k, sub_v in v.items()
                        }
                    else:
                        raise SecretHygieneError(
                            f"Field '{clean_k}' must be a list or mapping of opaque secret references"
                        )
                    continue
                if k_low in _STRICT_SECRET_KEYS or (is_k8s_secret and clean_k in {"data", "stringData"}):
                    if v == REDACTED_MARKER:
                        prepared[clean_k] = REDACTED_MARKER
                        continue
                    if isinstance(v, str) and is_allowed_opaque_secret_ref(v):
                        prepared[_shield_key(clean_k)] = _shield_ref(v, clean_k)
                        continue
                    raise SecretHygieneError(
                        f"Raw secret value in field '{clean_k}' is forbidden; "
                        f"use an opaque reference ({', '.join(ALLOWED_SECRET_REF_SCHEMES)})"
                    )
                if k_low in _TOKEN_SECRET_KEYS and isinstance(v, str) and is_allowed_opaque_secret_ref(v):
                    prepared[_shield_key(clean_k)] = _shield_ref(v, clean_k)
                    continue
                if k_low in _URL_KEYS and isinstance(v, str):
                    prepared[clean_k] = sanitize_rfc3986_url(v)
                    continue
                if k_low in _URL_COLLECTION_KEYS and isinstance(v, (list, tuple)):
                    urls = [sanitize_rfc3986_url(x) if isinstance(x, str) else _prepass(x) for x in v]
                    prepared[clean_k] = tuple(urls) if isinstance(v, tuple) else urls
                    continue
                prepared[clean_k] = _prepass(v)
            return prepared
        if isinstance(item, (list, tuple)):
            seq = [_prepass(x) for x in item]
            return tuple(seq) if isinstance(item, tuple) else seq
        if isinstance(item, str):
            if is_allowed_opaque_secret_ref(item):
                return _shield_ref(item, "value")
            return sanitize_text_rfc3986_urls(item)
        return item

    def _unshield(item: Any) -> Any:
        if isinstance(item, dict):
            return {key_shield_map.get(k, k): _unshield(v) for k, v in item.items()}
        if isinstance(item, (list, tuple)):
            seq = [_unshield(x) for x in item]
            return tuple(seq) if isinstance(item, tuple) else seq
        if isinstance(item, str) and shield_map:
            restored = shield_map.get(item, item)
            for placeholder, ref_val in shield_map.items():
                if placeholder in restored:
                    restored = restored.replace(placeholder, ref_val)
            return restored
        return item

    shielded = _prepass(payload)
    sanitized = sanitizer_fn(shielded)
    restored = _unshield(sanitized)
    return sanitize_and_validate_graph_payload(restored, allow_redacted_marker=True, strict_token_key=True)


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
