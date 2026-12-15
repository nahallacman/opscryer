# SPDX-License-Identifier: Apache-2.0
"""Container security context policy audits and graph-only code-search airlock."""

from __future__ import annotations

import os
import re
from typing import Any
import unicodedata
import urllib.parse


def audit_container_security_context(spec: Any) -> dict[str, Any]:
    """Audit a security context or container spec containing ``securityContext`` (fail closed)."""
    context = spec if isinstance(spec, dict) else {}
    if "securityContext" in context:
        context = context["securityContext"]
    if not isinstance(context, dict):
        context = {}
    capabilities = context.get("capabilities")
    checks = {
        "runAsNonRoot": context.get("runAsNonRoot") is True,
        "runAsUser": type(context.get("runAsUser")) is int and context["runAsUser"] >= 10000,
        "allowPrivilegeEscalation": context.get("allowPrivilegeEscalation") is False,
        "capabilities.drop": isinstance(capabilities, dict) and capabilities.get("drop") == ["ALL"],
    }
    violations = [field for field, passed in checks.items() if not passed]
    if context.get("privileged") is True:
        violations.append("privileged")
    if isinstance(capabilities, dict) and capabilities.get("add"):
        violations.append("capabilities.add")
    return {"compliant": not violations, "violations": violations}


# Assemble prohibited token markers so public sources contain no literal prefix.
_TOKEN_MARKERS = tuple(
    (prefix + suffix).casefold()
    for prefix, suffix in (
        ("gho", "_"), ("ghp", "_"), ("ghu", "_"), ("ghs", "_"), ("ghr", "_"),
        ("github_pat", "_"), ("glpat", "-"), ("glptt", "-"), ("sk", "-"),
        ("hvs", "."), ("xoxb", "-"), ("xoxp", "-"),
    )
)
_AWS_KEY_PREFIX = "ak" + "ia"
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u2060-\u2064\ufeff\u00ad\u034f\u061c\u180e]")
_CONFUSABLES_MAP = str.maketrans(
    {
        "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
        "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
        "\u043a": "k", "\u0442": "t", "\u0432": "b", "\u043d": "h", "\u043c": "m",
        "\u043f": "n", "\u0501": "d", "\u051d": "w", "\u0475": "v",
        "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t",
        "\u03ba": "k", "\u03bd": "v", "\u03b9": "i", "\u03c5": "u", "\u03c9": "w",
        "\u03b7": "n", "\u03b2": "b", "\u03c7": "x", "\u0131": "i",
    }
)
_SECRET_QUERY = re.compile(
    r"secret|password|passwd|passphrase|credential|token|api[\s_-]*key|"
    r"private[\s_-]*key|access[\s_-]*key|privkey|authorization|bearer|"
    r"kubeconfig|htpasswd|\.netrc|/etc/shadow|\b\.env\b|\.env\b|"
    r"id_rsa|id_ed25519|id_ecdsa|id_dsa|BEGIN\s+.*PRIVATE|"
    r"(?<![a-z0-9])" + _AWS_KEY_PREFIX + r"[a-z0-9]{16}(?![a-z0-9])|"
    r"\beyj[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\b",
    re.IGNORECASE,
)
_SEP_STRIP_RE = re.compile(r"[._-]+")
_MANIFEST_QUERY = re.compile(
    r"\b(manifests?|dependenc(?:y|ies)|blast[\s_-]*radius|"
    r"package\.json|requirements\.txt|pyproject\.toml|go\.mod|"
    r"cargo\.toml|pom\.xml|dockerfile|helm|sbom|lockfile|"
    r"deploy(?:ment|s|ing)?|databases?|db|sql|postgres(?:ql)?|cnpg|"
    r"pipelines?|scaffold(?:ing)?|runbooks?|articles?|playbooks?|"
    r"storage|pvc|zfs|nfs|iscsi|sso|oidc|oauth2|saml|jwt|ldap|"
    r"workloads?|metrics?|alerts?|incidents?|diagnostics?|telemetry|"
    r"gpu|health|compliance|runners?|containers?|"
    r"trivy|openbao|vault|kyverno|network|latency|ram|vram|cpu|ollama|inference|models?|"
    r"s3|backup|snapshot|mfa|cve|falco|commitlint|renovate|"
    r"ingress|dns|argocd|gitops|grafana|prometheus|loki|pods?|services?|clusters?|nodes?)\b",
    re.IGNORECASE,
)
_EXTRA_TERM_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,48}$")


def _matches_configured_extra_terms(normalized: str) -> bool:
    raw = os.environ.get("OPSCRYER_AIRLOCK_EXTRA_TERMS", "").strip()
    if not raw:
        return False
    terms = [t for t in (item.strip().lower() for item in raw.split(",")) if _EXTRA_TERM_RE.fullmatch(t)]
    if not terms:
        return False
    pattern = re.compile(r"\b(?:" + "|".join(re.escape(t) for t in terms) + r")\b", re.IGNORECASE)
    return pattern.search(normalized) is not None


def normalize_airlock_query(query: str) -> str:
    """URL-decode, normalize NFKD/NFKC, strip combining/invisible marks, and fold homoglyphs."""
    decoded = query
    for _ in range(2):
        nxt = urllib.parse.unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    decomposed = unicodedata.normalize("NFKD", decoded)
    # Strip combining marks (Mn) and invisible format characters (Cf) before NFKC + homoglyph folding.
    stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) not in ("Mn", "Cf"))
    cleaned = _ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", stripped))
    return cleaned.casefold().translate(_CONFUSABLES_MAP)


def _is_secret_hunting_query(normalized: str) -> bool:
    """Return True if a normalized query or its delimiter-collapsed tokens hunt for secrets."""
    if _SECRET_QUERY.search(normalized) or any(marker in normalized for marker in _TOKEN_MARKERS):
        return True
    # Catch punctuation-obfuscated secret keywords (e.g. p.a.s.s.w.o.r.d, s-e-c-r-e-t, api.key).
    for token in normalized.split():
        collapsed = _SEP_STRIP_RE.sub("", token)
        if collapsed != token and _SECRET_QUERY.search(collapsed):
            return True
    return False


def evaluate_code_search_airlock(query: Any, catalog: dict[str, Any] | None = None) -> dict[str, Any]:
    """Gate graph-only manifest/dependency discovery; never search source files."""
    from opscryer.core.graph_engine import KnowledgeGraphEngine

    result: dict[str, Any] = {
        "status_code": 403,
        "airlock_blocked": True,
        "reason": "manifest_or_dependency_queries_only",
        "results": [],
        "escalation_paths": [],
    }
    if not isinstance(query, str) or not query.strip():
        return result
    normalized = normalize_airlock_query(query)
    if _is_secret_hunting_query(normalized):
        result["reason"] = "secret_hunting_blocked"
        return result
    if not _MANIFEST_QUERY.search(normalized) and not _matches_configured_extra_terms(normalized):
        return result

    engine = KnowledgeGraphEngine(catalog, allow_empty=True)
    nodes = engine.catalog()["nodes"]
    if not nodes:
        result.update(status_code=200, airlock_blocked=False, reason="empty_catalog")
        return result
    node_ids = {node["id"] for node in nodes}
    root_id = "root-company" if "root-company" in node_ids else ("cluster-home" if "cluster-home" in node_ids else None)
    if root_id is None:
        result["reason"] = "escalation_root_missing"
        return result
    for hit in engine.search(normalized)["results"]:
        path = engine.shortest_path(root_id, hit["id"])
        if path["path_found"]:
            result["results"].append({f: hit[f] for f in ("id", "label", "kind", "domain", "score")})
            result["escalation_paths"].append(path)
    result.update(status_code=200, airlock_blocked=False, reason="manifest_dependency_blast_radius")
    return result


__all__ = [
    "audit_container_security_context",
    "evaluate_code_search_airlock",
    "normalize_airlock_query",
]
