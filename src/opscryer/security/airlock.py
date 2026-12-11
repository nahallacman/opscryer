# SPDX-License-Identifier: Apache-2.0
"""Container security context policy audits and graph-only code-search airlock."""

from __future__ import annotations

import os
import re
from typing import Any
import unicodedata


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
    return {"compliant": not violations, "violations": violations}


# Assemble prohibited token markers so public sources contain no literal prefix.
_TOKEN_MARKERS = tuple(
    prefix + suffix for prefix, suffix in (("gho", "_"), ("ghp", "_"), ("glpat", "-"), ("sk", "-"))
)
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff\u00ad]")
_CONFUSABLES_MAP = str.maketrans(
    {
        "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
        "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
        "\u043a": "k", "\u0442": "t", "\u03b1": "a", "\u03b5": "e", "\u03bf": "o",
        "\u03c1": "p", "\u03c4": "t", "\u03ba": "k",
    }
)
_SECRET_QUERY = re.compile(
    r"secret|password|passwd|credential|token|api[\s_-]*key|"
    r"private[\s_-]*key|access[\s_-]*key|authorization|bearer|"
    r"\.env\b|id_rsa|id_ed25519|BEGIN\s+.*PRIVATE",
    re.IGNORECASE,
)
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
    """Normalize NFKC, strip zero-width characters, and fold Cyrillic/Greek homoglyphs."""
    cleaned = _ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", query))
    return cleaned.casefold().translate(_CONFUSABLES_MAP)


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
    if _SECRET_QUERY.search(normalized) or any(marker in normalized for marker in _TOKEN_MARKERS):
        result["reason"] = "secret_hunting_blocked"
        return result
    if not _MANIFEST_QUERY.search(normalized) and not _matches_configured_extra_terms(normalized):
        return result

    engine = KnowledgeGraphEngine(catalog)
    node_ids = {node["id"] for node in engine.catalog()["nodes"]}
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
