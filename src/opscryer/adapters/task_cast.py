# SPDX-License-Identifier: Apache-2.0
"""Task-casting bridge delegating directly to ``meshworks.cast`` under MLS and airlock controls."""

from __future__ import annotations

import os
from typing import Any, Mapping

from meshworks.cast import cast_task, list_predumped_harnesses, resolve_predumped_bundle_dir
from meshworks.models import list_cast_model_profiles
from meshworks.security import validate_endpoint_url

from opscryer.core.contract import CONTRACT_VERSION
from opscryer.security.airlock import evaluate_code_search_airlock
from opscryer.security.mls import (
    extract_node_mls,
    is_mls_meta_dominated,
    resolve_gateway_mls_clearance,
)
from opscryer.security.sanitizer import sanitize_telemetry


PUBLIC_ALLOWED_CAST_PROVIDERS = frozenset(
    {
        "deterministic_cutoff",
        "ollama",
        "openai_compatible",
    }
)


def _extract_target_context(
    catalog: Mapping[str, Any] | None,
    target: str,
    viewer_rank: int,
    viewer_comps: frozenset[str],
) -> tuple[dict[str, Any] | None, int, list[str]]:
    if not isinstance(catalog, Mapping):
        return None, 0, []
    for node in catalog.get("nodes", []) or []:
        if not isinstance(node, dict):
            continue
        if str(node.get("id") or "") == target or str(node.get("label") or "") == target:
            mls_meta = extract_node_mls(node)
            if not is_mls_meta_dominated(mls_meta, viewer_rank, viewer_comps):
                raise PermissionError(f"MLS clearance denied for cast target '{target}'")
            node_rank = int((mls_meta or {}).get("classification_rank", 0))
            node_comps = sorted((mls_meta or {}).get("compartments") or [])
            context = {
                "id": str(node.get("id") or target),
                "label": str(node.get("label") or target),
                "domain": str(node.get("domain") or "deployments_k8s"),
                "kind": str(node.get("kind") or "kubernetes_deployment"),
                "summary": str(node.get("summary") or ""),
            }
            return context, node_rank, node_comps
    return None, 0, []


def list_available_cast_capabilities(environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Return available meshworks harnesses and model profiles for UI/API inspection."""
    env = dict(environ) if environ is not None else dict(os.environ)
    bundle_dir = resolve_predumped_bundle_dir(environ=env)
    return sanitize_telemetry(
        {
            "harnesses": list_predumped_harnesses(bundle_dir=bundle_dir),
            "model_profiles": list_cast_model_profiles(bundle_dir=bundle_dir, environ=env),
            "public_allowed_providers": sorted(PUBLIC_ALLOWED_CAST_PROVIDERS),
        }
    )


def dispatch_task_cast(
    payload: Mapping[str, Any],
    *,
    catalog: Mapping[str, Any] | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Validate an OpsCryer cast request and delegate directly to ``meshworks.cast.cast_task``."""
    if not isinstance(payload, Mapping):
        raise ValueError("Cast payload must be a JSON object")

    target = str(payload.get("target") or "").strip()
    if not target:
        raise ValueError("Cast payload requires a non-empty 'target'")

    query = str(payload.get("query") or target).strip()
    airlock_catalog = (
        dict(catalog)
        if isinstance(catalog, Mapping)
        else {"schema_version": CONTRACT_VERSION, "nodes": [], "edges": [], "node_count": 0, "edge_count": 0}
    )
    airlock = evaluate_code_search_airlock(query, airlock_catalog)
    if airlock.get("reason") == "secret_hunting_blocked":
        raise PermissionError("Cast query rejected by secret-hunting airlock")

    endpoint_url = str(payload.get("endpoint_url") or "").strip() or None
    if endpoint_url is not None:
        endpoint_url = validate_endpoint_url(endpoint_url)

    provider = str(payload.get("provider") or "").strip() or None
    raw_allowed = payload.get("allowed_providers")
    if raw_allowed is not None:
        if not isinstance(raw_allowed, list):
            raise ValueError("allowed_providers must be a list of provider names")
        requested_allowed = [str(p).strip() for p in raw_allowed if str(p).strip()]
        allowed_providers = [p for p in requested_allowed if p in PUBLIC_ALLOWED_CAST_PROVIDERS]
    else:
        allowed_providers = sorted(PUBLIC_ALLOWED_CAST_PROVIDERS)

    if provider and provider not in allowed_providers:
        raise PermissionError(f"Cast provider '{provider}' is not permitted by OpsCryer gateway allowlist")

    env_map = dict(environ) if environ is not None else dict(os.environ)
    viewer_rank, viewer_comps_list = resolve_gateway_mls_clearance(env_map)
    viewer_comps = frozenset(viewer_comps_list)
    target_ctx, node_rank, node_comps = _extract_target_context(catalog, target, viewer_rank, viewer_comps)

    raw_rank = payload.get("classification_rank", 0)
    if raw_rank is None:
        req_rank = 0
    # Reject booleans, floats, strings, and negative numbers before computing effective MLS rank.
    elif isinstance(raw_rank, bool) or type(raw_rank) is not int or raw_rank < 0:
        raise ValueError("classification_rank must be a non-negative integer")
    else:
        req_rank = raw_rank
    effective_rank = max(req_rank, node_rank)

    raw_comps = payload.get("compartments")
    if raw_comps is None:
        req_comps: list[str] = []
    # Reject bare strings/bytes and non-collection types so strings are never split into characters.
    elif isinstance(raw_comps, (str, bytes)) or not isinstance(raw_comps, (list, tuple, set, frozenset)):
        raise ValueError("compartments must be a list, tuple, or set of strings")
    else:
        req_comps = []
        for comp in raw_comps:
            if not isinstance(comp, str):
                raise ValueError("compartments entries must be strings")
            cleaned_comp = comp.strip()
            if cleaned_comp:
                req_comps.append(cleaned_comp)
    effective_comps = sorted(set(req_comps) | set(node_comps))

    envelope = cast_task(
        target=target,
        skill_id=str(payload.get("skill_id") or "").strip() or None,
        query=query,
        target_context=target_ctx,
        model_tier=str(payload.get("model_tier") or "").strip() or None,
        provider=provider,
        model_name=str(payload.get("model_name") or "").strip() or None,
        endpoint_url=endpoint_url,
        max_prompt_tokens=payload.get("max_prompt_tokens"),
        service_cutoff=bool(payload.get("service_cutoff", False)),
        quota_exhausted=bool(payload.get("quota_exhausted", False)),
        classification_rank=effective_rank,
        compartments=effective_comps,
        clearance_rank=viewer_rank,
        clearance_compartments=viewer_comps_list,
        allowed_providers=allowed_providers,
        environ=env_map,
    )
    return sanitize_telemetry(envelope)


__all__ = [
    "PUBLIC_ALLOWED_CAST_PROVIDERS",
    "dispatch_task_cast",
    "list_available_cast_capabilities",
]
