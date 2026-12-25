# SPDX-License-Identifier: Apache-2.0
"""Schema validation, normalization, scope-overlap checks, and MLS guards for Control Tower."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any
import uuid

from opscryer.security.mls import extract_node_mls
from opscryer.security.sanitizer import sanitize_telemetry

try:
    import yaml  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - optional pure-stdlib fallback
    yaml = None


CONTROL_TOWER_JOB_SCHEMA = "control-tower.job/v1"
CONTROL_TOWER_RUN_SCHEMA = "control-tower.run/v1"
CONTROL_TOWER_OVERVIEW_SCHEMA = "opscryer-control-tower/v1"

VALID_TIERS: tuple[str, ...] = (
    "tier0_deterministic",
    "tier1_local_gpu",
    "tier2_cheap_frontier",
    "tier3_high_frontier",
)
TIER_ORDER: dict[str, int] = {name: idx for idx, name in enumerate(VALID_TIERS)}
CLOUD_TIERS: frozenset[str] = frozenset({"tier2_cheap_frontier", "tier3_high_frontier"})

VALID_HARNESSES: tuple[str, ...] = (
    "k8s_job",
    "pair_hopper",
    "herdr_awl",
    "herdr_omp",
    "herdr_agy",
    "antigravity_gui",
)
VALID_MLS_RANKS: tuple[str, ...] = ("company", "group", "personal", "restricted")
VALID_SCOPE_MODES: tuple[str, ...] = ("read_only", "write_branch_only", "write_queue")
VALID_RUN_STATUSES: tuple[str, ...] = (
    "queued",
    "running",
    "succeeded",
    "blocked",
    "failed",
    "dry_run",
    "paused",
    "resumed",
)

_JOB_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_TOKEN_RE = re.compile(r"\b(?:ghp|gho)_[A-Za-z0-9]{12,}|\bglpat-[A-Za-z0-9_-]{12,}|\bsk-[A-Za-z0-9_-]{16,}")
_RAW_URL_RE = re.compile(r"https?://", re.IGNORECASE)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def clean_text(value: Any, *, max_len: int = 240) -> str:
    sanitized = sanitize_telemetry(str("" if value is None else value))
    text = "".join(ch for ch in str(sanitized) if ord(ch) >= 32 and ord(ch) != 127)
    return text.strip()[:max_len]


def normalize_scope_path(raw: str) -> str:
    cleaned = re.sub(r"^(?:\./)+", "", str(raw or "").strip().replace("\\", "/"))
    return cleaned.rstrip("/") or "."


def scopes_overlap(left: str, right: str) -> bool:
    """Return True when two POSIX file/glob scope patterns can touch the same path."""
    a = normalize_scope_path(left)
    b = normalize_scope_path(right)
    if a in (".", "*", "**") or b in (".", "*", "**"):
        return True
    a_base = a[:-3].rstrip("/") if a.endswith("/**") else a[:-2].rstrip("/") if a.endswith("/*") else a
    b_base = b[:-3].rstrip("/") if b.endswith("/**") else b[:-2].rstrip("/") if b.endswith("/*") else b
    a_wild = a.endswith("/**") or a.endswith("/*")
    b_wild = b.endswith("/**") or b.endswith("/*")
    if a_base == b_base:
        return True
    if a_wild and (b_base == a_base or b_base.startswith(a_base + "/")):
        return True
    if b_wild and (a_base == b_base or a_base.startswith(b_base + "/")):
        return True
    return False


def repo_matches(left: str, right: str) -> bool:
    a = str(left or "").strip().lower().rstrip("/")
    b = str(right or "").strip().lower().rstrip("/")
    if not a or not b:
        return False
    return a == b or a.rsplit("/", 1)[-1] == b.rsplit("/", 1)[-1]


def is_permitted_by_clearance(record: Mapping[str, Any], viewer_rank: int, viewer_comps: Iterable[str]) -> bool:
    mls = extract_node_mls(record)
    if mls is None:
        return viewer_rank >= 0
    rank = int(mls.get("classification_rank", 0))
    req_comps = {str(c).strip().lower() for c in (mls.get("compartments") or []) if str(c).strip()}
    held_comps = {str(c).strip().lower() for c in viewer_comps if str(c).strip()}
    return viewer_rank >= rank and req_comps.issubset(held_comps)


def load_structured_file(path: Path) -> Mapping[str, Any] | None:
    raw = path.read_text(encoding="utf-8", errors="ignore")
    if path.suffix.lower() == ".json":
        obj = json.loads(raw)
        return obj if isinstance(obj, Mapping) else None
    if yaml is not None and path.suffix.lower() in (".yaml", ".yml"):
        obj = yaml.safe_load(raw)
        return obj if isinstance(obj, Mapping) else None
    return None


def validate_job_spec(spec: Mapping[str, Any]) -> tuple[bool, list[str], dict[str, Any]]:
    """Validate and sanitize a `control-tower.job/v1` declarative job specification."""
    errors: list[str] = []
    if not isinstance(spec, Mapping):
        return False, ["job spec must be a mapping"], {}

    job_id = str(spec.get("id") or "").strip()
    if not _JOB_ID_RE.match(job_id):
        errors.append(f"invalid id: {job_id!r} (expected lowercase kebab/dot/underscore <=64 chars)")

    schema = str(spec.get("schema_version") or CONTROL_TOWER_JOB_SCHEMA).strip()
    if schema != CONTROL_TOWER_JOB_SCHEMA:
        errors.append(f"unsupported schema_version: {schema!r}")

    schedule = clean_text(spec.get("schedule"), max_len=64)
    if len(schedule.split()) != 5:
        errors.append(f"invalid 5-field cron schedule: {schedule!r}")

    tier_policy = spec.get("tier_policy") if isinstance(spec.get("tier_policy"), Mapping) else {}
    if not isinstance(spec.get("tier_policy"), Mapping):
        errors.append("tier_policy must be a mapping")
    start_tier = str(tier_policy.get("start_tier") or "tier0_deterministic").strip()
    max_tier = str(tier_policy.get("max_tier") or start_tier).strip()
    allow_cloud = bool(tier_policy.get("allow_cloud_egress", False))
    if start_tier not in TIER_ORDER:
        errors.append(f"invalid tier_policy.start_tier: {start_tier!r}")
    if max_tier not in TIER_ORDER:
        errors.append(f"invalid tier_policy.max_tier: {max_tier!r}")
    if start_tier in TIER_ORDER and max_tier in TIER_ORDER and TIER_ORDER[start_tier] > TIER_ORDER[max_tier]:
        errors.append("tier_policy.start_tier cannot exceed tier_policy.max_tier")

    mls_rank = str(spec.get("mls_rank") or "personal").strip().lower()
    if mls_rank not in VALID_MLS_RANKS:
        errors.append(f"invalid mls_rank: {mls_rank!r}")

    harness = spec.get("harness") if isinstance(spec.get("harness"), Mapping) else {}
    if not isinstance(spec.get("harness"), Mapping):
        errors.append("harness must be a mapping")
    preferred_harness = str(harness.get("preferred") or "k8s_job").strip()
    if preferred_harness not in VALID_HARNESSES:
        errors.append(f"invalid harness.preferred: {preferred_harness!r}")
    fallback_harnesses = [
        str(h).strip() for h in (harness.get("fallbacks") or []) if str(h).strip() in VALID_HARNESSES
    ]

    repo = clean_text(spec.get("repo"), max_len=128)
    if not repo:
        errors.append("repo is required")

    scopes = spec.get("scopes") if isinstance(spec.get("scopes"), Mapping) else {}
    if not isinstance(spec.get("scopes"), Mapping):
        errors.append("scopes must be a mapping")
    scope_mode = str(scopes.get("mode") or "read_only").strip()
    if scope_mode not in VALID_SCOPE_MODES:
        errors.append(f"invalid scopes.mode: {scope_mode!r}")
    scope_paths = [clean_text(p, max_len=160) for p in (scopes.get("paths") or []) if str(p).strip()]
    lease_ttl = int(scopes.get("lease_ttl_seconds") or 900)
    if lease_ttl < 30 or lease_ttl > 86400:
        errors.append(f"scopes.lease_ttl_seconds out of range (30..86400): {lease_ttl}")

    budget = spec.get("budget_cap") if isinstance(spec.get("budget_cap"), Mapping) else {}
    if not isinstance(spec.get("budget_cap"), Mapping):
        errors.append("budget_cap must be a mapping")
    max_wall = int(budget.get("max_wall_seconds") or 900)
    max_local_tokens = int(budget.get("max_local_tokens") or 0)
    max_cloud_tokens = int(budget.get("max_cloud_tokens") or 0)
    max_usd = float(budget.get("max_usd_per_run") or 0.0)
    max_retries = int(budget.get("max_retries") or 0)
    if max_wall < 1 or max_local_tokens < 0 or max_cloud_tokens < 0 or max_usd < 0 or max_retries < 0:
        errors.append("budget_cap values must be non-negative (max_wall_seconds >= 1)")

    alert_policy = spec.get("alert_policy") if isinstance(spec.get("alert_policy"), Mapping) else {}
    alert_raw = json.dumps(dict(alert_policy), sort_keys=True)
    if _RAW_URL_RE.search(alert_raw) or _TOKEN_RE.search(alert_raw):
        errors.append("alert_policy must not contain raw webhook URLs or token literals")

    model_pref = spec.get("model_preference") if isinstance(spec.get("model_preference"), Mapping) else {}
    k8s_binding = spec.get("k8s_binding") if isinstance(spec.get("k8s_binding"), Mapping) else None
    safe_binding = None
    if k8s_binding is not None:
        ns = clean_text(k8s_binding.get("namespace"), max_len=63)
        cj = clean_text(k8s_binding.get("cronjob_name"), max_len=63)
        if ns and cj:
            safe_binding = {"namespace": ns, "cronjob_name": cj}

    compartments = sorted(
        {clean_text(c, max_len=64).lower() for c in (spec.get("compartments") or []) if str(c).strip()}
    )
    normalized: dict[str, Any] = {
        "schema_version": CONTROL_TOWER_JOB_SCHEMA,
        "id": job_id,
        "enabled": bool(spec.get("enabled", True)),
        "owner": clean_text(spec.get("owner") or "platform-ops", max_len=64),
        "description": clean_text(spec.get("description") or "", max_len=280),
        "schedule": schedule,
        "timezone": clean_text(spec.get("timezone") or "UTC", max_len=64),
        "concurrency_policy": clean_text(spec.get("concurrency_policy") or "Forbid", max_len=24),
        "tier_policy": {
            "start_tier": start_tier,
            "max_tier": max_tier,
            "allow_cloud_egress": allow_cloud,
        },
        "mls_rank": mls_rank,
        "classification_rank": int(spec.get("classification_rank") or 0),
        "compartments": compartments,
        "harness": {
            "preferred": preferred_harness,
            "fallbacks": fallback_harnesses,
            "timeout_seconds": int(harness.get("timeout_seconds") or max_wall),
        },
        "model_preference": {
            "tier1_local": [clean_text(m, max_len=64) for m in (model_pref.get("tier1_local") or [])],
            "tier1_compact": [clean_text(m, max_len=64) for m in (model_pref.get("tier1_compact") or [])],
            "frontier_fallback": (
                clean_text(model_pref.get("frontier_fallback"), max_len=64)
                if model_pref.get("frontier_fallback")
                else None
            ),
        },
        "repo": repo,
        "scopes": {"mode": scope_mode, "paths": scope_paths, "lease_ttl_seconds": lease_ttl},
        "budget_cap": {
            "max_wall_seconds": max_wall,
            "max_local_tokens": max_local_tokens,
            "max_cloud_tokens": max_cloud_tokens,
            "max_usd_per_run": round(max_usd, 4),
            "max_retries": max_retries,
        },
        "k8s_binding": safe_binding,
        "alert_policy": {
            "channel": clean_text(alert_policy.get("channel") or "zk_notification_arbitrator", max_len=64),
            "notify_on": [clean_text(n, max_len=40) for n in (alert_policy.get("notify_on") or ["failure"])],
            "quiet_hours": clean_text(alert_policy.get("quiet_hours") or "", max_len=32),
            "severity": clean_text(alert_policy.get("severity") or "warning", max_len=24),
        },
    }
    return len(errors) == 0, errors, normalized


def normalize_run_receipt(payload: Mapping[str, Any]) -> dict[str, Any]:
    raw_status = str(payload.get("status") or "queued").strip().lower()
    status = raw_status if raw_status in VALID_RUN_STATUSES else "queued"
    tier = str(payload.get("tier") or "tier0_deterministic").strip()
    if tier not in TIER_ORDER:
        tier = "tier0_deterministic"
    harness = str(payload.get("harness") or "k8s_job").strip()
    if harness not in VALID_HARNESSES:
        harness = "k8s_job"
    raw_reason = clean_text(payload.get("reason") or "", max_len=240)
    if _TOKEN_RE.search(raw_reason):
        raw_reason = _TOKEN_RE.sub("[REDACTED]", raw_reason)
    return {
        "schema_version": CONTROL_TOWER_RUN_SCHEMA,
        "run_id": clean_text(payload.get("run_id") or f"ct-{uuid.uuid4().hex[:12]}", max_len=64),
        "job_id": clean_text(payload.get("job_id") or "unknown", max_len=64),
        "status": status,
        "tier": tier,
        "harness": harness,
        "model": clean_text(payload.get("model") or "deterministic", max_len=64),
        "trigger_source": clean_text(payload.get("trigger_source") or "api", max_len=40),
        "reason": raw_reason,
        "local_tokens": max(0, int(payload.get("local_tokens") or 0)),
        "cloud_tokens": max(0, int(payload.get("cloud_tokens") or 0)),
        "usd_cost": round(max(0.0, float(payload.get("usd_cost") or 0.0)), 6),
        "duration_ms": max(0, int(payload.get("duration_ms") or 0)),
        "classification_rank": int(payload.get("classification_rank") or 0),
        "compartments": sorted(
            {clean_text(c, max_len=64).lower() for c in (payload.get("compartments") or []) if str(c).strip()}
        ),
        "timestamp": clean_text(payload.get("timestamp") or utc_now_iso(), max_len=40),
    }


__all__ = [
    "CLOUD_TIERS",
    "CONTROL_TOWER_JOB_SCHEMA",
    "CONTROL_TOWER_OVERVIEW_SCHEMA",
    "CONTROL_TOWER_RUN_SCHEMA",
    "TIER_ORDER",
    "VALID_HARNESSES",
    "VALID_MLS_RANKS",
    "VALID_RUN_STATUSES",
    "VALID_SCOPE_MODES",
    "VALID_TIERS",
    "clean_text",
    "is_permitted_by_clearance",
    "load_structured_file",
    "normalize_run_receipt",
    "repo_matches",
    "scopes_overlap",
    "validate_job_spec",
]
