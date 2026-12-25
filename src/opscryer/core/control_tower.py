# SPDX-License-Identifier: Apache-2.0
"""Thread-safe Control Tower store and service mixin for live traffic, leases, and gating."""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping
from copy import deepcopy
import json
import os
from pathlib import Path
import threading
import time
from typing import Any

from opscryer.core.control_tower_schema import (
    CLOUD_TIERS,
    CONTROL_TOWER_JOB_SCHEMA,
    CONTROL_TOWER_OVERVIEW_SCHEMA,
    CONTROL_TOWER_RUN_SCHEMA,
    TIER_ORDER,
    VALID_HARNESSES,
    VALID_RUN_STATUSES,
    VALID_TIERS,
    clean_text,
    is_permitted_by_clearance,
    load_structured_file,
    normalize_run_receipt,
    repo_matches,
    scopes_overlap,
    validate_job_spec,
)
from opscryer.core.event_bus import publish_event
from opscryer.security.mls import resolve_gateway_mls_clearance


DEFAULT_RUN_CAPACITY = 250


class ControlTowerStore:
    """Thread-safe bounded store combining optional Git/disk snapshots with live API mutations."""

    def __init__(self, *, capacity: int = DEFAULT_RUN_CAPACITY, environ: Mapping[str, str] | None = None) -> None:
        self._capacity = max(10, int(capacity))
        self._environ = environ
        self._lock = threading.RLock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._runs: deque[dict[str, Any]] = deque(maxlen=self._capacity)
        self._disk_loaded = False

    def _active_env(self, environ: Mapping[str, str] | None = None) -> Mapping[str, str]:
        if environ is not None:
            return environ
        return self._environ if self._environ is not None else os.environ

    def _ensure_disk_loaded(self, environ: Mapping[str, str] | None = None) -> None:
        with self._lock:
            if self._disk_loaded:
                return
            self._disk_loaded = True
            env = self._active_env(environ)
            jobs_dir = str(env.get("OPSCRYER_CONTROL_TOWER_JOBS_DIR") or "").strip()
            if jobs_dir and Path(jobs_dir).is_dir():
                for path in sorted(Path(jobs_dir).iterdir()):
                    if path.suffix.lower() not in (".yaml", ".yml", ".json"):
                        continue
                    try:
                        parsed = load_structured_file(path)
                    except (OSError, ValueError):
                        continue
                    if not parsed:
                        continue
                    ok, _errs, norm = validate_job_spec(parsed)
                    if ok:
                        self._jobs[norm["id"]] = norm

            runs_file = str(env.get("OPSCRYER_CONTROL_TOWER_RUNS_FILE") or "").strip()
            if runs_file and Path(runs_file).is_file():
                try:
                    for line in Path(runs_file).read_text(encoding="utf-8", errors="ignore").splitlines():
                        line = line.strip()
                        if not line:
                            continue
                        obj = json.loads(line)
                        if isinstance(obj, Mapping):
                            self._runs.append(normalize_run_receipt(obj))
                except (OSError, ValueError):
                    pass

    def _load_active_leases(self, environ: Mapping[str, str] | None = None) -> list[dict[str, Any]]:
        env = self._active_env(environ)
        leases_file = str(env.get("OPSCRYER_CONTROL_TOWER_LEASES_FILE") or "").strip()
        if not leases_file or not Path(leases_file).is_file():
            return []
        now = time.time()
        try:
            raw = json.loads(Path(leases_file).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        items = raw.get("leases", raw) if isinstance(raw, Mapping) else raw
        if not isinstance(items, list):
            return []
        active: list[dict[str, Any]] = []
        for entry in items:
            if not isinstance(entry, Mapping):
                continue
            expires = float(entry.get("expires_at") or 0.0)
            if expires and expires <= now:
                continue
            active.append(
                {
                    "repo": clean_text(entry.get("repo") or "", max_len=128),
                    "slug": clean_text(entry.get("slug") or "", max_len=64),
                    "owner": clean_text(entry.get("owner") or "unknown", max_len=64),
                    "scopes": [clean_text(s, max_len=160) for s in (entry.get("scopes") or [])],
                    "acquired_at": float(entry.get("acquired_at") or 0.0),
                    "expires_at": expires,
                }
            )
        return active

    def upsert_jobs(
        self,
        specs: list[Mapping[str, Any]],
        *,
        environ: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._ensure_disk_loaded(environ)
        accepted: list[str] = []
        rejected: list[dict[str, Any]] = []
        with self._lock:
            for idx, spec in enumerate(specs):
                ok, errs, norm = validate_job_spec(spec)
                if not ok:
                    rejected.append({"index": idx, "id": str((spec or {}).get("id") or ""), "errors": errs})
                    continue
                self._jobs[norm["id"]] = norm
                accepted.append(norm["id"])
        if accepted:
            publish_event("actions", "control_tower_catalog", {"count": len(accepted), "job_ids": accepted[:20]})
        status_code = 400 if (rejected and not accepted) else 200
        return status_code, {"accepted": accepted, "rejected": rejected, "total_jobs": len(self._jobs)}

    def ingest_run(
        self,
        payload: Mapping[str, Any],
        *,
        environ: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._ensure_disk_loaded(environ)
        receipt = normalize_run_receipt(payload)
        viewer_rank, viewer_comps = resolve_gateway_mls_clearance(self._active_env(environ))
        if not is_permitted_by_clearance(receipt, viewer_rank, viewer_comps):
            return 403, {"error": "control_tower_mls_denied"}
        with self._lock:
            self._runs.append(receipt)
        seq_id = publish_event(
            "actions",
            "control_tower_run",
            {
                "run_id": receipt["run_id"],
                "job_id": receipt["job_id"],
                "status": receipt["status"],
                "tier": receipt["tier"],
                "harness": receipt["harness"],
            },
        )
        return 200, {"status": "accepted", "seq_id": seq_id, "run": deepcopy(receipt)}

    def set_job_enabled(
        self,
        job_id: str,
        enabled: bool,
        *,
        reason: str = "",
        environ: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._ensure_disk_loaded(environ)
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return 404, {"error": "job_not_found", "job_id": job_id}
            job["enabled"] = bool(enabled)
            audit_run = normalize_run_receipt(
                {
                    "job_id": job_id,
                    "status": "resumed" if enabled else "paused",
                    "tier": job["tier_policy"]["start_tier"],
                    "harness": job["harness"]["preferred"],
                    "model": "control-plane",
                    "trigger_source": "opscryer_ui",
                    "reason": reason or ("Resumed via Control Tower" if enabled else "Paused via Control Tower"),
                    "classification_rank": job.get("classification_rank", 0),
                    "compartments": job.get("compartments", []),
                }
            )
            self._runs.append(audit_run)
            snapshot = deepcopy(job)
        publish_event("actions", "control_tower_state", {"job_id": job_id, "enabled": bool(enabled)})
        return 200, {"ok": True, "job": snapshot, "run": audit_run}

    def trigger_job(
        self,
        job_id: str,
        *,
        dry_run: bool = True,
        requested_tier: str = "",
        force: bool = False,
        reason: str = "",
        environ: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._ensure_disk_loaded(environ)
        active_leases = self._load_active_leases(environ)
        with self._lock:
            job = deepcopy(self._jobs.get(job_id))
        if job is None:
            return 404, {"error": "job_not_found", "job_id": job_id}

        tier_policy = job["tier_policy"]
        eff_tier = str(requested_tier or tier_policy["start_tier"]).strip()
        if eff_tier not in TIER_ORDER:
            return 400, {"error": "invalid_tier", "tier": eff_tier}

        def _block(code: int, err: str, msg: str) -> tuple[int, dict[str, Any]]:
            rec = normalize_run_receipt(
                {
                    "job_id": job_id,
                    "status": "blocked",
                    "tier": eff_tier,
                    "harness": job["harness"]["preferred"],
                    "model": "policy-gate",
                    "trigger_source": "opscryer_ui",
                    "reason": f"{err}: {msg}",
                    "classification_rank": job.get("classification_rank", 0),
                    "compartments": job.get("compartments", []),
                }
            )
            with self._lock:
                self._runs.append(rec)
            publish_event("actions", "control_tower_run", {"run_id": rec["run_id"], "job_id": job_id, "status": "blocked"})
            return code, {"ok": False, "error": err, "detail": msg, "run": rec}

        if not job["enabled"] and not force:
            return _block(409, "job_suspended", "Job is paused/suspended; resume it or pass force=true.")
        if eff_tier in CLOUD_TIERS and not tier_policy.get("allow_cloud_egress"):
            return _block(403, "cloud_egress_blocked", f"Cloud tier {eff_tier} denied because allow_cloud_egress=false.")
        if TIER_ORDER[eff_tier] > TIER_ORDER[tier_policy["max_tier"]]:
            return _block(403, "tier_ceiling_exceeded", f"Requested tier {eff_tier} exceeds max_tier {tier_policy['max_tier']}.")
        if eff_tier in CLOUD_TIERS and float(job["budget_cap"].get("max_usd_per_run") or 0.0) <= 0.0:
            return _block(403, "budget_cap_blocked", "Cloud tier requires budget_cap.max_usd_per_run > 0.")

        if job["scopes"]["mode"] != "read_only":
            for lease in active_leases:
                if not repo_matches(job["repo"], lease["repo"]):
                    continue
                if any(scopes_overlap(jp, lp) for jp in job["scopes"]["paths"] for lp in lease["scopes"]):
                    return _block(
                        409,
                        "scope_lease_collision",
                        f"Overlaps active lease {lease['repo']}/{lease['slug']} ({lease['owner']}).",
                    )

        local_models = job["model_preference"].get("tier1_local") or job["model_preference"].get("tier1_compact") or []
        model_label = "deterministic" if eff_tier == "tier0_deterministic" else (
            local_models[0] if eff_tier == "tier1_local_gpu" and local_models else eff_tier
        )
        rec = normalize_run_receipt(
            {
                "job_id": job_id,
                "status": "dry_run" if dry_run else "queued",
                "tier": eff_tier,
                "harness": job["harness"]["preferred"],
                "model": model_label,
                "trigger_source": "opscryer_ui",
                "reason": reason or ("Dry-run gate validated" if dry_run else "Queued via Control Tower"),
                "classification_rank": job.get("classification_rank", 0),
                "compartments": job.get("compartments", []),
            }
        )
        with self._lock:
            self._runs.append(rec)
        publish_event("actions", "control_tower_run", {"run_id": rec["run_id"], "job_id": job_id, "status": rec["status"]})
        return (200 if dry_run else 202), {"ok": True, "dry_run": bool(dry_run), "run": rec}

    def list_runs(
        self,
        *,
        status: str = "",
        tier: str = "",
        harness: str = "",
        limit: int = 100,
        environ: Mapping[str, str] | None = None,
    ) -> list[dict[str, Any]]:
        self._ensure_disk_loaded(environ)
        viewer_rank, viewer_comps = resolve_gateway_mls_clearance(self._active_env(environ))
        bounded = max(1, min(self._capacity, int(limit)))
        status_f = str(status or "").strip().lower()
        tier_f = str(tier or "").strip()
        harness_f = str(harness or "").strip()
        items: list[dict[str, Any]] = []
        with self._lock:
            for rec in reversed(self._runs):
                if not is_permitted_by_clearance(rec, viewer_rank, viewer_comps):
                    continue
                if status_f and rec["status"] != status_f:
                    continue
                if tier_f and rec["tier"] != tier_f:
                    continue
                if harness_f and rec["harness"] != harness_f:
                    continue
                items.append(deepcopy(rec))
                if len(items) >= bounded:
                    break
        return items

    def overview(
        self,
        *,
        status: str = "",
        tier: str = "",
        harness: str = "",
        limit: int = 100,
        environ: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        self._ensure_disk_loaded(environ)
        viewer_rank, viewer_comps = resolve_gateway_mls_clearance(self._active_env(environ))
        leases = self._load_active_leases(environ)
        runs = self.list_runs(status=status, tier=tier, harness=harness, limit=limit, environ=environ)
        with self._lock:
            visible_jobs = [
                deepcopy(j) for j in sorted(self._jobs.values(), key=lambda x: x["id"])
                if is_permitted_by_clearance(j, viewer_rank, viewer_comps)
            ]
            all_visible_runs = [r for r in self._runs if is_permitted_by_clearance(r, viewer_rank, viewer_comps)]

        summary = {
            "total_jobs": len(visible_jobs),
            "enabled_jobs": sum(1 for j in visible_jobs if j["enabled"]),
            "suspended_jobs": sum(1 for j in visible_jobs if not j["enabled"]),
            "active_leases": len(leases),
            "runs_total": len(all_visible_runs),
            "tier0_resolved": sum(1 for r in all_visible_runs if r["tier"] == "tier0_deterministic" and r["status"] != "blocked"),
            "tier1_local_runs": sum(1 for r in all_visible_runs if r["tier"] == "tier1_local_gpu" and r["status"] != "blocked"),
            "cloud_escalations": sum(1 for r in all_visible_runs if r["tier"] in CLOUD_TIERS and r["status"] != "blocked"),
            "blocked_runs": sum(1 for r in all_visible_runs if r["status"] == "blocked"),
            "failed_runs": sum(1 for r in all_visible_runs if r["status"] == "failed"),
            "total_local_tokens": sum(int(r["local_tokens"]) for r in all_visible_runs),
            "total_cloud_tokens": sum(int(r["cloud_tokens"]) for r in all_visible_runs),
            "total_usd": round(sum(float(r["usd_cost"]) for r in all_visible_runs), 4),
        }
        return {
            "schema_version": CONTROL_TOWER_OVERVIEW_SCHEMA,
            "summary": summary,
            "jobs": visible_jobs,
            "leases": leases,
            "runs": runs,
        }


class ControlTowerServiceMixin:
    """Service mixin exposing Control Tower catalog, live traffic, leases, and fail-closed controls."""

    _control_tower: ControlTowerStore

    def _env(self) -> Mapping[str, str]:  # pragma: no cover - provided by OpsCryerService
        raise NotImplementedError

    def control_tower_overview(
        self, *, status: str = "", tier: str = "", harness: str = "", limit: int = 100, headers: Mapping[str, str] | None = None
    ) -> dict[str, Any]:
        return self._control_tower.overview(status=status, tier=tier, harness=harness, limit=limit, environ=self._env())

    def control_tower_upsert_jobs(
        self, specs: list[Mapping[str, Any]], *, headers: Mapping[str, str] | None = None
    ) -> tuple[int, dict[str, Any]]:
        return self._control_tower.upsert_jobs(specs, environ=self._env())

    def control_tower_set_job_state(
        self, job_id: str, enabled: bool, *, reason: str = "", headers: Mapping[str, str] | None = None
    ) -> tuple[int, dict[str, Any]]:
        return self._control_tower.set_job_enabled(job_id, enabled, reason=reason, environ=self._env())

    def control_tower_trigger_job(
        self, job_id: str, *, dry_run: bool = True, requested_tier: str = "", force: bool = False, reason: str = "", headers: Mapping[str, str] | None = None
    ) -> tuple[int, dict[str, Any]]:
        return self._control_tower.trigger_job(
            job_id, dry_run=dry_run, requested_tier=requested_tier, force=force, reason=reason, environ=self._env()
        )

    def control_tower_ingest_run(
        self, payload: Mapping[str, Any], *, headers: Mapping[str, str] | None = None
    ) -> tuple[int, dict[str, Any]]:
        return self._control_tower.ingest_run(payload, environ=self._env())

    def control_tower_list_runs(
        self, *, status: str = "", tier: str = "", harness: str = "", limit: int = 100, headers: Mapping[str, str] | None = None
    ) -> dict[str, Any]:
        runs = self._control_tower.list_runs(status=status, tier=tier, harness=harness, limit=limit, environ=self._env())
        return {"schema_version": CONTROL_TOWER_OVERVIEW_SCHEMA, "count": len(runs), "runs": runs}


__all__ = [
    "CONTROL_TOWER_JOB_SCHEMA",
    "CONTROL_TOWER_OVERVIEW_SCHEMA",
    "CONTROL_TOWER_RUN_SCHEMA",
    "ControlTowerServiceMixin",
    "ControlTowerStore",
    "DEFAULT_RUN_CAPACITY",
    "VALID_HARNESSES",
    "VALID_RUN_STATUSES",
    "VALID_TIERS",
    "validate_job_spec",
]
