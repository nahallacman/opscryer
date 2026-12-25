# SPDX-License-Identifier: Apache-2.0
"""Unit and ASGI tests for OpsCryer Control Tower API, gating, leases, and MLS filtering."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import time
import unittest

from opscryer.api.app import create_app
from opscryer.api.service import OpsCryerService
from opscryer.core.control_tower import ControlTowerStore, validate_job_spec
from opscryer.ui_host import PluggableUIHost
from tests._asgi_client import ASGIClient


def _sample_job(job_id: str = "nightly-kg-triage", **overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "schema_version": "control-tower.job/v1",
        "id": job_id,
        "enabled": True,
        "owner": "platform-ops",
        "description": "Audit KG health and emit digest.",
        "schedule": "0 3 * * *",
        "timezone": "UTC",
        "concurrency_policy": "Forbid",
        "tier_policy": {
            "start_tier": "tier0_deterministic",
            "max_tier": "tier1_local_gpu",
            "allow_cloud_egress": False,
        },
        "mls_rank": "personal",
        "classification_rank": 0,
        "compartments": ["ops"],
        "harness": {"preferred": "herdr_awl", "fallbacks": ["pair_hopper"], "timeout_seconds": 600},
        "model_preference": {
            "tier1_local": ["gemma4:12b"],
            "tier1_compact": ["phi4-mini:3.8b"],
            "frontier_fallback": None,
        },
        "repo": "prod/example-repo",
        "scopes": {"mode": "read_only", "paths": ["docs/**"], "lease_ttl_seconds": 900},
        "budget_cap": {
            "max_wall_seconds": 600,
            "max_local_tokens": 50000,
            "max_cloud_tokens": 0,
            "max_usd_per_run": 0.0,
            "max_retries": 1,
        },
        "alert_policy": {
            "channel": "zk_notification_arbitrator",
            "notify_on": ["failure"],
            "quiet_hours": "23:00-07:00",
            "severity": "warning",
        },
    }
    base.update(overrides)
    return base


class TestControlTowerCore(unittest.TestCase):
    def test_validate_job_spec_accepts_valid_and_rejects_raw_webhook(self) -> None:
        ok, errs, norm = validate_job_spec(_sample_job())
        self.assertTrue(ok, errs)
        self.assertEqual(norm["id"], "nightly-kg-triage")

        bad = _sample_job(alert_policy={"channel": "https://hooks.example.test/raw-secret"})
        ok_bad, errs_bad, _ = validate_job_spec(bad)
        self.assertFalse(ok_bad)
        self.assertTrue(any("webhook URLs" in e for e in errs_bad))

    def test_fail_closed_cloud_egress_budget_and_lease_collisions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            leases_path = Path(tmp) / "leases.json"
            leases_path.write_text(
                json.dumps(
                    {
                        "leases": [
                            {
                                "repo": "prod/example-repo",
                                "slug": "active-edit",
                                "owner": "agent-a",
                                "scopes": ["scripts/ops/**"],
                                "acquired_at": time.time(),
                                "expires_at": time.time() + 600,
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            env = {"OPSCRYER_CONTROL_TOWER_LEASES_FILE": str(leases_path)}
            store = ControlTowerStore(environ=env)

            write_job = _sample_job(
                "writer-job",
                scopes={"mode": "write_branch_only", "paths": ["scripts/ops/sync.py"], "lease_ttl_seconds": 600},
            )
            cloud_no_budget = _sample_job(
                "cloud-no-budget",
                tier_policy={
                    "start_tier": "tier2_cheap_frontier",
                    "max_tier": "tier2_cheap_frontier",
                    "allow_cloud_egress": True,
                },
            )
            code, _ = store.upsert_jobs([_sample_job("local-only"), write_job, cloud_no_budget], environ=env)
            self.assertEqual(code, 200)

            # Cloud tier denied when allow_cloud_egress=false.
            c_egress, b_egress = store.trigger_job("local-only", requested_tier="tier2_cheap_frontier", environ=env)
            self.assertEqual(c_egress, 403)
            self.assertEqual(b_egress["error"], "cloud_egress_blocked")

            # Cloud tier denied when max_usd_per_run <= 0.
            c_budget, b_budget = store.trigger_job("cloud-no-budget", requested_tier="tier2_cheap_frontier", environ=env)
            self.assertEqual(c_budget, 403)
            self.assertEqual(b_budget["error"], "budget_cap_blocked")

            # Disjoint scope lease collision blocks overlapping non-read-only job.
            c_lease, b_lease = store.trigger_job("writer-job", dry_run=False, environ=env)
            self.assertEqual(c_lease, 409)
            self.assertEqual(b_lease["error"], "scope_lease_collision")

            # Dry run on safe read-only job passes.
            c_ok, b_ok = store.trigger_job("local-only", dry_run=True, environ=env)
            self.assertEqual(c_ok, 200)
            self.assertEqual(b_ok["run"]["status"], "dry_run")

            # Pause blocks non-forced runs and records audit trail.
            c_pause, _ = store.set_job_enabled("local-only", False, reason="maintenance", environ=env)
            self.assertEqual(c_pause, 200)
            c_susp, b_susp = store.trigger_job("local-only", dry_run=False, environ=env)
            self.assertEqual(c_susp, 409)
            self.assertEqual(b_susp["error"], "job_suspended")

    def test_mls_filtering_and_secret_redaction_on_runs(self) -> None:
        env = {"OPSCRYER_VIEWER_RANK": "1", "OPSCRYER_VIEWER_COMPARTMENTS": "ops"}
        store = ControlTowerStore(environ=env)
        c_low, res_low = store.ingest_run(
            {
                "job_id": "low-job",
                "status": "succeeded",
                "tier": "tier1_local_gpu",
                "harness": "herdr_awl",
                "model": "gemma4:12b",
                "local_tokens": 1200,
                "reason": "ok token=" + "ghp" + "_1234567890abcdef1234",
                "classification_rank": 1,
                "compartments": ["ops"],
            },
            environ=env,
        )
        self.assertEqual(c_low, 200)
        self.assertNotIn("ghp_", res_low["run"]["reason"])
        self.assertIn("[REDACTED]", res_low["run"]["reason"])

        c_hi, _ = store.ingest_run(
            {
                "job_id": "hi-job",
                "status": "succeeded",
                "classification_rank": 5,
                "compartments": ["ops"],
            },
            environ=env,
        )
        self.assertEqual(c_hi, 403)

    def test_asgi_control_tower_routes_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs_dir = Path(tmp) / "jobs"
            jobs_dir.mkdir()
            (jobs_dir / "pilot.json").write_text(json.dumps(_sample_job("pilot-job")), encoding="utf-8")
            env = {
                "OPSCRYER_OMNIBUS_API_URL": "",
                "OPSCRYER_CONTROL_TOWER_JOBS_DIR": str(jobs_dir),
                "OPSCRYER_VIEWER_RANK": "0",
                "OPSCRYER_VIEWER_COMPARTMENTS": "ops",
            }
            app = create_app(OpsCryerService(ui_host=PluggableUIHost(environ=env), environ=env), environ=env)
            client = ASGIClient(app, base_url="http://127.0.0.1:8088")

            ov = client.get("/api/v1/control-tower/overview")
            self.assertEqual(ov.status_code, 200)
            body = ov.json()
            self.assertEqual(body["summary"]["total_jobs"], 1)
            self.assertEqual(body["jobs"][0]["id"], "pilot-job")

            trig = client.post("/api/v1/control-tower/jobs/pilot-job/trigger", json={"dry_run": True})
            self.assertEqual(trig.status_code, 200)
            self.assertEqual(trig.json()["run"]["status"], "dry_run")

            st = client.post("/api/v1/control-tower/jobs/pilot-job/state", json={"enabled": False})
            self.assertEqual(st.status_code, 200)
            self.assertFalse(st.json()["job"]["enabled"])

            runs = client.get("/api/v1/control-tower/runs")
            self.assertEqual(runs.status_code, 200)
            self.assertGreaterEqual(runs.json()["count"], 2)

            sync = client.post("/api/v1/control-tower/jobs", json={"jobs": [_sample_job("synced-job")]})
            self.assertEqual(sync.status_code, 200)
            self.assertEqual(sync.json()["accepted"], ["synced-job"])


if __name__ == "__main__":
    unittest.main()
