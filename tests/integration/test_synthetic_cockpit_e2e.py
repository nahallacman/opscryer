# SPDX-License-Identifier: Apache-2.0
"""Air-gapped loopback E2E tests for OpsCryer synthetic cockpit views, Control Tower, and traces."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import time
import unittest

from meshworks.airgap import enforce_airgap_socket_trap

from opscryer import __version__
from opscryer.api.service import OpsCryerService
from opscryer.core.event_bus import reset_event_buffer
from opscryer.ui_host import DEFAULT_BUILTIN_UI_DIR, PluggableUIHost


def _synthetic_job(job_id: str, **overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "schema_version": "control-tower.job/v1",
        "id": job_id,
        "enabled": True,
        "owner": "platform-ops",
        "description": "Synthetic cockpit validation job.",
        "schedule": "0 * * * *",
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
        "harness": {"preferred": "herdr_awl", "fallbacks": [], "timeout_seconds": 300},
        "model_preference": {
            "tier1_local": ["local-llm:4b"],
            "tier1_compact": ["local-llm:4b"],
            "frontier_fallback": None,
        },
        "repo": "acme/spatial-cockpit",
        "scopes": {"mode": "read_only", "paths": ["docs/**"], "lease_ttl_seconds": 600},
        "budget_cap": {
            "max_wall_seconds": 300,
            "max_local_tokens": 10000,
            "max_cloud_tokens": 0,
            "max_usd_per_run": 0.0,
            "max_retries": 0,
        },
        "alert_policy": {
            "channel": "zk_notification_arbitrator",
            "notify_on": ["failure"],
            "quiet_hours": "23:00-07:00",
            "severity": "info",
        },
    }
    base.update(overrides)
    return base


@unittest.skipIf(importlib.util.find_spec("fastapi") is None, "fastapi [server] extra not installed")
class TestSyntheticCockpitE2E(unittest.TestCase):
    """Exercise every cockpit mode, Control Tower, and Escalation Replay end-to-end on synthetic data."""

    def setUp(self) -> None:
        reset_event_buffer()

    def tearDown(self) -> None:
        reset_event_buffer()

    def test_synthetic_cockpit_ui_spatial_views_control_tower_and_traces(self) -> None:
        from opscryer.api.app import create_app
        from tests._asgi_client import ASGIClient

        with tempfile.TemporaryDirectory() as tmp:
            jobs_dir = Path(tmp) / "jobs"
            jobs_dir.mkdir()
            (jobs_dir / "synthetic-audit.json").write_text(
                json.dumps(_synthetic_job("synthetic-audit")),
                encoding="utf-8",
            )
            (jobs_dir / "synthetic-writer.json").write_text(
                json.dumps(
                    _synthetic_job(
                        "synthetic-writer",
                        scopes={"mode": "write_branch_only", "paths": ["docs/notes.md"], "lease_ttl_seconds": 600},
                    )
                ),
                encoding="utf-8",
            )
            leases_file = Path(tmp) / "leases.json"
            leases_file.write_text(
                json.dumps(
                    {
                        "leases": [
                            {
                                "repo": "acme/spatial-cockpit",
                                "slug": "docs-update",
                                "owner": "demo-agent",
                                "scopes": ["docs/**"],
                                "acquired_at": time.time(),
                                "expires_at": time.time() + 600,
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            env = {
                "OPSCRYER_OMNIBUS_API_URL": "",
                "OPSCRYER_BRAIN_API_URL": "",
                "OPSCRYER_ADAPTER_PROFILE": "",
                "OPSCRYER_TRUTH_MODE": "0",
                "OPSCRYER_VIEWER_RANK": "0",
                "OPSCRYER_VIEWER_COMPARTMENTS": "ops",
                "OPSCRYER_CONTROL_TOWER_JOBS_DIR": str(jobs_dir),
                "OPSCRYER_CONTROL_TOWER_LEASES_FILE": str(leases_file),
            }
            svc = OpsCryerService(ui_host=PluggableUIHost(environ=env), environ=env)
            app = create_app(svc, environ=env)
            client = ASGIClient(app, base_url="http://127.0.0.1:8088")

            with enforce_airgap_socket_trap():
                # 1. Core health, UI entrypoints, static ESM/CSS assets, and OpenAPI schema.
                health = client.get("/healthz")
                self.assertEqual(health.status_code, 200)
                self.assertEqual(health.json()["status"], "ok")
                self.assertEqual(health.json()["version"], __version__)
                self.assertEqual(client.get("/readyz").status_code, 200)
                self.assertEqual(client.get("/openapi.json").status_code, 200)

                for route in ("/", "/world-map", "/map-2d", "/explore"):
                    html_resp = client.get(route)
                    self.assertEqual(html_resp.status_code, 200, route)
                    self.assertIn("frame-ancestors 'none'", html_resp.headers.get("content-security-policy", ""))
                    self.assertEqual(html_resp.headers.get("x-frame-options"), "DENY")
                    for marker in (
                        "view-world-map",
                        "view-layer-boxes",
                        "view-local-links",
                        "dialog-control-tower",
                        "escalation-trace-list",
                    ):
                        self.assertIn(marker, html_resp.text)

                for js_file in sorted((DEFAULT_BUILTIN_UI_DIR / "js").glob("*.js")):
                    js_resp = client.get(f"/static/js/{js_file.name}")
                    self.assertEqual(js_resp.status_code, 200, js_file.name)
                for css_file in sorted((DEFAULT_BUILTIN_UI_DIR / "styles").glob("*.css")):
                    css_resp = client.get(f"/static/styles/{css_file.name}")
                    self.assertEqual(css_resp.status_code, 200, css_file.name)

                boot = client.get("/api/v1/ui/bootstrap").json()
                self.assertEqual(boot["default_adapter_profile"], "mock_dev")
                self.assertFalse(boot["brain_url_configured"])
                self.assertEqual(boot["ui_mode"], "builtin")

                # 2. Synthetic catalog, Layer Boxes levels, Dataset Tree, Currencies, 2D & 3D spatial layouts.
                cat_resp = client.get("/api/v1/graph/catalog")
                self.assertEqual(cat_resp.status_code, 200)
                catalog = cat_resp.json()
                cat_raw = json.dumps(catalog).lower()
                self.assertNotIn("home" + ".arpa", cat_raw)
                self.assertNotIn(".duckdns" + ".org", cat_raw)
                node_ids = {n["id"] for n in catalog["nodes"]}
                self.assertIn("root-company", node_ids)
                self.assertIn("unit-demo-orchestrator", node_ids)
                self.assertIn("hw-demo-gpu-node", node_ids)

                levels = client.get("/api/v1/graph/levels").json()
                self.assertEqual(len(levels["levels"]), 7)
                self.assertEqual(sum(v["count"] for v in levels["global_breakdown"].values()), len(node_ids))

                tree = client.get("/api/v1/datasets/tree").json()
                self.assertEqual(len(tree["leaf_graph_ids"]), len(node_ids))
                self.assertEqual(len(tree["initial_mask"]), len(node_ids))

                currencies = client.get("/api/v1/live-cluster-currencies").json()
                self.assertEqual(currencies["node_count"], len(node_ids))
                self.assertEqual(currencies["cluster_status"].lower(), "healthy")

                for mode_2d in ("domain_grid", "layer_bands", "radial_ring"):
                    m2d = client.get(f"/api/v1/world-map-2d/layout?mode={mode_2d}")
                    self.assertEqual(m2d.status_code, 200, mode_2d)
                    self.assertEqual(len(m2d.json()["nodes"]), len(node_ids))

                for mode_3d in ("unit_type", "domain_squads", "graph_layers", "cloud_3d"):
                    m3d = client.get(f"/api/v1/world-map/layout?mode={mode_3d}")
                    self.assertEqual(m3d.status_code, 200, mode_3d)
                    self.assertEqual(len(m3d.json()["nodes"]), len(node_ids))

                # 3. Local Links, Drilldown, Shortest Path, BM25 Search, Advisor, and Read-Only MCP.
                nb = client.get("/api/v1/graph/neighborhood?node_id=unit-demo-orchestrator&depth=2&direction=both")
                self.assertEqual(nb.status_code, 200)
                self.assertEqual(nb.json()["focus"]["id"], "unit-demo-orchestrator")

                dd = client.get("/api/v1/graph/drilldown?node_id=root-company")
                self.assertEqual(dd.status_code, 200)
                self.assertGreater(len(dd.json()["children"]), 0)

                sp = client.get("/api/v1/graph/shortest-path?source=root-company&target=hw-demo-gpu-node")
                self.assertEqual(sp.status_code, 200)
                self.assertTrue(sp.json()["path_found"])

                srch = client.get("/api/v1/graph/search?q=vault")
                self.assertEqual(srch.status_code, 200)
                self.assertGreater(len(srch.json()["results"]), 0)

                ask = client.get("/api/v1/live-cluster-ask?q=deployment")
                self.assertEqual(ask.status_code, 200)
                self.assertTrue(ask.json()["answer"])

                post_headers = {"Origin": "http://127.0.0.1:8088", "Content-Type": "application/json"}
                mcp_tools = client.post(
                    "/api/v1/mcp",
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                    headers=post_headers,
                )
                self.assertEqual(mcp_tools.status_code, 200)
                self.assertIn("tools", mcp_tools.json()["result"])

                # 4. Control Tower cockpit overview, dry-run, fail-closed cloud gate, lease collision, and pause/resume.
                ov = client.get("/api/v1/control-tower/overview")
                self.assertEqual(ov.status_code, 200)
                self.assertEqual(ov.json()["summary"]["total_jobs"], 2)
                self.assertEqual(len(ov.json()["leases"]), 1)

                trig_dry = client.post(
                    "/api/v1/control-tower/jobs/synthetic-audit/trigger",
                    json={"dry_run": True},
                    headers=post_headers,
                )
                self.assertEqual(trig_dry.status_code, 200)
                self.assertEqual(trig_dry.json()["run"]["status"], "dry_run")

                trig_cloud = client.post(
                    "/api/v1/control-tower/jobs/synthetic-audit/trigger",
                    json={"dry_run": False, "requested_tier": "tier2_cheap_frontier"},
                    headers=post_headers,
                )
                self.assertEqual(trig_cloud.status_code, 403)
                self.assertEqual(trig_cloud.json()["error"], "cloud_egress_blocked")

                trig_lease = client.post(
                    "/api/v1/control-tower/jobs/synthetic-writer/trigger",
                    json={"dry_run": False},
                    headers=post_headers,
                )
                self.assertEqual(trig_lease.status_code, 409)
                self.assertEqual(trig_lease.json()["error"], "scope_lease_collision")

                pause_resp = client.post(
                    "/api/v1/control-tower/jobs/synthetic-audit/state",
                    json={"enabled": False, "reason": "synthetic window"},
                    headers=post_headers,
                )
                self.assertEqual(pause_resp.status_code, 200)
                self.assertFalse(pause_resp.json()["job"]["enabled"])

                runs_resp = client.get("/api/v1/control-tower/runs")
                self.assertEqual(runs_resp.status_code, 200)
                self.assertGreaterEqual(runs_resp.json()["count"], 2)

                # 5. Escalation Trace Replay ingestion, redaction, listing, detail, and SSE stream.
                tr_post = client.post(
                    "/api/v1/traces/escalation",
                    json={
                        "schema_version": "meshworks-escalation-trace/v1",
                        "route_source": "local_deterministic",
                        "next_action": "notify_human_blocked",
                        "failure_class": "security_or_policy_gate",
                        "fail_closed": True,
                        "cloud_egress_allowed": False,
                        "env_zone": "airgapped",
                        "classification_rank": 0,
                        "compartments": [],
                        "state_trace": [
                            {"node": "egress_guard", "outcome": "fail_closed", "detail": "wan=8.8.8.8 blocked"},
                        ],
                    },
                    headers=post_headers,
                )
                self.assertEqual(tr_post.status_code, 200)
                trace_id = tr_post.json()["trace"]["trace_id"]
                self.assertTrue(tr_post.json()["trace"]["air_gap_offline"])

                tr_list = client.get("/api/v1/traces/escalation?fail_closed_only=true")
                self.assertEqual(tr_list.status_code, 200)
                self.assertEqual(tr_list.json()["count"], 1)

                tr_detail = client.get(f"/api/v1/traces/escalation/{trace_id}")
                self.assertEqual(tr_detail.status_code, 200)
                self.assertNotIn("8.8.8.8", tr_detail.text)

                sse_resp = client.get("/api/v1/events/stream?max_events=2")
                self.assertEqual(sse_resp.status_code, 200)
                self.assertIn("text/event-stream", sse_resp.headers.get("content-type", ""))
                sse_frames = "".join(
                    chunk.decode("utf-8") for chunk in svc.events_stream(last_event_id=0, max_events=2)
                )
                self.assertIn("event:", sse_frames)


if __name__ == "__main__":
    unittest.main()
