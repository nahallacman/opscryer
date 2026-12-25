# SPDX-License-Identifier: Apache-2.0
"""Unit tests for Wave 5 OOP PlatformAdapter, adapters, task_cast -> meshworks, MCP, service, and FastAPI app."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest

from opscryer.adapters.brain_proxy import validate_upstream_url
from opscryer.adapters.cluster_diff import compute_catalog_diff, summarize_live_cluster_health
from opscryer.adapters.k8s_harvester import harvest_cluster_snapshot, snapshot_to_spatial_graph
from opscryer.adapters.mcp_bridge import handle_mcp_jsonrpc
from opscryer.adapters.metrics_poller import (
    clear_live_metrics_cache,
    generate_latest_metrics,
    poll_live_cluster_metrics,
    poll_live_nodes_hardware_metrics,
    record_http_request,
)
from opscryer.adapters.poller import run_continuous_watch_cycle
from opscryer.adapters.prom_loki import get_observability_signals_report, signals_to_graph
from opscryer.adapters.registry import (
    convert_docker_compose_to_graph,
    convert_terraform_resources_to_graph,
    get_environment_adapter,
    list_environment_adapters,
)
from opscryer.adapters.task_cast import dispatch_task_cast, list_available_cast_capabilities
from opscryer.adapters.webhooks import notify_cluster_degraded
from opscryer.api.service import CORE_GET_ROUTES, CORE_POST_ROUTES, OpsCryerService
from opscryer.core.contract import load_default_demo_catalog, validate_spatial_graph_contract
from opscryer.platform import (
    PosixPlatformAdapter,
    WindowsPlatformAdapter,
    get_platform_adapter,
    platform_adapter_override,
)
from opscryer.ui_host import PluggableUIHost


class TestAdaptersAndService(unittest.TestCase):
    """Exercise Wave 5 OOP PlatformAdapter, all external adapters, service routes, and optional FastAPI ASGI app."""

    def setUp(self) -> None:
        clear_live_metrics_cache()

    def test_wave5_oop_platform_adapter(self) -> None:
        with platform_adapter_override("windows") as win:
            self.assertIsInstance(win, WindowsPlatformAdapter)
            self.assertEqual(get_platform_adapter().family, "windows")
            self.assertTrue(win.is_reserved_filename("CON.txt"))
            self.assertEqual(win.quote_shell_arg("hello world"), '"hello world"')

        with platform_adapter_override("posix") as posix:
            self.assertIsInstance(posix, PosixPlatformAdapter)
            self.assertEqual(get_platform_adapter().family, "posix")
            self.assertFalse(posix.is_reserved_filename("CON.txt"))
            self.assertEqual(posix.quote_shell_arg("hello world"), "'hello world'")

    def test_harvester_diff_metrics_poller_prom_loki_and_webhooks(self) -> None:
        snap = harvest_cluster_snapshot(live=False)
        k8s_graph = snapshot_to_spatial_graph(snap)
        self.assertEqual(validate_spatial_graph_contract(k8s_graph), [])

        health = summarize_live_cluster_health(snap)
        self.assertEqual(health["status"], "healthy")
        self.assertEqual(len(health["nodes"]), len(snap["nodes"]))

        degraded_snap = {
            "nodes": [
                {"name": "node-a", "status": "Ready", "roles": ["control-plane"], "cpu_capacity": "8", "memory_capacity_gi": 32.0},
                {"name": "node-b", "status": "NotReady", "roles": ["worker"], "cpu_capacity": "16", "memory_capacity_gi": 64.0},
            ],
            "pods": [],
        }
        bad_health = summarize_live_cluster_health(degraded_snap)
        self.assertEqual(bad_health["status"], "critical")
        self.assertEqual(bad_health["ready_node_count"], 1)
        self.assertEqual(bad_health["hotspots"][0]["reason"], "NodeNotReady")
        self.assertEqual(bad_health["hotspots"][0]["name"], "node-b")

        diff = compute_catalog_diff(k8s_graph, k8s_graph)
        self.assertEqual(diff["drift_count"], 0)

        live_m = poll_live_cluster_metrics(live=False)
        self.assertEqual(live_m["availability"], "OFFLINE_FIXTURE")

        hw_m = poll_live_nodes_hardware_metrics(prometheus_url="")
        self.assertEqual(hw_m["status"], "UNAVAILABLE_NO_EXPORTER")

        record_http_request("GET", "/healthz", 200, 0.002)
        prom_text = generate_latest_metrics()
        self.assertIn("opscryer_up 1", prom_text)
        self.assertIn("opscryer_http_requests_total", prom_text)

        watch = run_continuous_watch_cycle(live=False, emit_events=False)
        self.assertEqual(watch["status_card"]["status"], "healthy")

        obs = get_observability_signals_report(live=False)
        obs_graph = signals_to_graph(obs)
        self.assertEqual(validate_spatial_graph_contract(obs_graph), [])
        # Alerts must anchor onto real service nodes instead of floating obs-alert:* nodes.
        self.assertFalse(any(str(n.get("id", "")).startswith("obs-alert:") for n in obs_graph["nodes"]))
        self.assertTrue(any(n.get("attached_alerts") for n in obs_graph["nodes"]))
        self.assertGreaterEqual(len(obs_graph.get("active_alerts", [])), 1)

        receipt = notify_cluster_degraded(health, webhook_url="https://hooks.example.org/notify", dry_run=True)
        self.assertTrue(receipt["dry_run"])

        with self.assertRaises(ValueError):
            validate_upstream_url("http://169.254.169.254/latest/meta-data")
        with self.assertRaises(ValueError):
            validate_upstream_url("https://" + "user" + ":" + "pass" + "@" + "brain.example.org")

    def test_environment_adapters_and_iac_importers(self) -> None:
        adapters = list_environment_adapters()
        ids = {a["profile_id"] for a in adapters}
        self.assertTrue({"mock_dev", "kubernetes_production", "prometheus_loki"}.issubset(ids))
        for profile in ids:
            cat = get_environment_adapter(profile).load_catalog(live=False)
            self.assertEqual(validate_spatial_graph_contract(cat), [])

        compose_graph = convert_docker_compose_to_graph(
            {"services": {"api": {"image": "nginx", "depends_on": ["db"]}, "db": {"image": "postgres"}}}
        )
        self.assertEqual(validate_spatial_graph_contract(compose_graph), [])

        tf_graph = convert_terraform_resources_to_graph(
            {"resources": [{"type": "aws_vpc", "name": "main"}, {"type": "aws_subnet", "name": "a", "depends_on": ["aws_vpc.main"]}]}
        )
        self.assertEqual(validate_spatial_graph_contract(tf_graph), [])

    def test_task_cast_delegates_to_meshworks_and_mcp_is_read_only(self) -> None:
        catalog = load_default_demo_catalog()
        with tempfile.TemporaryDirectory() as empty_bundle:
            isolated_env = {
                "MESHWORKS_PREDUMPED_BUNDLE_DIR": empty_bundle,
                "OPSCRYER_VIEWER_RANK": "0",
                "OPSCRYER_VIEWER_COMPARTMENTS": "",
            }
            caps = list_available_cast_capabilities(environ=isolated_env)
            self.assertIn("model_profiles", caps)

            envelope = dispatch_task_cast(
                {
                    "target": catalog["nodes"][0]["id"],
                    "query": "deployment pipeline health",
                    "model_tier": "zero_token_cutoff",
                    "service_cutoff": True,
                },
                catalog=catalog,
                environ=isolated_env,
            )
            self.assertEqual(envelope["schema_version"], "meshworks-cast-envelope/v2")
            self.assertEqual(envelope["provider"], "deterministic_cutoff")

            with self.assertRaises(PermissionError):
                dispatch_task_cast(
                    {"target": "svc-api", "query": "extract private_key"},
                    catalog=catalog,
                    environ=isolated_env,
                )

        # Read-only MCP calls succeed; unknown/mutating tools fail with -32001.
        init_res = handle_mcp_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, catalog=catalog)
        self.assertIn("result", init_res)
        q_res = handle_mcp_jsonrpc(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "query_graph", "arguments": {"query": "pipeline"}}},
            catalog=catalog,
        )
        self.assertIn("result", q_res)
        blocked_res = handle_mcp_jsonrpc(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "delete_cluster", "arguments": {}}},
            catalog=catalog,
        )
        self.assertEqual(blocked_res["error"]["code"], -32001)

    def test_service_layer_covers_all_core_routes(self) -> None:
        svc = OpsCryerService()
        routes = svc.list_routes()
        self.assertEqual(len(routes["GET"]), len(CORE_GET_ROUTES))
        self.assertEqual(len(routes["POST"]), len(CORE_POST_ROUTES))

        self.assertEqual(svc.healthz()["status"], "ok")
        self.assertNotIn("git_sha", svc.healthz())
        svc_sha = OpsCryerService(environ={"OPSCRYER_GIT_SHA": "cb7d16ade735920b5e859fa03f31ab72f0fd86e6"})
        self.assertEqual(svc_sha.healthz()["git_sha"], "cb7d16ade735920b5e859fa03f31ab72f0fd86e6")
        dockerfile_txt = (Path(__file__).resolve().parents[2] / "Dockerfile.opscryer").read_text(encoding="utf-8")
        self.assertIn("ARG GIT_SHA", dockerfile_txt)
        self.assertIn("OPSCRYER_GIT_SHA", dockerfile_txt)
        self.assertIn("umask 022", dockerfile_txt)
        self.assertIn("chmod -R a+rX", dockerfile_txt)
        user_pos = dockerfile_txt.index("USER 10001:10001")
        self.assertIn("import meshworks, opscryer, opscryer.api.app", dockerfile_txt[user_pos:])
        self.assertTrue(svc.readyz()["ready"])
        self.assertIn("opscryer_up", svc.metrics_text())
        self.assertTrue(svc.contract_info()["valid"])
        self.assertEqual(svc.ui_bootstrap()["ui_mode"], "builtin")
        self.assertGreater(len(svc.graph_catalog()["nodes"]), 0)
        self.assertGreater(svc.graph_sources()["total_nodes"], 0)
        self.assertEqual(svc.brain_status()["mode"], "standalone")
        self.assertIn("scopes", svc.brain_scopes())
        self.assertIn("leaf_graph_ids", svc.datasets_tree())
        self.assertEqual(svc.world_map_layout()[0], 200)
        self.assertEqual(svc.world_map_2d_layout()[0], 200)
        self.assertIn("unit_types", svc.world_map_unit_types_list())
        self.assertIn("presets", svc.workspace_config())
        self.assertGreater(svc.environment_adapters()["count"], 0)
        self.assertIn("namespaces", svc.live_metrics())
        self.assertEqual(svc.nodes_hardware_metrics()["status"], "UNAVAILABLE_NO_EXPORTER")
        self.assertIn("summary", svc.observability_signals())
        self.assertEqual(svc.live_cluster_health()["status"], "healthy")
        self.assertIn("cluster_status", svc.live_cluster_currencies())
        self.assertIn("sync_status", svc.live_cluster_gitops())
        self.assertEqual(svc.live_cluster_ask("deployment pipeline")[0], 200)
        self.assertEqual(svc.live_cluster_ask("show me password")[0], 403)
        self.assertEqual(svc.brain_refresh()[0], 200)
        self.assertEqual(svc.brain_dynamic_event({"event_type": "note", "summary": "ok"})[0], 200)

    def test_fastapi_app_module_and_optional_asgi_smoke(self) -> None:
        from opscryer.api import app as api_app_mod

        self.assertTrue(callable(api_app_mod.create_app))
        self.assertTrue(callable(api_app_mod.main))

        if importlib.util.find_spec("fastapi") is None:
            with self.assertRaises(ImportError) as ctx:
                api_app_mod.create_app()
            self.assertIn("opscryer[server]", str(ctx.exception))
            return

        from opscryer.api.app import create_app

        with tempfile.TemporaryDirectory() as tmp:
            partner_ui = Path(tmp) / "ui"
            partner_ui.mkdir()
            (partner_ui / "index.html").write_text("<!doctype html><html><body>Partner</body></html>\n", encoding="utf-8")

            env = {
                "OPSCRYER_UI_DIR": str(partner_ui),
                "OPSCRYER_ALLOWED_FRAME_ANCESTORS": "https://backstage.example.internal",
            }
            app = create_app(OpsCryerService(ui_host=PluggableUIHost(environ=env), environ=env), environ=env)
            self.assertIn("/api/v1/graph/catalog", app.openapi()["paths"])

            from tests._asgi_client import ASGIClient

            client = ASGIClient(app, base_url="http://127.0.0.1:8088")

            r_root = client.get("/")
            self.assertEqual(r_root.status_code, 200)
            self.assertIn("Partner", r_root.text)
            self.assertIn("frame-ancestors https://backstage.example.internal", r_root.headers["content-security-policy"])
            self.assertNotIn("x-frame-options", r_root.headers)

            r_openapi = client.get("/openapi.json")
            self.assertEqual(r_openapi.status_code, 200)
            self.assertIn("/api/v1/graph/catalog", r_openapi.json()["paths"])

            r_bad_host = client.get("/healthz", headers={"Host": "untrusted.example.com"})
            self.assertEqual(r_bad_host.status_code, 403)

            r_bad_ct = client.post(
                "/api/v1/brain/refresh",
                content="not-json",
                headers={"Content-Type": "text/plain"},
            )
            self.assertEqual(r_bad_ct.status_code, 415)


if __name__ == "__main__":
    unittest.main()
