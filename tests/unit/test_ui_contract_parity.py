# SPDX-License-Identifier: Apache-2.0
"""API-to-UI contract parity suite guarding every OpsCryer frontend module against schema drift."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import re
import unittest

from opscryer.api.service import OpsCryerService
from opscryer.ui_host import PluggableUIHost

REPO_ROOT = Path(__file__).resolve().parents[2]
STATIC_DIR = REPO_ROOT / "src" / "opscryer" / "static"
JS_DIR = STATIC_DIR / "js"
INDEX_HTML = STATIC_DIR / "index.html"

_DOM_ID_DEF_RE = re.compile(r'\bid=["\']([A-Za-z0-9_-]+)["\']')
_JS_GET_BY_ID_RE = re.compile(r'document\.getElementById\(\s*["\']([A-Za-z0-9_-]+)["\']\s*\)')
_UNSAFE_DOM_RE = re.compile(r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b|\beval\s*\(")


class TestApiUiContractParity(unittest.TestCase):
    """Verify every OpsCryer API endpoint payload matches its exact zero-build JS consumer keys."""

    def setUp(self) -> None:
        self.svc = OpsCryerService(environ={})

    def test_all_js_getelementbyid_targets_exist_in_index_html(self) -> None:
        html_text = INDEX_HTML.read_text(encoding="utf-8")
        declared_ids = set(_DOM_ID_DEF_RE.findall(html_text))
        self.assertGreater(len(declared_ids), 25)

        missing: list[str] = []
        for js_file in sorted(JS_DIR.glob("*.js")):
            src = js_file.read_text(encoding="utf-8")
            for target_id in sorted(set(_JS_GET_BY_ID_RE.findall(src))):
                if target_id not in declared_ids:
                    missing.append(f"{js_file.name}:#{target_id}")
        self.assertEqual(missing, [], f"JS getElementById targets missing from index.html: {missing}")

    def test_js_modules_use_zero_unsafe_dom_sinks_and_strict_link_protocols(self) -> None:
        violations: list[str] = []
        for js_file in sorted(JS_DIR.glob("*.js")):
            src = js_file.read_text(encoding="utf-8")
            for match in _UNSAFE_DOM_RE.finditer(src):
                violations.append(f"{js_file.name}:{match.group(0)}")
        self.assertEqual(violations, [], f"Unsafe DOM sinks found in static JS: {violations}")

        local_links_js = (JS_DIR / "local_links.js").read_text(encoding="utf-8")
        self.assertIn('parsed.protocol !== "http:"', local_links_js)
        self.assertIn('parsed.protocol !== "https:"', local_links_js)
        self.assertIn('parsed.protocol !== "obsidian:"', local_links_js)

    def test_dataset_tree_payload_matches_dataset_tree_js(self) -> None:
        tree = self.svc.datasets_tree()
        for key in ("tree_nodes", "leaf_graph_ids", "initial_mask"):
            self.assertIn(key, tree)
            self.assertIsInstance(tree[key], list)

        self.assertGreater(len(tree["tree_nodes"]), 0)
        self.assertGreater(len(tree["leaf_graph_ids"]), 0)
        self.assertEqual(len(tree["initial_mask"]), len(tree["leaf_graph_ids"]))

        leaf_set = set(tree["leaf_graph_ids"])
        leaf_entries = 0
        for item in tree["tree_nodes"]:
            for req in ("id", "label", "depth", "dfs_in", "dfs_out", "children_ids", "node_kind", "leaf_count"):
                self.assertIn(req, item)
            if item.get("graph_node_id"):
                leaf_entries += 1
                self.assertIn(item["graph_node_id"], leaf_set)
        self.assertEqual(leaf_entries, len(leaf_set))

        js_src = (JS_DIR / "dataset_tree.js").read_text(encoding="utf-8")
        for token in ("tree_nodes", "leaf_graph_ids", "initial_mask", "dfs_in", "dfs_out", "graph_node_id"):
            self.assertIn(token, js_src)

    def test_graph_levels_payload_matches_hud_and_state_js(self) -> None:
        catalog = self.svc.graph_catalog()
        levels_payload = self.svc.graph_levels()

        for key in ("levels", "global_breakdown", "node_levels", "tactical_status_counts"):
            self.assertIn(key, levels_payload)

        levels = levels_payload["levels"]
        breakdown = levels_payload["global_breakdown"]
        self.assertGreater(len(levels), 0)
        self.assertIsInstance(breakdown, dict)
        self.assertIsInstance(levels_payload["node_levels"], dict)
        self.assertIsInstance(levels_payload["tactical_status_counts"], dict)

        total_counted = 0
        for lvl in levels:
            lvl_id = lvl["id"]
            self.assertIn(lvl_id, breakdown)
            self.assertIsInstance(breakdown[lvl_id]["count"], int)
            total_counted += breakdown[lvl_id]["count"]
        self.assertEqual(total_counted, len(catalog["nodes"]))

        hud_js = (JS_DIR / "hud.js").read_text(encoding="utf-8")
        state_js = (JS_DIR / "state.js").read_text(encoding="utf-8")
        self.assertIn("global_breakdown", hud_js)
        self.assertIn("tactical_status_counts", hud_js)
        self.assertIn("node_levels", state_js)

    def test_currencies_payload_matches_currencies_js(self) -> None:
        currencies = self.svc.live_cluster_currencies()
        required = (
            "node_count",
            "edge_count",
            "cluster_status",
            "ready_nodes",
            "total_nodes",
            "pod_restarts",
            "hotspot_count",
        )
        for key in required:
            self.assertIn(key, currencies)

        js_src = (JS_DIR / "currencies.js").read_text(encoding="utf-8")
        for key in required:
            self.assertIn(key, js_src)

    def test_catalog_sources_neighborhood_search_path_and_advisor_contracts(self) -> None:
        catalog = self.svc.graph_catalog()
        self.assertGreater(len(catalog["nodes"]), 0)
        self.assertIsInstance(catalog["edges"], list)
        first_node = catalog["nodes"][0]
        for key in ("id", "label", "domain", "kind", "summary", "drilldown_children"):
            self.assertIn(key, first_node)

        sources = self.svc.graph_sources()
        self.assertIn("sources", sources)
        self.assertEqual(sources["total_nodes"], len(catalog["nodes"]))

        code_nb, nb = self.svc.graph_neighborhood(first_node["id"], depth=2)
        self.assertEqual(code_nb, 200)
        for key in ("focus", "inbound", "outbound", "relation_counts"):
            self.assertIn(key, nb)

        code_search, search_res = self.svc.graph_search("pipeline")
        self.assertEqual(code_search, 200)
        self.assertIsInstance(search_res.get("results"), list)

        target_id = catalog["nodes"][-1]["id"]
        code_path, path_res = self.svc.graph_shortest_path(first_node["id"], target_id)
        self.assertEqual(code_path, 200)
        for key in ("path_found", "hop_count", "ascii_lineage"):
            self.assertIn(key, path_res)

        code_ask, ask_res = self.svc.live_cluster_ask("deployment")
        self.assertEqual(code_ask, 200)
        self.assertIsInstance(ask_res.get("answer"), str)

    def test_spatial_layouts_workspace_studio_and_bootstrap_contracts(self) -> None:
        main_js = (JS_DIR / "main.js").read_text(encoding="utf-8")
        for mode_2d in ("domain_grid", "layer_bands", "radial_ring"):
            self.assertIn(f'"{mode_2d}"', main_js)
            code, payload = self.svc.world_map_2d_layout(mode=mode_2d)
            self.assertEqual(code, 200)
            self.assertGreater(len(payload["nodes"]), 0)
            self.assertIn("edges", payload)
            sample = payload["nodes"][0]
            self.assertIsInstance(sample["x"], (int, float))
            self.assertIsInstance(sample["y"], (int, float))

        for mode_3d in ("unit_type", "domain_squads", "graph_layers", "cloud_3d"):
            self.assertIn(f'"{mode_3d}"', main_js)
            code, payload = self.svc.world_map_layout(mode=mode_3d)
            self.assertEqual(code, 200)
            self.assertGreater(len(payload["nodes"]), 0)
            self.assertIn("edges", payload)
            sample = payload["nodes"][0]
            for axis in ("wx", "wy", "wz"):
                self.assertIsInstance(sample[axis], (int, float))

        ws_cfg = self.svc.workspace_config()
        self.assertIn("presets", ws_cfg)
        self.assertIn("widgets", ws_cfg)
        self.assertIn("feature_sets", ws_cfg)
        self.assertIn("default_loadout", ws_cfg)
        self.assertIn("panels", ws_cfg["default_loadout"])
        self.assertEqual(ws_cfg["default_loadout"]["preset"], "rapid_ops")
        for preset_id in ("rapid_ops", "high_info", "deep_sre", "tactical_rts", "arch_explorer", "focused", "full", "iframe", "minimal", "triage"):
            self.assertIn(preset_id, ws_cfg["presets"])
        self.assertTrue(any(w["id"] == "warnings_objectives" for w in ws_cfg["widgets"]))
        workspace_js = (JS_DIR / "workspace.js").read_text(encoding="utf-8")
        for panel_key in ("dataset_sidebar", "tactical_drawer", "bottom_console"):
            self.assertIn(panel_key, ws_cfg["default_loadout"]["panels"])
            self.assertIn(panel_key, workspace_js)

        # Verify both canonical and legacy env-var names resolve for nav_links, plugins, and default preset.
        dual_env = {
            "OPSCRYER_NAV_LINKS_JSON": '[{"label":"Docs","href":"https://docs.example.org"}]',
            "OPSCRYER_PLUGINS": "alpha_pack,beta_pack",
            "OPSCRYER_DEFAULT_LAYOUT_PRESET": "tactical_rts",
        }
        dual_cfg = OpsCryerService(ui_host=PluggableUIHost(environ=dual_env), environ=dual_env).workspace_config()
        self.assertEqual(dual_cfg["default_loadout"]["preset"], "tactical_rts")
        self.assertEqual(dual_cfg["enabled_plugins"], ["alpha_pack", "beta_pack"])
        self.assertEqual(dual_cfg["integrations"]["nav_links"], [{"label": "Docs", "href": "https://docs.example.org"}])

        legacy_env = {
            "OPSCRYER_NAV_LINKS": '[{"label":"Git","href":"https://git.example.org"}]',
            "OPSCRYER_ENABLED_PLUGINS": "legacy_pack",
            "OPSCRYER_DEFAULT_PRESET": "deep_sre",
        }
        legacy_cfg = OpsCryerService(ui_host=PluggableUIHost(environ=legacy_env), environ=legacy_env).workspace_config()
        self.assertEqual(legacy_cfg["default_loadout"]["preset"], "deep_sre")
        self.assertEqual(legacy_cfg["enabled_plugins"], ["legacy_pack"])
        self.assertEqual(legacy_cfg["integrations"]["nav_links"], [{"label": "Git", "href": "https://git.example.org"}])

        unit_types = self.svc.world_map_unit_types_list()
        self.assertIn("unit_types", unit_types)
        self.assertGreater(len(unit_types["unit_types"]), 0)

        standalone_boot = self.svc.ui_bootstrap()
        self.assertEqual(standalone_boot["default_adapter_profile"], "mock_dev")
        self.assertEqual(standalone_boot["default_view"], "layer_boxes")
        self.assertFalse(standalone_boot["brain_url_configured"])

        for env_key in ("OPSCRYER_OMNIBUS_API_URL", "OPSCRYER_BRAIN_API_URL"):
            env = {env_key: "http://127.0.0.1:8089"}
            boot = OpsCryerService(ui_host=PluggableUIHost(environ=env), environ=env).ui_bootstrap()
            self.assertEqual(boot["default_adapter_profile"], "live_brain")
            self.assertTrue(boot["brain_url_configured"])

    def test_escalation_trace_payload_matches_hud_and_api_js(self) -> None:
        code, ingested = self.svc.ingest_escalation_trace(
            {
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
                    {"node": "egress_guard", "outcome": "fail_closed", "detail": "airgap"},
                ],
            }
        )
        self.assertEqual(code, 200, ingested)

        payload = self.svc.list_escalation_traces()
        for key in ("traces", "count", "fail_closed_count", "air_gap_offline"):
            self.assertIn(key, payload)
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["fail_closed_count"], 1)
        trace = payload["traces"][0]
        for key in ("trace_id", "next_action", "fail_closed", "replay_steps", "mermaid", "air_gap_offline"):
            self.assertIn(key, trace)

        hud_js = (JS_DIR / "hud.js").read_text(encoding="utf-8")
        for token in ("fetchEscalationTraces", "replay_steps", "air_gap_offline", "mermaid", "fail_closed"):
            self.assertIn(token, hud_js)

        html_text = INDEX_HTML.read_text(encoding="utf-8")
        for dom_id in (
            "escalation-trace-list",
            "trace-count-badge",
            "trace-filter-fail-closed",
            "btn-refresh-traces",
            "trace-replay-status",
        ):
            self.assertIn(f'id="{dom_id}"', html_text)

    def test_fastapi_http_roundtrip_and_static_ui_assets(self) -> None:
        # Run full HTTP ASGI round-trip checks whenever optional server extra is present.
        if importlib.util.find_spec("fastapi") is None:
            return

        from opscryer.api.app import create_app
        from tests._asgi_client import ASGIClient

        env = {"OPSCRYER_OMNIBUS_API_URL": ""}
        app = create_app(OpsCryerService(ui_host=PluggableUIHost(environ=env), environ=env), environ=env)
        client = ASGIClient(app, base_url="http://127.0.0.1:8088")

        for page_path in ("/", "/explore", "/world-map", "/map-2d"):
            resp = client.get(page_path)
            self.assertEqual(resp.status_code, 200, page_path)
            self.assertIn("text/html", resp.headers.get("content-type", ""))
            self.assertIn("content-security-policy", resp.headers)

        js_resp = client.get("/static/js/main.js")
        self.assertEqual(js_resp.status_code, 200)
        self.assertIn("application/javascript", js_resp.headers.get("content-type", ""))

        catalog = client.get("/api/v1/graph/catalog").json()
        first_id = catalog["nodes"][0]["id"]
        endpoint_keys = {
            "/api/v1/ui/bootstrap": ("version", "ui_mode", "default_adapter_profile", "brain_url_configured"),
            "/api/v1/datasets/tree": ("tree_nodes", "leaf_graph_ids", "initial_mask"),
            "/api/v1/graph/levels": ("levels", "global_breakdown", "node_levels", "tactical_status_counts"),
            "/api/v1/live-cluster-currencies": ("node_count", "edge_count", "cluster_status", "ready_nodes"),
            "/api/v1/graph/sources": ("sources", "total_nodes"),
            "/api/v1/world-map-2d/layout?mode=domain_grid": ("nodes", "edges"),
            "/api/v1/world-map/layout?mode=unit_type": ("nodes", "edges"),
            "/api/v1/workspace/config": ("presets", "widgets", "feature_sets", "default_loadout"),
            "/api/v1/world-map/unit-types": ("unit_types",),
            "/api/v1/nodes/hardware-metrics": ("status", "nodes"),
            "/api/v1/live-cluster-health": ("status", "node_count"),
            "/api/v1/live-cluster-gitops": ("sync_status", "tracked_pipelines", "items"),
            "/api/v1/observability-signals": ("schema_version",),
            f"/api/v1/graph/neighborhood?node_id={first_id}&depth=2": ("focus", "inbound", "outbound", "relation_counts"),
            "/api/v1/control-tower/overview": ("schema_version", "summary", "jobs", "leases", "runs"),
        }
        for path, req_keys in endpoint_keys.items():
            resp = client.get(path)
            self.assertEqual(resp.status_code, 200, path)
            body = resp.json()
            for key in req_keys:
                self.assertIn(key, body, f"Missing {key!r} on GET {path}")


if __name__ == "__main__":
    unittest.main()
