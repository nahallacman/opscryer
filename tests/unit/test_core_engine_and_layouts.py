# SPDX-License-Identifier: Apache-2.0
"""Unit tests for SpatialGraphContract v1 engine, 7-level taxonomy, dataset tree, layouts, archetypes, and SSE bus."""

from __future__ import annotations

import unittest

from opscryer.core.archetypes import (
    delete_custom_unit_type,
    list_unit_types,
    reset_custom_unit_types,
    sanitize_custom_svg,
    upsert_custom_unit_type,
)
from opscryer.core.contract import (
    CONTRACT_VERSION,
    load_default_demo_catalog,
    validate_spatial_graph_contract,
)
from opscryer.core.dataset_tree import PRIMARY_DATASET_ID, build_normalized_dataset_tree
from opscryer.core.event_bus import (
    EventRingBuffer,
    SSEStreamSlotManager,
    get_delta,
    publish_event,
    reset_event_buffer,
    stream_events_generator,
)
from opscryer.core.graph_engine import KnowledgeGraphEngine
from opscryer.core.layers import (
    analyze_selection_graph_levels,
    classify_tactical_status,
    summarize_test_verification,
)
from opscryer.core.layout import build_workspace_config_payload, resolve_default_loadout_config
from opscryer.core.spatial_2d import WORLD_MAP_2D_MODES, build_2d_world_map_layout
from opscryer.core.spatial_3d import WORLD_MAP_MODES, build_world_map_layout


class TestCoreEngineAndLayouts(unittest.TestCase):
    """Exercise all core domain engines deterministically offline."""

    def setUp(self) -> None:
        reset_event_buffer()
        reset_custom_unit_types()
        self.catalog = load_default_demo_catalog()

    def tearDown(self) -> None:
        reset_event_buffer()
        reset_custom_unit_types()

    def test_demo_catalog_contract_and_engine_operations(self) -> None:
        self.assertEqual(validate_spatial_graph_contract(self.catalog), [])
        engine = KnowledgeGraphEngine(self.catalog)
        self.assertEqual(engine.contract()["schema_version"], CONTRACT_VERSION)

        search_res = engine.search("pipeline", limit=5)
        self.assertEqual(search_res["algorithm"], "BM25")
        self.assertGreater(search_res["result_count"], 0)

        first_id = self.catalog["nodes"][0]["id"]
        drill = engine.drilldown(first_id)
        self.assertEqual(drill["node"]["id"], first_id)

        last_id = self.catalog["nodes"][-1]["id"]
        path = engine.shortest_path(first_id, last_id)
        self.assertIn("path_found", path)

        # CRUD + delta compaction
        base_seq = publish_event("graph", "baseline", {})
        new_node = {
            "id": "svc-temp-edge",
            "label": "Temp Edge Service",
            "kind": "kubernetes_deployment",
            "domain": "deployments_k8s",
            "summary": "Temporary test node",
            "primary_url": "https://cluster.example.org/temp",
            "drilldown_children": [],
        }
        engine.add_node(new_node)
        engine.update_node({"id": "svc-temp-edge", "summary": "Updated summary"})
        delta = get_delta(since_seq=base_seq)
        self.assertFalse(delta["full_resync_required"])
        self.assertEqual(len(delta["added_nodes"]), 1)
        self.assertEqual(delta["added_nodes"][0]["summary"], "Updated summary")

        engine.remove_node("svc-temp-edge")
        delta_after_rm = get_delta(since_seq=base_seq)
        self.assertEqual(delta_after_rm["added_nodes"], [])

    def test_layers_positive_pass_evidence_and_tactical_colors(self) -> None:
        # 0 errors with 0 executed tests MUST NOT be painted green.
        unrun = {"id": "t1", "kind": "test_suite", "test_results": {"passed": 0, "failed": 0, "errors": 0}}
        self.assertEqual(summarize_test_verification(unrun)["verification_state"], "UNVERIFIED_NOT_RUN")
        self.assertEqual(classify_tactical_status(unrun), "blue")

        passed = {"id": "t2", "kind": "test_suite", "test_results": {"passed": 12, "failed": 0, "errors": 0}}
        self.assertEqual(summarize_test_verification(passed)["verification_state"], "VERIFIED_PASS")
        self.assertEqual(classify_tactical_status(passed), "green")

        failed = {"id": "t3", "kind": "test_suite", "test_results": {"passed": 10, "failed": 2, "errors": 0}}
        self.assertEqual(summarize_test_verification(failed)["verification_state"], "FAILED")
        self.assertEqual(classify_tactical_status(failed), "red")

        levels = analyze_selection_graph_levels(self.catalog)
        self.assertEqual(len(levels["levels"]), 7)
        self.assertGreater(sum(levels["tactical_status_counts"].values()), 0)

    def test_dataset_tree_and_spatial_layouts(self) -> None:
        tree = build_normalized_dataset_tree(
            [{"dataset_id": PRIMARY_DATASET_ID, "label": "Demo", "nodes": self.catalog["nodes"]}]
        )
        self.assertEqual(len(tree["leaf_graph_ids"]), len(self.catalog["nodes"]))
        self.assertEqual(len(tree["initial_mask"]), len(self.catalog["nodes"]))

        for mode_2d in WORLD_MAP_2D_MODES:
            layout_2d = build_2d_world_map_layout(self.catalog, mode=mode_2d)
            self.assertEqual(layout_2d["mode"], mode_2d)
            self.assertEqual(len(layout_2d["nodes"]), len(self.catalog["nodes"]))

        for mode_3d in WORLD_MAP_MODES:
            layout_3d = build_world_map_layout(self.catalog, mode=mode_3d)
            self.assertEqual(layout_3d["mode"], mode_3d)
            self.assertEqual(len(layout_3d["nodes"]), len(self.catalog["nodes"]))

    def test_workspace_layout_and_custom_svg_sanitizer(self) -> None:
        cfg = build_workspace_config_payload(default_loadout=resolve_default_loadout_config({}))
        self.assertIn("presets", cfg)
        self.assertIn("panels", cfg)

        safe_svg = '<svg viewBox="0 0 64 64"><circle cx="32" cy="32" r="20" fill="#38BDF8"/></svg>'
        parsed = sanitize_custom_svg(safe_svg)
        self.assertEqual(len(parsed["primitives"]), 1)

        saved = upsert_custom_unit_type(
            {"type_id": "custom_gw", "display_name": "Custom Gateway", "custom_svg": safe_svg}
        )
        self.assertEqual(saved["type_id"], "custom_gw")
        self.assertIn("custom_gw", list_unit_types())
        self.assertTrue(delete_custom_unit_type("custom_gw"))

        for bad_svg in (
            "<svg><script>alert(1)</script></svg>",
            '<svg onload="alert(1)"><circle cx="10" cy="10" r="5"/></svg>',
            "<svg><foreignObject><div>xss</div></foreignObject></svg>",
        ):
            with self.assertRaises(ValueError):
                sanitize_custom_svg(bad_svg)

    def test_event_ring_buffer_and_sse_slots(self) -> None:
        buf = EventRingBuffer(capacity=3)
        s1 = buf.append("graph", "node_added", {"n": 1})
        buf.append("graph", "node_added", {"n": 2})
        buf.append("graph", "node_added", {"n": 3})
        buf.append("graph", "node_added", {"n": 4})
        buf.append("graph", "node_added", {"n": 5})
        _, resync, oldest, latest = buf.get_events_since(s1)
        self.assertTrue(resync)
        self.assertEqual(oldest, 3)
        self.assertEqual(latest, 5)

        publish_event("graph", "ping_evt", {"ok": True})
        frames = list(stream_events_generator(max_events=1))
        self.assertEqual(len(frames), 1)
        self.assertIn("event: ping_evt", frames[0])

        slots = SSEStreamSlotManager(max_streams=2)
        self.assertTrue(slots.acquire())
        self.assertTrue(slots.acquire())
        self.assertFalse(slots.acquire())
        slots.release()
        self.assertTrue(slots.acquire())


if __name__ == "__main__":
    unittest.main()
