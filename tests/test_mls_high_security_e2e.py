# SPDX-License-Identifier: Apache-2.0
"""End-to-end OpsCryer High-Security MLS Confinement & Gateway Leak-Matrix Tests (Wave 1A).

Verifies that OpsCryer's bridge (`opscryer_bridge.py`) and live HTTP gateway
(`opscryer_browser.py` `/api/v1/graph/catalog` and `/api/v1/events/stream`) enforce
fail-closed `(rank, compartments)` dominance across all MLS carrier shapes (`mls`,
`classification`, `mls_label`, top-level), malformed classifications, spoofed
`level_index=0` roots, lateral high-rank attacks, and SSE event streams.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.request import urlopen

OPSCRYER_ROOT = Path(__file__).resolve().parent.parent
if str(OPSCRYER_ROOT) not in sys.path:
    sys.path.insert(0, str(OPSCRYER_ROOT))

from opscryer.bridge.opscryer_bridge import filter_spatial_catalog_by_clearance
import opscryer_browser


CANARY_TOKEN = "OPSCRYER_CANARY_HIGH_SIDE_8842"
CANARY_COMPARTMENT = "sec:high-side-canary"


def _write_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text.replace("\r\n", "\n"))


class TestOpsCryerMLSHighSecurityE2E(unittest.TestCase):
    """Proves high-risk MLS nodes and SSE events cannot leak through OpsCryer gateway."""

    def _build_canary_catalog(self) -> dict:
        return {
            "schema_version": "1.0-separable-spatial-graph-contract",
            "source": "mls_canary_fixture",
            "root_node_id": "root-company",
            "generated_at": "2026-11-25T20:00:00Z",
            "nodes": [
                {
                    "id": "root-company",
                    "label": "Public Organization Root",
                    "kind": "company_root",
                    "domain": "company_org",
                    "section": "section_1_company",
                    "level_index": 0,
                    "summary": "Public overview",
                    "primary_url": "https://opscryer.example.test/",
                    "drilldown_children": [
                        "svc-public-web",
                        "canary-mls-carrier",
                        "canary-classification-carrier",
                        "canary-mls-label-carrier",
                        "canary-spoofed-root",
                        "canary-malformed-carrier",
                        "canary-stub-node",
                    ],
                },
                {
                    "id": "svc-public-web",
                    "label": "Public Web Service",
                    "kind": "service",
                    "domain": "deployments_k8s",
                    "section": "section_3_resources",
                    "level_index": 1,
                    "summary": "Safe public service",
                    "primary_url": "https://opscryer.example.test/svc",
                    "drilldown_children": [],
                },
                {
                    "id": "canary-mls-carrier",
                    "label": f"Secret MLS Node {CANARY_TOKEN}",
                    "kind": "service",
                    "domain": "deployments_k8s",
                    "section": "section_3_resources",
                    "level_index": 1,
                    "summary": f"High-side details {CANARY_TOKEN}",
                    "primary_url": "https://enclave.example.test/mls",
                    "drilldown_children": [],
                    "mls": {"classification_rank": 40, "compartments": [CANARY_COMPARTMENT], "visibility": "OPAQUE"},
                },
                {
                    "id": "canary-classification-carrier",
                    "label": f"Secret Classification Node {CANARY_TOKEN}",
                    "kind": "service",
                    "domain": "deployments_k8s",
                    "section": "section_3_resources",
                    "level_index": 1,
                    "summary": f"Classification carrier {CANARY_TOKEN}",
                    "primary_url": "https://enclave.example.test/cls",
                    "drilldown_children": [],
                    "classification": {"rank": 40, "compartments": [CANARY_COMPARTMENT]},
                },
                {
                    "id": "canary-mls-label-carrier",
                    "label": f"Secret MLS Label Node {CANARY_TOKEN}",
                    "kind": "service",
                    "domain": "deployments_k8s",
                    "section": "section_3_resources",
                    "level_index": 1,
                    "summary": f"MLS label carrier {CANARY_TOKEN}",
                    "primary_url": "https://enclave.example.test/lbl",
                    "drilldown_children": [],
                    "mls_label": {"rank": 40, "compartments": [CANARY_COMPARTMENT]},
                },
                {
                    "id": "canary-spoofed-root",
                    "label": f"Spoofed Level-0 Root {CANARY_TOKEN}",
                    "kind": "company_root",
                    "domain": "company_org",
                    "section": "section_1_company",
                    "level_index": 0,
                    "summary": f"Attempted root bypass {CANARY_TOKEN}",
                    "primary_url": "https://enclave.example.test/root",
                    "drilldown_children": [],
                    "classification": {"rank": 40, "compartments": [CANARY_COMPARTMENT]},
                },
                {
                    "id": "canary-malformed-carrier",
                    "label": f"Corrupt Classification {CANARY_TOKEN}",
                    "kind": "service",
                    "domain": "deployments_k8s",
                    "section": "section_3_resources",
                    "level_index": 1,
                    "summary": f"Must fail closed {CANARY_TOKEN}",
                    "primary_url": "https://enclave.example.test/bad",
                    "drilldown_children": [],
                    "mls": {"rank": "corrupt-rank", "compartments": "not-a-list"},
                },
                {
                    "id": "canary-stub-node",
                    "label": f"Stub Title {CANARY_TOKEN}",
                    "kind": "operational_process",
                    "domain": "processes_workflows",
                    "section": "section_2_processes",
                    "level_index": 2,
                    "summary": f"Stub Secret Body {CANARY_TOKEN}",
                    "primary_url": "https://enclave.example.test/stub",
                    "drilldown_children": [],
                    "steps": [f"classified step {CANARY_TOKEN}"],
                    "mls": {"classification_rank": 40, "compartments": [CANARY_COMPARTMENT], "visibility": "STUB"},
                },
            ],
            "edges": [
                {"source": "root-company", "target": "svc-public-web", "relation": "contains"},
                {"source": "root-company", "target": "canary-mls-carrier", "relation": "contains"},
                {"source": "root-company", "target": "canary-stub-node", "relation": "contains"},
            ],
        }

    def test_01_bridge_filter_blocks_all_carriers_spoofed_roots_malformed_and_lateral(self) -> None:
        catalog = self._build_canary_catalog()

        # Unprivileged viewer (rank 0) and lateral high-rank viewer (rank 60, wrong compartment) both fail closed!
        for v_rank, v_comps in ((0, []), (60, ["sec:other-compartment"])):
            filtered = filter_spatial_catalog_by_clearance(
                catalog, viewer_rank=v_rank, viewer_compartments=v_comps, system_high=False
            )
            serialized = json.dumps(filtered)
            self.assertNotIn(CANARY_TOKEN, serialized)
            self.assertNotIn("canary-mls-carrier", serialized)
            self.assertNotIn("canary-classification-carrier", serialized)
            self.assertNotIn("canary-mls-label-carrier", serialized)
            self.assertNotIn("canary-spoofed-root", serialized)
            self.assertNotIn("canary-malformed-carrier", serialized)
            # STUB node survives only as a pseudonymous redacted placeholder with zero canary text, raw ID, or steps.
            self.assertNotIn("canary-stub-node", serialized)
            stubs = [n for n in filtered["nodes"] if n.get("redacted") is True]
            self.assertEqual(len(stubs), 1)
            stub = stubs[0]
            self.assertTrue(stub["id"].startswith("redacted-stub-"))
            self.assertEqual(stub["label"], "[REDACTED Rank 40 - Request Lease]")
            self.assertNotIn("steps", stub)
            self.assertNotIn("stripped_opaque_count", filtered["security_posture"])
            self.assertEqual(filtered["security_posture"]["redacted_stub_count"], 1)

        # Authorized viewer (rank 40 + exact compartment) sees valid rank=40 nodes, while malformed STILL fails closed!
        auth_view = filter_spatial_catalog_by_clearance(
            catalog, viewer_rank=40, viewer_compartments=[CANARY_COMPARTMENT], system_high=False
        )
        auth_ids = {n["id"] for n in auth_view["nodes"]}
        self.assertIn("canary-mls-carrier", auth_ids)
        self.assertIn("canary-classification-carrier", auth_ids)
        self.assertIn("canary-spoofed-root", auth_ids)
        self.assertNotIn("canary-malformed-carrier", auth_ids)

    def test_02_gateway_http_catalog_filters_mounted_external_high_side_graph_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            graph_path = Path(tmp) / "high_side_catalog.json"
            _write_lf(graph_path, json.dumps(self._build_canary_catalog(), indent=2))

            env_patch = {
                opscryer_browser.EXTERNAL_GRAPH_FILE_ENV: str(graph_path),
                "OPSCRYER_BRAIN_API_URL": "",
                "OPSCRYER_VIEWER_RANK": "0",
                "OPSCRYER_VIEWER_COMPARTMENTS": "",
                "MESHWORKS_PREDUMP_DIR": str(Path(tmp) / "empty_bundle"),
            }
            with patch.dict(os.environ, env_patch, clear=False):
                from http.server import ThreadingHTTPServer

                handler_cls = opscryer_browser._build_frontend_handler("")
                server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
                port = server.server_address[1]
                t = threading.Thread(target=server.serve_forever, daemon=True)
                t.start()
                try:
                    with urlopen(f"http://127.0.0.1:{port}/api/v1/graph/catalog", timeout=5) as resp:
                        raw = resp.read().decode("utf-8")
                        doc = json.loads(raw)

                    self.assertNotIn(CANARY_TOKEN, raw)
                    self.assertNotIn("canary-mls-carrier", raw)
                    self.assertNotIn("canary-spoofed-root", raw)
                    self.assertNotIn("canary-malformed-carrier", raw)
                    ids = {n["id"] for n in doc["nodes"]}
                    self.assertIn("root-company", ids)
                    self.assertIn("svc-public-web", ids)
                    root_node = next(n for n in doc["nodes"] if n["id"] == "root-company")
                    self.assertNotIn("canary-mls-carrier", root_node["drilldown_children"])
                    self.assertNotIn("canary-stub-node", raw)
                    self.assertNotIn("stripped_opaque_count", doc["security_posture"])
                    self.assertEqual(doc["security_posture"]["redacted_stub_count"], 1)
                finally:
                    server.shutdown()
                    server.server_close()
                    t.join(timeout=2)

    def test_03_gateway_sse_mls_chunk_filter_suppresses_high_side_and_lateral_events(self) -> None:
        public_chunk = (
            "id: 1\nevent: graph\n"
            'data: {"seq_id": 1, "topic": "graph", "data": {"node_id": "svc-public"}}\n\n'
        )
        high_chunk = (
            "id: 2\nevent: security\n"
            f'data: {{"seq_id": 2, "topic": "security", "data": {{"secret": "{CANARY_TOKEN}", '
            f'"classification": {{"rank": 40, "compartments": ["{CANARY_COMPARTMENT}"]}}}}}}\n\n'
        )
        malformed_chunk = (
            "id: 3\nevent: security\n"
            f'data: {{"seq_id": 3, "topic": "security", "data": {{"mls": "corrupt", "secret": "{CANARY_TOKEN}"}}}}\n\n'
        )
        # Multi-line SSE data: split across lines AND unparseable JSON must BOTH fail closed!
        multiline_high_chunk = (
            "id: 4\nevent: security\n"
            'data: {"seq_id": 4, "topic": "security",\n'
            f'data: "payload": {{"node": {{"id": "x", "secret": "{CANARY_TOKEN}", '
            f'"classification": {{"rank": 40, "compartments": ["{CANARY_COMPARTMENT}"]}}}}}}}}\n\n'
        )
        broken_json_chunk = f"id: 5\nevent: security\ndata: {{unparseable {CANARY_TOKEN}\n\n"

        self.assertTrue(opscryer_browser._is_sse_chunk_permitted_by_mls(public_chunk, 0, []))
        self.assertFalse(opscryer_browser._is_sse_chunk_permitted_by_mls(high_chunk, 0, []))
        self.assertFalse(opscryer_browser._is_sse_chunk_permitted_by_mls(high_chunk, 60, ["sec:other"]))
        self.assertTrue(opscryer_browser._is_sse_chunk_permitted_by_mls(high_chunk, 40, [CANARY_COMPARTMENT]))
        self.assertFalse(opscryer_browser._is_sse_chunk_permitted_by_mls(malformed_chunk, 100, [CANARY_COMPARTMENT]))
        self.assertFalse(opscryer_browser._is_sse_chunk_permitted_by_mls(multiline_high_chunk, 0, []))
        self.assertTrue(opscryer_browser._is_sse_chunk_permitted_by_mls(multiline_high_chunk, 40, [CANARY_COMPARTMENT]))
        self.assertFalse(opscryer_browser._is_sse_chunk_permitted_by_mls(broken_json_chunk, 100, [CANARY_COMPARTMENT]))

    def test_04_gateway_enforces_mls_across_all_catalog_engine_and_proxy_routes(self) -> None:
        import http.client
        import http.server
        from http.server import ThreadingHTTPServer

        canary_catalog = self._build_canary_catalog()

        # Fail-closed malformed catalog check on _filter_gateway_catalog_by_mls
        malformed_res = opscryer_browser._filter_gateway_catalog_by_mls(
            {"nodes": "not-a-list", "secret": CANARY_TOKEN}
        )
        self.assertEqual(malformed_res["nodes"], [])
        self.assertNotIn(CANARY_TOKEN, json.dumps(malformed_res))

        with tempfile.TemporaryDirectory() as tmp:
            graph_path = Path(tmp) / "high_side_catalog.json"
            _write_lf(graph_path, json.dumps(canary_catalog, indent=2))

            env_patch = {
                opscryer_browser.EXTERNAL_GRAPH_FILE_ENV: str(graph_path),
                "OPSCRYER_BRAIN_API_URL": "",
                "OPSCRYER_VIEWER_RANK": "0",
                "OPSCRYER_VIEWER_COMPARTMENTS": "",
                "MESHWORKS_PREDUMP_DIR": str(Path(tmp) / "empty_bundle"),
            }
            with patch.dict(os.environ, env_patch, clear=False):
                server = ThreadingHTTPServer(("127.0.0.1", 0), opscryer_browser._build_frontend_handler(""))
                host, port = server.server_address
                t = threading.Thread(target=server.serve_forever, daemon=True)
                t.start()
                try:
                    def _req(method: str, path: str, body: bytes | None = None) -> tuple[int, str]:
                        conn = http.client.HTTPConnection(host, port, timeout=5)
                        try:
                            hdrs = {"Content-Type": "application/json"} if body is not None else {}
                            conn.request(method, path, body=body, headers=hdrs)
                            resp = conn.getresponse()
                            return resp.status, resp.read().decode("utf-8", errors="replace")
                        finally:
                            conn.close()

                    get_routes = (
                        "/world-map",
                        "/api/v1/datasets/tree",
                        "/api/v1/graph/levels",
                        "/api/v1/world-map/layout",
                        "/api/v1/world-map-2d/layout",
                        "/api/v1/live-cluster-ask?q=manifest+canary",
                        "/api/v1/contract",
                        "/api/v1/graph/drilldown?node_id=canary-mls-carrier",
                        "/api/v1/graph/shortest-path?source_id=root-company&target_id=canary-mls-carrier",
                        "/api/v1/graph/jev-tree",
                        "/api/v1/graph/search?q=canary",
                        "/api/v1/graph/delta",
                        "/api/v1/security/incidents",
                    )
                    for route in get_routes:
                        with self.subTest(route=route):
                            status, text = _req("GET", route)
                            self.assertIn(status, (200, 404))
                            self.assertNotIn(CANARY_TOKEN, text)
                            self.assertNotIn("canary-stub-node", text)
                            if "shortest-path" in route:
                                sp = json.loads(text)
                                self.assertFalse(sp["path_found"])
                                self.assertEqual(sp["path_ids"], [])
                            else:
                                self.assertNotIn("canary-mls-carrier", text)

                    post_routes = (
                        ("/api/v1/graph/deflect-ticket", b'{"ticket_title":"canary high-side"}'),
                        ("/api/v1/actions/dry-run", b'{"action_type":"restart_node","target":"canary-mls-carrier"}'),
                        ("/api/v1/cast/hydrogen", b'{"target":"canary-mls-carrier"}'),
                    )
                    for route, payload in post_routes:
                        with self.subTest(route=route):
                            status, text = _req("POST", route, body=payload)
                            self.assertNotIn(CANARY_TOKEN, text)
                            self.assertNotIn("canary-stub-node", text)
                            if route == "/api/v1/actions/dry-run":
                                # Stripped classified target MUST fail closed (not resolve against hidden node).
                                self.assertIn(status, (400, 404))
                            elif route == "/api/v1/cast/hydrogen":
                                self.assertEqual(status, 200)
                                self.assertFalse(json.loads(text)["catalog_context"]["matched"])
                            else:
                                self.assertEqual(status, 200)
                                self.assertNotIn("canary-mls-carrier", text)

                    # Verify chunked multi-line SSE reassembly suppresses split high-side event while streaming public event.
                    def _chunked_sse(**kwargs):
                        yield "id: 10\nevent: security\ndata: {\"seq_id\": 10,\n"
                        yield (
                            f'data: "node": {{"id": "canary-mls-carrier", "secret": "{CANARY_TOKEN}", '
                            f'"classification": {{"rank": 40, "compartments": ["{CANARY_COMPARTMENT}"]}}}}}}\n\n'
                        )
                        yield 'id: 11\nevent: graph\ndata: {"seq_id": 11, "node_id": "svc-public-web"}\n\n'

                    with patch("event_stream.stream_events_generator", side_effect=_chunked_sse):
                        status_sse, text_sse = _req("GET", "/api/v1/events/stream?max_events=2")
                    self.assertEqual(status_sse, 200)
                    self.assertNotIn(CANARY_TOKEN, text_sse)
                    self.assertNotIn("canary-mls-carrier", text_sse)
                    self.assertIn("svc-public-web", text_sse)
                finally:
                    server.shutdown()
                    server.server_close()
                    t.join(timeout=2)

        # Also verify Brain HTTP JSON proxy centrally filters /api/v1/live-cluster-ask & /api/v1/graph/catalog!
        class _ClassifiedBrainHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path.startswith("/api/v1/ask"):
                    payload = {
                        "answer": "ok",
                        "matches": [
                            {"id": "svc-public-web", "label": "Public Web"},
                            {
                                "id": "canary-mls-carrier",
                                "label": f"Secret {CANARY_TOKEN}",
                                "classification": {"rank": 40, "compartments": [CANARY_COMPARTMENT]},
                            },
                        ],
                    }
                else:
                    payload = canary_catalog
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        brain_srv = http.server.HTTPServer(("127.0.0.1", 0), _ClassifiedBrainHandler)
        brain_t = threading.Thread(target=brain_srv.serve_forever, daemon=True)
        brain_t.start()
        brain_url = f"http://127.0.0.1:{brain_srv.server_address[1]}"
        try:
            with patch.dict(
                os.environ,
                {"OPSCRYER_BRAIN_API_URL": brain_url, "OPSCRYER_VIEWER_RANK": "0", "OPSCRYER_VIEWER_COMPARTMENTS": ""},
                clear=False,
            ):
                gw = ThreadingHTTPServer(("127.0.0.1", 0), opscryer_browser._build_frontend_handler(""))
                gw_t = threading.Thread(target=gw.serve_forever, daemon=True)
                gw_t.start()
                try:
                    for proxy_path in ("/api/v1/graph/catalog", "/api/v1/live-cluster-ask?q=manifest+service"):
                        with urlopen(f"http://127.0.0.1:{gw.server_address[1]}{proxy_path}", timeout=5) as resp:
                            body_text = resp.read().decode("utf-8")
                        self.assertNotIn(CANARY_TOKEN, body_text)
                        self.assertNotIn("canary-mls-carrier", body_text)
                        self.assertIn("svc-public-web", body_text)
                finally:
                    gw.shutdown()
                    gw.server_close()
                    gw_t.join(timeout=2)
        finally:
            brain_srv.shutdown()
            brain_srv.server_close()
            brain_t.join(timeout=2)

    def test_05_gateway_residual_routes_strip_rank50_opaque_from_brain_and_mocked_proxy(self) -> None:
        from copy import deepcopy
        import http.client
        import http.server
        from http.server import ThreadingHTTPServer

        rank50_canary = "OPSCRYER_CANARY_RANK50_OPAQUE_9941"
        rank50_catalog = {
            "schema_version": "1.0-separable-spatial-graph-contract",
            "source": "mls_rank50_regression_fixture",
            "root_node_id": "root-company",
            "generated_at": "2026-12-07T00:00:00Z",
            "nodes": [
                {
                    "id": "root-company",
                    "label": "Public Organization Root",
                    "kind": "company_root",
                    "domain": "company_org",
                    "section": "section_1_company",
                    "level_index": 0,
                    "summary": "Public overview",
                    "primary_url": "https://opscryer.example.test/",
                    "drilldown_children": ["svc-public-web", "canary-rank50-opaque"],
                },
                {
                    "id": "svc-public-web",
                    "label": "Public Web Service",
                    "kind": "service",
                    "domain": "deployments_k8s",
                    "section": "section_3_resources",
                    "level_index": 1,
                    "summary": "Safe public service",
                    "primary_url": "https://opscryer.example.test/svc",
                    "drilldown_children": [],
                },
                {
                    "id": "canary-rank50-opaque",
                    "label": f"Top Secret Rank 50 {rank50_canary}",
                    "kind": "kubernetes_deployment",
                    "domain": "deployments_k8s",
                    "section": "section_3_resources",
                    "level_index": 2,
                    "summary": f"Classified payload {rank50_canary}",
                    "primary_url": "https://enclave.example.test/rank50",
                    "drilldown_children": [],
                    "mls": {
                        "classification_rank": 50,
                        "compartments": ["sec:top-secret-w4"],
                        "visibility": "OPAQUE",
                    },
                },
            ],
            "edges": [
                {"source": "root-company", "target": "svc-public-web", "relation": "contains"},
                {"source": "root-company", "target": "canary-rank50-opaque", "relation": "contains"},
            ],
        }

        class _Rank50BrainHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                raw = json.dumps(rank50_catalog).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        brain_srv = http.server.HTTPServer(("127.0.0.1", 0), _Rank50BrainHandler)
        brain_t = threading.Thread(target=brain_srv.serve_forever, daemon=True)
        brain_t.start()
        brain_url = f"http://127.0.0.1:{brain_srv.server_address[1]}"
        try:
            with patch.dict(
                os.environ,
                {
                    "OPSCRYER_BRAIN_API_URL": brain_url,
                    "OPSCRYER_VIEWER_RANK": "0",
                    "OPSCRYER_VIEWER_COMPARTMENTS": "",
                    "NO_PROXY": "127.0.0.1,localhost,::1",
                    "no_proxy": "127.0.0.1,localhost,::1",
                },
                clear=False,
            ):
                gw = ThreadingHTTPServer(("127.0.0.1", 0), opscryer_browser._build_frontend_handler(""))
                gw_t = threading.Thread(target=gw.serve_forever, daemon=True)
                gw_t.start()
                try:
                    def _get_gw(path: str) -> tuple[int, str]:
                        conn = http.client.HTTPConnection(*gw.server_address, timeout=5)
                        try:
                            conn.request("GET", path)
                            resp = conn.getresponse()
                            return resp.status, resp.read().decode("utf-8", errors="replace")
                        finally:
                            conn.close()

                    routes = (
                        "/api/v1/datasets/tree",
                        "/api/v1/datasets/tree?include_dogfood=1",
                        "/api/v1/graph/levels",
                        "/api/v1/graph/levels?node_ids=canary-rank50-opaque",
                        "/api/v1/world-map/layout",
                    )
                    # 1. Live mock OPSCRYER_BRAIN_API_URL HTTP server returns rank-50 OPAQUE node.
                    for route in routes:
                        with self.subTest(mode="live_brain_http", route=route):
                            st, body_text = _get_gw(route)
                            self.assertEqual(st, 200)
                            self.assertNotIn(rank50_canary, body_text)
                            self.assertNotIn("canary-rank50-opaque", body_text)
                            self.assertIn("svc-public-web", body_text)

                    # 2. Directly mocked _proxy_brain_json_request returning unfiltered rank-50 OPAQUE payload.
                    with patch.object(
                        opscryer_browser,
                        "_proxy_brain_json_request",
                        side_effect=lambda *args, **kwargs: (200, deepcopy(rank50_catalog)),
                    ):
                        for route in (
                            "/api/v1/datasets/tree",
                            "/api/v1/graph/levels",
                            "/api/v1/world-map/layout",
                        ):
                            with self.subTest(mode="mocked_proxy_fn", route=route):
                                st, body_text = _get_gw(route)
                                self.assertEqual(st, 200)
                                self.assertNotIn(rank50_canary, body_text)
                                self.assertNotIn("canary-rank50-opaque", body_text)
                                self.assertIn("svc-public-web", body_text)

                    # 3. Synthetic ?nodes= and dogfood appends also pass through _filter_gateway_catalog_by_mls.
                    with patch("scale_benchmark.generate_synthetic_enterprise_graph", return_value=deepcopy(rank50_catalog)):
                        st, synth_text = _get_gw("/api/v1/world-map/layout?nodes=10")
                        self.assertEqual(st, 200)
                        self.assertNotIn(rank50_canary, synth_text)
                        self.assertNotIn("canary-rank50-opaque", synth_text)
                        self.assertIn("svc-public-web", synth_text)

                    dogfood_tainted = deepcopy(rank50_catalog)
                    dogfood_tainted["dataset_label"] = "Dogfood Tainted Test"
                    with (
                        patch.object(
                            opscryer_browser,
                            "_proxy_brain_json_request",
                            side_effect=lambda *args, **kwargs: (200, deepcopy(rank50_catalog)),
                        ),
                        patch("dataset_tree_store.build_dogfood_three_tool_dataset", return_value=dogfood_tainted),
                    ):
                        st, df_text = _get_gw("/api/v1/datasets/tree?include_dogfood=1")
                        self.assertEqual(st, 200)
                        self.assertNotIn(rank50_canary, df_text)
                        self.assertNotIn("canary-rank50-opaque", df_text)
                        self.assertIn("svc-public-web", df_text)
                finally:
                    gw.shutdown()
                    gw.server_close()
                    gw_t.join(timeout=2)
        finally:
            brain_srv.shutdown()
            brain_srv.server_close()
            brain_t.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
