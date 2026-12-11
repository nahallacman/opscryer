# SPDX-License-Identifier: Apache-2.0
"""Phase 6 adversarial security depth, Wave 4 MLS residual-route isolation, SSRF, SSE cap, and air-gap tests."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import socket
import tempfile
import unittest

from meshworks.airgap import (
    AirGapViolationError,
    enforce_airgap_socket_trap,
    scan_static_ui_bundle_for_external_urls,
)

from opscryer.adapters.brain_proxy import validate_upstream_url
from opscryer.adapters.task_cast import dispatch_task_cast
from opscryer.api.service import OpsCryerService, SSECapacityExceededError
from opscryer.core.contract import CONTRACT_VERSION, load_default_demo_catalog, validate_spatial_graph_contract
from opscryer.core.event_bus import (
    MAX_CONCURRENT_SSE_STREAMS,
    publish_event,
    reset_event_buffer,
)
from opscryer.core.graph_engine import KnowledgeGraphEngine
from opscryer.security.headers import build_security_headers
from opscryer.security.mls import (
    extract_node_mls,
    filter_gateway_catalog_by_mls,
    filter_gateway_json_payload_by_mls,
)
from opscryer.security.sanitizer import sanitize_telemetry
from opscryer.ui_host import DEFAULT_BUILTIN_UI_DIR, PluggableUIHost

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_PKG = REPO_ROOT / "src" / "opscryer"


class TestPhase6AdversarialParity(unittest.TestCase):
    """Adversarial parity tests verifying Wave 4 MLS, SSRF, SSE cap, airlock, and Backstage CSP invariants."""

    def setUp(self) -> None:
        reset_event_buffer()

    def tearDown(self) -> None:
        reset_event_buffer()

    def test_wave4_mls_security_label_nested_sources_and_delta_leak_prevention(self) -> None:
        base = deepcopy(load_default_demo_catalog())
        secret_node = {
            "id": "brain-rank40-sec",
            "label": "Brain Secret Enclave",
            "kind": "operational_process",
            "domain": "processes_workflows",
            "summary": "Classified Brain v2 node using security_label carrier only",
            "primary_url": "https://brain.local/nodes/brain-rank40-sec",
            "drilldown_children": [],
            "security_label": {"rank": 40, "compartments": ["sec"]},
        }
        base["nodes"].append(secret_node)
        base["node_count"] = len(base["nodes"])
        base["sources"] = [
            {
                "schema_version": CONTRACT_VERSION,
                "source_id": "brain-kg",
                "nodes": deepcopy(base["nodes"]),
                "edges": deepcopy(base["edges"]),
                "node_count": len(base["nodes"]),
                "edge_count": len(base["edges"]),
            }
        ]

        # 1. extract_node_mls must recognize Brain v2's `security_label` carrier.
        meta = extract_node_mls(secret_node)
        self.assertIsNotNone(meta)
        assert meta is not None
        self.assertEqual(meta["classification_rank"], 40)
        self.assertEqual(meta["compartments"], ["sec"])
        self.assertEqual(meta["visibility"], "OPAQUE")

        # 2. Gateway catalog filter strips classified node from BOTH top-level nodes AND nested sources[].
        low_env = {"OPSCRYER_VIEWER_RANK": "0", "OPSCRYER_VIEWER_COMPARTMENTS": ""}
        filtered = filter_gateway_catalog_by_mls(base, environ=low_env)
        self.assertNotIn("brain-rank40-sec", {n["id"] for n in filtered["nodes"]})
        self.assertNotIn("brain-rank40-sec", {n["id"] for n in filtered["sources"][0]["nodes"]})
        self.assertEqual(validate_spatial_graph_contract(filtered), [])

        # 3. Every OpsCryerService residual route enforces MLS on Brain `security_label` nodes.
        svc = OpsCryerService(catalog=base, environ=low_env)
        self.assertEqual(svc.graph_drilldown("brain-rank40-sec")[0], 404)
        self.assertEqual(svc.graph_search("Enclave")[1]["result_count"], 0)
        self.assertFalse(svc.graph_shortest_path(base["nodes"][0]["id"], "brain-rank40-sec")[1]["path_found"])
        self.assertNotIn("brain-rank40-sec", svc.datasets_tree()["leaf_graph_ids"])
        self.assertFalse(any(n["id"] == "brain-rank40-sec" for n in svc.world_map_layout()[1]["nodes"]))
        self.assertFalse(any(n["id"] == "brain-rank40-sec" for n in svc.world_map_2d_layout()[1]["nodes"]))
        ask_code, ask_body = svc.live_cluster_ask("enclave deployment")
        self.assertEqual(ask_code, 200)
        self.assertNotIn("brain-rank40-sec", {m["id"] for m in ask_body["matches"]})
        self.assertEqual(svc.live_cluster_ask("Brain Secret Enclave")[0], 403)
        mcp_res = svc.post_mcp(
            {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "query_graph", "arguments": {"query": "Enclave"}}}
        )
        self.assertEqual(mcp_res["result"]["result_count"], 0)

        # 4. Graph delta MUST strip classified added/updated/removed nodes and nested events (no leak).
        baseline_seq = publish_event("graph", "baseline", {})
        engine = KnowledgeGraphEngine(load_default_demo_catalog())
        engine.add_node(secret_node)
        engine.add_node(
            {
                "id": "pub-delta-node",
                "label": "Public Delta Service",
                "kind": "kubernetes_deployment",
                "domain": "deployments_k8s",
                "summary": "Public node visible in delta",
                "primary_url": "https://cluster.example.org/pub",
                "drilldown_children": [],
            }
        )
        delta_low = svc.graph_delta(since_seq=baseline_seq)
        self.assertEqual([n["id"] for n in delta_low["added_nodes"]], ["pub-delta-node"])
        self.assertFalse(any("brain-rank40-sec" in str(ev) for ev in delta_low["events"]))

        # 5. Proxied Brain /api/v1/ask `matched_nodes` payload is MLS-filtered.
        ask_filtered = filter_gateway_json_payload_by_mls(
            {
                "ai_invoked": False,
                "matched_nodes": [
                    {"id": "pub", "label": "Public"},
                    {"id": "sec", "security_label": {"rank": 35, "compartments": ["sec"]}},
                ],
            },
            environ=low_env,
        )
        self.assertEqual([n["id"] for n in ask_filtered["matched_nodes"]], ["pub"])

    def test_sse_16_stream_cap_and_per_event_security_label_filtering(self) -> None:
        self.assertEqual(MAX_CONCURRENT_SSE_STREAMS, 16)
        low_env = {"OPSCRYER_VIEWER_RANK": "0", "OPSCRYER_VIEWER_COMPARTMENTS": ""}
        svc = OpsCryerService(environ=low_env)

        s0 = publish_event("graph", "seed", {"ok": True})
        publish_event("graph", "secret_brain_evt", {"node": {"id": "x", "security_label": {"rank": 40}}})
        publish_event("graph", "public_evt", {"status": "healthy"})

        # Exhaust all 16 concurrent SSE slots; 17th must fail closed with SSECapacityExceededError.
        open_streams = [svc.events_stream(last_event_id=s0, max_events=1) for _ in range(16)]
        try:
            with self.assertRaises(SSECapacityExceededError):
                svc.events_stream(last_event_id=s0, max_events=1)

            # Consume first stream and verify secret_brain_evt was dropped while public_evt arrived.
            first_chunks = "".join(c.decode("utf-8") for c in open_streams[0])
            self.assertIn("public_evt", first_chunks)
            self.assertNotIn("secret_brain_evt", first_chunks)
        finally:
            for stream in open_streams:
                stream.close()

        # After closing streams, slot is cleanly reclaimed.
        reclaimed = svc.events_stream(last_event_id=s0, max_events=1)
        reclaimed.close()

    def test_task_cast_mls_clamping_ssrf_hardening_and_zero_misnomers(self) -> None:
        catalog = load_default_demo_catalog()
        with tempfile.TemporaryDirectory() as empty_bundle:
            env_r20 = {
                "MESHWORKS_PREDUMPED_BUNDLE_DIR": empty_bundle,
                "OPSCRYER_VIEWER_RANK": "20",
                "OPSCRYER_VIEWER_COMPARTMENTS": "",
            }
            # Rank >= 20 must clamp external cloud tier ("hydrogen") down to a local provider.
            clamped = dispatch_task_cast(
                {
                    "target": catalog["nodes"][0]["id"],
                    "query": "check deployment health",
                    "model_tier": "hydrogen",
                    "classification_rank": 20,
                },
                catalog=catalog,
                environ=env_r20,
            )
            self.assertTrue(clamped["security_posture"]["external_cloud_clamped"])
            self.assertFalse(clamped["security_posture"]["provider_is_external_cloud"])
            self.assertNotEqual(clamped["model_tier"], "hydrogen")

            # SSRF vectors must be rejected by both task_cast AND brain_proxy.validate_upstream_url.
            for bad_url in (
                "http://169.254.169.254/latest/meta-data/",
                "http://[::ffff:169.254.169.254]/latest/meta-data/",
                "http://[fd00:ec2::254]/latest/meta-data/",
                "http://0251.0376.0251.0376/latest/meta-data/",
                "http://2852039166/latest/meta-data/",
                "http://0xA9FEA9FE/latest/meta-data/",
                "http://100.100.100.200/latest/meta-data/",
            ):
                with self.assertRaises(ValueError, msg=f"validate_upstream_url missed SSRF URL: {bad_url}"):
                    validate_upstream_url(bad_url)
                with self.assertRaises(ValueError, msg=f"task_cast missed SSRF endpoint_url: {bad_url}"):
                    dispatch_task_cast(
                        {"target": catalog["nodes"][0]["id"], "endpoint_url": bad_url},
                        catalog=catalog,
                        environ=env_r20,
                    )

        # Zero zombie / misnomer identifiers anywhere in src/opscryer/.
        for py_path in sorted(SRC_PKG.rglob("*.py")):
            low = py_path.read_text(encoding="utf-8").lower()
            for zombie in ("hydrogen_cast", "sub_hydrogen", "hydrogen_local"):
                self.assertNotIn(zombie, low, f"Forbidden misnomer '{zombie}' in {py_path}")

    def test_sanitizer_pluggable_ui_backstage_csp_and_airgap_trap(self) -> None:
        # Telemetry sanitizer scrubs WAN IPs, MACs, tailnets, JWTs, Bearer tokens, PEM blocks, and K8s Secrets.
        fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop12345"
        scrubbed = sanitize_telemetry(
            {
                "wan": "8.8.8.8",
                "lan": "10.20.30.40",
                "mac": "de:ad:be:ef:12:34",
                "tailnet": "node1.tail12345.ts.net",
                "auth_line": "Bearer supersecrettokenvalue123456",
                "jwt": fake_jwt,
                "k8s": {"kind": "Secret", "data": {"db_pass": "c2VjcmV0"}},
            }
        )
        self.assertEqual(scrubbed["wan"], "203.0.113.1")
        self.assertEqual(scrubbed["lan"], "10.20.30.40")
        self.assertEqual(scrubbed["mac"], "de:ad:be:XX:XX:XX")
        self.assertIn("tail-redacted.ts.net", scrubbed["tailnet"])
        self.assertNotIn("supersecrettokenvalue", scrubbed["auth_line"])
        self.assertEqual(scrubbed["jwt"], "[REDACTED]")
        self.assertEqual(scrubbed["k8s"]["data"], "[REDACTED]")

        # Built-in UI passes air-gap scan with zero external URLs; Backstage wildcard CSP fails closed.
        self.assertEqual(scan_static_ui_bundle_for_external_urls(DEFAULT_BUILTIN_UI_DIR), [])
        wildcard_hdrs = build_security_headers(is_html=True, environ={"OPSCRYER_ALLOWED_FRAME_ANCESTORS": "*"})
        self.assertIn("frame-ancestors 'none'", wildcard_hdrs["Content-Security-Policy"])
        self.assertEqual(wildcard_hdrs.get("X-Frame-Options"), "DENY")

        # Full service workflow runs cleanly under enforce_airgap_socket_trap() with zero outbound egress.
        with enforce_airgap_socket_trap():
            with self.assertRaises(AirGapViolationError):
                socket.getaddrinfo("example.com", 443)
            svc = OpsCryerService(ui_host=PluggableUIHost())
            self.assertTrue(svc.contract_info()["valid"])
            self.assertGreater(svc.graph_search("pipeline")[1]["result_count"], 0)
            self.assertEqual(svc.world_map_2d_layout()[0], 200)
            self.assertEqual(svc.world_map_layout()[0], 200)


if __name__ == "__main__":
    unittest.main()
