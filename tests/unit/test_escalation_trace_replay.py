# SPDX-License-Identifier: Apache-2.0
"""Offline air-gapped tests for Meshworks escalation-trace ingestion and replay."""

from __future__ import annotations

import importlib.util
import json
import unittest

from meshworks.airgap import enforce_airgap_socket_trap

from opscryer.api.service import OpsCryerService
from opscryer.core.escalation_traces import (
    ESCALATION_REPLAY_SCHEMA,
    ESCALATION_TRACE_SCHEMA,
    EscalationTraceStore,
    is_trace_permitted_by_clearance,
    validate_and_normalize_trace_capsule,
)
from opscryer.core.event_bus import reset_event_buffer, stream_events_generator
from opscryer.security.mls import is_sse_chunk_permitted_by_mls
from opscryer.ui_host import PluggableUIHost


def _sample_trace(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "schema_version": ESCALATION_TRACE_SCHEMA,
        "event_type": "meshworks.escalation_transition",
        "route_source": "local_deterministic",
        "next_action": "escalate_frontier_planner",
        "failure_class": "merge_drift",
        "fail_closed": False,
        "cloud_egress_allowed": False,
        "target_tier": "moderate_local",
        "env_zone": "airgapped",
        "classification_rank": 0,
        "compartments": [],
        "state_trace": [
            {"node": "normalize_event", "outcome": "ok", "detail": "pipeline=12345"},
            {"node": "egress_guard", "outcome": "airgapped", "detail": "cloud_allowed=False"},
            {"node": "emit_packet", "outcome": "escalate_frontier_planner", "detail": "tier=moderate_local"},
        ],
        "mermaid": "stateDiagram-v2\n    [*] --> normalize_event\n    normalize_event --> [*]",
        "escalation_packet": {"summary": "rebase needed", "log_tail_redacted": "conflict in app.py"},
    }
    base.update(overrides)
    return base


class TestEscalationTraceReplay(unittest.TestCase):
    """Verify validation, redaction, MLS confinement, replay, and ASGI roundtrip."""

    def setUp(self) -> None:
        reset_event_buffer()

    def test_valid_trace_ingestion_replay_and_auto_mermaid(self) -> None:
        svc = OpsCryerService(ui_host=PluggableUIHost(environ={}), environ={})
        code, body = svc.ingest_escalation_trace(_sample_trace(mermaid=""))
        self.assertEqual(code, 200)
        self.assertEqual(body["status"], "accepted")
        capsule = body["trace"]
        self.assertTrue(capsule["air_gap_offline"])
        self.assertTrue(capsule["mermaid"].startswith("stateDiagram-v2"))
        self.assertEqual(len(capsule["replay_steps"]), 3)
        self.assertEqual(capsule["replay_steps"][2]["badge"], "fail_up")

        listing = svc.list_escalation_traces(limit=10)
        self.assertEqual(listing["schema_version"], ESCALATION_REPLAY_SCHEMA)
        self.assertEqual(listing["count"], 1)
        self.assertEqual(listing["escalated_count"], 1)

        get_code, detail = svc.get_escalation_trace(capsule["trace_id"])
        self.assertEqual(get_code, 200)
        self.assertEqual(detail["trace_id"], capsule["trace_id"])

    def test_validation_rejects_malformed_schema_mls_and_unsafe_mermaid(self) -> None:
        svc = OpsCryerService(ui_host=PluggableUIHost(environ={}), environ={})
        bad_payloads = [
            _sample_trace(schema_version="unknown/v9"),
            _sample_trace(next_action="arbitrary_shell"),
            _sample_trace(state_trace=[]),
            _sample_trace(classification_rank=True),
            _sample_trace(classification_rank=-1),
            _sample_trace(classification_rank="high"),
            _sample_trace(compartments="prod"),
            _sample_trace(mermaid="graph TD\n A-->B"),
            _sample_trace(mermaid="stateDiagram-v2\n click A href https://evil.example"),
            _sample_trace(mermaid="stateDiagram-v2\n <script>alert(1)</script>"),
            _sample_trace(mermaid="stateDiagram-v2\n javascript:alert(1)"),
        ]
        for bad in bad_payloads:
            code, err = svc.ingest_escalation_trace(bad)
            self.assertEqual(code, 400, f"Expected 400 for {bad!r}, got {code}: {err}")

    def test_telemetry_redaction_scrubs_secrets_ips_and_pem(self) -> None:
        gl_tok = "glp" + "at-" + ("a" * 24)
        gem_tok = "AIz" + "aSy" + ("B" * 26)
        pem = "-----BEGIN " + "PRIVATE KEY-----\nMIIEfake\n-----END " + "PRIVATE KEY-----"
        raw = _sample_trace(
            state_trace=[
                {
                    "node": "egress_guard",
                    "outcome": "blocked",
                    "detail": f"tok={gl_tok} key={gem_tok} wan=8.8.8.8",
                }
            ],
            escalation_packet={"log_tail_redacted": f"{pem} {gem_tok}"},
        )
        capsule = validate_and_normalize_trace_capsule(raw)
        serialized = json.dumps(capsule)
        self.assertNotIn(gl_tok, serialized)
        self.assertNotIn(gem_tok, serialized)
        self.assertNotIn("MIIEfake", serialized)
        self.assertNotIn("8.8.8.8", serialized)
        self.assertIn("203.0.113.1", serialized)
        self.assertIn("[REDACTED]", serialized)

    def test_mls_confinement_blocks_low_side_spill_and_sse_leak(self) -> None:
        low_env = {"OPSCRYER_VIEWER_RANK": "0", "OPSCRYER_VIEWER_COMPARTMENTS": ""}
        high_env = {"OPSCRYER_VIEWER_RANK": "40", "OPSCRYER_VIEWER_COMPARTMENTS": "prod,sec"}
        lateral_env = {"OPSCRYER_VIEWER_RANK": "40", "OPSCRYER_VIEWER_COMPARTMENTS": "prod"}

        low_svc = OpsCryerService(ui_host=PluggableUIHost(environ=low_env), environ=low_env)
        high_trace = _sample_trace(
            classification_rank=30,
            compartments=["sec"],
            fail_closed=True,
            next_action="notify_human_blocked",
        )
        code, err = low_svc.ingest_escalation_trace(high_trace)
        self.assertEqual(code, 403, err)
        self.assertEqual(low_svc.list_escalation_traces()["count"], 0)

        # Shared store: ingest under high clearance, verify invisible to low and lateral viewers.
        high_svc = OpsCryerService(ui_host=PluggableUIHost(environ=high_env), environ=high_env)
        code_hi, res_hi = high_svc.ingest_escalation_trace(high_trace)
        self.assertEqual(code_hi, 200)
        tid = res_hi["trace"]["trace_id"]

        # Mirror stored trace into low/lateral store view via direct shared store check.
        store = EscalationTraceStore()
        saved = store.ingest(high_trace, environ=high_env)
        self.assertIsNotNone(store.get_trace(saved["trace_id"], environ=high_env))
        self.assertIsNone(store.get_trace(saved["trace_id"], environ=low_env))
        self.assertIsNone(store.get_trace(saved["trace_id"], environ=lateral_env))
        self.assertEqual(store.list_traces(environ=low_env)["count"], 0)
        self.assertFalse(is_trace_permitted_by_clearance(saved, 0, []))
        self.assertTrue(is_trace_permitted_by_clearance(saved, 40, ["sec"]))

        # Verify SSE event published on high-side ingest is blocked for rank-0 subscribers.
        chunks = list(stream_events_generator(since_seq=None, max_events=1, timeout=0.05))
        self.assertEqual(len(chunks), 1)
        self.assertFalse(is_sse_chunk_permitted_by_mls(chunks[0], 0, []))
        self.assertTrue(is_sse_chunk_permitted_by_mls(chunks[0], 40, ["prod", "sec"]))
        self.assertIn(tid, chunks[0])

    def test_fastapi_asgi_roundtrip(self) -> None:
        if importlib.util.find_spec("fastapi") is None:
            return
        from opscryer.api.app import create_app
        from tests._asgi_client import ASGIClient

        env = {"OPSCRYER_VIEWER_RANK": "0"}
        app = create_app(OpsCryerService(ui_host=PluggableUIHost(environ=env), environ=env), environ=env)
        client = ASGIClient(app, base_url="http://127.0.0.1:8088")

        post_resp = client.post(
            "/api/v1/traces/escalation",
            json=_sample_trace(fail_closed=True, next_action="notify_human_blocked"),
        )
        self.assertEqual(post_resp.status_code, 200)
        tid = post_resp.json()["trace"]["trace_id"]

        list_resp = client.get("/api/v1/traces/escalation?fail_closed_only=true")
        self.assertEqual(list_resp.status_code, 200)
        self.assertEqual(list_resp.json()["count"], 1)
        self.assertEqual(list_resp.json()["fail_closed_count"], 1)

        detail_resp = client.get(f"/api/v1/traces/escalation/{tid}")
        self.assertEqual(detail_resp.status_code, 200)
        self.assertEqual(detail_resp.json()["trace_id"], tid)

        missing_resp = client.get("/api/v1/traces/escalation/tr-doesnotexist")
        self.assertEqual(missing_resp.status_code, 404)

    def test_live_meshworks_escalation_graph_interop_when_available(self) -> None:
        try:
            from meshworks.escalation_graph import (
                evaluate_transition_graph,
                export_flight_recorder_event,
            )
        except ImportError:
            return
        with enforce_airgap_socket_trap():
            decision = evaluate_transition_graph(
                {
                    "status": "failed",
                    "pipeline_id": 4242,
                    "log_tail": "unit test assertion failed in parser.py",
                },
                env_zone="airgapped",
                classification_rank=0,
            )
            capsule_in = export_flight_recorder_event(decision)
            svc = OpsCryerService(ui_host=PluggableUIHost(environ={}), environ={})
            code, res = svc.ingest_escalation_trace(capsule_in)
            self.assertEqual(code, 200, res)
            self.assertEqual(res["trace"]["schema_version"], ESCALATION_TRACE_SCHEMA)
            self.assertTrue(res["trace"]["air_gap_offline"])


if __name__ == "__main__":
    unittest.main()
