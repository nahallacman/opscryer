# SPDX-License-Identifier: Apache-2.0
"""In-process loopback integration tests for Brain proxy MLS enforcement, SSE replay, and CLI."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from opscryer.adapters.brain_proxy import proxy_brain_json_request
from opscryer.api.service import OpsCryerService
from opscryer.cli import main as cli_main
from opscryer.core.contract import CONTRACT_VERSION
from opscryer.core.event_bus import publish_event, reset_event_buffer


class _MockBrainHandler(BaseHTTPRequestHandler):
    """Loopback mock Brain API returning mixed-clearance nodes to test gateway MLS filtering."""

    received_auth: list[str] = []
    received_delegated: list[str] = []

    def log_message(self, format: str, *args: object) -> None:  # pragma: no cover - silence test logs
        return None

    def do_GET(self) -> None:  # noqa: N802
        self.__class__.received_auth.append(self.headers.get("Authorization", ""))
        self.__class__.received_delegated.append(self.headers.get("X-OpsCryer-Delegated-Token", ""))
        if self.path == "/healthz":
            body = {"status": "ok", "service": "mock-brain"}
        elif self.path == "/api/v1/graph/catalog":
            body = {
                "schema_version": CONTRACT_VERSION,
                "nodes": [
                    {
                        "id": "root-company",
                        "label": "Public Root",
                        "kind": "company_root",
                        "domain": "company_org",
                        "summary": "Public node",
                        "primary_url": "https://example.org",
                        "drilldown_children": [],
                    },
                    {
                        "id": "brain-secret-node",
                        "label": "Classified Secret",
                        "kind": "operational_process",
                        "domain": "processes_workflows",
                        "summary": "Must be stripped by OpsCryer MLS gateway",
                        "primary_url": "https://secret.example.org",
                        "drilldown_children": [],
                        "mls": {"classification_rank": 30, "compartments": ["exec"], "visibility": "OPAQUE"},
                    },
                ],
                "edges": [],
            }
        else:
            body = {"error": "not_found"}
        encoded = json.dumps(body).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


class TestApiAndBrainProxyIntegration(unittest.TestCase):
    """End-to-end loopback tests without any external network access."""

    def setUp(self) -> None:
        reset_event_buffer()
        _MockBrainHandler.received_auth.clear()
        _MockBrainHandler.received_delegated.clear()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _MockBrainHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        reset_event_buffer()

    def test_brain_proxy_loopback_token_file_and_mls_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tok_file = Path(tmp) / "brain_token.txt"
            tok_file.write_text("rotated-service-token\n", encoding="utf-8")
            env = {
                "OPSCRYER_BRAIN_API_URL": f"http://127.0.0.1:{self.port}",
                "OPSCRYER_BRAIN_API_TOKEN_FILE": str(tok_file),
                "OPSCRYER_VIEWER_RANK": "0",
                "OPSCRYER_VIEWER_COMPARTMENTS": "",
            }

            status, payload = proxy_brain_json_request(
                "/api/v1/graph/catalog",
                incoming_headers={"X-OpsCryer-Delegated-Token": "user-oidc-tok"},
                environ=env,
            )
            self.assertEqual(status, 200)
            node_ids = {n["id"] for n in payload["nodes"]}
            self.assertEqual(node_ids, {"root-company"})
            self.assertNotIn("brain-secret-node", node_ids)
            self.assertEqual(_MockBrainHandler.received_auth[-1], "Bearer rotated-service-token")
            self.assertEqual(_MockBrainHandler.received_delegated[-1], "user-oidc-tok")

            svc = OpsCryerService(environ=env)
            brain_st = svc.brain_status()
            self.assertTrue(brain_st["connected"])
            self.assertEqual(brain_st["mode"], "brain_proxy")

    def test_sse_last_event_id_replay_and_mls_isolation(self) -> None:
        s1 = publish_event("graph", "public_one", {"n": 1})
        publish_event("graph", "classified_two", {"mls": {"rank": 40, "visibility": "OPAQUE"}})
        publish_event("graph", "public_three", {"n": 3})

        svc = OpsCryerService(environ={"OPSCRYER_VIEWER_RANK": "0", "OPSCRYER_VIEWER_COMPARTMENTS": ""})
        frames = [chunk.decode("utf-8") for chunk in svc.events_stream(last_event_id=s1, max_events=1)]
        joined = "".join(frames)
        self.assertIn("public_three", joined)
        self.assertNotIn("classified_two", joined)

    def test_cli_entrypoints_emit_clean_json_and_metrics(self) -> None:
        for argv in (["doctor"], ["routes"], ["adapters"], ["search", "pipeline"]):
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc = cli_main(argv)
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertIsInstance(parsed, dict)

        metrics_buf = io.StringIO()
        with patch("sys.stdout", metrics_buf):
            rc = cli_main(["metrics"])
        self.assertEqual(rc, 0)
        self.assertIn("opscryer_up 1", metrics_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
