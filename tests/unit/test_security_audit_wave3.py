# SPDX-License-Identifier: Apache-2.0
"""Adversarial security audit & regression suite (Wave 3 High findings, 100% air-gapped)."""

from __future__ import annotations

from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from opscryer.adapters.mcp_bridge import handle_mcp_jsonrpc
from opscryer.adapters.metrics_poller import (
    MAX_SERIES,
    MetricsRegistry,
    format_prometheus_text,
    generate_latest_metrics,
    get_default_registry,
    normalize_http_path,
    poll_live_nodes_hardware_metrics,
    record_http_request,
)
import opscryer.adapters.metrics_poller as metrics_poller_mod
from opscryer.adapters.registry import answer_operational_question
from opscryer.adapters.task_cast import dispatch_task_cast
from opscryer.core.contract import CONTRACT_VERSION, load_default_demo_catalog
from opscryer.security.airlock import evaluate_code_search_airlock
from opscryer.security.guardrails import (
    REDACTED_MARKER,
    SecretHygieneError,
    contains_raw_secret_literal,
    preserve_opaque_refs_across_telemetry_sanitize,
    sanitize_and_validate_graph_payload,
    sanitize_rfc3986_url,
)
from opscryer.security.sanitizer import sanitize_telemetry


REPO_ROOT = Path(__file__).resolve().parents[2]
STATIC_JS_DIR = REPO_ROOT / "src" / "opscryer" / "static" / "js"


class TestSecurityAuditWave3(unittest.TestCase):
    """Regression tests for OpsCryer Wave 3 High findings OPS-W3-01 through OPS-W3-05."""

    def setUp(self) -> None:
        get_default_registry().reset()

    def tearDown(self) -> None:
        get_default_registry().reset()

    def test_w3_01_metrics_poller_ssrf_hardening_via_validate_upstream_url(self) -> None:
        self.assertFalse(hasattr(metrics_poller_mod, "_is_safe_prom_url"))

        fake_cred_url = "https://" + "promuser" + ":" + "s3cr3t" + "@" + "prom.example.org:9090"
        blocked_urls = (
            "http://[::ffff:169.254.169.254]:9090",
            "http://[fd00:ec2::254]:9090",
            "http://169.254.169.254./",
            "http://prom.example.org.:9090",
            "http://127.0.0.1.:9090",
            "http://0251.0376.0251.0376:9090",
            "http://2852039166:9090",
            "http://0xa9fea9fe:9090",
            "http://metadata.goog/",
            "http://0.0.0.0:9090/",
            "http://127.0.0.1:9090?query=smuggle",
            "http://127.0.0.1:9090#frag",
            "http://127.0.0.1:9090\r\nX-Injected: 1",
            "http://127.0.0.1:9090\n",
            fake_cred_url,
        )
        for bad_url in blocked_urls:
            with self.subTest(prometheus_url=bad_url):
                with patch("opscryer.adapters.metrics_poller.urlopen_with_retry") as mock_open:
                    res = poll_live_nodes_hardware_metrics(prometheus_url=bad_url)
                mock_open.assert_not_called()
                self.assertEqual(res["status"], "UNAVAILABLE_NO_EXPORTER")
                self.assertEqual(res["nodes"], [])

        payload = b'{"data":{"result":[{"metric":{"instance":"node-1","job":"node-exporter"},"value":[1700000000,"1"]}]}}'
        with patch("opscryer.adapters.metrics_poller.urlopen_with_retry", return_value=(200, {}, payload)) as mock_open:
            ok_res = poll_live_nodes_hardware_metrics(prometheus_url="http://127.0.0.1:9090/")
        mock_open.assert_called_once()
        self.assertEqual(ok_res["status"], "OK")
        self.assertEqual(len(ok_res["nodes"]), 1)
        self.assertTrue(ok_res["nodes"][0]["up"])

    def test_w3_02_prometheus_cardinality_caps_validation_and_cr_escaping(self) -> None:
        self.assertEqual(normalize_http_path("/healthz"), "/healthz")
        self.assertEqual(normalize_http_path("/api/v1/graph/search?q=pipeline"), "/api/v1/graph/search")
        self.assertEqual(normalize_http_path("/static/js/main.js"), "/static/*")
        self.assertEqual(normalize_http_path("/nonexistent/fuzz/999"), "__unmatched__")

        # Fuzzing 1,000 arbitrary 404 paths must collapse to __unmatched__ with bounded series.
        for idx in range(1000):
            record_http_request(f"FUZZ_{idx}", f"/missing/route/{idx}?x={idx}", 404, 0.001)
        counters, gauges = get_default_registry().snapshot()
        self.assertLessEqual(len(counters) + len(gauges), 4)
        prom_out = generate_latest_metrics()
        self.assertIn('path="__unmatched__"', prom_out)
        self.assertNotIn("/missing/route/", prom_out)

        # Hard MAX_SERIES cap routes overflow into __overflow__.
        reg = MetricsRegistry(max_series=8)
        for idx in range(25):
            reg.inc_counter("opscryer_fuzz_counter", {"idx": str(idx)}, 1.0)
        c_snap, g_snap = reg.snapshot()
        self.assertLessEqual(len(c_snap) + len(g_snap), 8)
        reg_text = format_prometheus_text(reg)
        self.assertIn("__overflow__", reg_text)
        self.assertEqual(MAX_SERIES, 512)

        default_bounded = MetricsRegistry()
        for idx in range(MAX_SERIES + 32):
            default_bounded.inc_counter("opscryer_many_series", {"idx": str(idx)}, 1.0)
        dc, dg = default_bounded.snapshot()
        self.assertLessEqual(len(dc) + len(dg), MAX_SERIES)
        self.assertIn("__overflow__", format_prometheus_text(default_bounded))

        # Reject invalid Prometheus metric names and label keys.
        for bad_metric in ("", "1bad", "bad-metric", "bad metric", "bad\nmetric", "ok\n"):
            with self.assertRaises(ValueError):
                reg.inc_counter(bad_metric)
            with self.assertRaises(ValueError):
                reg.set_gauge(bad_metric, 1.0)
        for bad_label in ("", "1abc", "bad-key", "bad key", "bad:colon", "key\n"):
            with self.assertRaises(ValueError):
                reg.inc_counter("valid_metric", {bad_label: "v"})
            with self.assertRaises(ValueError):
                reg.set_gauge("valid_metric", 1.0, {bad_label: "v"})

        # Escape \r alongside \, ", and \n in label values to prevent exposition line injection.
        esc_reg = MetricsRegistry()
        esc_reg.inc_counter(
            "opscryer_escape_test",
            {"note": 'line1\r\n# TYPE fake gauge\r"quoted"\\slash'},
            1.0,
        )
        esc_text = format_prometheus_text(esc_reg)
        self.assertNotIn("\r", esc_text)
        self.assertIn(r'\r\n# TYPE fake gauge\r\"quoted\"\\slash', esc_text)

    def test_w3_03_empty_airlock_task_cast_mcp_and_registry_input_validation(self) -> None:
        empty_catalog = {
            "schema_version": CONTRACT_VERSION,
            "nodes": [],
            "edges": [],
            "node_count": 0,
            "edge_count": 0,
        }
        airlock_res = evaluate_code_search_airlock("deployment pipeline", empty_catalog)
        self.assertEqual(airlock_res["status_code"], 200)
        self.assertFalse(airlock_res["airlock_blocked"])
        self.assertEqual(airlock_res["results"], [])
        self.assertEqual(airlock_res["escalation_paths"], [])

        ask_empty = answer_operational_question("deployment pipeline", empty_catalog, limit=5)
        self.assertEqual(ask_empty["status"], "ok")
        self.assertEqual(ask_empty["matches"], [])

        for bad_limit in (True, False, 1.5, "6", None, []):
            with self.assertRaises(ValueError):
                answer_operational_question("deployment", empty_catalog, limit=bad_limit)  # type: ignore[arg-type]

        # task_cast must never pass None to evaluate_code_search_airlock and must validate rank/compartments.
        with tempfile.TemporaryDirectory() as empty_bundle:
            iso_env = {
                "MESHWORKS_PREDUMPED_BUNDLE_DIR": empty_bundle,
                "OPSCRYER_VIEWER_RANK": "0",
                "OPSCRYER_VIEWER_COMPARTMENTS": "",
            }
            with patch(
                "opscryer.adapters.task_cast.evaluate_code_search_airlock",
                wraps=evaluate_code_search_airlock,
            ) as mock_airlock:
                env_res = dispatch_task_cast(
                    {
                        "target": "deploy-demo-k8s",
                        "query": "deployment health",
                        "model_tier": "zero_token_cutoff",
                        "service_cutoff": True,
                    },
                    catalog=None,
                    environ=iso_env,
                )
            self.assertEqual(env_res["provider"], "deterministic_cutoff")
            passed_catalog = mock_airlock.call_args[0][1]
            self.assertIsInstance(passed_catalog, dict)
            self.assertEqual(passed_catalog.get("nodes"), [])

            for bad_rank in (True, False, 1.5, "2", -1, []):
                with self.assertRaises(ValueError):
                    dispatch_task_cast(
                        {"target": "deploy-demo-k8s", "classification_rank": bad_rank},
                        catalog=empty_catalog,
                        environ=iso_env,
                    )

            for bad_comps in ("finance", b"finance", 123, ["ok", 42], {"a": 1}):
                with self.assertRaises(ValueError):
                    dispatch_task_cast(
                        {"target": "deploy-demo-k8s", "compartments": bad_comps},
                        catalog=empty_catalog,
                        environ=iso_env,
                    )

        # mcp_bridge must reject bad req_id and bad limit with JSON-RPC errors (never crash 500).
        catalog = load_default_demo_catalog()
        for bad_id in (True, False, [], {}, float("nan"), float("inf")):
            err = handle_mcp_jsonrpc({"jsonrpc": "2.0", "id": bad_id, "method": "ping"}, catalog=catalog)
            self.assertEqual(err["error"]["code"], -32600)
            self.assertIsNone(err["id"])

        for bad_limit in (True, False, "10", 1.5, [], {}):
            err = handle_mcp_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": "q1",
                    "method": "tools/call",
                    "params": {"name": "query_graph", "arguments": {"query": "pipeline", "limit": bad_limit}},
                },
                catalog=catalog,
            )
            self.assertEqual(err["error"]["code"], -32602)
            self.assertEqual(err["id"], "q1")

        bad_params = handle_mcp_jsonrpc(
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": ["not-an-object"]},  # type: ignore[dict-item]
            catalog=catalog,
        )
        self.assertEqual(bad_params["error"]["code"], -32602)

    def test_w3_04_host_bridge_and_main_js_security_contracts(self) -> None:
        host_bridge_js = (STATIC_JS_DIR / "host_bridge.js").read_text(encoding="utf-8")
        main_js = (STATIC_JS_DIR / "main.js").read_text(encoding="utf-8")

        # Idempotent listener cleanup and strict parent iframe source verification.
        self.assertIn("activeMessageHandler", host_bridge_js)
        self.assertIn('window.removeEventListener("message", activeMessageHandler)', host_bridge_js)
        self.assertIn("window.parent === window || event.source !== window.parent", host_bridge_js)

        # Strict provider validation, prototype-pollution defense, null-proto map, and token cap.
        self.assertIn("/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/", host_bridge_js)
        for proto_key in ("__proto__", "constructor", "prototype"):
            self.assertIn(proto_key, host_bridge_js)
        self.assertIn("Object.create(null)", host_bridge_js)
        self.assertIn("Object.defineProperty", host_bridge_js)
        self.assertIn("MAX_DELEGATED_TOKEN_LEN = 4096", host_bridge_js)

        # Host snapshot validation, bounded arrays, secret rejection, and URL sanitization.
        self.assertIn("sanitizeHostSnapshotPayload", host_bridge_js)
        self.assertIn("MAX_SNAPSHOT_NODES", host_bridge_js)
        self.assertIn("MAX_SNAPSHOT_EDGES", host_bridge_js)
        self.assertIn("sanitizeNodeUrl", host_bridge_js)
        self.assertIn('parsed.protocol !== "http:" && parsed.protocol !== "https:"', host_bridge_js)
        self.assertIn("Array.isArray(snapshot.nodes)", main_js)

        # Preserve zero unsafe DOM sinks and zero external URL literals in JS.
        unsafe_re = re.compile(r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b|\beval\s*\(")
        self.assertIsNone(unsafe_re.search(host_bridge_js))
        self.assertIsNone(unsafe_re.search(main_js))
        self.assertNotIn("http://", host_bridge_js)
        self.assertNotIn("https://", host_bridge_js)

    def test_w3_05_guardrails_compound_keys_assignments_basic_auth_and_schemes(self) -> None:
        # Catch camelCase and delimiter-split secret field names.
        for bad_key in (
            "db_password",
            "dbPassword",
            "oauth_token",
            "oauthToken",
            "signing_key",
            "signingKey",
            "webhook_secret",
            "webhookSecret",
            "kubeconfig",
            "passphrase",
            "aws_secret_access_key",
            "x-api-key",
        ):
            with self.subTest(secret_key=bad_key):
                with self.assertRaises(SecretHygieneError):
                    sanitize_and_validate_graph_payload({"node": {bad_key: "raw-secret-value"}})
                with self.assertRaises(SecretHygieneError):
                    preserve_opaque_refs_across_telemetry_sanitize(
                        {"node": {bad_key: "raw-secret-value"}},
                        sanitize_telemetry,
                    )

        # Preserve valid opaque refs and benign numeric token-count fields.
        preserved = sanitize_and_validate_graph_payload(
            {
                "secret_ref": "vault://kv/data/app#api_key",
                "db_password": "vault://kv/data/db#password",
                "token_count": 512,
                "max_prompt_tokens": 2048,
                "prompt_tokens": 128,
            }
        )
        self.assertEqual(preserved["secret_ref"], "vault://kv/data/app#api_key")
        self.assertEqual(preserved["db_password"], "vault://kv/data/db#password")
        self.assertEqual(preserved["token_count"], 512)
        self.assertEqual(preserved["max_prompt_tokens"], 2048)

        shielded = preserve_opaque_refs_across_telemetry_sanitize(
            {"db_password": "vault://kv/data/db#password", "token_count": 64},
            sanitize_telemetry,
        )
        self.assertEqual(shielded["db_password"], "vault://kv/data/db#password")
        self.assertEqual(shielded["token_count"], 64)

        # Expanded assignment regex and Authorization: Basic <b64> detection.
        for raw_lit in (
            "token=supersecret123",
            "bearer_token=abc123def456",
            "apikey=myrawapikey",
            "passphrase=correcthorse",
            "kubeconfig=raw-kubeconfig-yaml",
            "Authorization: Basic dXNlcjpwYXNzd29yZA==",
        ):
            with self.subTest(literal=raw_lit):
                self.assertTrue(contains_raw_secret_literal(raw_lit))
                with self.assertRaises(SecretHygieneError):
                    sanitize_and_validate_graph_payload({"summary": raw_lit})

        self.assertFalse(contains_raw_secret_literal(f"Authorization: Basic {REDACTED_MARKER}"))
        self.assertFalse(contains_raw_secret_literal("Authorization: Basic vault://kv/auth#basic"))
        self.assertFalse(contains_raw_secret_literal("token=vault://kv/app#token"))
        self.assertFalse(contains_raw_secret_literal("basic setup instructions"))

        # Reject dangerous URL schemes in sanitize_rfc3986_url and _URL_KEYS / _URL_COLLECTION_KEYS.
        for bad_url in (
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            "java\tscript:alert(1)",
            "vbscript:msgbox(1)",
            "data:text/html,<script>alert(1)</script>",
        ):
            with self.subTest(url=bad_url):
                with self.assertRaises(SecretHygieneError):
                    sanitize_rfc3986_url(bad_url)
                with self.assertRaises(SecretHygieneError):
                    sanitize_and_validate_graph_payload({"primary_url": bad_url})
                with self.assertRaises(SecretHygieneError):
                    sanitize_and_validate_graph_payload({"urls": [bad_url]})

        cred_url = "https://" + "svcuser" + ":" + "s3cr3t" + "@" + "git.example.org/repo.git"
        self.assertEqual(sanitize_rfc3986_url(cred_url), "https://git.example.org/repo.git")


if __name__ == "__main__":
    unittest.main()
