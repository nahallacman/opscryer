# SPDX-License-Identifier: Apache-2.0
"""Unit tests for Wave 1 config, Wave 4 MLS dominance, airlock, guardrails, host snapshots, and HTTP guards."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from opscryer.api.service import OpsCryerService
from opscryer.config import (
    REDACTED_PLACEHOLDER,
    dump_sanitized_config,
    load_unified_config,
    parse_yaml_config,
    reset_config,
)
from opscryer.core.contract import load_default_demo_catalog
from opscryer.core.event_bus import publish_event, reset_event_buffer
from opscryer.security.airlock import audit_container_security_context, evaluate_code_search_airlock
from opscryer.security.guardrails import (
    SecretHygieneError,
    has_rfc3986_url_credentials,
    sanitize_rfc3986_url,
    validate_secret_ref,
)
from opscryer.security.headers import (
    MAX_REQUEST_BODY_BYTES,
    is_permitted_gateway_host,
    validate_post_request_security,
)
from opscryer.security.host_snapshot import (
    HostSnapshotValidationError,
    validate_and_sanitize_host_snapshot,
)
from opscryer.security.mls import (
    extract_node_mls,
    filter_gateway_catalog_by_mls,
    filter_gateway_json_payload_by_mls,
    is_sse_chunk_permitted_by_mls,
)
from opscryer.security.sanitizer import sanitize_telemetry


class TestSecurityAndMLS(unittest.TestCase):
    """Verify Wave 1 config parsing, Wave 4 MLS isolation, and gateway HTTP hardening."""

    def setUp(self) -> None:
        reset_config()
        reset_event_buffer()

    def tearDown(self) -> None:
        reset_config()
        reset_event_buffer()

    def test_wave1_yaml_list_parsing_and_secret_redaction(self) -> None:
        yaml_text = (
            "server:\n"
            "  port: 9091\n"
            "allowed_origins:\n"
            "  - https://backstage.example.internal\n"
            "  - https://ops.example.internal\n"
            "api_token: super-secret-value\n"
        )
        parsed = parse_yaml_config(yaml_text)
        self.assertEqual(parsed["server"]["port"], 9091)
        self.assertEqual(
            parsed["allowed_origins"],
            ["https://backstage.example.internal", "https://ops.example.internal"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "cfg.yaml"
            cfg_path.write_text(yaml_text, encoding="utf-8")
            load_unified_config(config_path=cfg_path, cli_overrides={"port": 9099})
            sanitized = dump_sanitized_config()
            self.assertEqual(sanitized["port"], 9099)
            self.assertEqual(sanitized["api_token"], REDACTED_PLACEHOLDER)

    def test_wave4_mls_dominance_opaque_stub_malformed_and_residual_routes(self) -> None:
        base = deepcopy(load_default_demo_catalog())
        base["nodes"].extend(
            [
                {
                    "id": "secret-opaque-node",
                    "label": "Classified Payroll Vault",
                    "kind": "operational_process",
                    "domain": "processes_workflows",
                    "summary": "Top secret payroll system",
                    "primary_url": "https://secret.example.org/payroll",
                    "drilldown_children": [],
                    "mls": {"classification_rank": 30, "compartments": ["finance"], "visibility": "OPAQUE"},
                },
                {
                    "id": "secret-stub-node",
                    "label": "Restricted Audit Service",
                    "kind": "operational_process",
                    "domain": "processes_workflows",
                    "summary": "Restricted audit details",
                    "primary_url": "https://secret.example.org/audit",
                    "drilldown_children": [],
                    "classification": {"rank": 20, "compartments": ["audit"], "visibility": "STUB"},
                },
                {
                    "id": "malformed-mls-node",
                    "label": "Corrupted Label Node",
                    "kind": "operational_process",
                    "domain": "processes_workflows",
                    "summary": "Must fail closed",
                    "primary_url": "https://secret.example.org/bad",
                    "drilldown_children": [],
                    "mls": "not-a-dict",
                },
            ]
        )

        # Unprivileged viewer (rank 0, {})
        low_env = {"OPSCRYER_VIEWER_RANK": "0", "OPSCRYER_VIEWER_COMPARTMENTS": ""}
        filtered = filter_gateway_catalog_by_mls(base, environ=low_env)
        ids = {n["id"] for n in filtered["nodes"]}
        self.assertNotIn("secret-opaque-node", ids)
        self.assertNotIn("malformed-mls-node", ids)
        self.assertNotIn("secret-stub-node", ids)
        redacted_stubs = [n for n in filtered["nodes"] if n.get("redacted")]
        self.assertTrue(redacted_stubs)
        self.assertEqual(redacted_stubs[0]["primary_url"], "http://127.0.0.1:8091/request-lease")
        self.assertNotIn(":8089", redacted_stubs[0]["primary_url"])
        # Zero existence oracle for OPAQUE nodes: stripped_opaque_count must be omitted.
        self.assertNotIn("stripped_opaque_count", filtered.get("security_posture", {}))

        # Malformed carrier fails closed to unreachable rank.
        malformed_meta = extract_node_mls({"mls": "broken"})
        self.assertIsNotNone(malformed_meta)
        self.assertGreaterEqual(malformed_meta["classification_rank"], 10**9)

        # Residual routes through OpsCryerService never leak classified nodes.
        svc = OpsCryerService(catalog=base, environ=low_env)
        code_drill, _ = svc.graph_drilldown("secret-opaque-node")
        self.assertEqual(code_drill, 404)
        _, search_res = svc.graph_search("payroll")
        self.assertEqual(search_res["result_count"], 0)
        tree = svc.datasets_tree()
        self.assertNotIn("secret-opaque-node", tree["leaf_graph_ids"])
        _, map2d = svc.world_map_2d_layout()
        self.assertFalse(any(n["id"] == "secret-opaque-node" for n in map2d["nodes"]))

        # JSON payload & SSE chunk MLS enforcement
        payload_res = filter_gateway_json_payload_by_mls(
            {"matches": [{"id": "pub", "label": "ok"}, {"id": "sec", "mls": {"rank": 30}}]},
            environ=low_env,
        )
        self.assertEqual([m["id"] for m in payload_res["matches"]], ["pub"])

        self.assertTrue(is_sse_chunk_permitted_by_mls('data: {"ok": true}\n\n', 0, []))
        self.assertFalse(is_sse_chunk_permitted_by_mls('data: {"mls": {"rank": 30}}\n\n', 0, []))
        self.assertFalse(is_sse_chunk_permitted_by_mls("data: {malformed-json\n\n", 0, []))

        # SSE stream drops classified events automatically.
        publish_event("graph", "secret_evt", {"mls": {"rank": 30, "visibility": "OPAQUE"}})
        publish_event("graph", "public_evt", {"status": "ok"})
        chunks = [c.decode("utf-8") for c in svc.events_stream(max_events=2)]
        joined = "".join(chunks)
        self.assertIn("public_evt", joined)
        self.assertNotIn("secret_evt", joined)

    def test_airlock_guardrails_sanitizer_and_host_snapshot(self) -> None:
        bad_ctx = audit_container_security_context({"runAsNonRoot": False})
        self.assertFalse(bad_ctx["compliant"])
        good_ctx = audit_container_security_context(
            {
                "runAsNonRoot": True,
                "runAsUser": 10001,
                "allowPrivilegeEscalation": False,
                "capabilities": {"drop": ["ALL"]},
            }
        )
        self.assertTrue(good_ctx["compliant"])

        catalog = load_default_demo_catalog()
        blocked = evaluate_code_search_airlock("find private_key and password", catalog)
        self.assertTrue(blocked["airlock_blocked"])
        self.assertEqual(blocked["reason"], "secret_hunting_blocked")
        allowed = evaluate_code_search_airlock("deployment manifest pipeline", catalog)
        self.assertFalse(allowed["airlock_blocked"])

        cred_url = "https://" + "alice" + ":" + "pw123" + "@" + "git.example.org/repo.git"
        self.assertTrue(has_rfc3986_url_credentials(cred_url))
        self.assertEqual(
            sanitize_rfc3986_url(cred_url),
            "https://git.example.org/repo.git",
        )
        self.assertEqual(validate_secret_ref("vault://kv/data/opscryer#tok"), "vault://kv/data/opscryer#tok")
        with self.assertRaises(SecretHygieneError):
            validate_secret_ref("plaintext-secret-token")

        scrubbed = sanitize_telemetry({"wan": "8.8.4.4", "mac": "AA:BB:CC:11:22:33", "lan": "10.0.0.5"})
        self.assertEqual(scrubbed["wan"], "203.0.113.1")
        self.assertEqual(scrubbed["mac"], "AA:BB:CC:XX:XX:XX")
        self.assertEqual(scrubbed["lan"], "10.0.0.5")

        snap = validate_and_sanitize_host_snapshot(
            {
                "type": "OPSCRYER_HOST_SNAPSHOT",
                "version": 1,
                "source": "backstage-host",
                "revision": 1,
                "updatedAt": "2026-01-01T00:00:00Z",
                "connected": True,
                "data": {
                    "catalogEntities": [{"kind": "Component", "name": "orders-api"}],
                    "mergeRequests": [],
                    "starredRepos": [],
                    "pipelines": [],
                    "providers": {},
                },
            }
        )
        self.assertEqual(snap["source"], "backstage-host")
        with self.assertRaises(HostSnapshotValidationError):
            validate_and_sanitize_host_snapshot({"type": "WRONG"})

    def test_http_gateway_host_and_post_security_guards(self) -> None:
        self.assertTrue(is_permitted_gateway_host("127.0.0.1:8088"))
        self.assertTrue(is_permitted_gateway_host("localhost:8088"))
        self.assertFalse(is_permitted_gateway_host("evil.example.com"))
        self.assertFalse(is_permitted_gateway_host("169.254.169.254"))

        ok, code, _ = validate_post_request_security(
            {"Host": "127.0.0.1:8088", "Origin": "http://127.0.0.1:8088", "Content-Type": "application/json"}
        )
        self.assertTrue(ok)
        self.assertEqual(code, 200)

        ok_xsite, code_xsite, _ = validate_post_request_security(
            {"Host": "127.0.0.1:8088", "Sec-Fetch-Site": "cross-site", "Content-Type": "application/json"}
        )
        self.assertFalse(ok_xsite)
        self.assertEqual(code_xsite, 403)

        ok_ct, code_ct, _ = validate_post_request_security(
            {"Host": "127.0.0.1:8088", "Content-Type": "text/plain"}
        )
        self.assertFalse(ok_ct)
        self.assertEqual(code_ct, 415)

        ok_big, code_big, _ = validate_post_request_security(
            {"Host": "127.0.0.1:8088", "Content-Type": "application/json", "Content-Length": str(MAX_REQUEST_BODY_BYTES + 1)}
        )
        self.assertFalse(ok_big)
        self.assertEqual(code_big, 413)

        ok_auth, code_auth, _ = validate_post_request_security(
            {"Host": "127.0.0.1:8088", "Content-Type": "application/json"},
            environ={"OPSCRYER_API_TOKEN": "expected-tok"},
        )
        self.assertFalse(ok_auth)
        self.assertEqual(code_auth, 401)


if __name__ == "__main__":
    unittest.main()
