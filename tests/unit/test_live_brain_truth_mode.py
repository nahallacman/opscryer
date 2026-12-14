# SPDX-License-Identifier: Apache-2.0
"""Unit tests for OpsCryer v2 live_brain default routing and fail-closed OPSCRYER_TRUTH_MODE."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from opscryer.adapters.brain_proxy import (
    LiveTruthSourceUnavailableError,
    extract_brain_delegated_headers,
    get_brain_api_bearer_token,
    get_brain_api_url,
    proxy_brain_json_request,
)
from opscryer.api.service import OpsCryerService
from opscryer.core.contract import load_default_demo_catalog
from opscryer.security.mls import filter_gateway_catalog_by_mls, resolve_lease_request_url


class TestLiveBrainTruthMode(unittest.TestCase):
    def test_bootstrap_defaults_to_live_brain_when_brain_url_configured(self) -> None:
        env = {
            "OPSCRYER_BRAIN_API_URL": "http://brain.brain-dev.svc.cluster.local:8091",
            "OPSCRYER_TRUTH_MODE": "1",
        }
        svc = OpsCryerService(environ=env)
        payload = svc.ui_bootstrap()
        self.assertEqual(payload["default_adapter_profile"], "live_brain")
        self.assertTrue(payload["truth_mode"])
        self.assertTrue(payload["brain_url_configured"])

    def test_live_brain_profile_proxies_live_catalog(self) -> None:
        env = {
            "OPSCRYER_BRAIN_API_URL": "http://brain.brain-dev.svc.cluster.local:8091",
            "OPSCRYER_TRUTH_MODE": "1",
        }
        live_payload = {
            "schema_version": "1.0-separable-spatial-graph-contract",
            "nodes": [
                {
                    "id": "hw-storage",
                    "label": "Storage Node",
                    "kind": "physical_hardware",
                    "domain": "hardware_topology",
                }
            ],
            "edges": [],
        }
        svc = OpsCryerService(environ=env)
        with patch(
            "opscryer.adapters.brain_proxy.proxy_brain_json_request",
            return_value=(200, live_payload),
        ):
            catalog = svc.graph_catalog(adapter_profile="live_brain")
        self.assertEqual([n["id"] for n in catalog["nodes"]], ["hw-storage"])

    def test_truth_mode_fails_closed_on_brain_401_without_substituting_demo(self) -> None:
        env = {
            "OPSCRYER_BRAIN_API_URL": "http://brain.brain-dev.svc.cluster.local:8091",
            "OPSCRYER_TRUTH_MODE": "1",
        }
        svc = OpsCryerService(environ=env)
        with patch(
            "opscryer.adapters.brain_proxy.proxy_brain_json_request",
            return_value=(401, {"error": "brain_upstream_http_error", "status": 401}),
        ):
            with self.assertRaises(LiveTruthSourceUnavailableError) as ctx:
                svc.graph_catalog(adapter_profile="live_brain")
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertEqual(ctx.exception.upstream_status, 401)
        self.assertIn("Authentication required", str(ctx.exception))
        self.assertIn("Live Omnibus API", str(ctx.exception))

        # Explicit mock_dev demo selection still works when requested via ?demo=1.
        demo_catalog = svc.graph_catalog(adapter_profile="mock_dev")
        self.assertGreater(len(demo_catalog["nodes"]), 0)

    def test_brain_status_probes_authenticated_status_endpoint(self) -> None:
        env = {"OPSCRYER_BRAIN_API_URL": "http://brain.brain-dev.svc.cluster.local:8091"}
        svc = OpsCryerService(environ=env)
        with patch(
            "opscryer.api.service.proxy_brain_json_request",
            return_value=(401, {"error": "brain_upstream_http_error", "status": 401}),
        ) as mocked:
            st = svc.brain_status()
        self.assertFalse(st["connected"])
        self.assertEqual(st["upstream_status"], 401)
        mocked.assert_called_once()
        self.assertEqual(mocked.call_args.args[0], "/api/status")

    def test_omnibus_api_url_and_token_priority_over_legacy_brain_env(self) -> None:
        self.assertEqual(
            get_brain_api_url(
                environ={
                    "OPSCRYER_OMNIBUS_API_URL": "http://omnibus.internal:8091/",
                    "OPSCRYER_BRAIN_API_URL": "http://legacy-brain.internal:8089/",
                }
            ),
            "http://omnibus.internal:8091",
        )
        self.assertEqual(
            get_brain_api_url(
                environ={
                    "OPSCRYER_OMNIBUS_API_URL": "   ",
                    "OPSCRYER_BRAIN_API_URL": "http://legacy-brain.internal:8091/",
                }
            ),
            "http://legacy-brain.internal:8091",
        )

        with tempfile.TemporaryDirectory() as tmp:
            omnibus_tok = Path(tmp) / "omnibus.tok"
            brain_tok = Path(tmp) / "brain.tok"
            omnibus_tok.write_text("omnibus-file-token\n", encoding="utf-8")
            brain_tok.write_text("legacy-file-token\n", encoding="utf-8")

            self.assertEqual(
                get_brain_api_bearer_token(
                    environ={
                        "OPSCRYER_OMNIBUS_API_TOKEN_FILE": str(omnibus_tok),
                        "OPSCRYER_OMNIBUS_API_TOKEN": "omnibus-inline-token",
                        "OPSCRYER_BRAIN_API_TOKEN_FILE": str(brain_tok),
                        "OPSCRYER_BRAIN_API_TOKEN": "legacy-inline-token",
                    }
                ),
                "omnibus-file-token",
            )
            self.assertEqual(
                get_brain_api_bearer_token(
                    environ={
                        "OPSCRYER_OMNIBUS_API_TOKEN": "omnibus-inline-token",
                        "OPSCRYER_BRAIN_API_TOKEN_FILE": str(brain_tok),
                        "OPSCRYER_BRAIN_API_TOKEN": "legacy-inline-token",
                    }
                ),
                "omnibus-inline-token",
            )
            self.assertEqual(
                get_brain_api_bearer_token(
                    environ={
                        "OPSCRYER_BRAIN_API_TOKEN_FILE": str(brain_tok),
                        "OPSCRYER_BRAIN_API_TOKEN": "legacy-inline-token",
                    }
                ),
                "legacy-file-token",
            )
            # Poisoned primary Omnibus token must fail closed instead of falling back to legacy token.
            self.assertEqual(
                get_brain_api_bearer_token(
                    environ={
                        "OPSCRYER_OMNIBUS_API_TOKEN": "bad\r\nX-Injected: 1",
                        "OPSCRYER_BRAIN_API_TOKEN": "legacy-inline-token",
                    }
                ),
                "",
            )

    def test_unconfigured_and_truth_mode_errors_reference_omnibus_api_url(self) -> None:
        status, body = proxy_brain_json_request("/api/status", environ={})
        self.assertEqual(status, 503)
        self.assertEqual(body["error"], "brain_not_configured")
        self.assertIn("OPSCRYER_OMNIBUS_API_URL", body["detail"])
        self.assertIn("OPSCRYER_BRAIN_API_URL", body["detail"])
        self.assertIn("Live Omnibus API", body["detail"])

        svc = OpsCryerService(environ={"OPSCRYER_TRUTH_MODE": "1"})
        with self.assertRaises(LiveTruthSourceUnavailableError) as ctx:
            svc.graph_catalog(adapter_profile="live_brain")
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertIn("OPSCRYER_OMNIBUS_API_URL", str(ctx.exception))
        self.assertIn("OPSCRYER_BRAIN_API_URL", str(ctx.exception))
        self.assertIn("Live Omnibus API", str(ctx.exception))

        svc_live = OpsCryerService(
            environ={
                "OPSCRYER_OMNIBUS_API_URL": "http://omnibus.internal:8091",
                "OPSCRYER_TRUTH_MODE": "1",
            }
        )
        with patch(
            "opscryer.adapters.brain_proxy.proxy_brain_json_request",
            return_value=(502, {"error": "brain_upstream_unreachable"}),
        ):
            with self.assertRaises(LiveTruthSourceUnavailableError) as err502:
                svc_live.graph_catalog(adapter_profile="live_brain")
        self.assertIn("Live Omnibus API returned HTTP 502", str(err502.exception))

    def test_delegated_token_headers_forward_omnibus_opscryer_and_brain_cleanly(self) -> None:
        from_omnibus = extract_brain_delegated_headers(
            {
                "X-Omnibus-Delegated-Token": "omni-user-tok",
                "X-OpsCryer-Delegated-Token": "opscryer-tok",
                "X-Brain-Delegated-Token": "legacy-brain-tok",
            }
        )
        self.assertEqual(from_omnibus["x-omnibus-delegated-token"], "omni-user-tok")
        self.assertEqual(from_omnibus["x-opscryer-delegated-token"], "omni-user-tok")
        self.assertEqual(from_omnibus["x-brain-delegated-token"], "omni-user-tok")

        from_legacy = extract_brain_delegated_headers({"X-Brain-Delegated-Token": "legacy-tok"})
        self.assertEqual(from_legacy["x-omnibus-delegated-token"], "legacy-tok")
        self.assertEqual(from_legacy["x-opscryer-delegated-token"], "legacy-tok")
        self.assertEqual(from_legacy["x-brain-delegated-token"], "legacy-tok")

        poisoned = extract_brain_delegated_headers(
            {
                "X-Omnibus-Delegated-Token": "bad\r\nX-Role: root",
                "X-Brain-Delegated-Token": "legacy-tok",
            }
        )
        self.assertNotIn("x-omnibus-delegated-token", poisoned)
        self.assertNotIn("x-opscryer-delegated-token", poisoned)
        self.assertNotIn("x-brain-delegated-token", poisoned)

    def test_stub_redaction_lease_url_uses_omnibus_api_url_and_defaults_to_8091(self) -> None:
        self.assertEqual(resolve_lease_request_url({}), "http://127.0.0.1:8091/request-lease")
        self.assertNotIn(":8089", resolve_lease_request_url({}))
        self.assertEqual(
            resolve_lease_request_url(
                {
                    "OPSCRYER_OMNIBUS_API_URL": "https://omnibus.example.internal:8091/",
                    "OPSCRYER_BRAIN_API_URL": "http://legacy.example.internal:8089/",
                }
            ),
            "https://omnibus.example.internal:8091/request-lease",
        )
        self.assertEqual(
            resolve_lease_request_url({"OPSCRYER_BRAIN_API_URL": "http://legacy.example.internal:8091/"}),
            "http://legacy.example.internal:8091/request-lease",
        )
        self.assertEqual(
            resolve_lease_request_url({"OPSCRYER_OMNIBUS_API_URL": "javascript:alert(1)"}),
            "http://127.0.0.1:8091/request-lease",
        )

        base = deepcopy(load_default_demo_catalog())
        base["nodes"].append(
            {
                "id": "stub-classified-node",
                "label": "Restricted Audit Node",
                "kind": "operational_process",
                "domain": "processes_workflows",
                "summary": "Restricted details",
                "primary_url": "https://secret.example.org/audit",
                "drilldown_children": [],
                "mls": {"classification_rank": 20, "compartments": ["audit"], "visibility": "STUB"},
            }
        )
        default_filtered = filter_gateway_catalog_by_mls(base, environ={"OPSCRYER_VIEWER_RANK": "0"})
        default_stubs = [n for n in default_filtered["nodes"] if n.get("redacted")]
        self.assertEqual(len(default_stubs), 1)
        self.assertEqual(default_stubs[0]["primary_url"], "http://127.0.0.1:8091/request-lease")
        self.assertNotIn(":8089", default_stubs[0]["primary_url"])

        custom_filtered = filter_gateway_catalog_by_mls(
            base,
            environ={
                "OPSCRYER_VIEWER_RANK": "0",
                "OPSCRYER_OMNIBUS_API_URL": "https://omnibus.example.internal:8091/",
                "OPSCRYER_BRAIN_API_URL": "http://legacy.example.internal:8089/",
            },
        )
        custom_stubs = [n for n in custom_filtered["nodes"] if n.get("redacted")]
        self.assertEqual(len(custom_stubs), 1)
        self.assertEqual(custom_stubs[0]["primary_url"], "https://omnibus.example.internal:8091/request-lease")


if __name__ == "__main__":
    unittest.main()
