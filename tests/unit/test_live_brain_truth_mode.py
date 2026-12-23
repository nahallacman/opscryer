# SPDX-License-Identifier: Apache-2.0
"""Unit tests for OpsCryer v2 live_brain default routing and fail-closed OPSCRYER_TRUTH_MODE."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from opscryer.adapters.brain_proxy import LiveTruthSourceUnavailableError
from opscryer.api.service import OpsCryerService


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
            "opscryer.adapters.omnibus_proxy.proxy_omnibus_json_request",
            return_value=(200, live_payload),
        ):
            catalog = svc.graph_catalog(adapter_profile="live_brain")
        self.assertEqual([n["id"] for n in catalog["nodes"]], ["hw-storage"])

    def test_live_omnibus_profile_prefers_omnibus_env_and_shims_work(self) -> None:
        env = {
            "OPSCRYER_OMNIBUS_API_URL": "http://omnibus.internal.svc.cluster.local:8091",
            "OPSCRYER_BRAIN_API_URL": "http://legacy-unused.svc.cluster.local:8091",
            "OPSCRYER_TRUTH_MODE": "1",
        }
        from opscryer.adapters.omnibus_proxy import get_omnibus_api_url
        self.assertEqual(get_omnibus_api_url(environ=env), "http://omnibus.internal.svc.cluster.local:8091")
        live_payload = {"schema_version": "1.0-separable-spatial-graph-contract", "nodes": [{"id": "om-1", "label": "Omnibus", "kind": "service", "domain": "platform"}], "edges": []}
        svc = OpsCryerService(environ=env)
        with patch("opscryer.adapters.omnibus_proxy.proxy_omnibus_json_request", return_value=(200, live_payload)):
            catalog = svc.graph_catalog(adapter_profile="live_omnibus")
        self.assertEqual([n["id"] for n in catalog["nodes"]], ["om-1"])

    def test_truth_mode_fails_closed_on_brain_401_without_substituting_demo(self) -> None:
        env = {
            "OPSCRYER_BRAIN_API_URL": "http://brain.brain-dev.svc.cluster.local:8091",
            "OPSCRYER_TRUTH_MODE": "1",
        }
        svc = OpsCryerService(environ=env)
        with patch(
            "opscryer.adapters.omnibus_proxy.proxy_omnibus_json_request",
            return_value=(401, {"error": "brain_upstream_http_error", "status": 401}),
        ):
            with self.assertRaises(LiveTruthSourceUnavailableError) as ctx:
                svc.graph_catalog(adapter_profile="live_brain")
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertEqual(ctx.exception.upstream_status, 401)
        self.assertIn("Authentication required", str(ctx.exception))

        # Explicit mock_dev demo selection still works when requested via ?demo=1.
        demo_catalog = svc.graph_catalog(adapter_profile="mock_dev")
        self.assertGreater(len(demo_catalog["nodes"]), 0)

    def test_brain_status_probes_authenticated_status_endpoint(self) -> None:
        env = {"OPSCRYER_BRAIN_API_URL": "http://brain.brain-dev.svc.cluster.local:8091"}
        svc = OpsCryerService(environ=env)
        with patch(
            "opscryer.api.service.proxy_omnibus_json_request",
            return_value=(401, {"error": "brain_upstream_http_error", "status": 401}),
        ) as mocked:
            st = svc.brain_status()
        self.assertFalse(st["connected"])
        self.assertEqual(st["upstream_status"], 401)
        mocked.assert_called_once()
        self.assertEqual(mocked.call_args.args[0], "/api/status")


if __name__ == "__main__":
    unittest.main()
