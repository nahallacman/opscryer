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

    def test_upstream_omnibus_prose_credentials_are_redacted_without_500(self) -> None:
        import json

        from opscryer.adapters.omnibus_proxy import proxy_omnibus_json_request

        raw_upstream = json.dumps(
            {
                "schema_version": "1.0-separable-spatial-graph-contract",
                "nodes": [
                    {
                        "id": "doc:example-runbook",
                        "label": "Runbook",
                        "kind": "knowledge_article",
                        "domain": "processes_workflows",
                        "summary": "Rotate password: oldvalue and refresh token: example before rollout.",
                    },
                    {
                        "id": "svc-grafana",
                        "label": "grafana",
                        "kind": "service",
                        "domain": "deployments_k8s",
                        "primary_url": "https://grafana.example.org/d/noc-systems/noc-systems-overview",
                    },
                ],
                "edges": [],
            }
        ).encode("utf-8")
        env = {"OPSCRYER_OMNIBUS_API_URL": "http://127.0.0.1:18089", "OPSCRYER_VIEWER_RANK": "30"}
        with patch(
            "opscryer.adapters.omnibus_proxy.urlopen_with_retry",
            return_value=(200, {}, raw_upstream),
        ):
            status, payload = proxy_omnibus_json_request("/api/v1/graph/catalog", environ=env)

        self.assertEqual(status, 200)
        self.assertEqual(len(payload["nodes"]), 2)
        summary = next(n["summary"] for n in payload["nodes"] if n["id"] == "doc:example-runbook")
        self.assertIn("[REDACTED]", summary)
        self.assertNotIn("oldvalue", summary)
        self.assertNotIn("example", summary)

    def test_omnibus_proxy_catalog_cache_is_mls_scoped_and_invalidates(self) -> None:
        import json

        from opscryer.adapters.omnibus_proxy import clear_omnibus_proxy_cache, proxy_omnibus_json_request

        clear_omnibus_proxy_cache()
        raw_upstream = json.dumps(
            {
                "schema_version": "1.0-separable-spatial-graph-contract",
                "nodes": [
                    {"id": "pub-1", "label": "Public", "kind": "service", "domain": "deployments_k8s"},
                    {"id": "sec-1", "label": "Restricted", "kind": "service", "domain": "deployments_k8s", "classification_rank": 30},
                ],
                "edges": [],
            }
        ).encode("utf-8")
        low_env = {"OPSCRYER_OMNIBUS_API_URL": "http://127.0.0.1:18089", "OPSCRYER_VIEWER_RANK": "0"}
        high_env = {"OPSCRYER_OMNIBUS_API_URL": "http://127.0.0.1:18089", "OPSCRYER_VIEWER_RANK": "30"}
        with patch(
            "opscryer.adapters.omnibus_proxy.urlopen_with_retry",
            return_value=(200, {}, raw_upstream),
        ) as mocked:
            _, low_1 = proxy_omnibus_json_request("/api/v1/graph/catalog", environ=low_env)
            _, low_2 = proxy_omnibus_json_request("/api/v1/graph/catalog", environ=low_env)
            _, high_1 = proxy_omnibus_json_request("/api/v1/graph/catalog", environ=high_env)
            self.assertEqual([n["id"] for n in low_1["nodes"]], ["pub-1"])
            self.assertEqual([n["id"] for n in low_2["nodes"]], ["pub-1"])
            self.assertEqual({n["id"] for n in high_1["nodes"]}, {"pub-1", "sec-1"})
            self.assertEqual(mocked.call_count, 2)
            clear_omnibus_proxy_cache()
            proxy_omnibus_json_request("/api/v1/graph/catalog", environ=low_env)
            self.assertEqual(mocked.call_count, 3)


if __name__ == "__main__":
    unittest.main()
