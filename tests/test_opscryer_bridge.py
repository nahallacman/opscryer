# SPDX-License-Identifier: Apache-2.0
"""Tests for bridge/opscryer_bridge.py spatial contract and catalog helpers."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from bridge.opscryer_bridge import (
    CONTRACT_VERSION,
    build_spatial_contract_from_ecosystem,
    build_spatial_graph_catalog,
)
from opscryer_backend import validate_spatial_graph_contract


class TestOpsCryerBridge(unittest.TestCase):
    def test_build_spatial_graph_catalog_backwards_compatible(self) -> None:
        catalog = build_spatial_graph_catalog(
            tasks=[{"id": "t1"}],
            mrs=[{"iid": 42}],
            projects=[{"name": "demo"}],
        )
        self.assertEqual(catalog["tasks"], [{"id": "t1"}])
        self.assertEqual(catalog["merge_requests"], [{"iid": 42}])
        self.assertEqual(catalog["projects"], [{"name": "demo"}])
        self.assertIn("generated_at", catalog)

    def test_build_spatial_contract_from_ecosystem_validates(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            manifest_path = root / "skills-manifest.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "skills": [
                            {
                                "id": "deploy-k8s",
                                "name": "deploy-k8s",
                                "description": "Deploy workloads",
                                "source": "personal",
                                "category": "platform",
                                "version": "2.0.0",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            state_path = root / "skill_watch_state.json"
            state_path.write_text(
                json.dumps(
                    {
                        "sources": {
                            "company": {
                                "project_path": "skills/company-skills",
                                "web_url": "https://example.org/skills/company",
                                "last_seen_sha": "abc12345",
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            contract = build_spatial_contract_from_ecosystem(
                brain_manifest_path=manifest_path,
                brain_state_path=state_path,
                meshworks_graph={
                    "nodes": {
                        "k8s-rollout": {
                            "label": "K8s Rollout",
                            "kind": "kubernetes_deployment",
                            "domain": "deployments_k8s",
                            "summary": "Rollout monitor",
                        }
                    },
                    "edges": [],
                },
                triage_records=[{"query": "deploy k8s", "playbook": "k8s-deploy-rollout"}],
            )
        self.assertEqual(contract["schema_version"], CONTRACT_VERSION)
        errors = validate_spatial_graph_contract(contract)
        self.assertEqual(errors, [], f"Contract validation failed: {errors}")
        node_ids = {n["id"] for n in contract["nodes"]}
        self.assertIn("skill-deploy-k8s", node_ids)
        self.assertIn("watch-company", node_ids)
        self.assertIn("mesh-k8s-rollout", node_ids)
        self.assertIn("playbook-k8s-deploy-rollout", node_ids)


if __name__ == "__main__":
    unittest.main()
