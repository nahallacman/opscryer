# SPDX-License-Identifier: Apache-2.0
"""Tests for RFC-3986 URL credential sanitization, Vault-ref graph hygiene, pre-commit guard, and ADRs."""

from __future__ import annotations

from contextlib import redirect_stderr
from copy import deepcopy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from bridge.opscryer_bridge import (  # noqa: E402
    build_spatial_contract_from_ecosystem,
    build_spatial_graph_catalog,
    overlay_ecosystem_onto_catalog,
)
from bridge.oss_guardrails import (  # noqa: E402
    ALLOWED_SECRET_REF_SCHEMES,
    SecretHygieneError,
    UrlCredentialLeakError,
    has_rfc3986_url_credentials,
    is_allowed_opaque_secret_ref,
    sanitize_and_validate_graph_payload,
    sanitize_rfc3986_url,
    sanitize_text_rfc3986_urls,
    validate_secret_ref,
)
import cluster_harvester  # noqa: E402
import dogfood_graph  # noqa: E402
import graph_layers  # noqa: E402
import live_gitops_signals  # noqa: E402
from scripts import ci_verify, git_url_credential_guard  # noqa: E402


def _cred_url(scheme: str, userinfo: str, rest: str) -> str:
    """Build credentialed test URLs dynamically so static file scanners never see raw userinfo literals."""
    return f"{scheme}://{userinfo}@{rest}"


class Rfc3986UrlSanitizationTests(unittest.TestCase):
    """Verify RFC-3986 userinfo@host stripping across schemes, IPv6 authorities, and freeform text."""

    def test_strips_http_and_https_userinfo_preserving_port_path_query_fragment(self) -> None:
        raw_https = _cred_url("https", "oauth2:s3cr3t_val", "git.example.org:8443/org/opscryer.git?ref=main#top")
        self.assertEqual(
            sanitize_rfc3986_url(raw_https),
            "https://git.example.org:8443/org/opscryer.git?ref=main#top",
        )
        raw_http_user_only = _cred_url("http", "ci-bot", "git.example.org/org/repo.git")
        self.assertEqual(
            sanitize_rfc3986_url(raw_http_user_only),
            "http://git.example.org/org/repo.git",
        )
        raw_email_user = _cred_url("https", "bot@example.org:pass123", "git.example.org/org/repo.git")
        self.assertEqual(
            sanitize_rfc3986_url(raw_email_user),
            "https://git.example.org/org/repo.git",
        )
        raw_ipv6 = _cred_url("https", "deploy:pass123", "[2001:db8::1]:8443/org/repo.git")
        self.assertEqual(
            sanitize_rfc3986_url(raw_ipv6),
            "https://[2001:db8::1]:8443/org/repo.git",
        )

    def test_strips_git_ssh_and_scp_credentials_while_preserving_passwordless_git_ssh(self) -> None:
        self.assertEqual(
            sanitize_rfc3986_url(_cred_url("git+https", "token", "git.example.org/org/repo.git")),
            "git+https://git.example.org/org/repo.git",
        )
        self.assertEqual(
            sanitize_rfc3986_url(_cred_url("ssh", "deploy:pass123", "git.example.org/org/repo.git")),
            "ssh://git.example.org/org/repo.git",
        )
        self.assertEqual(
            sanitize_rfc3986_url("ssh://git@git.example.org/org/repo.git"),
            "ssh://git@git.example.org/org/repo.git",
        )
        scp_cred = "deploy:pass123" + "@" + "git.example.org:org/repo.git"
        self.assertEqual(sanitize_rfc3986_url(scp_cred), "git@git.example.org:org/repo.git")
        self.assertEqual(
            sanitize_rfc3986_url("git@git.example.org:org/repo.git"),
            "git@git.example.org:org/repo.git",
        )

    def test_embedded_text_urls_and_malformed_authority_fail_closed(self) -> None:
        raw_url = _cred_url("https", "runner:tok999", "git.example.org/group/proj.git")
        text = f"Mirrored from ({raw_url}), branch main."
        self.assertTrue(has_rfc3986_url_credentials(text))
        cleaned = sanitize_text_rfc3986_urls(text)
        self.assertEqual(cleaned, "Mirrored from (https://git.example.org/group/proj.git), branch main.")
        self.assertFalse(has_rfc3986_url_credentials(cleaned))

        bad_empty_host = _cred_url("https", "runner:tok999", "/group/proj.git")
        self.assertTrue(has_rfc3986_url_credentials(bad_empty_host))
        with self.assertRaises(UrlCredentialLeakError):
            sanitize_rfc3986_url(bad_empty_host)


class VaultRefSecretHygieneTests(unittest.TestCase):
    """Verify opaque secret reference allowlist and strict rejection of raw secret literals."""

    def test_allows_all_four_approved_opaque_secret_ref_schemes(self) -> None:
        self.assertEqual(
            ALLOWED_SECRET_REF_SCHEMES,
            ("vault://", "openbao://", "gitlab-ci-var://", "k8s-secret://"),
        )
        valid_refs = (
            "vault://kv/data/opscryer/gitlab#token",
            "openbao://kv/data/opscryer/brain#api_key",
            "gitlab-ci-var://OPSCRYER_DEPLOY_TOKEN",
            "k8s-secret://iam/openbao-agent#root-token",
        )
        for ref in valid_refs:
            with self.subTest(ref=ref):
                self.assertTrue(is_allowed_opaque_secret_ref(ref))
                self.assertEqual(validate_secret_ref(ref), ref)

    def test_rejects_raw_secret_literals_and_unapproved_schemes_without_echoing_secret(self) -> None:
        gh_tok = "gh" + "p_" + "SecretTokenValue12345"
        gl_tok = "gl" + "pat-" + "SecretTokenValue12345"
        aws_key = "AK" + "IA" + "0123456789ABCDEF"
        pem_hdr = "-----" + "BEGIN " + "PRIVATE " + "KEY-----"
        smuggled_vault = _cred_url("vault", "user:pass", "kv/data/secret")

        invalid_refs = (
            "",
            "   ",
            None,
            42,
            "plaintext-secret-literal",
            "env://MY_SECRET_TOKEN",
            "file" + ":///etc/secrets/token",
            "https://vault.example.org/v1/kv/data/secret",
            "vault://",
            "openbao:///leading-slash",
            "vault://kv/data/with space",
            "vault://kv/data/line\nbreak",
            smuggled_vault,
            gh_tok,
            gl_tok,
            aws_key,
            pem_hdr,
        )
        for bad in invalid_refs:
            with self.subTest(bad=type(bad).__name__):
                self.assertFalse(is_allowed_opaque_secret_ref(bad))
                with self.assertRaises(SecretHygieneError) as ctx:
                    validate_secret_ref(bad, field_name="secret_ref")
                if (
                    isinstance(bad, str)
                    and len(bad.strip()) >= 6
                    and bad.strip() not in ALLOWED_SECRET_REF_SCHEMES
                ):
                    self.assertNotIn(bad.strip(), str(ctx.exception))

    def test_graph_payload_sanitizer_strips_urls_preserves_opaque_refs_and_rejects_raw_secrets(self) -> None:
        raw_url = _cred_url("https", "ci:" + "gl" + "pat-SecretToken999", "git.example.org/org/repo.git")
        payload = {
            "primary_url": raw_url,
            "secret_ref": "openbao://kv/data/gitops/token",
            "secret_refs": [
                "vault://kv/data/cluster/ca",
                "gitlab-ci-var://CI_REGISTRY_PASSWORD",
                "k8s-secret://gitlab/runner#token",
            ],
            "token": "vault://kv/data/api/bearer",
        }
        cleaned = sanitize_and_validate_graph_payload(payload)
        self.assertEqual(cleaned["primary_url"], "https://git.example.org/org/repo.git")
        self.assertEqual(cleaned["secret_ref"], "openbao://kv/data/gitops/token")
        self.assertEqual(len(cleaned["secret_refs"]), 3)
        self.assertEqual(cleaned["token"], "vault://kv/data/api/bearer")

        for bad_payload in (
            {"secret_ref": "raw-password-value"},
            {"secret": "my-inline-secret"},
            {"password": "hunter2-literal"},
            {"summary": "leaked " + "gh" + "p_" + "InlineToken123456"},
        ):
            with self.subTest(bad_payload=list(bad_payload.keys())), self.assertRaises(SecretHygieneError):
                sanitize_and_validate_graph_payload(bad_payload)


class GraphEmittersGuardrailIntegrationTests(unittest.TestCase):
    """Verify URL credential stripping and Vault-ref enforcement across all locked-scope emitters."""

    def test_opscryer_bridge_strips_watch_and_overlay_url_credentials_and_enforces_vault_refs(self) -> None:
        cred_remote = _cred_url("https", "oauth2:my_secret_pat", "git.example.org/platform/skills.git")
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            manifest_path = root / "skills-manifest.json"
            state_path = root / "skill_watch_state.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "skills": [
                            {
                                "id": "gitops-sync",
                                "name": "gitops-sync",
                                "description": f"Sync from {cred_remote}",
                                "source": "company",
                                "category": "platform",
                                "version": "1.0.0",
                                "specs": {"credential_ref": "openbao://kv/data/gitops/sync"},
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            state_path.write_text(
                json.dumps(
                    {
                        "sources": {
                            "company": {
                                "mode": "gitlab",
                                "project_path": "platform/skills",
                                "web_url": cred_remote,
                                "last_seen_sha": "abcdef12",
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )

            contract = build_spatial_contract_from_ecosystem(
                brain_manifest_path=manifest_path,
                brain_state_path=state_path,
                project_overlays=[
                    {
                        "project_id": "alpha",
                        "primary_url": _cred_url("https", "alice:pw123", "git.example.org/alpha/repo"),
                        "specs": {"secret_ref": "vault://kv/data/alpha/deploy"},
                    }
                ],
                system_high=True,
            )
            serialized = json.dumps(contract)
            self.assertNotIn("oauth2", serialized)
            self.assertNotIn("my_secret_pat", serialized)
            self.assertNotIn("alice:pw123", serialized)
            by_id = {n["id"]: n for n in contract["nodes"]}
            self.assertEqual(by_id["watch-company"]["primary_url"], "https://git.example.org/platform/skills.git")
            self.assertEqual(by_id["project-alpha"]["primary_url"], "https://git.example.org/alpha/repo")
            self.assertEqual(by_id["project-alpha"]["specs"]["secret_ref"], "vault://kv/data/alpha/deploy")

            summary_cat = build_spatial_graph_catalog(
                mrs=[{"iid": 1, "web_url": cred_remote, "secret_ref": "gitlab-ci-var://GITLAB_TOKEN"}]
            )
            self.assertEqual(summary_cat["merge_requests"][0]["web_url"], "https://git.example.org/platform/skills.git")

            base = {"schema_version": "1.0-separable-spatial-graph-contract", "nodes": [], "edges": []}
            merged = overlay_ecosystem_onto_catalog(base, brain_manifest_path=manifest_path, brain_state_path=state_path)
            self.assertNotIn("my_secret_pat", json.dumps(merged))

            with self.assertRaises(SecretHygieneError):
                build_spatial_contract_from_ecosystem(
                    project_overlays=[{"project_id": "bad", "specs": {"secret_ref": "plaintext-secret"}}],
                    system_high=True,
                )

    def test_dogfood_graph_and_graph_layers_enforce_url_stripping_and_vault_refs(self) -> None:
        cat = dogfood_graph.build_dogfood_zoom_catalog()
        cat["nodes"][0]["primary_url"] = _cred_url("https", "maintainer:tok123", "example.org/opscryer/root")
        cat["nodes"][1]["secret_ref"] = "k8s-secret://opscryer/platform#token"
        view = dogfood_graph.query_node_at_progressive_zoom(zoom_level=1, catalog=cat)
        self.assertEqual(view["node"]["primary_url"], "https://example.org/opscryer/root")
        by_id = {n["id"]: n for n in view["nodes"]}
        self.assertEqual(by_id["team-platform"]["secret_ref"], "k8s-secret://opscryer/platform#token")

        bad_cat = deepcopy(cat)
        bad_cat["nodes"][1]["secret_ref"] = "raw-secret-literal"
        with self.assertRaises(SecretHygieneError):
            dogfood_graph.query_node_at_progressive_zoom(zoom_level=1, catalog=bad_cat)

        truth = graph_layers.harvest_workspace_truth_graph(
            REPO_ROOT,
            project_name="opscryer",
            remote_url=_cred_url("https", "ci:tok456", "git.example.org/oss/opscryer.git"),
            secret_refs=["vault://kv/data/opscryer/ci"],
        )
        root_node = next(n for n in truth["nodes"] if n["id"] == truth["root_node_id"])
        self.assertEqual(root_node["remote_url"], "https://git.example.org/oss/opscryer.git")
        self.assertEqual(root_node["secret_refs"], ["vault://kv/data/opscryer/ci"])
        self.assertNotIn("tok456", json.dumps(truth))

        with self.assertRaises(SecretHygieneError):
            graph_layers.harvest_workspace_truth_graph(
                REPO_ROOT,
                project_name="opscryer",
                secret_refs=["plaintext-token"],
            )

    def test_cluster_harvester_and_gitops_signals_strip_url_userinfo_cleanly_and_preserve_opaque_refs(self) -> None:
        snap = cluster_harvester._offline_snapshot()
        cred_host = _cred_url("https", "oauth2:" + "gh" + "p_SecretToken999", "gitlab.cluster.example.org")
        snap["items"].append(
            {
                "kind": "Ingress",
                "metadata": {
                    "name": "gitlab-custom",
                    "namespace": "gitlab",
                    "annotations": {"token": "openbao://kv/data/gitlab/ingress"},
                },
                "spec": {"rules": [{"host": cred_host}]},
            }
        )
        built = cluster_harvester.build_live_cluster_spatial_catalog(snap)
        encoded = json.dumps(built)
        self.assertNotIn("oauth2", encoded)
        self.assertNotIn("SecretToken999", encoded)
        ing = next(n for n in built["nodes"] if n["id"] == "k8s/Ingress/gitlab/gitlab-custom")
        self.assertEqual(ing["primary_url"], "https://gitlab.cluster.example.org")
        self.assertEqual(
            ing["resource"]["metadata"]["annotations"]["token"],
            "openbao://kv/data/gitlab/ingress",
        )

        signals = live_gitops_signals.derive_live_gitops_and_ci_signals(built)
        self.assertNotIn("oauth2", json.dumps(signals))

        bad_snap = cluster_harvester._offline_snapshot()
        bad_snap["items"][0]["secret_ref"] = "raw-inline-secret"
        with self.assertRaises(SecretHygieneError):
            cluster_harvester.build_live_cluster_spatial_catalog(bad_snap)


class PreCommitGuardAndAdrHygieneTests(unittest.TestCase):
    """Verify .pre-commit-config.yaml, git_url_credential_guard CLI, and OSS-clean ADR documentation."""

    def test_repo_passes_git_url_credential_guard_and_ai_hygiene(self) -> None:
        report = git_url_credential_guard.run_guard(
            repo_root=REPO_ROOT,
            check_git_remotes=True,
            all_files=True,
        )
        self.assertTrue(report["passed"], msg=report)
        self.assertGreater(report["checked_files"], 20)
        self.assertEqual(report["violations"], 0)

        hygiene = ci_verify.verify_ai_project_hygiene(REPO_ROOT)
        self.assertTrue(hygiene["passed"], msg=hygiene)

    def test_git_url_credential_guard_catches_git_config_gitmodules_and_staged_file_leaks(self) -> None:
        leaked_secret = "SuperSecretPat987"
        cred_url = _cred_url("https", f"oauth2:{leaked_secret}", "git.example.org/org/private.git")
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            (repo / ".git").mkdir()
            (repo / ".git" / "config").write_text(
                f'[remote "origin"]\n\turl = {cred_url}\n',
                encoding="utf-8",
            )
            (repo / ".gitmodules").write_text(
                f'[submodule "sub"]\n\tpath = sub\n\turl = {cred_url}\n',
                encoding="utf-8",
            )
            sample = repo / "README.md"
            sample.write_text(f"Clone from {cred_url}\n", encoding="utf-8")

            err = io.StringIO()
            with redirect_stderr(err):
                rc = git_url_credential_guard.main(
                    ["--repo", str(repo), "--check-git-remotes", str(sample)]
                )
            self.assertEqual(rc, 1)
            stderr_text = err.getvalue()
            self.assertIn(".git/config", stderr_text)
            self.assertIn(".gitmodules", stderr_text)
            self.assertIn("README.md", stderr_text)
            # Guard output must never echo raw credentials!
            self.assertNotIn(leaked_secret, stderr_text)

    def test_precommit_config_and_adr_docs_are_oss_clean_and_complete(self) -> None:
        precommit = (REPO_ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
        self.assertIn("gitleaks", precommit)
        self.assertIn("scripts/git_url_credential_guard.py", precommit)
        self.assertNotIn("\r\n", precommit)

        adr = (REPO_ROOT / "docs" / "ADR-0001-GRAPH-BOUNDARY-AND-SECRET-HYGIENE.md").read_text(encoding="utf-8")
        design_doc = (REPO_ROOT / ".ai" / "design" / "oss-guardrails-and-mls-boundary.md").read_text(encoding="utf-8")
        for doc_text in (adr, design_doc):
            self.assertIn("Bell-LaPadula", doc_text)
            self.assertIn("No Write-Down", doc_text)
            for scheme in ALLOWED_SECRET_REF_SCHEMES:
                self.assertIn(scheme, doc_text)
            self.assertNotIn("/home/", doc_text)
            self.assertNotIn("/Users/", doc_text)


if __name__ == "__main__":
    unittest.main()
