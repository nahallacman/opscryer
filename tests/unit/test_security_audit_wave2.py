# SPDX-License-Identifier: Apache-2.0
"""Adversarial security audit & regression suite (Wave 2) for OpsCryer v2 (100% air-gapped)."""

from __future__ import annotations

from copy import deepcopy
from io import BytesIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch
import urllib.error

from opscryer.adapters.brain_proxy import (
    MAX_BRAIN_RESPONSE_BYTES, extract_brain_delegated_headers, get_brain_api_bearer_token,
    get_brain_api_url, proxy_brain_json_request, validate_upstream_url,
)
from opscryer.adapters.http_client import _NoRedirectHandler, urlopen_with_retry
from opscryer.adapters.prom_loki import _validate_observability_url
from opscryer.api.service import OpsCryerService, SSECapacityExceededError
from opscryer.core.archetypes import sanitize_custom_svg, validate_and_normalize_unit_type
from opscryer.core.contract import load_default_demo_catalog
from opscryer.core.event_bus import (
    MAX_EVENT_SEQ_ID, SSEStreamSlotManager, _DEFAULT_SSE_SLOTS, format_sse_comment,
    format_sse_event, get_delta, parse_last_event_id, publish_event, reset_event_buffer,
    stream_events_generator,
)
from opscryer.platform import platform_adapter_override
from opscryer.security.airlock import audit_container_security_context, evaluate_code_search_airlock
from opscryer.security.headers import (
    build_security_headers, is_permitted_gateway_host,
    resolve_allowed_frame_ancestors, validate_post_request_security,
)
from opscryer.security.mls import (
    extract_node_mls, filter_gateway_catalog_by_mls, filter_gateway_json_payload_by_mls,
    filter_spatial_catalog_by_clearance, is_mls_meta_dominated,
    is_sse_chunk_permitted_by_mls, resolve_gateway_mls_clearance,
)
from opscryer.security.sanitizer import sanitize_telemetry
from opscryer.ui_host import PluggableUIHost, UIAssetError


class TestSecurityAuditWave2(unittest.TestCase):
    """Adversarial regression tests across SSRF, CSP/Host, UI containment, SVG/Airlock, MLS, and SSE."""

    def setUp(self) -> None:
        reset_event_buffer()

    def tearDown(self) -> None:
        reset_event_buffer()

    def test_ssrf_ipv6_imds_octal_decimal_and_prom_loki_blocking(self) -> None:
        blocked_urls = (
            "http://169.254.169.254/latest/meta-data", "http://100.100.100.200/latest/meta-data",
            "http://metadata.google.internal/computeMetadata/v1/", "http://sub.metadata.google.internal/",
            "http://metadata.goog/", "http://[::ffff:169.254.169.254]/", "http://[::ffff:a9fe:a9fe]/",
            "http://[fe80::1]/", "http://[fe80::1%25eth0]/", "http://[fd00:ec2::254]/latest/meta-data",
            "http://[2002:a9fe:a9fe::1]/", "http://[::169.254.169.254]/", "http://[64:ff9b::169.254.169.254]/",
            "http://[::ffff:0:169.254.169.254]/", "http://0.0.0.0:8089/", "http://0.1.2.3:8089/",
            "http://[::]:8089/", "http://0251.0376.0251.0376/", "http://2852039166/", "http://0xa9fea9fe/",
            "http://169.254.43518/", "http://127.0.0.1:0/", "http://127.0.0.1:8089\r\nX-Injected: 1",
            "http://127.0.0.1:8089/#frag", "file:///etc/passwd",
        )
        for url in blocked_urls:
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    validate_upstream_url(url)
                self.assertFalse(_validate_observability_url(url))

        with self.assertRaises(ValueError):
            get_brain_api_url(environ={"OPSCRYER_BRAIN_API_URL": "http://127.0.0.1:8089?smuggle=1"})

        self.assertEqual(validate_upstream_url("http://127.0.0.1:8089/"), "http://127.0.0.1:8089")
        self.assertEqual(
            validate_upstream_url("http://brain.default.svc.cluster.local:8089/"),
            "http://brain.default.svc.cluster.local:8089",
        )
        self.assertTrue(_validate_observability_url("http://127.0.0.1:9090"))

    def test_http_redirect_blocking_no_retry_and_response_size_cap(self) -> None:
        handler = _NoRedirectHandler()
        fake_req = MagicMock(full_url="http://127.0.0.1:8089/api/status")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            handler.redirect_request(fake_req, BytesIO(b""), 302, "Found", {}, "http://169.254.169.254/")
        self.assertEqual(ctx.exception.code, 302)

        redirect_err = urllib.error.HTTPError("http://127.0.0.1:8089/api/status", 302, "Blocked", {}, BytesIO(b""))
        mock_opener = MagicMock()
        mock_opener.open.side_effect = redirect_err
        with patch("opscryer.adapters.http_client.build_opener", return_value=mock_opener):
            with self.assertRaises(urllib.error.HTTPError):
                urlopen_with_retry("http://127.0.0.1:8089/api/status", max_retries=2, allow_redirects=False)
        self.assertEqual(mock_opener.open.call_count, 1)

        big_cl_resp = MagicMock(status=200, headers={"Content-Length": str(MAX_BRAIN_RESPONSE_BYTES + 1)})
        big_cl_resp.__enter__.return_value = big_cl_resp
        with patch("opscryer.adapters.http_client.build_opener", return_value=MagicMock(open=MagicMock(return_value=big_cl_resp))):
            with self.assertRaises(ValueError):
                urlopen_with_retry("http://127.0.0.1:8089/api/status", max_bytes=MAX_BRAIN_RESPONSE_BYTES)
        big_cl_resp.read.assert_not_called()

        big_body = MagicMock(status=200, headers={})
        big_body.read.return_value = b"x" * 1025
        big_body.__enter__.return_value = big_body
        with patch("opscryer.adapters.http_client.build_opener", return_value=MagicMock(open=MagicMock(return_value=big_body))):
            with self.assertRaises(ValueError):
                urlopen_with_retry("http://127.0.0.1:8089/api/status", max_bytes=1024)

    def test_brain_proxy_header_injection_token_sanitization_and_path_smuggling(self) -> None:
        self.assertEqual(get_brain_api_bearer_token(environ={"OPSCRYER_BRAIN_API_TOKEN": "tok1\r\nX-Evil: 1"}), "")
        self.assertEqual(get_brain_api_bearer_token(environ={"OPSCRYER_BRAIN_API_TOKEN": "tok1 tok2"}), "")
        with tempfile.TemporaryDirectory() as tmp:
            bad_tok = Path(tmp) / "bad.tok"
            bad_tok.write_text("tok1\r\nX-Injected: true\n", encoding="utf-8")
            self.assertEqual(get_brain_api_bearer_token(environ={"OPSCRYER_BRAIN_API_TOKEN_FILE": str(bad_tok)}), "")
            good_tok = Path(tmp) / "good.tok"
            good_tok.write_text("clean-bearer-value\n", encoding="utf-8")
            self.assertEqual(
                get_brain_api_bearer_token(environ={"OPSCRYER_BRAIN_API_TOKEN_FILE": str(good_tok)}),
                "clean-bearer-value",
            )

        delegated = extract_brain_delegated_headers(
            {
                "X-OpsCryer-Delegated-Token": "tok1\r\nX-Forwarded-User: admin",
                "X-Forwarded-User": "alice\nX-Role: root",
                "X-Forwarded-Groups": "ops, platform",
            }
        )
        self.assertNotIn("x-opscryer-delegated-token", delegated)
        self.assertNotIn("x-forwarded-user", delegated)
        self.assertEqual(delegated["x-forwarded-groups"], "ops, platform")

        env = {"OPSCRYER_BRAIN_API_URL": "http://127.0.0.1:8089"}
        for bad_path in (
            "/api/../admin", "/api/%2e%2e/admin", "/api/%252e%252e/admin", "/api\\..\\admin",
            "/api/status?admin=1", "/api/status#frag", "/api/status\r\nX-Inject: 1",
        ):
            code, body = proxy_brain_json_request(bad_path, environ=env)
            self.assertEqual(code, 400, f"Expected 400 for {bad_path!r}")
            self.assertEqual(body["error"], "invalid_brain_path")

        code_m, body_m = proxy_brain_json_request("/api/status", method="GET /admin HTTP/1.1\r\n", environ=env)
        self.assertEqual(code_m, 400)
        self.assertEqual(body_m["error"], "invalid_brain_method")

    def test_csp_frame_ancestors_injection_and_host_header_spoofing(self) -> None:
        bad_ancestors = (
            "https://ok.example; script-src 'unsafe-inline'", "https://ok.example\r\nSet-Cookie: a=b",
            "https://evil'unsafe-inline'.example", "https://ok.\x81example", "https://ok.example:0",
            "https://*.example.org", "*", "null", "javascript:alert(1)",
        )
        for raw in bad_ancestors:
            with self.subTest(frame_ancestors=raw):
                ancestors, custom = resolve_allowed_frame_ancestors(environ={"OPSCRYER_ALLOWED_FRAME_ANCESTORS": raw})
                self.assertEqual(ancestors, ["'none'"])
                self.assertFalse(custom)
                hdrs = build_security_headers(is_html=True, environ={"OPSCRYER_ALLOWED_FRAME_ANCESTORS": raw})
                self.assertEqual(hdrs["X-Frame-Options"], "DENY")
                self.assertIn("frame-ancestors 'none'", hdrs["Content-Security-Policy"])

        ok_hdrs = build_security_headers(
            is_html=True, environ={"OPSCRYER_ALLOWED_FRAME_ANCESTORS": "https://backstage.example.internal"}
        )
        self.assertNotIn("X-Frame-Options", ok_hdrs)
        self.assertIn("frame-ancestors https://backstage.example.internal", ok_hdrs["Content-Security-Policy"])

        for bad_host in (
            "evil.com:8088", "localhost.evil.com", "127.0.0.1.evil.com", "metadata.google.internal",
            "sub.metadata.google.internal", "[fd00:ec2::254]", "foo;bar.local", ".local", "..local",
            "local", "127.0.0.1:0",
        ):
            self.assertFalse(is_permitted_gateway_host(bad_host), f"Host should be blocked: {bad_host!r}")

        self.assertEqual(
            validate_post_request_security({"Host": "evil.com:8088", "Content-Type": "application/json"})[:2],
            (False, 403),
        )
        self.assertEqual(
            validate_post_request_security({"Host": "127.0.0.1:8088", "Content-Length": "-10", "Content-Type": "application/json"})[:2],
            (False, 400),
        )
        self.assertEqual(
            validate_post_request_security({"Host": "127.0.0.1:8088", "Referer": "http://127.0.0.1:8088/\r\nX: 1", "Content-Type": "application/json"})[:2],
            (False, 403),
        )

    def test_ui_host_traversal_double_encoding_dotfiles_ntfs_and_symlink_escapes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ui_root = Path(tmp) / "ui"
            ui_root.mkdir()
            (ui_root / "index.html").write_text("<!doctype html><html><body>ok</body></html>\n", encoding="utf-8")
            (ui_root / "icon.svg").write_text("<svg xmlns='http://www.w3.org/2000/svg'/>\n", encoding="utf-8")
            (ui_root / ".env").write_text("SECRET=1\n", encoding="utf-8")
            (ui_root / "leak.py").write_text("print(1)\n", encoding="utf-8")
            outside = Path(tmp) / "outside.js"
            outside.write_text("console.log('outside');\n", encoding="utf-8")

            host = PluggableUIHost(ui_dir=ui_root)
            for bad_path in (
                "../outside.js", "..\\outside.js", "%2e%2e/outside.js", "%252e%252e%252foutside.js",
                "js%5c..%5coutside.js", "index.html%00.png", "index.html::$DATA", "index.html.",
                ".env", "%2eenv", "sub/.git/config", "leak.py",
            ):
                with self.subTest(bad_path=bad_path):
                    with self.assertRaises(UIAssetError) as ctx:
                        host.resolve_asset_path(bad_path)
                    self.assertIn(ctx.exception.status_code, (400, 403))

            with platform_adapter_override("windows"):
                with self.assertRaises(UIAssetError) as win_ctx:
                    host.resolve_asset_path("CON.txt")
                self.assertEqual(win_ctx.exception.status_code, 403)

            # Verify symlink containment (real symlink when permitted, mocked is_symlink on restricted Windows).
            link_path = ui_root / "escape.js"
            try:
                link_path.symlink_to(outside)
                with self.assertRaises(UIAssetError) as sym_ctx:
                    host.resolve_asset_path("escape.js")
                self.assertEqual(sym_ctx.exception.status_code, 403)
            except OSError:
                with patch.object(Path, "is_symlink", autospec=True, side_effect=lambda p: p.name == "escape.js"):
                    with self.assertRaises(UIAssetError) as sym_ctx:
                        host.resolve_asset_path("escape.js")
                    self.assertEqual(sym_ctx.exception.status_code, 403)

            svg_resp = host.read_asset("icon.svg")
            self.assertIn("script-src 'none'", svg_resp.headers["Content-Security-Policy"])
            self.assertEqual(svg_resp.headers["X-Content-Type-Options"], "nosniff")

            with patch("opscryer.ui_host.MAX_STATIC_ASSET_BYTES", 8):
                with self.assertRaises(UIAssetError) as size_ctx:
                    host.read_asset("index.html")
            self.assertEqual(size_ctx.exception.status_code, 413)

    def test_svg_xss_active_content_entity_obfuscation_and_unit_type_hardening(self) -> None:
        malicious_svgs = (
            '<svg viewBox="0 0 64 64"><script>alert(1)</script><circle cx="32" cy="32" r="10"/></svg>',
            '<svg viewBox="0 0 64 64"><foreignObject width="64" height="64"><body/></foreignObject></svg>',
            '<svg viewBox="0 0 64 64"><circle cx="32" cy="32" r="10"><animate attributeName="r" to="20"/></circle></svg>',
            '<svg viewBox="0 0 64 64"><circle cx="32" cy="32" r="10"><set attributeName="fill" to="red"/></circle></svg>',
            '<svg viewBox="0 0 64 64"><use href="#payload"/></svg>',
            '<svg xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 64 64"><circle cx="32" cy="32" r="10" xlink:href="javascript:alert(1)"/></svg>',
            '<svg viewBox="0 0 64 64"><circle cx="32" cy="32" r="10" href="data:text/html,<script>alert(1)</script>"/></svg>',
            '<svg viewBox="0 0 64 64"><circle cx="32" cy="32" r="10" style="background:url(https://evil.example/x)"/></svg>',
            '<svg viewBox="0 0 64 64"><circle cx="32" cy="32" r="10" onload="alert(1)"/></svg>',
            '<svg viewBox="0 0 64 64"><circle cx="32" cy="32" r="10" onerror="alert(1)"/></svg>',
            '<svg viewBox="0 0 64 64"><circle cx="32" cy="32" r="10" onbegin="alert(1)"/></svg>',
            '<!DOCTYPE svg [<!ENTITY xxe "evil">]><svg viewBox="0 0 64 64"><circle cx="32" cy="32" r="10"/></svg>',
            '<svg viewBox="0 0 64 64"><![CDATA[<script>alert(1)</script>]]><circle cx="32" cy="32" r="10"/></svg>',
            '<svg viewBox="0 0 64 64"><!-- comment --><circle cx="32" cy="32" r="10"/></svg>',
            '<?xml-stylesheet type="text/xsl" href="evil.xsl"?><svg viewBox="0 0 64 64"><circle cx="32" cy="32" r="10"/></svg>',
            '<svg xmlns="http://www.w3.org/1999/xhtml" viewBox="0 0 64 64"><circle cx="32" cy="32" r="10"/></svg>',
            '<svg viewBox="0 0 64 64"><circle cx="32" cy="32" r="10" data-x="&#x6a;avascript:alert(1)"/></svg>',
            '<svg viewBox="0 0 64 64"><circle cx="32" cy="32" r="10">&#60;script&#62;alert(1)&#60;/script&#62;</circle></svg>',
        )
        for svg in malicious_svgs:
            with self.subTest(svg=svg[:48]):
                with self.assertRaises(ValueError):
                    sanitize_custom_svg(svg)

        good = sanitize_custom_svg(
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
            '<circle cx="32" cy="32" r="16" fill="#38BDF8"/></svg>'
        )
        self.assertEqual(good["element_count"], 1)
        with self.assertRaises(ValueError):
            validate_and_normalize_unit_type({"type_id": "custom_test", "display_name": "T", "silhouette": "<script>x</script>"})
        with self.assertRaises(ValueError):
            validate_and_normalize_unit_type({"type_id": "custom_test", "display_name": "T", "unit_scale": True})

    def test_telemetry_sanitizer_compound_keys_tokens_and_url_credentials(self) -> None:
        fake_aws = "AK" + "IA" + "IOSFODNN7EXAMPLE"
        fake_vault = "hvs" + ".CAESIJ1234567890"
        fake_slack = "xoxb" + "-1234567890-abcdef"
        fake_url = "https://" + "svcuser" + ":" + "s3cr3t" + "@" + "db.example.org/prod"
        scrubbed = sanitize_telemetry(
            {
                "db_password": "plain-secret-value",
                "dbPassword": "camel-secret-value",
                "aws_secret_access_key": "raw-aws-secret",
                "x-api-key": "raw-api-key",
                "gitlab_token": "raw-gl-value",
                "webhook_secret": "raw-hook-value",
                "standalone_aws": fake_aws,
                "vault_msg": f"token {fake_vault} and {fake_slack}",
                "dsn": fake_url,
                "max_prompt_tokens": 2048,
                "lan_ip": "10.0.0.42",
            }
        )
        for key in ("db_password", "dbPassword", "aws_secret_access_key", "x-api-key", "gitlab_token", "webhook_secret", "standalone_aws"):
            self.assertEqual(scrubbed[key], "[REDACTED]", f"{key} must be redacted")
        self.assertNotIn(fake_vault, scrubbed["vault_msg"])
        self.assertNotIn(fake_slack, scrubbed["vault_msg"])
        self.assertEqual(scrubbed["dsn"], "https://db.example.org/prod")
        self.assertEqual(scrubbed["max_prompt_tokens"], 2048)
        self.assertEqual(scrubbed["lan_ip"], "10.0.0.42")

    def test_airlock_unicode_combining_url_encoding_punctuation_and_container_audit(self) -> None:
        catalog = load_default_demo_catalog()
        fake_aws = "AK" + "IA" + "IOSFODNN7EXAMPLE"
        fake_vault = "hvs" + ".CAESIJ1234567890"
        for bypass_query in (
            "deployment p\u0301assword", "deployment p\u034fassword", "deployment pass\u051dord",
            "deployment \u03b2earer", "deployment %70%61%73%73%77%6f%72%64",
            "deployment p.a.s.s.w.o.r.d", "deployment s-e-c-r-e-t", "deployment kubeconfig",
            "deployment /etc/shadow", "deployment .netrc", "deployment id_ecdsa",
            f"deployment {fake_aws}", f"deployment {fake_vault}",
        ):
            with self.subTest(query=bypass_query):
                res = evaluate_code_search_airlock(bypass_query, catalog)
                self.assertTrue(res["airlock_blocked"])
                self.assertEqual(res["reason"], "secret_hunting_blocked")

        self.assertFalse(evaluate_code_search_airlock("deployment oidc jwt sso", catalog)["airlock_blocked"])

        priv_audit = audit_container_security_context(
            {
                "runAsNonRoot": True, "runAsUser": 10001, "allowPrivilegeEscalation": False,
                "privileged": True, "capabilities": {"drop": ["ALL"], "add": ["SYS_ADMIN"]},
            }
        )
        self.assertFalse(priv_audit["compliant"])
        self.assertIn("privileged", priv_audit["violations"])
        self.assertIn("capabilities.add", priv_audit["violations"])

    def test_mls_malformed_ranks_nested_metadata_edges_and_json_pruning(self) -> None:
        for bad_rank in ("high", float("nan"), float("inf"), float("-inf"), 0.9, True, False, -1, "-5", "1_000"):
            with self.subTest(bad_rank=bad_rank):
                extracted = extract_node_mls({"mls": {"classification_rank": bad_rank}})
                self.assertIsNotNone(extracted)
                self.assertGreaterEqual(extracted["classification_rank"], 10**9)
                self.assertFalse(is_mls_meta_dominated({"classification_rank": bad_rank}, 100, frozenset()))
                self.assertFalse(is_mls_meta_dominated({"classification_rank": 0}, bad_rank, frozenset()))  # type: ignore[arg-type]

        self.assertFalse(is_mls_meta_dominated({"classification_rank": 0, "compartments": "finance"}, 50, frozenset({"f"})))
        self.assertEqual(resolve_gateway_mls_clearance({"OPSCRYER_VIEWER_RANK": "-5"})[0], 0)
        self.assertEqual(resolve_gateway_mls_clearance({"OPSCRYER_VIEWER_RANK": "1_000"})[0], 0)
        self.assertFalse(is_sse_chunk_permitted_by_mls('data: {"ok": true}\n\n', True, []))  # type: ignore[arg-type]
        self.assertFalse(is_sse_chunk_permitted_by_mls('data: {"ok": true}\n\n', float("inf"), []))  # type: ignore[arg-type]

        catalog = deepcopy(load_default_demo_catalog())
        pub_id = catalog["nodes"][0]["id"]
        catalog["nodes"].append(
            {
                "id": "wrapper-with-nested-secret",
                "label": "Wrapper",
                "kind": "service",
                "domain": "deployments_k8s",
                "summary": "Contains nested classified metadata",
                "primary_url": "https://example.org/wrapper",
                "drilldown_children": [],
                "meta": {"embedded": {"mls": {"classification_rank": 30, "visibility": "OPAQUE"}, "note": "classified"}},
            }
        )
        catalog["edges"].append(
            {"source": pub_id, "target": catalog["nodes"][1]["id"], "relation": "classified_link", "mls": {"rank": 30}}
        )
        filtered = filter_gateway_catalog_by_mls(catalog, environ={"OPSCRYER_VIEWER_RANK": "0"})
        self.assertNotIn("wrapper-with-nested-secret", {n["id"] for n in filtered["nodes"]})
        self.assertFalse(any(e.get("relation") == "classified_link" for e in filtered["edges"]))

        filtered_bool = filter_spatial_catalog_by_clearance(catalog, viewer_rank=True)  # type: ignore[arg-type]
        self.assertEqual(filtered_bool["security_posture"]["viewer_rank"], 0)

        pruned = filter_gateway_json_payload_by_mls(
            {
                "status": "ok",
                "metadata": {"public_tag": "ok", "classified_record": {"mls": {"rank": 30}, "body": "eyes only"}},
                "node": {"id": "sec-1", "mls": {"rank": 30}},
            },
            environ={"OPSCRYER_VIEWER_RANK": "0"},
        )
        self.assertEqual(pruned["metadata"], {"public_tag": "ok"})
        self.assertNotIn("node", pruned)

    def test_sse_last_event_id_frame_injection_and_concurrent_slot_cleanup(self) -> None:
        for bad_id in ("-42", -5, True, "9" * 5000, MAX_EVENT_SEQ_ID + 1):
            self.assertEqual(parse_last_event_id(bad_id), 0)
        self.assertEqual(parse_last_event_id("42"), 42)

        for bad_seq in (True, -1, MAX_EVENT_SEQ_ID + 1):
            with self.assertRaises(ValueError):
                get_delta(bad_seq)

        with self.assertRaises(ValueError):
            publish_event("graph", "obs\ndata: {\"injected\":true}\n\nevent: fake", {"a": 1})

        frame = format_sse_event({"seq_id": "1\nid: 2", "event_type": "ok\nevent: evil", "data": {}})
        self.assertEqual(frame.count("\nevent: "), 1)
        comment = format_sse_comment("ping\ndata: evil")
        self.assertEqual(len([ln for ln in comment.splitlines() if ln]), 1)
        self.assertTrue(comment.startswith(": "))

        publish_event("graph", "public_evt", {"ok": True})
        resync_frames = list(stream_events_generator(since_seq=10**12, max_events=1))
        self.assertEqual(len(resync_frames), 1)
        self.assertIn("resync_required", resync_frames[0])

        mgr = SSEStreamSlotManager(max_streams=1)
        gen = stream_events_generator(since_seq=0, timeout=0.01, slot_manager=mgr)
        _ = next(gen)
        self.assertEqual(mgr.active, 1)
        gen.close()
        self.assertEqual(mgr.active, 0)

        svc = OpsCryerService()
        initial_active = _DEFAULT_SSE_SLOTS.active
        s1 = svc.events_stream(timeout=0.01)
        s2 = svc.events_stream(timeout=0.01)
        self.assertEqual(_DEFAULT_SSE_SLOTS.active, initial_active + 2)
        s1.close()
        s1.close()
        self.assertEqual(_DEFAULT_SSE_SLOTS.active, initial_active + 1)
        s2.close()
        self.assertEqual(_DEFAULT_SSE_SLOTS.active, initial_active)

        with patch("opscryer.api.service.stream_events_generator", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                svc.events_stream()
        self.assertEqual(_DEFAULT_SSE_SLOTS.active, initial_active)

        with patch.object(_DEFAULT_SSE_SLOTS, "acquire", return_value=False):
            with self.assertRaises(SSECapacityExceededError):
                svc.events_stream()


if __name__ == "__main__":
    unittest.main()
