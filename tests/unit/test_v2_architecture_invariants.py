# SPDX-License-Identifier: Apache-2.0
"""Architecture invariants, Backstage CSP, pluggable UI_DIR, and air-gap enforcement tests."""

from __future__ import annotations

import ast
import io
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from meshworks.airgap import (
    AirGapViolationError,
    enforce_airgap_socket_trap,
    scan_static_ui_bundle_for_external_urls,
)

from opscryer import __version__
from opscryer.api.service import OpsCryerService
from opscryer.cli import build_parser
from opscryer.security.headers import build_security_headers, resolve_allowed_frame_ancestors
from opscryer.ui_host import DEFAULT_BUILTIN_UI_DIR, PluggableUIHost, UIAssetError


REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_PKG = REPO_ROOT / "src" / "opscryer"


class TestV2ArchitectureInvariants(unittest.TestCase):
    """Verify clean-break v2 packaging, LOC caps, OOP platform boundary, and air-gap rules."""

    def test_single_root_src_layout_and_purged_legacy_modules(self) -> None:
        self.assertTrue((SRC_PKG / "__init__.py").is_file())
        # Zero flat Python modules at repository root.
        root_py = sorted(p.name for p in REPO_ROOT.glob("*.py"))
        self.assertEqual(root_py, [], f"Unexpected root Python modules remain: {root_py}")
        # Purged legacy directories and hazards must not exist.
        for removed in (
            "opscryer",
            "bridge",
            "index.html",
            "live-cluster-sanitized.json",
            "settled_production_systems.yaml",
            "EPIC_SCOPE_MANIFEST.md",
            "PRESENTATION_RUNBOOK.md",
            "TEST_READY.md",
            "config.hackathon.example.yaml",
        ):
            self.assertFalse((REPO_ROOT / removed).exists(), f"Legacy artifact still present: {removed}")
        # Backstage 2.0 plugin must remain intact.
        self.assertTrue((REPO_ROOT / "plugins" / "opscryer" / "README.md").is_file())

    def test_all_production_modules_under_600_loc_spdx_and_no_sys_path_mutation(self) -> None:
        py_files = sorted(SRC_PKG.rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 25)
        for path in py_files:
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            rel = path.relative_to(REPO_ROOT)
            self.assertLessEqual(len(lines), 600, f"{rel} has {len(lines)} LOC (> 600)")
            self.assertTrue(
                any("SPDX-License-Identifier: Apache-2.0" in ln for ln in lines[:2]),
                f"{rel} missing Apache-2.0 SPDX header",
            )
            self.assertNotIn("sys.path.insert", text, f"Production module {rel} must not mutate sys.path")
            self.assertNotIn("sys.path.append", text, f"Production module {rel} must not mutate sys.path")

    def test_single_os_name_boundary_in_platform_py_only(self) -> None:
        os_name_hits: list[str] = []
        sys_platform_hits: list[str] = []
        for path in sorted(SRC_PKG.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            rel = path.relative_to(REPO_ROOT).as_posix()
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                    if node.value.id == "os" and node.attr == "name":
                        os_name_hits.append(rel)
                    elif node.value.id == "sys" and node.attr == "platform":
                        sys_platform_hits.append(rel)
        self.assertEqual(os_name_hits, ["src/opscryer/platform.py"])
        self.assertEqual(sys_platform_hits, [])

    def test_builtin_static_esm_ui_passes_airgap_and_csp_invariants(self) -> None:
        self.assertTrue((DEFAULT_BUILTIN_UI_DIR / "index.html").is_file())
        violations = scan_static_ui_bundle_for_external_urls(DEFAULT_BUILTIN_UI_DIR)
        self.assertEqual(violations, [], f"Air-gap UI violations found: {violations}")
        html = (DEFAULT_BUILTIN_UI_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn('<script type="module" src="/static/js/main.js"></script>', html)
        self.assertNotIn("onclick=", html.lower())
        self.assertNotIn("onchange=", html.lower())
        self.assertNotIn("onsubmit=", html.lower())
        js_files = sorted((DEFAULT_BUILTIN_UI_DIR / "js").glob("*.js"))
        self.assertGreaterEqual(len(js_files), 13)
        node_bin = shutil.which("node")
        if node_bin:
            for js_file in js_files:
                proc = subprocess.run(
                    [node_bin, "--input-type=module", "--check"],
                    input=js_file.read_text(encoding="utf-8"),
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"ESM syntax error in {js_file.name}: {proc.stderr}",
                )

    def test_ci_verify_has_zero_apt_get_and_airgap_trap_blocks_external_hosts(self) -> None:
        ci_text = (REPO_ROOT / "scripts" / "ci_verify.py").read_text(encoding="utf-8")
        self.assertNotIn("apt-get", ci_text)
        with enforce_airgap_socket_trap():
            with self.assertRaises(AirGapViolationError):
                socket.getaddrinfo("example.com", 443)

    def test_pluggable_ui_dir_and_backstage_csp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            partner_dir = Path(tmp) / "partner_ui"
            partner_dir.mkdir()
            (partner_dir / "index.html").write_text(
                '<!doctype html><html><body><script type="module" src="/static/app.js"></script></body></html>\n',
                encoding="utf-8",
            )
            (partner_dir / "app.js").write_text('export const partner = "acme-ui";\n', encoding="utf-8")
            (partner_dir / "secret.py").write_text("SECRET = 1\n", encoding="utf-8")
            (partner_dir / ".hidden").write_text("hidden\n", encoding="utf-8")
            outside = Path(tmp) / "outside.html"
            outside.write_text("<html>outside</html>\n", encoding="utf-8")

            # Custom partner UI passes air-gap static scanner.
            self.assertEqual(scan_static_ui_bundle_for_external_urls(partner_dir), [])

            # 1. Default CSP: frame-ancestors 'none' + X-Frame-Options: DENY
            default_env = {"OPSCRYER_UI_DIR": str(partner_dir)}
            host = PluggableUIHost(environ=default_env)
            index_resp = host.read_entrypoint()
            self.assertIn(b"app.js", index_resp.content)
            self.assertIn("frame-ancestors 'none'", index_resp.headers["Content-Security-Policy"])
            self.assertEqual(index_resp.headers.get("X-Frame-Options"), "DENY")
            self.assertNotIn("unsafe-inline", index_resp.headers["Content-Security-Policy"])

            # 2. Explicit Backstage frame ancestor: omits X-Frame-Options, sets frame-ancestors & bootstrap origins
            bs_env = {
                "OPSCRYER_UI_DIR": str(partner_dir),
                "OPSCRYER_ALLOWED_FRAME_ANCESTORS": "https://backstage.example.internal",
            }
            bs_host = PluggableUIHost(environ=bs_env)
            bs_resp = bs_host.read_entrypoint()
            self.assertIn(
                "frame-ancestors https://backstage.example.internal",
                bs_resp.headers["Content-Security-Policy"],
            )
            self.assertNotIn("X-Frame-Options", bs_resp.headers)
            bootstrap = OpsCryerService(ui_host=bs_host, environ=bs_env).ui_bootstrap()
            self.assertEqual(bootstrap["ui_mode"], "custom_ui_dir")
            self.assertTrue(bootstrap["iframe_embedding_enabled"])
            self.assertEqual(bootstrap["allowed_host_origins"], ["https://backstage.example.internal"])

            # 3. Legacy OPSCRYER_FRAME_ANCESTORS fallback
            legacy_headers = build_security_headers(
                is_html=True,
                environ={"OPSCRYER_FRAME_ANCESTORS": "https://portal.example.org"},
            )
            self.assertIn("frame-ancestors https://portal.example.org", legacy_headers["Content-Security-Policy"])
            self.assertNotIn("X-Frame-Options", legacy_headers)

            # 4. Unsafe wildcard / malformed origins fail closed to 'none' + DENY
            for bad_val in ("*", "https://backstage.example.internal *", "javascript:alert(1)", "https://bad;evil"):
                ancestors, has_custom = resolve_allowed_frame_ancestors(
                    environ={"OPSCRYER_ALLOWED_FRAME_ANCESTORS": bad_val}
                )
                self.assertEqual(ancestors, ["'none'"], f"Failed to reject {bad_val!r}")
                self.assertFalse(has_custom)
                bad_hdrs = build_security_headers(is_html=True, environ={"OPSCRYER_ALLOWED_FRAME_ANCESTORS": bad_val})
                self.assertEqual(bad_hdrs.get("X-Frame-Options"), "DENY")

            # 5. Path traversal, hidden files, forbidden extensions, and symlinks rejected
            for bad_path in ("../outside.html", "secret.py", ".hidden", "a\\b.html", "bad\x00.html"):
                with self.assertRaises(UIAssetError):
                    host.read_asset(bad_path)

            link_path = partner_dir / "escape.html"
            try:
                os.symlink(outside, link_path)
                symlink_created = True
            except OSError:
                symlink_created = False
            if symlink_created:
                with self.assertRaises(UIAssetError) as ctx:
                    host.read_asset("escape.html")
                self.assertEqual(ctx.exception.status_code, 403)

    def test_pypi_oidc_workflow_and_build_constraints(self) -> None:
        constraints = REPO_ROOT / "packaging" / "build-constraints.txt"
        self.assertTrue(constraints.is_file())
        self.assertNotIn(b"\r\n", constraints.read_bytes())
        pin_lines = [
            ln.strip()
            for ln in constraints.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(pin_lines), 2)
        for pin in pin_lines:
            self.assertRegex(pin, r"^[A-Za-z0-9._-]+==[A-Za-z0-9._+-]+$", f"Expected exact == pin: {pin}")
        self.assertTrue(any(p.startswith("setuptools==") for p in pin_lines))
        self.assertTrue(any(p.startswith("wheel==") for p in pin_lines))

        wf = REPO_ROOT / ".github" / "workflows" / "publish-pypi.yml"
        self.assertTrue(wf.is_file())
        wf_text = wf.read_text(encoding="utf-8")
        self.assertNotIn("\r\n", wf_text)
        self.assertIn("workflow_dispatch:", wf_text)
        self.assertIn("persist-credentials: false", wf_text)
        self.assertIn("PIP_CONSTRAINT", wf_text)
        self.assertIn("id-token: write", wf_text)
        self.assertEqual(wf_text.count("id-token: write"), 1)
        self.assertIn("!contains(github.ref_name, '-')", wf_text)
        self.assertIn("https://pypi.org/p/opscryer", wf_text)
        self.assertIn("attestations: true", wf_text)
        for line in wf_text.splitlines():
            stripped = line.strip()
            if stripped.startswith("- uses:") or stripped.startswith("uses:"):
                ref = stripped.split("uses:", 1)[1].strip().split("#", 1)[0].strip()
                self.assertRegex(ref, r"@[0-9a-f]{40}$", f"Unpinned GitHub Action: {ref}")

        ci_wf = REPO_ROOT / ".github" / "workflows" / "ci.yml"
        self.assertTrue(ci_wf.is_file())
        ci_text = ci_wf.read_text(encoding="utf-8")
        self.assertNotIn("\r\n", ci_text)
        self.assertNotIn("vars.MESHWORKS_REF || 'main'", ci_text)
        self.assertRegex(
            ci_text,
            re.compile(r"vars\.MESHWORKS_REF\s*\|\|\s*'[0-9a-f]{40}'"),
            "ci.yml MESHWORKS_REF fallback must be pinned to a 40-char commit SHA",
        )

    def test_cli_version_flag_outputs_package_version(self) -> None:
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            with self.assertRaises(SystemExit) as ctx:
                build_parser().parse_args(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(buf.getvalue().strip(), f"opscryer {__version__}")


if __name__ == "__main__":
    unittest.main()
