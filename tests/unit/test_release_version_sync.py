# SPDX-License-Identifier: Apache-2.0
"""Regression tests for OpsCryer release-it config and scripts/sync_release_version.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import tempfile
import tomllib
import unittest

from opscryer import __version__
from opscryer.api.service import OpsCryerService
from opscryer.ui_host import PluggableUIHost

REPO_ROOT = Path(__file__).resolve().parents[2]
SEMVER_MAJOR_RE = re.compile(r"^(\d+)\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


def _load_sync_module():
    spec = importlib.util.spec_from_file_location(
        "sync_release_version", REPO_ROOT / "scripts" / "sync_release_version.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestReleaseVersionSync(unittest.TestCase):
    """Verify single-source version parity and standardized public release-it configuration."""

    def test_01_release_it_config_uses_public_github_context(self) -> None:
        raw = (REPO_ROOT / ".release-it.json").read_text(encoding="utf-8")
        self.assertNotIn("home" + ".arpa", raw)
        cfg = json.loads(raw)
        self.assertFalse(cfg["npm"]["publish"])
        self.assertEqual(cfg["git"]["commitMessage"], "chore(release): v${version}")
        self.assertEqual(cfg["git"]["tagName"], "v${version}")
        self.assertFalse(cfg["git"]["requireBranch"])
        self.assertEqual(cfg["gitlab"]["tokenRef"], "GITLAB_TOKEN")
        self.assertEqual(cfg["gitlab"]["certificateAuthorityFileRef"], "CI_SERVER_TLS_CA_FILE")
        self.assertEqual(cfg["plugins"]["@release-it/conventional-changelog"]["context"]["host"], "https://github.com")
        self.assertEqual(cfg["hooks"]["after:bump"], "python3 scripts/sync_release_version.py ${version}")

    def test_02_runtime_surfaces_match_pyproject_and_semver(self) -> None:
        pyproject_ver = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
        match = SEMVER_MAJOR_RE.fullmatch(pyproject_ver)
        self.assertIsNotNone(match, f"Invalid SemVer in pyproject.toml: {pyproject_ver!r}")
        assert match is not None
        self.assertGreaterEqual(int(match.group(1)), 2)

        self.assertEqual(__version__, pyproject_ver)
        self.assertEqual(OpsCryerService(environ={}).healthz()["version"], pyproject_ver)
        self.assertEqual(PluggableUIHost(environ={}).build_bootstrap_payload()["version"], pyproject_ver)

        sync_mod = _load_sync_module()
        check_res = sync_mod.sync_release_version(pyproject_ver, repo_root=REPO_ROOT, check=True)
        self.assertTrue(check_res["ok"], f"Version drift detected: {check_res}")
        self.assertEqual(check_res["drifted"], [])

    def test_03_sync_script_detects_drift_and_applies_rc_and_stable(self) -> None:
        sync_mod = _load_sync_module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text('[project]\nname = "opscryer"\nversion = "2.1.0"\n', encoding="utf-8", newline="\n")
            init_file = root / "src" / "opscryer" / "__init__.py"
            init_file.parent.mkdir(parents=True)
            init_file.write_text('__version__ = "2.1.0"\n', encoding="utf-8", newline="\n")
            hb_file = root / "src" / "opscryer" / "static" / "js" / "host_bridge.js"
            hb_file.parent.mkdir(parents=True)
            hb_file.write_text('const readyVersion = String(bootstrapConfig?.version || "2.1.0");\n', encoding="utf-8", newline="\n")

            self.assertFalse(sync_mod.sync_release_version("2.2.0-rc.1", repo_root=root, check=True)["ok"])
            applied = sync_mod.sync_release_version("2.2.0-rc.1", repo_root=root)
            self.assertTrue(applied["ok"])
            self.assertEqual(len(applied["updated_files"]), 2)
            self.assertIn('__version__ = "2.2.0-rc.1"', init_file.read_text(encoding="utf-8"))
            self.assertIn('bootstrapConfig?.version || "2.2.0-rc.1"', hb_file.read_text(encoding="utf-8"))

            (root / "pyproject.toml").write_text('[project]\nname = "opscryer"\nversion = "2.2.0"\n', encoding="utf-8", newline="\n")
            sync_mod.sync_release_version("2.2.0", repo_root=root)
            self.assertTrue(sync_mod.sync_release_version("2.2.0", repo_root=root, check=True)["ok"])


if __name__ == "__main__":
    unittest.main()
