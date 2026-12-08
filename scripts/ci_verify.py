#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Air-gapped CI verification suite for OpsCryer v2."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
STATIC_UI_DIR = SRC_DIR / "opscryer" / "static"
MAX_MODULE_LOC = 600

# Ensure local src/ and scripts/ are importable from any working directory.
for _p in (str(SRC_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _ensure_meshworks_importable() -> str:
    """Resolve meshworks from site-packages first, falling back to dev/worktree paths only in CI/dev."""
    try:
        import meshworks  # noqa: F401
        return "site-packages"
    except ImportError:
        pass

    candidates: list[Path] = []
    env_src = os.environ.get("OPSCRYER_MESHWORKS_SRC", "").strip()
    if env_src:
        candidates.append(Path(env_src))
    candidates.extend(
        [
            REPO_ROOT.parent / "meshworks" / "src",
            REPO_ROOT.parent.parent / "meshworks" / "p2-v2-clean-break" / "src",
            Path("C:/dev/.worktrees/meshworks/p2-v2-clean-break/src"),
            Path("C:/dev/meshworks/src"),
        ]
    )
    for cand in candidates:
        if (cand / "meshworks" / "__init__.py").is_file():
            sys.path.insert(0, str(cand))
            import meshworks  # noqa: F401
            return str(cand)
    raise RuntimeError(
        "Unable to import 'meshworks>=2.0'. Install meshworks or set OPSCRYER_MESHWORKS_SRC."
    )


def _tracked_files() -> list[Path]:
    if shutil.which("git") is not None:
        proc = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return [
                REPO_ROOT / line.strip()
                for line in proc.stdout.splitlines()
                if line.strip() and (REPO_ROOT / line.strip()).is_file()
            ]
    files: list[Path] = []
    skip = {".git", "__pycache__", ".pytest_cache", "node_modules", ".ci-wheelhouse"}
    for item in REPO_ROOT.rglob("*"):
        if any(p in skip for p in item.parts):
            continue
        if item.is_file():
            files.append(item)
    return files


def check_lf_line_endings(files: list[Path]) -> list[str]:
    """Fail if any tracked text file contains CRLF bytes."""
    binary_exts = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".pdf", ".zip"}
    errors: list[str] = []
    for path in files:
        if path.suffix.lower() in binary_exts:
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw:
            continue
        if b"\r\n" in raw:
            errors.append(f"CRLF detected: {path.relative_to(REPO_ROOT)}")
    return errors


def check_opsec_and_tool_hygiene(files: list[Path]) -> list[str]:
    """Enforce zero homelab domains/IPs (outside sovereign .gitlab-ci.yml) and zero tracked secrets."""
    errors: list[str] = []
    forbidden_names = {"curated-graph.json", "knowledge-graph.json", ".env"}
    homelab_domain = "home" + ".arpa"
    duckdns = "roundhost" + ".duckdns.org"
    token_re = re.compile(r"\b(?:ghp|gho)_[A-Za-z0-9]{16,}|\bglpat-[A-Za-z0-9_-]{16,}")
    self_rel = Path("scripts/ci_verify.py")

    for path in files:
        rel = path.relative_to(REPO_ROOT)
        if path.name in forbidden_names:
            errors.append(f"Forbidden data/secret file tracked: {rel}")
            continue
        if rel == Path(".gitlab-ci.yml") or rel == self_rel:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if homelab_domain in text or duckdns in text:
            errors.append(f"Homelab domain leaked in public file: {rel}")
        if token_re.search(text):
            errors.append(f"Possible raw API token literal in: {rel}")
    return errors


def check_module_loc_and_spdx() -> tuple[list[str], int, int]:
    """Verify every production module under src/opscryer/ is <= 600 LOC and SPDX-headed."""
    errors: list[str] = []
    py_files = sorted((SRC_DIR / "opscryer").rglob("*.py"))
    max_loc = 0
    for path in py_files:
        lines = path.read_text(encoding="utf-8").splitlines()
        loc = len(lines)
        max_loc = max(max_loc, loc)
        rel = path.relative_to(REPO_ROOT)
        if loc > MAX_MODULE_LOC:
            errors.append(f"Module exceeds {MAX_MODULE_LOC} LOC ({loc} LOC): {rel}")
        head = lines[:2]
        if not any("SPDX-License-Identifier: Apache-2.0" in ln for ln in head):
            errors.append(f"Missing Apache-2.0 SPDX header: {rel}")
    return errors, len(py_files), max_loc


def check_ai_project_hygiene() -> list[str]:
    """Validate .ai/project.json and YAML frontmatter for tracked skills."""
    errors: list[str] = []
    proj_file = REPO_ROOT / ".ai" / "project.json"
    if not proj_file.is_file():
        errors.append("Missing .ai/project.json")
    else:
        try:
            data = json.loads(proj_file.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or data.get("project_id") != "opscryer":
                errors.append(".ai/project.json missing project_id='opscryer'")
        except ValueError as exc:
            errors.append(f".ai/project.json invalid JSON: {exc}")

    skills_dir = REPO_ROOT / ".ai" / "skills"
    if skills_dir.is_dir():
        for skill_md in sorted(skills_dir.rglob("SKILL.md")):
            text = skill_md.read_text(encoding="utf-8")
            if not text.startswith("---\n"):
                errors.append(f"Skill missing YAML frontmatter: {skill_md.relative_to(REPO_ROOT)}")
    return errors


def run_unittest_suite(suite_dir: Path, *, airgap: bool) -> tuple[bool, int, float]:
    """Discover and execute a unittest directory, optionally under air-gap socket trapping."""
    from meshworks.airgap import enforce_airgap_socket_trap

    started = time.perf_counter()
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(suite_dir), pattern="test_*.py", top_level_dir=str(REPO_ROOT))
    runner = unittest.TextTestRunner(verbosity=2)
    if airgap:
        with enforce_airgap_socket_trap():
            result = runner.run(suite)
    else:
        result = runner.run(suite)
    elapsed = time.perf_counter() - started
    return result.wasSuccessful(), result.testsRun, elapsed


def main() -> int:
    mw_source = _ensure_meshworks_importable()
    print(f"[ci_verify] meshworks resolved from: {mw_source}")

    from meshworks.airgap import scan_static_ui_bundle_for_external_urls
    import importlib.util
    _guard_spec = importlib.util.spec_from_file_location(
        "git_url_credential_guard", REPO_ROOT / "scripts" / "git_url_credential_guard.py"
    )
    assert _guard_spec is not None and _guard_spec.loader is not None
    _guard_mod = importlib.util.module_from_spec(_guard_spec)
    _guard_spec.loader.exec_module(_guard_mod)
    scan_url_creds = _guard_mod.scan_paths

    tracked = _tracked_files()
    all_errors: list[str] = []

    all_errors.extend(check_lf_line_endings(tracked))
    all_errors.extend(check_opsec_and_tool_hygiene(tracked))
    all_errors.extend(check_ai_project_hygiene())
    all_errors.extend(scan_url_creds([REPO_ROOT]))

    loc_errors, mod_count, max_loc = check_module_loc_and_spdx()
    all_errors.extend(loc_errors)

    ui_violations = scan_static_ui_bundle_for_external_urls(STATIC_UI_DIR)
    for viol in ui_violations:
        all_errors.append(f"Static UI air-gap violation: {viol}")

    if all_errors:
        print("\n[ci_verify] STATIC GATE FAILURES:")
        for err in all_errors:
            print(f"  - {err}")
        return 1

    print(
        f"[ci_verify] Static gates passed: {mod_count} modules (max {max_loc} LOC <= {MAX_MODULE_LOC}), "
        f"0 UI air-gap violations, 0 OPSEC/LF/URL-cred violations."
    )

    unit_ok, unit_count, unit_secs = run_unittest_suite(REPO_ROOT / "tests" / "unit", airgap=True)
    integ_ok, integ_count, integ_secs = run_unittest_suite(REPO_ROOT / "tests" / "integration", airgap=False)

    print(
        f"\n[ci_verify] Unit tests: {unit_count} ran in {unit_secs:.2f}s (passed={unit_ok}) | "
        f"Integration tests: {integ_count} ran in {integ_secs:.2f}s (passed={integ_ok})"
    )
    if not unit_ok or not integ_ok or unit_count == 0 or integ_count == 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
