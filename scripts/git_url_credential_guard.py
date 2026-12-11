#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Pre-commit and CI guard rejecting embedded RFC-3986 credentials in URLs."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from opscryer.security.guardrails import has_rfc3986_url_credentials  # noqa: E402


_TEXT_EXTENSIONS = frozenset(
    {
        ".py", ".js", ".mjs", ".ts", ".tsx", ".css", ".html", ".json",
        ".yaml", ".yml", ".toml", ".md", ".txt", ".sh", ".ps1", ".ini", ".cfg",
    }
)
_SKIP_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", "node_modules", ".venv", "venv", "dist", "build", ".ci-wheelhouse"})


def scan_paths(paths: list[Path]) -> list[str]:
    """Scan files or directories for embedded RFC-3986 URL credentials."""
    violations: list[str] = []
    targets: list[Path] = []
    for raw in paths:
        if raw.is_file():
            targets.append(raw)
        elif raw.is_dir():
            for child in raw.rglob("*"):
                if any(part in _SKIP_DIRS for part in child.parts):
                    continue
                if child.is_file() and (child.suffix.lower() in _TEXT_EXTENSIONS or child.name.startswith("Dockerfile")):
                    targets.append(child)

    for file_path in sorted(set(targets)):
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            if has_rfc3986_url_credentials(line):
                rel = file_path.relative_to(_REPO_ROOT) if file_path.is_relative_to(_REPO_ROOT) else file_path
                violations.append(f"{rel}:{lineno}: embedded URL credentials detected")
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-git-remotes", action="store_true", help="Also scan .git/config if present")
    parser.add_argument("paths", nargs="*", help="Files or directories to scan (default: repo root)")
    args = parser.parse_args(argv)
    targets = [Path(p) for p in args.paths] if args.paths else [_REPO_ROOT]
    if args.check_git_remotes:
        git_cfg = _REPO_ROOT / ".git" / "config"
        if git_cfg.is_file():
            targets.append(git_cfg)
    violations = scan_paths(targets)
    if violations:
        for item in violations:
            print(f"FAIL: {item}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
