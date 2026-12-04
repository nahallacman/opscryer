#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Pure-Python pre-commit and CI guard for RFC-3986 git/remote URL credentials.

Scans repository ``.git/config`` remotes, ``.gitmodules``, and staged/tracked text
files for embedded ``userinfo`` credentials in HTTP, HTTPS, Git, credentialed SSH,
or SCP-style git URLs. Reports line locations and sanitized URL targets without
echoing raw credentials.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from bridge.oss_guardrails import (  # noqa: E402
    UrlCredentialLeakError,
    has_rfc3986_url_credentials,
    sanitize_text_rfc3986_urls,
)


def _safe_preview(raw_line: str) -> str:
    try:
        return sanitize_text_rfc3986_urls(raw_line.strip())
    except UrlCredentialLeakError:
        return "[REDACTED_INVALID_AUTHORITY_URL]"


def scan_git_remotes(repo_root: Path) -> dict[str, Any]:
    """Inspect local git remotes and .gitmodules for RFC-3986 URL credentials."""
    root = Path(repo_root).resolve()
    findings: list[dict[str, Any]] = []
    checked = 0

    git_entry = root / ".git"
    config_file = git_entry / "config" if git_entry.is_dir() else None
    if config_file is not None and config_file.is_file():
        for lineno, line in enumerate(
            config_file.read_text(encoding="utf-8", errors="replace").splitlines(), 1
        ):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith(";"):
                continue
            if "url" in stripped.lower() and "=" in stripped:
                checked += 1
                _, _, rhs = stripped.partition("=")
                if has_rfc3986_url_credentials(rhs.strip()):
                    findings.append(
                        {
                            "source": ".git/config",
                            "line": lineno,
                            "sanitized": _safe_preview(rhs),
                        }
                    )
    elif git_entry.exists() and shutil.which("git"):
        proc = subprocess.run(
            ["git", "-C", str(root), "config", "--local", "--get-regexp", r"^remote\..*\.url$"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if proc.returncode == 0:
            for lineno, line in enumerate(proc.stdout.splitlines(), 1):
                key, _, url_val = line.partition(" ")
                if not url_val:
                    continue
                checked += 1
                if has_rfc3986_url_credentials(url_val.strip()):
                    findings.append(
                        {
                            "source": f"git-config:{key}",
                            "line": lineno,
                            "sanitized": _safe_preview(url_val),
                        }
                    )

    gitmodules = root / ".gitmodules"
    if gitmodules.is_file():
        for lineno, line in enumerate(
            gitmodules.read_text(encoding="utf-8", errors="replace").splitlines(), 1
        ):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith(";"):
                continue
            if "url" in stripped.lower() and "=" in stripped:
                checked += 1
                _, _, rhs = stripped.partition("=")
                if has_rfc3986_url_credentials(rhs.strip()):
                    findings.append(
                        {
                            "source": ".gitmodules",
                            "line": lineno,
                            "sanitized": _safe_preview(rhs),
                        }
                    )

    return {
        "checked": checked,
        "passed_count": checked - len(findings),
        "violations": len(findings),
        "findings": findings,
    }


def scan_file_for_url_credentials(path: Path, *, repo_root: Path | None = None) -> list[dict[str, Any]]:
    """Scan a single file for RFC-3986 URL credentials; skip binary files safely."""
    raw = path.read_bytes()
    if b"\x00" in raw[:8192]:
        return []
    text = raw.decode("utf-8", errors="replace")
    rel = (
        path.resolve().relative_to(repo_root.resolve()).as_posix()
        if repo_root is not None and path.resolve().is_relative_to(repo_root.resolve())
        else path.as_posix()
    )
    findings: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if "@" not in line:
            continue
        if has_rfc3986_url_credentials(line):
            findings.append(
                {
                    "source": rel,
                    "line": lineno,
                    "sanitized": _safe_preview(line),
                }
            )
    return findings


def _tracked_files(repo_root: Path, *, include_tests: bool = False) -> list[Path]:
    if shutil.which("git") and (repo_root / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "ls-files", "-z"],
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            results: list[Path] = []
            for name in proc.stdout.split(b"\x00"):
                if not name:
                    continue
                rel = name.decode("utf-8", errors="surrogateescape")
                if not include_tests and (rel.startswith("tests/") or rel.startswith("tests\\")):
                    continue
                candidate = repo_root / rel
                if candidate.is_file():
                    results.append(candidate)
            return results
    return sorted(
        p
        for p in repo_root.rglob("*")
        if p.is_file()
        and ".git" not in p.parts
        and "__pycache__" not in p.parts
        and (include_tests or "tests" not in p.relative_to(repo_root).parts[:1])
    )


def run_guard(
    paths: Sequence[str | Path] = (),
    *,
    repo_root: Path = REPO_ROOT,
    check_git_remotes: bool = True,
    all_files: bool = False,
    include_tests: bool = False,
) -> dict[str, Any]:
    """Run the RFC-3986 URL credential guard and return a structured report."""
    root = Path(repo_root).resolve()
    findings: list[dict[str, Any]] = []
    checked_remotes = 0
    if check_git_remotes:
        remote_report = scan_git_remotes(root)
        checked_remotes = remote_report["checked"]
        findings.extend(remote_report["findings"])

    target_files: list[Path] = []
    if all_files:
        target_files = _tracked_files(root, include_tests=include_tests)
    else:
        for raw_p in paths:
            candidate = Path(raw_p)
            if not candidate.is_absolute():
                candidate = root / candidate
            if candidate.is_file():
                target_files.append(candidate)

    checked_files = 0
    passed_files = 0
    for fpath in target_files:
        checked_files += 1
        file_findings = scan_file_for_url_credentials(fpath, repo_root=root)
        if file_findings:
            findings.extend(file_findings)
        else:
            passed_files += 1

    return {
        "passed": len(findings) == 0,
        "checked_files": checked_files,
        "passed_files": passed_files,
        "checked_remotes": checked_remotes,
        "violations": len(findings),
        "findings": findings,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", help="Files to inspect (passed by pre-commit)")
    parser.add_argument("--repo", type=Path, default=REPO_ROOT, help="Repository root path")
    parser.add_argument(
        "--check-git-remotes",
        action="store_true",
        default=False,
        help="Also scan .git/config remotes and .gitmodules for RFC-3986 userinfo credentials",
    )
    parser.add_argument(
        "--all-files",
        action="store_true",
        default=False,
        help="Scan all git-tracked files in --repo",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args(argv)

    report = run_guard(
        args.paths,
        repo_root=args.repo,
        check_git_remotes=args.check_git_remotes,
        all_files=args.all_files,
    )
    if args.json:
        print(json.dumps(report, indent=2))
    elif not report["passed"]:
        for item in report["findings"]:
            print(
                f"[RFC3986-URL-CREDENTIAL] {item['source']}:{item['line']} "
                f"embedded URL userinfo forbidden (use credential helper or opaque ref; sanitized: {item['sanitized']})",
                file=sys.stderr,
            )
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
