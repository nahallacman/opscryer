# SPDX-License-Identifier: Apache-2.0
"""Offline capability privacy checks and portable UTF-8/LF contracts."""

import ast
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

import opscryer_suite_hub as suite_hub
import platform_compat as compat


class RuntimeCapabilitiesTests(unittest.TestCase):
    def test_capabilities_are_sanitized_for_windows_linux_and_macos(self):
        binaries = ("kubectl", "ollama", "codex", "git", "node")
        for os_name, expected, private_path in (
            ("nt", "windows", "C:\\Users\\private-user\\bin\\tool.exe"),
            ("posix", "posix", "/home/private-user/bin/tool"),
            ("posix", "posix", "/Users/private-user/bin/tool"),
        ):
            for utf8_mode in (0, 1):
                with self.subTest(os_name=os_name, utf8_mode=utf8_mode):
                    with patch.object(compat.os, "name", os_name), \
                         patch.object(compat.sys, "version_info", (3, 12, 7)), \
                         patch.object(compat.sys, "flags", SimpleNamespace(utf8_mode=utf8_mode)), \
                         patch.object(compat.shutil, "which", side_effect=[
                             private_path, None, private_path, None, private_path
                         ]) as which:
                        facts = compat.detect_runtime_capabilities()
                    self.assertEqual(facts, {
                        "python_version": "3.12.7",
                        "os_family": expected,
                        "utf8_mode": bool(utf8_mode),
                        "available_binaries": dict(zip(binaries, (True, False, True, False, True))),
                    })
                    self.assertEqual(which.call_args_list, [call(name) for name in binaries])
                    self.assertIs(type(facts["utf8_mode"]), bool)
                    for value in facts["available_binaries"].values():
                        self.assertIs(type(value), bool)
                    serialized = json.dumps(facts)
                    for private_value in (private_path, "private-user", "/", "\\"):
                        self.assertNotIn(private_value, serialized)


class Utf8FileTests(unittest.TestCase):
    def test_write_normalizes_line_endings_and_preserves_utf8(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "unicode.txt"
            for content in ("caf\u00e9\r\n\u6771\u4eac\rfin\n", "", "no final newline"):
                with self.subTest(content=content):
                    expected = content.replace("\r\n", "\n").replace("\r", "\n")
                    compat.write_utf8_lf(path, content)
                    self.assertEqual(path.read_bytes(), expected.encode("utf-8"))
                    self.assertEqual(compat.read_utf8_text(path), expected)

    def test_read_normalizes_existing_crlf_cr_and_lf(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "existing.txt"
            path.write_bytes("caf\u00e9\r\n\u6771\u4eac\rfin\n".encode("utf-8"))
            self.assertEqual(compat.read_utf8_text(path), "caf\u00e9\n\u6771\u4eac\nfin\n")

    def test_read_rejects_invalid_utf8(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.txt"
            path.write_bytes(b"\xff")
            with self.assertRaises(UnicodeDecodeError):
                compat.read_utf8_text(path)


class CliTests(unittest.TestCase):
    def test_json_script_entrypoint(self):
        result = subprocess.run(
            [sys.executable, str(Path(compat.__file__)), "--json"],
            capture_output=True, text=True, encoding="utf-8", timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        facts = json.loads(result.stdout)
        expected = compat.detect_runtime_capabilities()
        # UTF-8 mode may differ when the parent was started with -X utf8.
        self.assertIs(type(facts.pop("utf8_mode")), bool)
        expected.pop("utf8_mode")
        self.assertEqual(facts, expected)

    def test_default_json_and_markdown_use_sanitized_facts(self):
        with patch.object(compat.shutil, "which", return_value=None):
            expected = compat.detect_runtime_capabilities()
            for args in ([], ["--json"], ["--markdown"]):
                with self.subTest(args=args):
                    output = io.StringIO()
                    with redirect_stdout(output):
                        self.assertEqual(compat.main(args), 0)
                    if args == ["--markdown"]:
                        self.assertIn("# Runtime compatibility", output.getvalue())
                        for name in expected["available_binaries"]:
                            self.assertIn(f"| {name} | False |", output.getvalue())
                    else:
                        self.assertEqual(json.loads(output.getvalue()), expected)


class PlatformAdapterTests(unittest.TestCase):
    def test_posix_adapter_behavior(self):
        adapter = compat.PosixPlatformAdapter()
        self.assertIsInstance(adapter, compat.PlatformAdapter)
        self.assertEqual(adapter.family, "posix")
        for candidate in ("CON", "NUL", "PRN", "AUX", "COM1", "LPT1", "con.txt", "index.html", ""):
            self.assertFalse(adapter.is_reserved_filename(candidate))
        self.assertEqual(adapter.quote_shell_arg("plain"), "plain")
        self.assertEqual(adapter.quote_shell_arg("hello world"), "'hello world'")
        self.assertEqual(adapter.quote_shell_arg(""), "''")
        with patch.object(Path, "chmod") as chmod_mock:
            target = Path("sample.txt")
            adapter.chmod_if_supported(target, 0o600)
        chmod_mock.assert_called_once_with(0o600)
        with patch.object(compat.shutil, "which", return_value=None):
            caps = adapter.runtime_capabilities()
        self.assertEqual(caps["os_family"], "posix")

    def test_windows_adapter_behavior(self):
        adapter = compat.WindowsPlatformAdapter()
        self.assertIsInstance(adapter, compat.PlatformAdapter)
        self.assertEqual(adapter.family, "windows")
        for reserved in ("CON", "con", "NUL", "PRN", "AUX", "COM1", "LPT9", "con.txt"):
            with self.subTest(reserved=reserved):
                self.assertTrue(adapter.is_reserved_filename(reserved))
        for normal in ("index.html", "CONSOLE", "CON1", "COM0", "LPT0", ""):
            with self.subTest(normal=normal):
                self.assertFalse(adapter.is_reserved_filename(normal))
        # Verify fallback path when ntpath.isreserved is unavailable (Python 3.11/3.12).
        with patch.object(compat.ntpath, "isreserved", None, create=True):
            self.assertTrue(adapter.is_reserved_filename("CON"))
            self.assertFalse(adapter.is_reserved_filename("index.html"))
        self.assertEqual(adapter.quote_shell_arg("plain"), "plain")
        self.assertEqual(adapter.quote_shell_arg("hello world"), '"hello world"')
        self.assertEqual(adapter.quote_shell_arg(""), '""')
        with patch.object(Path, "chmod") as chmod_mock:
            adapter.chmod_if_supported(Path("sample.txt"), 0o600)
        chmod_mock.assert_not_called()
        with patch.object(compat.shutil, "which", return_value=None):
            caps = adapter.runtime_capabilities()
        self.assertEqual(caps["os_family"], "windows")

    def test_adapter_resolution_precedence_and_thread_isolation(self):
        custom_posix = compat.PosixPlatformAdapter()
        with patch.dict(os.environ, {"OPSCRYER_PLATFORM": "posix"}, clear=False):
            with patch.object(compat.os, "name", "nt"):
                # Env overrides os.name.
                self.assertEqual(compat.get_platform_adapter().family, "posix")
                # Thread-local override overrides env and os.name, and nests cleanly.
                with compat.platform_adapter_override("windows") as win_adapter:
                    self.assertIsInstance(win_adapter, compat.WindowsPlatformAdapter)
                    self.assertEqual(compat.get_platform_adapter().family, "windows")
                    # Explicit override beats thread-local override.
                    self.assertIs(compat.get_platform_adapter(custom_posix), custom_posix)
                    self.assertEqual(compat.get_platform_adapter("linux").family, "posix")
                    # Thread-local override must not leak to worker threads.
                    thread_families = []
                    worker = threading.Thread(
                        target=lambda: thread_families.append(compat.get_platform_adapter().family)
                    )
                    worker.start()
                    worker.join(timeout=5)
                    self.assertEqual(thread_families, ["posix"])
                    with compat.platform_adapter_override("posix"):
                        self.assertEqual(compat.get_platform_adapter().family, "posix")
                    self.assertEqual(compat.get_platform_adapter().family, "windows")
                self.assertEqual(compat.get_platform_adapter().family, "posix")

        # Empty OPSCRYER_PLATFORM falls back to os.name check.
        with patch.dict(os.environ, {"OPSCRYER_PLATFORM": "   "}, clear=False):
            with patch.object(compat.os, "name", "nt"):
                self.assertEqual(compat.get_platform_adapter().family, "windows")
            with patch.object(compat.os, "name", "posix"):
                self.assertEqual(compat.get_platform_adapter().family, "posix")

    def test_override_cleans_up_on_exception_and_rejects_invalid_inputs(self):
        with self.assertRaises(RuntimeError):
            with compat.platform_adapter_override("windows"):
                self.assertEqual(compat.get_platform_adapter().family, "windows")
                raise RuntimeError("boom")
        with patch.dict(os.environ, {"OPSCRYER_PLATFORM": ""}, clear=False), \
             patch.object(compat.os, "name", "posix"):
            self.assertEqual(compat.get_platform_adapter().family, "posix")

        for bad in ("", "   ", "solaris"):
            with self.assertRaises(ValueError):
                compat.get_platform_adapter(bad)
            with self.assertRaises(ValueError):
                with compat.platform_adapter_override(bad):
                    pass
        with self.assertRaises(ValueError):
            with compat.platform_adapter_override(None):
                pass
        with self.assertRaises(TypeError):
            compat.get_platform_adapter(123)

    def test_detect_runtime_capabilities_delegates_to_platform_adapter(self):
        with patch.object(compat.os, "name", "posix"), \
             patch.object(compat.shutil, "which", return_value=None):
            with compat.platform_adapter_override("windows"):
                self.assertEqual(compat.detect_runtime_capabilities()["os_family"], "windows")
            with compat.platform_adapter_override("posix"):
                self.assertEqual(compat.detect_runtime_capabilities()["os_family"], "posix")

    def test_suite_hub_uses_platform_adapter_for_reserved_names(self):
        with tempfile.TemporaryDirectory() as directory:
            con_dest = Path(directory) / "CON"
            with compat.platform_adapter_override("windows"):
                with self.assertRaises(ValueError):
                    suite_hub._validate_bundle_destination(con_dest, ("index.html",))

    def test_no_scattered_os_name_checks_outside_platform_compat(self):
        repo_root = Path(compat.__file__).resolve().parent
        compat_path = Path(compat.__file__).resolve()
        excluded_dirs = {"tests", ".git", "__pycache__", "node_modules", ".venv", "venv"}
        violations = []
        scanned = []
        for py_file in sorted(repo_root.rglob("*.py")):
            resolved = py_file.resolve()
            rel_parts = set(resolved.relative_to(repo_root).parts[:-1])
            if rel_parts & excluded_dirs:
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            scanned.append(resolved)
            os_name_hits = 0
            for node in ast.walk(tree):
                is_os_name = (
                    isinstance(node, ast.Attribute)
                    and isinstance(node.value, ast.Name)
                    and node.value.id == "os"
                    and node.attr == "name"
                )
                is_sys_platform = (
                    isinstance(node, ast.Attribute)
                    and isinstance(node.value, ast.Name)
                    and node.value.id == "sys"
                    and node.attr == "platform"
                )
                is_bad_import = (
                    isinstance(node, ast.ImportFrom)
                    and (
                        (node.module == "os" and any(a.name == "name" for a in node.names))
                        or (node.module == "sys" and any(a.name == "platform" for a in node.names))
                    )
                )
                if resolved == compat_path:
                    if is_os_name:
                        os_name_hits += 1
                    elif is_sys_platform or is_bad_import:
                        violations.append(f"{py_file.relative_to(repo_root)}:{getattr(node, 'lineno', 0)}")
                # Fail if any production module outside platform_compat reads os.name or sys.platform.
                elif is_os_name or is_sys_platform or is_bad_import:
                    violations.append(f"{py_file.relative_to(repo_root)}:{getattr(node, 'lineno', 0)}")
            if resolved == compat_path:
                self.assertEqual(os_name_hits, 1)
        self.assertGreater(len(scanned), 10)
        self.assertEqual(violations, [], f"Found scattered OS checks: {violations}")


if __name__ == "__main__":
    unittest.main()
