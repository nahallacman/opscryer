# SPDX-License-Identifier: Apache-2.0
"""OS platform adapters, portable UTF-8 file helpers, and runtime capability reports."""

from __future__ import annotations

from abc import ABC, abstractmethod
import argparse
from contextlib import contextmanager
import json
import ntpath
import os
from pathlib import Path, PureWindowsPath
import shlex
import shutil
import subprocess
import sys
import threading
from typing import Iterator


_ADAPTER_OVERRIDE_STATE = threading.local()
_POSIX_PLATFORM_ALIASES = frozenset({"posix", "linux", "darwin", "macos", "unix"})
_WINDOWS_PLATFORM_ALIASES = frozenset({"windows", "win", "win32", "nt"})


class PlatformAdapter(ABC):
    """Abstract base adapter encapsulating OS-specific runtime behavior."""

    @property
    @abstractmethod
    def family(self) -> str:
        """Return canonical OS family identifier ('posix' or 'windows')."""

    @abstractmethod
    def is_reserved_filename(self, name: str) -> bool:
        """Return whether a filename is reserved by target OS conventions."""

    @abstractmethod
    def chmod_if_supported(self, path: Path, mode: int) -> None:
        """Apply POSIX permission bits when supported by the target OS."""

    @abstractmethod
    def quote_shell_arg(self, value: str) -> str:
        """Quote a single argument safely for the target OS shell or CLI."""

    def runtime_capabilities(self) -> dict[str, object]:
        """Return compatibility facts without executable paths or user details."""
        return {
            "python_version": ".".join(str(part) for part in sys.version_info[:3]),
            "os_family": self.family,
            "utf8_mode": bool(sys.flags.utf8_mode),
            "available_binaries": {
                name: shutil.which(name) is not None
                for name in ("kubectl", "ollama", "git", "node")
            },
        }


class PosixPlatformAdapter(PlatformAdapter):
    """Platform adapter for POSIX operating systems (Linux, macOS, Unix)."""

    @property
    def family(self) -> str:
        """Return 'posix'."""
        return "posix"

    def is_reserved_filename(self, name: str) -> bool:
        """POSIX filesystems do not reserve DOS device names."""
        return False

    def chmod_if_supported(self, path: Path, mode: int) -> None:
        """Apply POSIX file permission bits to ``path``."""
        Path(path).chmod(mode)

    def quote_shell_arg(self, value: str) -> str:
        """Quote an argument using POSIX shell rules."""
        return shlex.quote(str(value))


class WindowsPlatformAdapter(PlatformAdapter):
    """Platform adapter for Windows operating systems."""

    @property
    def family(self) -> str:
        """Return 'windows'."""
        return "windows"

    def is_reserved_filename(self, name: str) -> bool:
        """Return whether ``name`` is a reserved Windows DOS device name."""
        if not isinstance(name, str) or not name:
            return False
        nt_isreserved = getattr(ntpath, "isreserved", None)
        if callable(nt_isreserved):
            return bool(nt_isreserved(name))
        # Use PureWindowsPath so Windows device-name checks behave consistently on POSIX CI hosts.
        return bool(PureWindowsPath(name).is_reserved())

    def chmod_if_supported(self, path: Path, mode: int) -> None:
        """Skip POSIX mode bits on Windows where POSIX permissions do not apply."""
        return None

    def quote_shell_arg(self, value: str) -> str:
        """Quote an argument using Windows CreateProcess command-line rules."""
        return subprocess.list2cmdline([str(value)])


def _get_override_stack() -> list[PlatformAdapter]:
    stack = getattr(_ADAPTER_OVERRIDE_STATE, "stack", None)
    if stack is None:
        stack = []
        _ADAPTER_OVERRIDE_STATE.stack = stack
    return stack


def _coerce_platform_adapter(adapter_or_family: PlatformAdapter | str) -> PlatformAdapter:
    if isinstance(adapter_or_family, PlatformAdapter):
        return adapter_or_family
    if not isinstance(adapter_or_family, str):
        raise TypeError("Expected PlatformAdapter instance or platform family string")
    normalized = adapter_or_family.strip().lower()
    if normalized in _WINDOWS_PLATFORM_ALIASES:
        return WindowsPlatformAdapter()
    if normalized in _POSIX_PLATFORM_ALIASES:
        return PosixPlatformAdapter()
    raise ValueError(f"Unsupported platform family: {adapter_or_family!r}")


@contextmanager
def platform_adapter_override(adapter_or_family: PlatformAdapter | str) -> Iterator[PlatformAdapter]:
    """Temporarily override the resolved PlatformAdapter on the current thread."""
    # Reject None and blank strings eagerly so callers never silently fall back to ambient os.name.
    if adapter_or_family is None or (
        isinstance(adapter_or_family, str) and not adapter_or_family.strip()
    ):
        raise ValueError("platform_adapter_override requires a PlatformAdapter or non-empty platform name")
    adapter = _coerce_platform_adapter(adapter_or_family)
    stack = _get_override_stack()
    stack.append(adapter)
    try:
        yield adapter
    finally:
        stack.pop()


def get_platform_adapter(
    platform_override: PlatformAdapter | str | None = None,
) -> PlatformAdapter:
    """Resolve the active PlatformAdapter via override, thread context, env, or os.name."""
    if platform_override is not None:
        if isinstance(platform_override, str) and not platform_override.strip():
            raise ValueError("platform_override cannot be empty")
        return _coerce_platform_adapter(platform_override)
    stack = _get_override_stack()
    if stack:
        return stack[-1]
    env_platform = os.environ.get("OPSCRYER_PLATFORM", "").strip()
    if env_platform:
        return _coerce_platform_adapter(env_platform)
    # Single centralized os.name check for the entire OpsCryer codebase.
    if os.name == "nt":
        return WindowsPlatformAdapter()
    return PosixPlatformAdapter()


def detect_runtime_capabilities() -> dict[str, object]:
    """Return compatibility facts without executable paths or user details."""
    return get_platform_adapter().runtime_capabilities()


def read_utf8_text(path: Path) -> str:
    """Read strict UTF-8, normalizing CRLF and CR line endings to LF."""
    with Path(path).open("r", encoding="utf-8", newline=None) as stream:
        return stream.read()


def write_utf8_lf(path: Path, content: str) -> None:
    """Write UTF-8 without a BOM, normalizing all line endings to LF."""
    normalized = content.replace("\r\n", "\n").replace("\r", "\n")
    with Path(path).open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(normalized)


def main(argv: list[str] | None = None) -> int:
    """Print runtime facts as JSON (the default) or Markdown."""
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--json", action="store_true", help="print JSON (default)")
    mode.add_argument("--markdown", action="store_true", help="print Markdown")
    args = parser.parse_args(argv)
    facts = detect_runtime_capabilities()
    if args.markdown:
        lines = ["# Runtime compatibility", "", "| Capability | Value |", "| --- | --- |"]
        for key in ("python_version", "os_family", "utf8_mode"):
            lines.append(f"| {key} | {facts[key]} |")
        avail = facts["available_binaries"]
        if isinstance(avail, dict):
            for name, available in avail.items():
                lines.append(f"| {name} | {available} |")
        print("\n".join(lines))
    else:
        print(json.dumps(facts, indent=2))
    return 0


__all__ = [
    "PlatformAdapter",
    "PosixPlatformAdapter",
    "WindowsPlatformAdapter",
    "detect_runtime_capabilities",
    "get_platform_adapter",
    "main",
    "platform_adapter_override",
    "read_utf8_text",
    "write_utf8_lf",
]
