# SPDX-License-Identifier: Apache-2.0
"""Pluggable static UI asset host with strict path containment and Backstage CSP headers."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
from typing import Any, Mapping
import urllib.parse

from opscryer import __version__
from opscryer.platform import get_platform_adapter
from opscryer.security.headers import (
    build_security_headers,
    resolve_allowed_frame_ancestors,
)
from opscryer.security.host_snapshot import parse_allowed_host_origins


DEFAULT_BUILTIN_UI_DIR = Path(__file__).resolve().parent / "static"
MAX_STATIC_ASSET_BYTES = 16 * 1024 * 1024  # 16 MiB cap preventing oversized static read DoS

_SAFE_MIME_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8",
    ".webmanifest": "application/manifest+json; charset=utf-8",
}

_HTML_EXTENSIONS = frozenset({".html", ".htm"})


class UIAssetError(ValueError):
    """Raised when a requested UI asset path violates containment or safety rules."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class StaticAssetResponse:
    """Resolved static UI asset bytes, MIME type, and hardened response headers."""

    path: Path
    content: bytes
    content_type: str
    headers: dict[str, str]


class PluggableUIHost:
    """Serves either the packaged zero-build ESM UI or a partner UI via ``OPSCRYER_UI_DIR``."""

    def __init__(
        self,
        ui_dir: str | Path | None = None,
        *,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        self._environ = environ
        self._explicit_ui_dir = ui_dir

    def resolve_root(self, environ: Mapping[str, str] | None = None) -> tuple[Path, str]:
        """Resolve active static UI root directory and mode ('builtin' or 'custom_ui_dir')."""
        env = environ if environ is not None else (self._environ if self._environ is not None else os.environ)
        raw = self._explicit_ui_dir if self._explicit_ui_dir is not None else env.get("OPSCRYER_UI_DIR", "")
        raw_text = str(raw or "").strip()
        if raw_text:
            candidate = Path(raw_text).expanduser()
            if not candidate.is_dir():
                raise UIAssetError(500, "Configured OPSCRYER_UI_DIR does not exist or is not a directory")
            return candidate.resolve(), "custom_ui_dir"
        return DEFAULT_BUILTIN_UI_DIR.resolve(), "builtin"

    def _validate_relative_path(self, rel_path: str) -> list[str]:
        if not isinstance(rel_path, str):
            raise UIAssetError(400, "Asset path must be a string")

        adapter = get_platform_adapter()
        candidates: list[str] = [rel_path]
        decoded = rel_path
        # Iteratively percent-decode up to 3 rounds to catch single/double-encoded traversal and NUL/backslash smuggling.
        for _ in range(3):
            nxt = urllib.parse.unquote(decoded)
            if nxt == decoded:
                break
            candidates.append(nxt)
            decoded = nxt
        if urllib.parse.unquote(decoded) != decoded:
            raise UIAssetError(403, "Excessively percent-encoded asset path rejected")

        for candidate in candidates:
            # Reject NUL bytes, backslashes, NTFS stream/drive colons, query/fragment chars, and control characters.
            if any(ch in candidate for ch in ("\x00", "\\", ":", "?", "#")) or any(
                ord(ch) < 32 or ord(ch) == 127 for ch in candidate
            ):
                raise UIAssetError(400, "Asset path contains forbidden characters")
            cand_clean = candidate.lstrip("/")
            for seg in (s for s in cand_clean.split("/") if s != ""):
                # Reject traversal, dotfiles, trailing dots/spaces (NTFS normalization), and OS-reserved names.
                if (
                    seg in (".", "..")
                    or seg.startswith(".")
                    or seg.endswith((".", " "))
                    or adapter.is_reserved_filename(seg)
                ):
                    raise UIAssetError(403, f"Asset path segment rejected: {seg!r}")

        if decoded != rel_path and decoded.count("/") != rel_path.count("/"):
            raise UIAssetError(403, "Encoded path separator rejected")

        cleaned = rel_path.lstrip("/")
        if not cleaned:
            return ["index.html"]
        return [seg for seg in cleaned.split("/") if seg != ""]

    def resolve_asset_path(
        self,
        rel_path: str,
        *,
        environ: Mapping[str, str] | None = None,
    ) -> Path:
        """Resolve a requested relative path strictly inside the active UI root, refusing symlinks."""
        root, _ = self.resolve_root(environ=environ)
        segments = self._validate_relative_path(rel_path)

        current = root
        for seg in segments:
            current = current / seg
            if current.is_symlink():
                raise UIAssetError(403, "Symlink traversal is prohibited inside UI root")

        try:
            resolved = current.resolve(strict=True)
        except OSError as exc:
            raise UIAssetError(404, "Requested UI asset not found") from exc

        if not resolved.is_relative_to(root):
            raise UIAssetError(403, "Resolved asset escapes configured UI root")
        if not resolved.is_file():
            raise UIAssetError(404, "Requested UI asset is not a file")
        if resolved.suffix.lower() not in _SAFE_MIME_TYPES:
            raise UIAssetError(403, f"Unsupported UI asset extension: {resolved.suffix!r}")
        return resolved

    def read_asset(
        self,
        rel_path: str,
        *,
        environ: Mapping[str, str] | None = None,
    ) -> StaticAssetResponse:
        """Read a validated UI asset and attach strict CSP and security headers."""
        env = environ if environ is not None else (self._environ if self._environ is not None else os.environ)
        target = self.resolve_asset_path(rel_path, environ=env)
        if target.stat().st_size > MAX_STATIC_ASSET_BYTES:
            raise UIAssetError(413, "Requested UI asset exceeds maximum allowed size")
        ext = target.suffix.lower()
        content_type = _SAFE_MIME_TYPES[ext]
        is_html = ext in _HTML_EXTENSIONS
        headers = build_security_headers(is_html=is_html, environ=env)
        headers["Cache-Control"] = "no-store" if is_html else "no-cache"
        return StaticAssetResponse(
            path=target,
            content=target.read_bytes(),
            content_type=content_type,
            headers=headers,
        )

    def read_entrypoint(
        self,
        view_hint: str = "",
        *,
        environ: Mapping[str, str] | None = None,
    ) -> StaticAssetResponse:
        """Serve ``index.html`` from the active built-in or partner UI root."""
        return self.read_asset("index.html", environ=environ)

    def build_bootstrap_payload(
        self,
        *,
        environ: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Return runtime UI bootstrap metadata including Backstage host origins."""
        env = environ if environ is not None else (self._environ if self._environ is not None else os.environ)
        _, ui_mode = self.resolve_root(environ=env)
        frame_ancestors, has_custom_ancestors = resolve_allowed_frame_ancestors(environ=env)
        explicit_origins = [tok for tok in frame_ancestors if tok not in ("'none'", "'self'")]
        explicit_hosts = sorted(parse_allowed_host_origins(env.get("OPSCRYER_ALLOWED_HOST_ORIGINS", "")))
        merged_hosts = sorted(set(explicit_origins) | set(explicit_hosts))
        brain_configured = bool(
            str(env.get("OPSCRYER_OMNIBUS_API_URL") or env.get("OPSCRYER_BRAIN_API_URL") or "").strip()
        )
        truth_mode = str(env.get("OPSCRYER_TRUTH_MODE") or "").strip().lower() in {"1", "true", "yes", "on"}
        explicit_profile = str(env.get("OPSCRYER_ADAPTER_PROFILE") or "").strip()
        default_profile = explicit_profile or ("live_brain" if brain_configured else "mock_dev")
        return {
            "version": __version__,
            "ui_mode": ui_mode,
            "api_base": "/api/v1",
            "default_adapter_profile": default_profile,
            "default_view": str(env.get("OPSCRYER_DEFAULT_VIEW") or "layer_boxes").strip().lower() or "layer_boxes",
            "truth_mode": truth_mode,
            "brain_url_configured": brain_configured,
            "allowed_frame_ancestors": frame_ancestors,
            "allowed_host_origins": merged_hosts,
            "iframe_embedding_enabled": has_custom_ancestors,
            "features": {
                "world_map_2d": True,
                "world_map_3d": True,
                "dataset_tree": True,
                "node_studio": True,
                "events_stream": True,
                "task_cast": True,
                "readonly_mcp": True,
                "command_palette": True,
                "triage_focus": True,
                "settings_studio": True,
                "cluster_hardware": True,
                "encapsulated_boxes": True,
            },
        }


__all__ = [
    "DEFAULT_BUILTIN_UI_DIR",
    "PluggableUIHost",
    "StaticAssetResponse",
    "UIAssetError",
]
