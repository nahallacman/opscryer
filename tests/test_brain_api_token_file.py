# SPDX-License-Identifier: Apache-2.0
"""Regression tests for hot-reloaded OPSCRYER_BRAIN_API_TOKEN_FILE and env fallback."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

import opscryer_browser as ob


class TestBrainApiTokenFileHotReload(unittest.TestCase):
    """Verify K8s-agnostic file-based Bearer token hot-reloading and sanitization."""

    def test_01_token_file_hot_reloads_on_atomic_rotation_without_restart(self) -> None:
        captured_auth: list[str] = []

        class _BrainStub(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                captured_auth.append(str(self.headers.get("Authorization") or ""))
                body = json.dumps({"status": "ok"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = HTTPServer(("127.0.0.1", 0), _BrainStub)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tok_file = Path(tmp) / "token"
                tok_file.write_text("eyJhbGciOiJSUzI1NiJ9.token-v1.sig\n", encoding="utf-8", newline="\n")
                url = f"http://127.0.0.1:{srv.server_port}"
                env = {
                    "OPSCRYER_BRAIN_API_TOKEN_FILE": str(tok_file),
                    "OPSCRYER_BRAIN_API_TOKEN": "fallback-env-token",
                }
                with patch.dict(os.environ, env, clear=False):
                    st1, body1 = ob._proxy_brain_json_request(url, "/api/v1/scopes")
                    self.assertEqual(st1, 200)
                    self.assertEqual(body1["status"], "ok")

                    # Simulate kubelet projected ServiceAccount token atomic swap with new content + distinct length/mtime.
                    tmp_new = Path(tmp) / "token.new"
                    tmp_new.write_text("eyJhbGciOiJSUzI1NiJ9.token-v2-rotated.sig\n", encoding="utf-8", newline="\n")
                    os.replace(tmp_new, tok_file)
                    st2, body2 = ob._proxy_brain_json_request(url, "/api/v1/scopes")
                    self.assertEqual(st2, 200)
                    self.assertEqual(body2["status"], "ok")

            self.assertEqual(
                captured_auth,
                [
                    "Bearer eyJhbGciOiJSUzI1NiJ9.token-v1.sig",
                    "Bearer eyJhbGciOiJSUzI1NiJ9.token-v2-rotated.sig",
                ],
            )
        finally:
            srv.shutdown()
            srv.server_close()

    def test_02_rejects_control_chars_and_oversized_files_and_falls_back_to_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_crlf = Path(tmp) / "crlf-token"
            bad_crlf.write_text("tok-part1\r\nX-Evil: injected", encoding="utf-8", newline="\n")
            self.assertEqual(
                ob._get_brain_api_bearer_token({"OPSCRYER_BRAIN_API_TOKEN_FILE": str(bad_crlf)}),
                "",
            )

            huge_file = Path(tmp) / "huge-token"
            huge_file.write_text("A" * 20000, encoding="utf-8", newline="\n")
            self.assertEqual(
                ob._get_brain_api_bearer_token({"OPSCRYER_BRAIN_API_TOKEN_FILE": str(huge_file)}),
                "",
            )

            # Fallback to static env token when token file is unset or missing.
            self.assertEqual(
                ob._get_brain_api_bearer_token(
                    {
                        "OPSCRYER_BRAIN_API_TOKEN_FILE": str(Path(tmp) / "nonexistent"),
                        "OPSCRYER_BRAIN_API_TOKEN": "static-fallback-token",
                    }
                ),
                "static-fallback-token",
            )
            self.assertEqual(
                ob._get_brain_api_bearer_token({"OPSCRYER_BRAIN_API_TOKEN": "bad\nline"}),
                "",
            )


if __name__ == "__main__":
    unittest.main()
