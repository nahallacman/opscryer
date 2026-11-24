# SPDX-License-Identifier: Apache-2.0
"""Unit, HTTP API, SSRF, and Node.js tests for the Central Workspace Layout & Panel Configurator."""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

_PKG_DIR = Path(__file__).resolve().parent.parent
if str(_PKG_DIR) not in sys.path:
    sys.path.insert(0, str(_PKG_DIR))

import opscryer_browser as browser
import world_map_engine
from workspace_layout import (
    LAYOUT_PANELS,
    LAYOUT_PRESETS,
    PANEL_IDS,
    WORKSPACE_LAYOUT_SCHEMA_VERSION,
    build_workspace_config_payload,
    build_workspace_layout_js,
    parse_enabled_plugins_env,
    resolve_default_loadout_config,
    sanitize_nav_links_env,
)


class WorkspaceLayoutPythonTests(unittest.TestCase):
    """Verify presets, org-default loadout inheritance, opt-in plugins, nav link sanitization, and SSRF protection."""

    def test_presets_cover_all_declared_panel_ids(self) -> None:
        self.assertEqual(len(LAYOUT_PANELS), 15)
        for preset_id in ("focused", "full", "iframe", "minimal", "triage"):
            self.assertIn(preset_id, LAYOUT_PRESETS)
            self.assertEqual(set(LAYOUT_PRESETS[preset_id]["panels"].keys()), PANEL_IDS)
        # Focused default preset minimizes top chrome while keeping layer ribbon + box inspector active
        self.assertFalse(LAYOUT_PRESETS["focused"]["panels"]["portal_nav"])
        self.assertFalse(LAYOUT_PRESETS["focused"]["panels"]["currencies_bar"])
        self.assertFalse(LAYOUT_PRESETS["focused"]["panels"]["command_card"])
        self.assertTrue(LAYOUT_PRESETS["focused"]["panels"]["layer_ribbon"])
        self.assertTrue(LAYOUT_PRESETS["focused"]["panels"]["unit_console"])
        # Iframe preset hides heavy top navigation & currencies rows by default
        self.assertFalse(LAYOUT_PRESETS["iframe"]["panels"]["portal_nav"])
        self.assertFalse(LAYOUT_PRESETS["iframe"]["panels"]["currencies_bar"])
        self.assertFalse(LAYOUT_PRESETS["iframe"]["panels"]["fast_finder"])
        self.assertFalse(LAYOUT_PRESETS["iframe"]["panels"]["command_card"])
        # Minimal preset hides all chrome rows and bottom console
        self.assertTrue(all(not v for v in LAYOUT_PRESETS["minimal"]["panels"].values()))

    def test_org_default_loadout_config_and_opt_in_plugins(self) -> None:
        # Built-in default is clean focused loadout with nanoswarm plugin disabled
        base_def = resolve_default_loadout_config(env={})
        self.assertEqual(base_def["preset"], "focused")
        self.assertEqual(parse_enabled_plugins_env(""), [])

        # Deployment operator can switch org default via env JSON for all uncustomized users
        override_json = json.dumps({"preset": "focused", "panels": {"minimap": True, "fast_finder": True}})
        org_def = resolve_default_loadout_config(env={"OPSCRYER_DEFAULT_LAYOUT_JSON": override_json})
        self.assertTrue(org_def["panels"]["minimap"])
        self.assertTrue(org_def["panels"]["fast_finder"])
        self.assertFalse(org_def["panels"]["portal_nav"])
        self.assertNotEqual(org_def["version_hash"], base_def["version_hash"])

        # Opt-in plugin parsing enables nanoswarm only when explicitly requested
        self.assertEqual(parse_enabled_plugins_env("nanoswarm, custom"), ["nanoswarm", "custom"])
        cfg = build_workspace_config_payload(default_loadout=org_def, enabled_plugins=["nanoswarm"])
        self.assertFalse(cfg["ask_brain_default_open"])
        self.assertTrue(cfg["integrations"]["nanoswarm_plugin_enabled"])
        self.assertEqual(cfg["default_loadout"]["version_hash"], org_def["version_hash"])

    def test_sanitize_nav_links_blocks_xss_and_credentials(self) -> None:
        raw = json.dumps(
            [
                {"label": "Git Portal", "href": "https://git.example.org/org/repo"},
                {"label": "Local Launchpad", "href": "/mrs"},
                {"label": "Bad JS", "href": "javascript:alert(1)"},
                {"label": "Bad Data", "href": "data:text/html,<h1>x</h1>"},
                {"label": "Bad Protocol Relative", "href": "//evil.example.com"},
                {"label": "Bad Creds", "href": "https://user:pass@example.org/"},
            ]
        )
        safe = sanitize_nav_links_env(raw)
        self.assertEqual(
            safe,
            [
                {"label": "Git Portal", "href": "https://git.example.org/org/repo"},
                {"label": "Local Launchpad", "href": "/mrs"},
            ],
        )

    def test_rendered_html_includes_accessible_config_dialog_on_browser_and_world_map(self) -> None:
        for label, html in (
            ("browser", browser.render_standalone_browser_html()),
            ("world_map", world_map_engine.render_world_map_html()),
        ):
            with self.subTest(page=label):
                self.assertIn('id="workspace-layout-fab"', html)
                self.assertIn('<dialog id="workspace-layout-dialog" closedby="any"', html)
                self.assertIn("dialog[open]#workspace-layout-dialog", html)
                self.assertNotIn('role="dialog"', html)
                self.assertNotIn("aria-modal", html)
        browser_html = browser.render_standalone_browser_html()
        self.assertIn('id="ask-brain-fab"', browser_html)
        self.assertIn('id="ask-brain-drawer" data-open="false"', browser_html)

    def test_swarm_api_url_blocks_imds_and_public_hosts(self) -> None:
        with patch.dict(os.environ, {"OPSCRYER_SWARM_API_URL": "http://169.254.169.254/latest"}, clear=False):
            self.assertEqual(browser._get_swarm_api_url(), "")
        with patch.dict(os.environ, {"OPSCRYER_SWARM_API_URL": "https://evil.example.com"}, clear=False):
            self.assertEqual(browser._get_swarm_api_url(), "")
        with patch.dict(os.environ, {"OPSCRYER_SWARM_API_URL": "http://swarm-memory.dev-envs.svc.cluster.local:8090"}, clear=False):
            self.assertEqual(browser._get_swarm_api_url(), "http://swarm-memory.dev-envs.svc.cluster.local:8090")


class WorkspaceLayoutHTTPTests(unittest.TestCase):
    """Loopback HTTP verification for /api/v1/workspace/config and /api/v1/swarm/c2-summary."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = socketserver.TCPServer(("127.0.0.1", 0), browser._build_frontend_handler())
        cls.addClassCleanup(cls.server.server_close)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.addClassCleanup(cls.stop_server)

    @classmethod
    def stop_server(cls) -> None:
        cls.server.shutdown()
        cls.thread.join(timeout=5)

    def _get_json(self, path: str):
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=10)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read().decode("utf-8"))
        finally:
            conn.close()

    def test_workspace_config_and_standalone_swarm_summary(self) -> None:
        st, cfg = self._get_json("/api/v1/workspace/config")
        self.assertEqual(st, 200)
        self.assertEqual(cfg["schema_version"], WORKSPACE_LAYOUT_SCHEMA_VERSION)
        self.assertIn("iframe", cfg["presets"])
        self.assertIn("integrations", cfg)

        st2, c2 = self._get_json("/api/v1/swarm/c2-summary")
        self.assertEqual(st2, 200)
        self.assertFalse(c2["enabled"])
        self.assertEqual(c2["status"], "standalone")


class WorkspaceLayoutNodeTests(unittest.TestCase):
    """Execute OpsCryerWorkspaceLayout JS in Node.js to verify iframe detection, toggles, reflow, and embed URLs."""

    def test_nodejs_presets_iframe_auto_and_panel_toggles(self) -> None:
        layout_js = build_workspace_layout_js()
        harness = r"""
const assert = require('assert');
const store = {};
const attrs = {};
const footerEl = { style: {} };
const fabEl = { textContent: '' };
globalThis.window = {
  location: { search: '', href: 'https://opscryer.example.org/' },
  localStorage: {
    getItem: k => (k in store ? store[k] : null),
    setItem: (k, v) => { store[k] = String(v); },
    removeItem: k => { delete store[k]; }
  }
};
globalThis.document = {
  body: { setAttribute: (k, v) => { attrs[k] = v; } },
  getElementById: id => (id === 'rts-bottom-perimeter-console' ? footerEl : (id === 'workspace-layout-fab' ? fabEl : null)),
  addEventListener: () => {}
};
""" + layout_js + r"""
const wl = globalThis.window.OpsCryerWorkspaceLayout;
assert.ok(wl, 'OpsCryerWorkspaceLayout attached');

/* 1. Auto-iframe preset reduces chrome without explicit URL params */
const iframeResolved = wl.resolveInitialLayout('', true, null);
assert.strictEqual(iframeResolved.preset, 'iframe');
assert.strictEqual(iframeResolved.panels.portal_nav, false);
assert.strictEqual(iframeResolved.panels.currencies_bar, false);
assert.strictEqual(iframeResolved.panels.command_card, false);
assert.strictEqual(iframeResolved.panels.minimap, true);

/* 2. URL ?hide= and ?show= and ?view=world_map overrides + spatial projection shortcuts work deterministically */
const customResolved = wl.resolveInitialLayout('?preset=full&hide=portal_nav,command_card&show=swarm_c2&view=world_map', false, null);
assert.strictEqual(customResolved.preset, 'custom');
assert.strictEqual(customResolved.panels.portal_nav, false);
assert.strictEqual(customResolved.panels.command_card, false);
assert.strictEqual(customResolved.panels.swarm_c2, true);
assert.strictEqual(customResolved.initialView, 'world_map');
assert.strictEqual(customResolved.initialProjection, null);

const spatial2d = wl.resolveInitialLayout('?view=spatial_2d', false, null);
assert.strictEqual(spatial2d.initialView, 'world_map');
assert.strictEqual(spatial2d.initialProjection, 'flat_2d');

const spatial3d = wl.resolveInitialLayout('?view=spatial_3d', false, null);
assert.strictEqual(spatial3d.initialView, 'world_map');
assert.strictEqual(spatial3d.initialProjection, 'orbit_3d');

const projQuery = wl.resolveInitialLayout('?proj=2.5d', false, null);
assert.strictEqual(projQuery.initialProjection, 'iso_25d');

/* 3. Clean focused default minimizes chrome, inherits org default for uncustomized users, and preserves user overrides */
let activeView = 'boxes';
const ctrl = wl.createWorkspaceLayoutController({
  footerId: 'rts-bottom-perimeter-console',
  pageMode: 'browser',
  search: '',
  inIframe: false,
  getActiveView: () => activeView,
  setActiveView: v => { activeView = v; }
});
assert.strictEqual(attrs['data-panel-portal-nav'], 'off');
assert.strictEqual(attrs['data-panel-layer-ribbon'], 'on');
assert.strictEqual(attrs['data-panel-unit-console'], 'on');
assert.strictEqual(attrs['data-plugin-nanoswarm'], 'off');
assert.strictEqual(footerEl.style.gridTemplateColumns, '1fr');

/* Uncustomized user automatically inherits an updated deployment/org default loadout */
ctrl.applyRuntimeDefaultLayout({ preset: 'org_default', panels: { minimap: true, fast_finder: true } }, ['nanoswarm']);
assert.strictEqual(attrs['data-panel-minimap'], 'on');
assert.strictEqual(attrs['data-panel-fast-finder'], 'on');
assert.strictEqual(attrs['data-plugin-nanoswarm'], 'on');
assert.strictEqual(footerEl.style.gridTemplateColumns, '240px 1fr');

/* Once a user customizes their layout, subsequent org default updates never overwrite their choices */
ctrl.applyPreset('full');
assert.strictEqual(attrs['data-panel-portal-nav'], 'on');
assert.strictEqual(footerEl.style.gridTemplateColumns, '240px 1fr 295px');
ctrl.applyRuntimeDefaultLayout({ preset: 'minimal', panels: {} }, []);
assert.strictEqual(attrs['data-panel-portal-nav'], 'on');

ctrl.togglePanel('command_card', false);
assert.strictEqual(attrs['data-panel-command-card'], 'off');
assert.strictEqual(footerEl.style.gridTemplateColumns, '240px 1fr');

ctrl.togglePanel('minimap', false);
assert.strictEqual(footerEl.style.gridTemplateColumns, '1fr');

/* Hiding all 3 bottom sub-panels collapses the entire bottom console cleanly */
ctrl.togglePanel('unit_console', false);
assert.strictEqual(attrs['data-panel-bottom-console'], 'off');

/* Reset snaps back to the active org default and clears user customization */
ctrl.applyRuntimeDefaultLayout({ preset: 'focused', panels: { layer_ribbon: true, bottom_console: true, unit_console: true } }, []);
ctrl.resetToDefault();
assert.strictEqual(attrs['data-panel-unit-console'], 'on');
assert.strictEqual(ctrl.getState().customized, false);

/* Shareable embed URL captures custom hidden panels and active view */
ctrl.applyPreset('full');
ctrl.togglePanel('command_card', false);
activeView = 'world_map';
const embedUrl = ctrl.buildEmbedUrl('https://opscryer.example.org/', activeView);
assert.ok(embedUrl.includes('hide='), 'Embed URL encodes hidden panels');
assert.ok(embedUrl.includes('view=world_map'), 'Embed URL preserves active view');

/* Minimal preset hides everything */
ctrl.applyPreset('minimal');
assert.strictEqual(attrs['data-panel-portal-nav'], 'off');
assert.strictEqual(attrs['data-panel-layer-ribbon'], 'off');
assert.strictEqual(attrs['data-panel-bottom-console'], 'off');

/* Initial projection hook fires when URL specifies ?view=spatial_3d */
let capturedProj = null;
wl.createWorkspaceLayoutController({
  footerId: 'rts-bottom-perimeter-console',
  pageMode: 'browser',
  search: '?view=spatial_3d',
  inIframe: false,
  setActiveView: v => { activeView = v; },
  setInitialProjection: p => { capturedProj = p; }
});
assert.strictEqual(capturedProj, 'orbit_3d');
console.log('NODE_WORKSPACE_LAYOUT_OK');
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            js_file = Path(tmpdir) / "workspace_layout_harness.js"
            js_file.write_text(harness, encoding="utf-8", newline="\n")
            proc = subprocess.run(
                ["node", str(js_file)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
        self.assertIn("NODE_WORKSPACE_LAYOUT_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
