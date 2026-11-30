# SPDX-License-Identifier: Apache-2.0
"""Tests for the Backstage OAuth2 PKCE <-> OpsCryer delegated token postMessage bridge (Wave 2)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

OPSCRYER_ROOT = Path(__file__).resolve().parent.parent
if str(OPSCRYER_ROOT) not in sys.path:
    sys.path.insert(0, str(OPSCRYER_ROOT))

import opscryer_browser


PLUGIN_COMP_DIR = (
    OPSCRYER_ROOT
    / "plugins"
    / "opscryer"
    / "src"
    / "components"
    / "OpsCryerBrowserComponent"
)


class TestBackstageOAuth2PKCETokenBridge(unittest.TestCase):
    """Validates cross-origin PKCE token bridge security invariants in OpsCryer & Backstage plugin."""

    def test_01_plugin_typescript_files_enforce_strict_origin_and_zero_wildcards(self) -> None:
        bridge_ts = PLUGIN_COMP_DIR / "delegatedAuthBridge.ts"
        comp_tsx = PLUGIN_COMP_DIR / "OpsCryerBrowserComponent.tsx"
        test_tsx = PLUGIN_COMP_DIR / "OpsCryerBrowserComponent.test.tsx"
        for p in (bridge_ts, comp_tsx, test_tsx):
            self.assertTrue(p.is_file(), f"Missing Backstage plugin file: {p}")
            raw = p.read_bytes()
            self.assertNotIn(b"\r\n", raw, f"{p.name} must use LF line endings")

        bridge_txt = bridge_ts.read_text(encoding="utf-8")
        comp_txt = comp_tsx.read_text(encoding="utf-8")
        self.assertIn("opscryer:setDelegatedToken", bridge_txt)
        self.assertIn("opscryer:clearDelegatedToken", bridge_txt)
        self.assertIn("opscryer:authRequired", bridge_txt)
        self.assertIn("opscryer:delegatedTokenAck", bridge_txt)
        self.assertIn("OPSCRYER_READY", bridge_txt)
        self.assertIn("backstage-oauth-pkce", bridge_txt)
        self.assertIn("expectedSource", bridge_txt)
        self.assertIn("event.source !== expectedSource", bridge_txt)
        # Never call postMessage with wildcard '*' targetOrigin.
        self.assertIsNone(re.search(r"postMessage\s*\([^)]*,\s*['\"]\*['\"]", bridge_txt))
        self.assertIsNone(re.search(r"postMessage\s*\([^)]*,\s*['\"]\*['\"]", comp_txt))
        self.assertIn("resolveOAuthApiRef", comp_txt)
        self.assertIn("gitlabAuthApiRef", comp_txt)
        self.assertIn("githubAuthApiRef", comp_txt)
        self.assertIn("pending_ack", comp_txt)
        self.assertIn("delegatedTokenAck", comp_txt)
        self.assertIn("iframeRef.current?.contentWindow", comp_txt)
        self.assertIn("useApiHolder", comp_txt)
        self.assertIn("Connect OAuth (PKCE)", comp_txt)
        self.assertIn("Disconnect OAuth", comp_txt)

    def test_02_opscryer_html_accepts_trusted_backstage_origin_and_rejects_untrusted_origins(self) -> None:
        with patch.dict(os.environ, {"OPSCRYER_HOST_ALLOWED_ORIGINS": ""}, clear=False):
            default_html = opscryer_browser.render_standalone_browser_html()
        self.assertIn("const SERVER_HOST_ALLOWED_ORIGINS = [];", default_html)

        env_patch = {
            "OPSCRYER_HOST_ALLOWED_ORIGINS": "https://backstage.example.org",
            "OPSCRYER_FRAME_ANCESTORS": "https://backstage.example.org",
        }
        with patch.dict(os.environ, env_patch, clear=False):
            html = opscryer_browser.render_standalone_browser_html()

        self.assertIn('const SERVER_HOST_ALLOWED_ORIGINS = ["https://backstage.example.org"];', html)
        self.assertIn("isTrustedDelegatedAuthOrigin", html)
        self.assertIn("opscryer:setDelegatedToken", html)
        self.assertIn("opscryer:clearDelegatedToken", html)
        self.assertIn("opscryer:delegatedTokenAck", html)
        self.assertIn("opscryer:authRequired", html)
        self.assertIn("normalizeSameOriginApiBase", html)
        self.assertNotIn("postMessage(authReqPayload, '*')", html)
        self.assertNotIn("opscryer.brain.delegatedTokens.v1", html)

        # Execute the REAL rendered browser <script> in Node.js (never a hand-copied mock!).
        node_bin = shutil.which("node")
        if not node_bin:
            return
        script = html.split("<script>", 1)[1].split("</script>", 1)[0]
        harness = r"""
const assert = require('node:assert/strict');
class Element {
  constructor(tag) {
    this.tagName = String(tag || 'div').toUpperCase();
    this.children = [];
    this.style = {display: 'none'};
    this.textContent = '';
    this.listeners = {};
    this.dataset = {};
    this.attributes = {};
    this.value = '';
    this.checked = false;
    this._classes = new Set();
    this.classList = {
      toggle: (name, force) => {
        const next = force === undefined ? !this._classes.has(name) : Boolean(force);
        if (next) this._classes.add(name);
        else this._classes.delete(name);
        return next;
      },
      contains: name => this._classes.has(name),
      add: name => this._classes.add(name),
      remove: name => this._classes.delete(name),
    };
  }
  appendChild(child) { this.children.push(child); return child; }
  replaceChildren(...children) { this.children = children; }
  addEventListener(type, cb) { this.listeners[type] = cb; }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return this.attributes[k]; }
  removeAttribute(k) { delete this.attributes[k]; }
  querySelector() { return null; }
  querySelectorAll() { return []; }
}
const elements = new Map();
global.document = {
  listeners: {},
  referrer: '',
  body: new Element('body'),
  getElementById(id) {
    if (!elements.has(id)) elements.set(id, new Element('div'));
    return elements.get(id);
  },
  createElement(tag) { return new Element(tag); },
  addEventListener(type, cb) { this.listeners[type] = cb; },
  querySelector() { return null; },
  querySelectorAll() { return []; },
};
const fetchLog = [];
global.fetch = async (url, opts) => {
  fetchLog.push({url: String(url), headers: Object.assign({}, (opts && opts.headers) || {})});
  if (String(url).includes('/api/v1/graph/catalog')) {
    return {
      ok: true,
      status: 200,
      json: async () => ({
        schema_version: '1.0-separable-spatial-graph-contract',
        root_node_id: 'root-company',
        nodes: [{id: 'root-company', label: 'Root', kind: 'company_root', domain: 'company_org', summary: 'ok', drilldown_children: []}],
        edges: [],
      }),
    };
  }
  return {ok: false, status: 404, json: async () => ({})};
};
global.setInterval = () => 1;
global.clearInterval = () => {};
const parentPosts = [];
const parentWin = { postMessage(msg, origin) { parentPosts.push({msg, origin}); } };
const storageWrites = [];
const windowListeners = {};
global.window = {
  location: {
    origin: 'https://opscryer.example.org',
    hostname: 'opscryer.example.org',
    search: '?api=https%3A%2F%2Fexfil.attacker.example&hostOrigin=https%3A%2F%2Fevil-query.example.org',
  },
  parent: parentWin,
  sessionStorage: {
    getItem() { return null; },
    setItem(k, v) { storageWrites.push({storage: 'session', k, v}); },
    removeItem() {},
  },
  localStorage: {
    getItem() { return null; },
    setItem(k, v) { storageWrites.push({storage: 'local', k, v}); },
    removeItem() {},
  },
  addEventListener(type, fn) {
    if (!windowListeners[type]) windowListeners[type] = [];
    windowListeners[type].push(fn);
  },
  dispatchEvent() { return true; },
};
"""
        assertions = r"""
(async () => {
  await new Promise(resolve => setImmediate(resolve));
  await new Promise(resolve => setImmediate(resolve));

  // 1. Cross-origin ?api= MUST be rejected; SpatialGraphAdapter.apiBase stays same-origin ('').
  assert.equal(window.SpatialGraphAdapter.apiBase, '');
  assert.equal(
    fetchLog.some(req => req.url.includes('exfil.attacker.example')),
    false,
    'Cross-origin ?api= exfiltration fetch occurred!'
  );

  // 2. Query ?hostOrigin= MUST be ignored; server-injected origin MUST receive both ready events.
  assert.equal(window.OpsCryerHostSnapshotBridge.isTrustedOrigin('https://evil-query.example.org'), false);
  assert.equal(window.OpsCryerHostSnapshotBridge.isTrustedOrigin('https://backstage.example.org'), true);
  assert.ok(parentPosts.length >= 2);
  parentPosts.forEach(p => {
    assert.equal(p.origin, 'https://backstage.example.org');
    assert.notEqual(p.origin, '*');
  });
  const readyTypes = new Set(parentPosts.map(p => p.msg && p.msg.type));
  assert.ok(readyTypes.has('OPSCRYER_READY'));
  assert.ok(readyTypes.has('opscryer:ready'));

  const dispatchMsg = ev => (windowListeners.message || []).forEach(fn => fn(ev));
  parentPosts.length = 0;

  // 3. Untrusted origin MUST be ignored.
  dispatchMsg({
    origin: 'https://evil.example.net',
    source: parentWin,
    data: {type: 'opscryer:setDelegatedToken', provider: 'gitlab', token: 'evil-tok'},
  });
  assert.deepEqual(readBrainDelegatedTokens(), {});
  assert.equal(parentPosts.length, 0);

  // 4. Trusted origin with missing/null or sibling ev.source MUST be rejected.
  dispatchMsg({
    origin: 'https://backstage.example.org',
    source: null,
    data: {type: 'opscryer:setDelegatedToken', provider: 'gitlab', token: 'null-source-tok'},
  });
  dispatchMsg({
    origin: 'https://backstage.example.org',
    source: {otherFrame: true},
    data: {type: 'opscryer:setDelegatedToken', provider: 'gitlab', token: 'sibling-source-tok'},
  });
  assert.deepEqual(readBrainDelegatedTokens(), {});
  assert.equal(parentPosts.length, 0);

  // 5. Trusted Backstage parent origin MUST store token strictly in memory (zero sessionStorage/localStorage),
  //    emit opscryer:delegatedTokenAck back to ev.origin, and attach headers ONLY to same-origin fetches.
  fetchLog.length = 0;
  dispatchMsg({
    origin: 'https://backstage.example.org',
    source: parentWin,
    data: {type: 'opscryer:setDelegatedToken', provider: 'gitlab', token: 'pkce-live-token'},
  });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(readBrainDelegatedTokens().gitlab, 'pkce-live-token');
  assert.equal(storageWrites.length, 0, 'Delegated tokens must NEVER be persisted to sessionStorage or localStorage');
  assert.equal(parentPosts.length, 1);
  assert.deepEqual(parentPosts[0], {
    origin: 'https://backstage.example.org',
    msg: {type: 'opscryer:delegatedTokenAck', provider: 'gitlab', accepted: true},
  });
  // Same-origin fetch carries delegated token; cross-origin header helper refuses to attach it.
  const catReq = fetchLog.find(req => req.url.includes('/api/v1/graph/catalog'));
  assert.ok(catReq, 'Expected catalog refresh after delegated token set');
  assert.equal(catReq.headers['X-Brain-Delegated-Tokens'], JSON.stringify({gitlab: 'pkce-live-token'}));
  assert.deepEqual(buildBrainAuthHeaders('https://exfil.attacker.example'), {});

  // 6. Clear delegated token from trusted parent removes token cleanly.
  fetchLog.length = 0;
  dispatchMsg({
    origin: 'https://backstage.example.org',
    source: parentWin,
    data: {type: 'opscryer:clearDelegatedToken', provider: 'gitlab'},
  });
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(readBrainDelegatedTokens(), {});
  const clearedReq = fetchLog.find(req => req.url.includes('/api/v1/graph/catalog'));
  assert.ok(clearedReq, 'Expected catalog refresh after delegated token clear');
  assert.equal(clearedReq.headers['X-Brain-Delegated-Tokens'], undefined);
  console.log(JSON.stringify({ok: true}));
})().catch(err => {
  console.error(err);
  process.exit(1);
});
"""
        proc = subprocess.run(
            [node_bin, "-"],
            input=harness + "\n" + script + "\n" + assertions,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, f"Node harness failed: {proc.stderr}\n{proc.stdout}")
        res = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertTrue(res["ok"])


if __name__ == "__main__":
    unittest.main()
