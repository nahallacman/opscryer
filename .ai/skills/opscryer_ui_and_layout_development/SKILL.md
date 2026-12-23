---
name: opscryer_ui_and_layout_development
description: "Conventions for editing OpsCryer v2 zero-build native ESM static UI, PluggableUIHost, Backstage CSP frame-ancestors, and air-gap UI compliance."
---
# OpsCryer v2 Zero-Build ESM UI & Pluggable Host Development

## 1. Zero-Build Native ESM & Strict CSP Rules
- All default UI assets live under `src/opscryer/static/` (`index.html`, `styles/*.css`, `js/*.js`).
- Never add inline `<script>` tags, inline `on*=` event attributes, or inline `style=` attributes in `index.html`.
- Prefer standard DOM APIs (`document.createElement`, `textContent`, `replaceChildren`, `addEventListener`) over `innerHTML` for untrusted backend data.
- Never reference external URLs, remote fonts, or CDNs anywhere in `src/opscryer/static/`; `meshworks.airgap.scan_static_ui_bundle_for_external_urls()` enforces 0 violations in CI.

## 2. Pluggable Partner UI (`OPSCRYER_UI_DIR`) & Backstage CSP
- `PluggableUIHost` (`src/opscryer/ui_host.py`) resolves `OPSCRYER_UI_DIR` with strict path containment (`is_relative_to`) and symlink refusal on every path segment.
- `security/headers.py` emits `frame-ancestors 'none'` and `X-Frame-Options: DENY` by default.
- When `OPSCRYER_ALLOWED_FRAME_ANCESTORS` (or legacy `OPSCRYER_FRAME_ANCESTORS`) contains explicit validated origins (never `*`), `X-Frame-Options: DENY` is omitted so Backstage 2.0 iframe hosting works cleanly, and `/api/v1/ui/bootstrap` exports `allowed_host_origins` to `static/js/host_bridge.js`.
