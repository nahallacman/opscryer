<!-- SPDX-License-Identifier: Apache-2.0 -->
# Contributing to OpsCryer

Thank you for your interest in contributing to **OpsCryer**!

## Development Setup

```bash
python -m venv .venv
source .venv/bin/activate  # or .venv\Scripts\Activate.ps1 on Windows
pip install -e ".[server,dev]"
```

## Engineering Standards

1. **Module Boundaries (`<= 600` LOC):** Every production Python module under `src/opscryer/` must remain `<= 600` lines, include `# SPDX-License-Identifier: Apache-2.0` in the first two lines, and avoid mutating `sys.path`.
2. **Single OS Adapter Boundary:** Isolate OS-specific logic inside `src/opscryer/platform.py` (no direct `os.name` or `sys.platform` checks elsewhere in `src/opscryer/`).
3. **Zero-Build Air-Gapped UI:** Files under `src/opscryer/static/` must use native ES modules + CSS with zero external URLs/CDNs, zero inline `<script>`, and zero `on*=` attributes.
4. **Line Endings & Commits:** Use `LF` (`\n`) line endings and lowercase [Conventional Commits](https://www.conventionalcommits.org/) (`feat: ...`, `fix: ...`, `docs: ...`, `ci: ...`, subject `<= 100` chars).
5. **Public OPSEC:** Never commit internal cluster hostnames, private LAN IPs, raw API tokens, or private knowledge graph files; use `example.org` / RFC 5737 documentation placeholders in tests and examples.

## Pre-Submit Verification

Run the full air-gapped verification gate before opening a Pull Request:

```bash
python scripts/ci_verify.py
```

## License

By contributing, you agree that your contributions will be licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).
