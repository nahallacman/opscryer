## Summary

<!-- Describe what changed and why. -->

## Verification

- [ ] `python scripts/ci_verify.py` passes locally (air-gapped unit + integration tests, `<= 600` LOC cap, 0 external UI URLs, 0 OPSEC/LF violations)
- [ ] New or modified Python files include `# SPDX-License-Identifier: Apache-2.0`
- [ ] Commit messages and PR title use lowercase Conventional Commits (`<= 100` chars)
- [ ] No private hostnames, LAN IPs, or raw credentials included
