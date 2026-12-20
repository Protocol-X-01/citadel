# Security Policy

## Reporting a vulnerability

Use GitHub private vulnerability reporting on this repository
(Security tab → "Report a vulnerability"), or open a security advisory
draft if you are a maintainer. We aim to triage reports within 72 hours.

Please do not file public issues for unpatched security problems.

## Supported versions

| Version | Supported |
|---|---|
| >= 1.3.0 | ✓ (version-pinned WORM restores) |
| < 1.3.0 | ✗ upgrade; see advisory below |

## Published advisories

- [GHSA-vgcx-x8q9-m72v](https://github.com/Protocol-X-01/citadel/security/advisories/GHSA-vgcx-x8q9-m72v) —
  Shadow-version attack broke WORM restore availability on versioned storage
  backends (S3 Object Lock, and equivalently versioned GCS/Azure) before
  v1.3.0. Fixed by version-pinned restores, manifest version walk, and
  per-version retention re-verification. Verified against live AWS S3.
