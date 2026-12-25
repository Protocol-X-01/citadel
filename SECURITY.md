# Security Policy

## Reporting a vulnerability

Use GitHub private vulnerability reporting on this repository
(Security tab → "Report a vulnerability"), or open a security advisory
draft if you are a maintainer. We aim to triage reports within 72 hours.

Please do not file public issues for unpatched security problems.

## Supported versions

| Version | Supported |
|---|---|
| current source (manifest v3) | ✓ epoch-bound manifests, retention pin, staged restore, S3 default `COMPLIANCE` |
| 1.3.0 | partial. Version pinning stops a forged latest object. It does not stop a write-capable principal from republishing an older authentic manifest as the latest pair. Upgrade to the current source. |
| < 1.3.0 | ✗ upgrade; see advisory below |

## Published advisories

- [GHSA-vgcx-x8q9-m72v](https://github.com/Protocol-X-01/citadel/security/advisories/GHSA-vgcx-x8q9-m72v) —
  Shadow-version attack broke WORM restore availability on versioned storage
  backends (S3 Object Lock, and equivalently versioned GCS/Azure) before
  v1.3.0. Fixed in 1.3.0 by version-pinned restores, a manifest version walk,
  and per-version retention re-verification. Verified against live AWS S3
  for that pin. The pin still accepted any authentic manifest that was the
  newest verifying object. The current source adds a monotonic epoch, binds
  the signature to prefix and store, and refuses a rollback onto an older
  authentic manifest. On 25 December 2026 that epoch choice was restored from
  a one-day AWS `COMPLIANCE` lab, an Azure container with version-level
  immutability in `LOCKED` mode, and a Backblaze B2 `COMPLIANCE` bucket.
  A write-capable caller republished an older authentic manifest and wrote a
  garbage manifest. Restore returned the highest epoch. Root could not delete
  the AWS object. The Azure account key could not delete the locked versions.
  B2 denied both a normal delete and a governance bypass. Restore also writes
  to a staging directory and swaps it into place only after every object
  verifies, so a failed restore does not wipe the destination first. New S3
  backups default to `COMPLIANCE`. `GOVERNANCE` and Azure/GCS `UNLOCKED`
  require an explicit lab opt-in. On Azure version-level immutability, a later
  backup writes a new locked version. `overwrite=False` cannot take that
  second snapshot. GCS was not called. Wasabi, IDrive e2, and OVHcloud were
  not called in this run.
