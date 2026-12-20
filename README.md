# CITADEL — BASTION × MIRAGE

![CITADEL](assets/citadel-hero.png)

**CITADEL** unifies two Protocol-X defenses into one testable system:

- **[BASTION](https://github.com/Protocol-X-01/bastion)** (`bastion/` here) — the ransomware shield program: blueprint, detection pack, enterprise governance, audit kit, and playbooks.
- **[MIRAGE](https://github.com/Protocol-X-01/MIRAGE)** — the deception edge: deterministic Sentinel scoring that diverts suspicious traffic to the synthetic Labyrinth decoy.

CITADEL adds the missing link between them: **C2 containment at the egress/deception layer** and **hash-verified immutable recovery** when ransomware pressure bypasses the perimeter.

## Quickstart (install, verify, and run)

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python3 worm_vault.py --self-test
python3 locksmith.py
```

To point `worm_vault.py` at a live AWS S3 or MinIO Object Lock bucket:

```sh
export CITADEL_S3_BUCKET="your-worm-bucket"
export CITADEL_S3_ENDPOINT="https://minio.example.internal:9000"   # omit for AWS S3
export CITADEL_WORM_MODE="GOVERNANCE"
export CITADEL_WORM_RETAIN_DAYS="30"
# Signs snapshot manifests so a restore can reject forged metadata. Keep this
# secret safe and available at restore time; backup/restore refuse to run without it.
export CITADEL_WORM_MANIFEST_KEY="$(openssl rand -hex 32)"
python3 worm_vault.py verify-bucket
python3 worm_vault.py backup --source /path/to/data --prefix snapshot-2026-12-20
python3 worm_vault.py restore --prefix snapshot-2026-12-20 --dest /path/to/restore
```

## The locksmith test (`locksmith.py`)

An isolated, zero-malware verification harness — synthetic estate files, reversible imitation lock in `/tmp`, and simulated C2/EDR telemetry — designed to prove containment and restoration end to end.

| Scenario | Story | Expected result |
|---|---|---|
| `early` | Beacons redirected to a sinkhole/tarpit (BASTION egress + MIRAGE-style edge). Attacker gets a stalled wall, never tasking. | **CONTAINED** — estate intact, nothing locked |
| `late` | Sinkhole bypassed: imitation lock applied, ransom marker dropped, and all seven BASTION technique detections evaluated. | **RECOVERED** — all 7 expected technique IDs fire and 40/40 estate files restore with matching SHA-256 hashes (no key, no payment). |
| `combined` | Cable-cutter tarpit runs first (`stall`/`drip`/`drop`/`reset`); if beacons complete, execution escalates to imitation lock, BASTION detection, and locksmith recovery. | **CONTAINED** on tarpit hold or **RECOVERED** with full hash-verified restoration on bypass. |
| `worm` | Real `boto3` S3 Object Lock (`GOVERNANCE`) snapshot upload, delete- and overwrite-rejection checks, HMAC-signed manifest, MIRAGE audit correlation, and SHA-256 restore (`worm_vault.py`). | **WORM-VERIFIED** — Object Lock blocks delete and overwrite (`403`) and `40/40` files restore cleanly. |
| MIRAGE unit checks | Runs the separate MIRAGE Sentinel Go tests when `~/MIRAGE` is present. | **PASS**, **FAIL**, or **SKIP** |

```sh
python3 locksmith.py            # early + late + combined + MIRAGE unit checks
python3 locksmith.py --scenario early
python3 locksmith.py --scenario late
python3 locksmith.py --scenario combined
python3 locksmith.py --scenario worm
```

The "locksmith" is deliberately *not* decryption: real ransomware keys are unrecoverable, so recovery follows BASTION §5 — restoring from an isolated immutable snapshot and verifying every file's SHA-256 digest.

## C2 cable-cutter doctrine (see `bastion/BLUEPRINT.md` §4/§6)

Sinkhole + tarpit at protocol-agnostic layers (DNS RPZ redirect, egress proxy, SNI redirect, TCP stall): infected hosts phone *you*, you log cohorts and fingerprints, the attacker gets silence and delay — no source code or protocol knowledge required. Operating a fake C2 that *tasks* real bots is law-enforcement territory and out of scope here; enterprises log, stall, isolate, and refer.

## Layout

- `bastion/` — the full BASTION v1.2.1 tree (blueprint, detections, enterprise layer, playbooks, mock-attack harness)
- `locksmith.py` — the combined BASTION × MIRAGE containment, detection, and recovery suite
- `worm_vault.py` — S3 Object Lock / MinIO WORM snapshot and verified restore provider (`CITADEL_S3_BUCKET`, `CITADEL_S3_ENDPOINT`, `CITADEL_WORM_MODE`, `CITADEL_WORM_MANIFEST_KEY`). Restores re-verify Object Lock and authenticate the manifest signature before writing any file; forged manifests, wrong keys, and lock-disabled buckets fail closed. On live S3, pair Object Lock with versioning and a bucket policy that restricts `s3:PutObject` to the backup role — a writer who can add new versions is exactly what the manifest signature defends against.

## Assets

- [README banner (PNG)](assets/citadel-hero.png)
- [Original editable banner (SVG)](assets/citadel-banner.svg)

## Status

Verified across `early` (`CONTAINED`), `late` (`RECOVERED` — 7/7 technique detections, 40/40 SHA-256 hash matches), `combined`, and `MIRAGE` Go unit checks. Production deployment pairs this harness with WORM/object-lock backup storage, network-layer tarpit/RPZ enforcement, and live SIEM/EDR telemetry ingestion.

## Copyright

[![Copyright 2026 Protocol-X. Free to use. Read the license.](assets/copyright.png)](LICENSE)

Copyright 2026 Protocol-X.

You may use this project free of charge. Copying the code, modifying the project, redistributing it, sublicensing it, or selling copies requires prior written permission from Protocol-X. See the [license terms](LICENSE).
