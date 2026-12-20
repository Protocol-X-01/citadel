# CITADEL — BASTION × MIRAGE

![CITADEL](assets/citadel-hero.png)

**CITADEL** unifies two Protocol-X defenses into one testable system:

- **[BASTION](https://github.com/Protocol-X-01/bastion)** (`bastion/` here) — the ransomware shield program: blueprint, detection pack, enterprise governance, audit kit, and playbooks.
- **[MIRAGE](https://github.com/Protocol-X-01/MIRAGE)** — the deception edge: deterministic Sentinel scoring that diverts suspicious traffic to the synthetic Labyrinth decoy.

CITADEL connects containment and recovery in a local exercise. The locksmith checks that the dummy files restore to their original hashes.

## The locksmith test (`locksmith.py`)

A benign, loopback-only simulation — dummy files, imitation lock (scramble+rename in a `/tmp` sandbox), synthetic telemetry. No malware at any point.

| Scenario | Story | Expected result |
|---|---|---|
| `early` | Beacons redirected to a sinkhole/tarpit (BASTION egress + MIRAGE-style edge). Attacker gets a stalled wall, never tasking. | **CONTAINED** — estate intact, nothing locked |
| `late` | The simulation applies its imitation lock and evaluates synthetic BASTION signals. | **RECOVERED** when all seven expected technique IDs appear and the snapshot restores the expected file hashes. |
| `combined` | The exercise attempts containment first and checks the estate. | **CONTAINED** when the tarpit receives the test traffic, returns zero successful responses, and the estate remains intact. If the test traffic completes successfully, the exercise proceeds to recovery. |
| MIRAGE unit checks | Runs the separate MIRAGE Sentinel Go tests when `~/MIRAGE` is present. | **PASS**, **FAIL**, or **SKIP** |

```sh
python3 locksmith.py            # early + late + combined + MIRAGE unit checks
python3 locksmith.py --scenario early
python3 locksmith.py --scenario late
python3 locksmith.py --scenario combined
```

The locksmith models the backup-restore procedure in BASTION §5. It checks restored dummy files against their original hashes. The harness models backup immutability with a read-only snapshot in its temporary sandbox.

## C2 cable-cutter doctrine (see `bastion/BLUEPRINT.md` §4/§6)

Sinkhole + tarpit at protocol-agnostic layers (DNS RPZ redirect, egress proxy, SNI redirect, TCP stall): infected hosts phone *you*, you log cohorts and fingerprints, the attacker gets silence and delay — no source code or protocol knowledge required. Operating a fake C2 that *tasks* real bots is law-enforcement territory and out of scope here; enterprises log, stall, isolate, and refer.

## Layout

- `bastion/` — the full BASTION v1.2.1 tree (blueprint, detections, enterprise layer, playbooks, mock-attack harness)
- `locksmith.py` — the combined BASTION × MIRAGE scenario test described above

## Assets

- [README banner (PNG)](assets/citadel-hero.png)
- [Original editable banner (SVG)](assets/citadel-banner.svg)

## Status

Deployment coverage requires a restore exercise against the actual backup system and evidence from the deployed detection pipeline.

## Copyright

[![Copyright 2026 Protocol-X. Free to use. Read the license.](assets/copyright.png)](LICENSE)

Copyright 2026 Protocol-X.

You may use this project free of charge. Copying the code, modifying the project, redistributing it, sublicensing it, or selling copies requires prior written permission from Protocol-X. See the [license terms](LICENSE).
