# CITADEL — BASTION × MIRAGE

![CITADEL hero](assets/citadel-hero.svg)

**CITADEL** unifies two Protocol-X defenses into one testable system:

- **[BASTION](https://github.com/Protocol-X-01/bastion)** (`bastion/` here) — the ransomware shield program: blueprint, detection pack, enterprise governance, audit kit, and playbooks.
- **[MIRAGE](https://github.com/Protocol-X-01/MIRAGE)** — the deception edge: deterministic Sentinel scoring that diverts suspicious traffic to the synthetic Labyrinth decoy.

CITADEL adds the missing link between them: **what happens at the C2 layer** — and the **locksmith test** that proves the worst day still ends in recovery.

## The locksmith test (`locksmith.py`)

A benign, loopback-only simulation — dummy files, imitation lock (scramble+rename in a `/tmp` sandbox), synthetic telemetry. No malware at any point.

| Scenario | Story | Expected result |
|---|---|---|
| `early` | Beacons redirected to a sinkhole/tarpit (BASTION egress + MIRAGE-style edge). Attacker gets a stalled wall, never tasking. | **CONTAINED** — estate intact, nothing locked |
| `late` | Sinkhole too late: mock attacker reachable, imitation lock applied, marker dropped. BASTION detections fire. | **RECOVERED** — locksmith restore from the pre-lock immutable snapshot; hashes match; no key used, no payment made |
| `mirage` (check) | MIRAGE Sentinel Go tests, when `~/MIRAGE` is present. | PASS (skips cleanly when absent) |

```sh
python3 locksmith.py            # early + late + MIRAGE check
python3 locksmith.py --scenario early
python3 locksmith.py --scenario late
```

The "locksmith" is deliberately *not* decryption: real ransomware keys are unrecoverable, so the locksmith path is BASTION §5 — immutable backup restore with hash verification. The scramble is reversible only because this script created it; it exists to prove destruction and restoration honestly.

## C2 cable-cutter doctrine (see `bastion/BLUEPRINT.md` §4/§6)

Sinkhole + tarpit at protocol-agnostic layers (DNS RPZ redirect, egress proxy, SNI redirect, TCP stall): infected hosts phone *you*, you log cohorts and fingerprints, the attacker gets silence and delay — no source code or protocol knowledge required. Operating a fake C2 that *tasks* real bots is law-enforcement territory and out of scope here; enterprises log, stall, isolate, and refer.

## Layout

- `bastion/` — the full BASTION v1.2.1 tree (blueprint, detections, enterprise layer, playbooks, mock-attack harness)
- `locksmith.py` — the combined BASTION × MIRAGE scenario test described above

## Assets

- [`assets/citadel-banner.svg`](assets/citadel-banner.svg) — hero banner (vector, editable, no external dependencies)

## Status

v1.0.0 — locksmith harness verified (early CONTAINED, late RECOVERED, MIRAGE Sentinel PASS). Next: wire MIRAGE's Docker loopback smoke suites into CI-style runs where Docker access exists.

## Copyright

![Copyright](assets/copyright.svg)

Copyright 2026 Protocol-X. All rights reserved.

No license is granted to use, copy, modify, or distribute this software or any part of it without a separate written agreement from Protocol-X.
