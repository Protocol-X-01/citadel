# CITADEL v1.0.0 — BASTION × MIRAGE

Unified ransomware defense with sinkhole containment and a benign locksmith restore test.

## BASTION × MIRAGE

- [`bastion/`](https://github.com/Protocol-X-01/citadel/tree/main/bastion) — full BASTION v1.2.1 tree (blueprint, detections, enterprise layer, playbooks, mock-attack harness)
- MIRAGE integration — referenced edge deception gateway (`~/MIRAGE`), Sentinel Go tests run as integration check when present

## The locksmith test (`locksmith.py`)

Benign loopback-only simulation — dummy files, imitation lock (scramble+rename in `/tmp` sandbox), synthetic telemetry. **No malware.**

| Scenario | Verdict |
|---|---|
| `early` | Sinkhole/tarpit stops C2 beacons — **CONTAINED**, estate intact |
| `late` | Too late for sinkhole: imitation lock applied, detections fire, locksmith restore from immutable snapshot — **RECOVERED**, all hashes match, no key, no payment |
| `mirage` | Sentinel Go tests — **PASS** (skips cleanly when MIRAGE absent) |

Run: `python3 locksmith.py` | `--scenario early\|late\|combined` | `--skip-mirage`

## C2 cable-cutter doctrine

Sinkhole + tarpit at protocol-agnostic layers (DNS RPZ, egress proxy, SNI redirect, TCP stall). Infected hosts phone you; you log cohorts; attacker gets silence. No trojan source required. Operate a tasking fake C2 only under law-enforcement authority — enterprises log, stall, isolate, refer.

## Artifact verification

| File | SHA-256 |
|---|---|
| citadel-v1.0.0.tar.gz | `5ade0e8fc6f1dc13523365461ef6472a2a7df503bc78f86e585419e9d28c2a4e` |

Verify: `sha256sum -c citadel-v1.0.0.tar.gz.sha256`

## License

Copyright 2026 Protocol-X. All rights reserved.

No license is granted to use, copy, modify, or distribute this software or any part of it without a separate written agreement from Protocol-X. See `LICENSE` / `NOTICE`.
