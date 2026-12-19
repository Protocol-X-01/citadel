# BASTION — Ransomware Shield

**BASTION** is a layered ransomware-defense project: a full architecture blueprint plus a deployable detection pack, audit tooling, and response playbooks — designed to stop both encryption ("paralysis") and theft ("exfiltration"), and to recover in hours.

Built entirely from public threat intel (CISA advisories, MITRE ATT&CK, published malware analysis, exploited-CVE history). **No live malware is collected, stored, or run** — detections target behavior, not samples.

> Honest premise: no shield is absolute. BASTION assumes any single layer can fail and engineers the next layer to catch it.

## What's inside

| Component | Path | Purpose |
|---|---|---|
| Blueprint | [`BLUEPRINT.md`](BLUEPRINT.md) | Full architecture: identity, edge, endpoint, segmentation & egress (anti-exfiltration core), immutable backups, detection, recovery, MIRAGE fit, and current-threat-climate notes (WSJ, Dec 2026) |
| Detection pack | [`detections/`](detections/) | Sigma rules (T1490 shadow-copy deletion, T1486 mass encryption, T1003.001 LSASS dumping, T1071.004/T1567 DNS tunneling/DGA), YARA ransom-note markers, Suricata C2/edge rules — tune before enforcing |
| Audit | [`audit/`](audit/) | CVE & attack-history checklist (CISA KEV ransomware-flagged first) + asset inventory template (CSV) |
| Playbooks | [`playbooks/`](playbooks/) | Incident response (contain → preserve → eradicate → recover) and degraded operations (manual payroll/payments, offline call tree, insurance/vendor/retainer checks) |
| MIRAGE integration | [`mirage-integration.md`](mirage-integration.md) | How the separate MIRAGE deception gateway (edge scoring → Labyrinth decoy) plugs in; signal mapping and shadow→enforce pilot gates |
| Enterprise layer | [`enterprise/`](enterprise/) | Governance & RACI, framework control mapping (CIS/NIST/ISO), metrics with red/amber/green thresholds & maturity model, phased implementation roadmap with acceptance gates, vendor/insurance contract requirements, tabletop exercise script, risk-register template |
| Mock attack test | [`testing/mock_attack.py`](testing/mock_attack.py) | Benign ransomware-behavior simulator (dummy files, loopback sink, synthetic telemetry — no malware) with three scenarios: `full` (all 7 detections must fire), `benign` (false-positive control — zero alerts), `slow` (low-and-slow under thresholds — documents detection limits). `python3 testing/mock_attack.py --scenario full\|benign\|slow` |

## Core principles

1. **Egress is the extortion kill-switch.** Default-deny server egress, controlled DNS (no unknown DoH/Tor), upload anomaly alerting. If C2 and stolen data can't leave, gangs lose leverage.
2. **Make paralysis pointless.** 3-2-1-1-0 immutable, isolated backups — with monthly *tested* restores. Untested backup = no backup.
3. **Behavior over hashes.** New variants evade hash lists; they cannot avoid mass-encryption, shadow-copy deletion, and beaconing patterns.
4. **Pre-arranged help.** IR/legal/negotiator retainers and insurance fine print sorted *before* an incident — during surges, responders turn clients away.
5. **Operate degraded.** Manual fallbacks for payroll/payments/comms, an offline call tree, and cross-region cover keep the business running while systems restore.

## Suggested adoption order

1. **Week 1:** Audit checklist — edge/VPN/backup inventory vs. CISA KEV. Confirm one immutable backup and one successful test restore.
2. **Weeks 2–4:** Import detections in audit/shadow mode; canary files; tune thresholds.
3. **Month 2:** Egress allowlisting, DNS filtering, tiered admin + LAPS, phishing-resistant MFA on every remote/admin path (including the backup console).
4. **Month 3:** MIRAGE shadow pilot at the web edge; tabletop exercise from the playbooks; fix findings, re-audit.

## Relationship to MIRAGE

MIRAGE (`~/MIRAGE`) is a separate Protocol-X project — a Go/NGINX defensive deception gateway used here as the web-edge layer. It is referenced, not bundled. Its shadow-mode telemetry and synthetic Labyrinth decoy provide the safe experimentation loop for BASTION's edge detections.

## Status & roadmap

- **v1.2.1 (this release):** v1.1.0 (enterprise layer) plus the mock-attack test harness with three scenarios — `full` (7/7 detections, hashes unchanged), `benign` (zero false positives), `slow` (documented under-threshold limit) — all verified passing on this host; MIRAGE's Go suite also green (its Docker loopback suites require docker-group access). Enterprise-ready bar: Maturity Level 3 sustained two quarters (see enterprise metrics).
- **Next:** shadow-mode detections in a real environment → tune false positives → MIRAGE enforcement pilot. Offensive-model assistance (controlled adversary emulation in an isolated lab, per the blueprint's Tier rules) is planned as a follow-up improvement loop, not part of v1.0.0.

## Copyright

![Copyright](assets/copyright.svg)

Copyright 2026 Protocol-X. All rights reserved.

No license is granted to use, copy, modify, or distribute this software or any part of it without a separate written agreement from Protocol-X.
