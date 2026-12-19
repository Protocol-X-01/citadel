# Incident Response Playbook — Ransomware / Extortion

Pre-agree this before an incident. WSJ (Dec 2026) reports IR firms turning clients away during surges — a retainer you already hold beats a queue you're in.

## 0. Pre-staged (do now)

- [ ] Retainers signed: incident-response firm, legal counsel experienced in breach/extortion, cyber negotiator, communications support. Phone numbers in the offline call tree (`degraded-operations.md`).
- [ ] Cyber-insurance policy reviewed: MFA/EDR/backup warranties, exclusions, notification deadlines, approved-vendor requirements. Calendar the renewal review.
- [ ] Break-glass admin accounts vaulted and tested; token/session revocation procedure documented.
- [ ] Law-enforcement contacts known (local FBI field office / national CERT equivalent).

## 1. Contain (first hour)

1. Isolate affected hosts via EDR network containment — don't power off (preserve memory/evidence).
2. Disable compromised accounts; revoke sessions, refresh tokens, API keys, certificates.
3. Block identified C2/exfiltration domains/IPs at proxy, DNS (RPZ), and firewall. Snapshot affected VMs before any cleanup.
4. Alert: executive owner + legal + insurer per policy notification terms. Start a timed decision log.

## 2. Preserve & scope

- Centralize logs (EDR, DNS, proxy, NetFlow, VPN, backup) with integrity protection; record scope: hosts, accounts, data accessed/exfiltrated.
- Determine entry vector using the audit checklist patterns (edge CVE? valid credentials? phishing?) — fix the vector before rebuilding.
- Engage negotiator/legal before any attacker contact. **Never pay without counsel** — payment guarantees neither decryption nor deletion, and may have legal/sanctions implications.

## 3. Eradicate

- Rebuild from known-good gold images; do not "clean" production hosts.
- If a domain controller is in scope: assume all privileged credentials compromised — reset KRBTGT twice, rotate every privileged secret, reissue certificates, force password changes.
- Hunt with the detection pack (Sigma/YARA/Suricata in `../detections/`) across the fleet for the same TTPs before reconnecting anything.

## 4. Recover

- Restore in dependency order from **immutable** backups: identity/DNS → core servers → user data. Verify a sample clean before each wave.
- Run degraded operations (`degraded-operations.md`) until normal service resumes.
- Post-incident review within 2 weeks: timeline, detection gaps, audit-checklist updates, insurance lessons.

## Comms templates (pre-draft)

Board/executives (impact + decisions needed) · staff (what to stop/start doing) · customers/regulators (facts, no speculation) · vendors (dependency status). One spokesperson, one update cadence.
