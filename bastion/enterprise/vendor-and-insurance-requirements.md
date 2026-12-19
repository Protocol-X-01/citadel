# Vendor & Insurance Requirements (contract-ready clauses)

Ransomware enters through vendors and paralyzes through dependencies (WSJ, Dec 2026: a payment vendor's shutdown halted state payments). Treat suppliers as part of the castle wall.

## Minimum vendor security evidence (require at onboarding + renewal)

- MFA (phishing-resistant for remote/admin access), EDR on vendor-accessible systems, patch SLA for exploited CVEs (KEV-class ≤7 days internet-facing).
- Backup/restore capability with test evidence if they hold your data or run your processes.
- Incident notification ≤24h from detection (contractual), forensic cooperation, named emergency contacts (tested call tree).
- Sub-processor list + their security attestations (SOC 2 Type II / ISO 27001 or equivalent, current ≤12 months).

## Contract clauses to include

1. Right to suspend vendor connectivity immediately on suspected compromise, without penalty.
2. Breach notification timeline + evidence preservation duty.
3. Security requirements as an exhibit with change notice (no silent downgrades).
4. Exit plan: data return/destruction certificate, transition assistance, and your manual fallback for critical functions.
5. Audit/evidence rights and remediation timelines for critical findings.

## Insurance alignment checklist (review before binding/renewal)

- [ ] Application statements match reality (MFA %, EDR coverage, backup immutability, patch latency are routinely attested — the metrics dashboard is your evidence; inaccuracy risks voidance).
- [ ] Conditions & exclusions read: failure-to-maintain clauses, prior-knowledge, infrastructure/war exclusions, sublimits for incident response/legal.
- [ ] Approved-panel requirements (IR firm, counsel, negotiator) vs. your retainers — align before an incident, not during.
- [ ] Notification deadlines and consent-to-settle/negotiate mechanics extracted into the IR playbook.
- [ ] Social-engineering / funds-transfer and business-interruption waiting periods understood by Finance (degraded-ops triggers often align to waiting periods).
