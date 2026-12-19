# Degraded Operations — Running the Business While Systems Are Down

Ransomware "paralysis" is defeated by pre-planned manual operation, not by hoping restore is instant (see WSJ Dec 2026: Illinois improvised manual state payments when its vendor shut systems down).

## Essential-functions manual fallbacks (fill in per function)

| Function | Manual fallback | Owner | Trigger to switch |
|---|---|---|---|
| Payroll | Offline payroll register + bank file via alternate channel | Finance/HR | Payroll system unavailable > 1 pay cycle risk |
| Customer payments | Manual invoicing/checks process | Finance | Payment system down |
| Customer support | Alternate phone/portal, status page on independent host | Support lead | Primary systems isolated |
| Internal comms | Out-of-band channel (personal-device group chat / alternate tenant) | Exec owner | Corporate email/IdP untrusted |
| Vendor escalation | Alternate contacts + contract emergency clauses | Procurement | Vendor shut down or unreachable |

## Offline call tree (print + secure-store; test quarterly)

| Role | Name | Phone | Alt phone | Notes |
|---|---|---|---|---|
| Incident lead |  |  |  |  |
| Executive decision-maker |  |  |  |  |
| Legal counsel (retainer) |  |  |  |  |
| IR firm (retainer) |  |  |  |  |
| Cyber negotiator |  |  |  |  |
| Insurer / broker |  |  |  |  |
| Identity/IdP vendor support |  |  |  |  |
| Backup platform support |  |  |  |  |
| Key vendors (payments, ISP, cloud) |  |  |  | Add rows as needed |

Store printed copies in at least two locations; treat the sheet as sensitive (it is a target list).

## Insurance & vendor checklist

- [ ] Policy conditions mapped to controls: MFA, EDR coverage %, immutable backups, patch SLA — any gap = claim risk. Fix gaps before renewal.
- [ ] Notification deadlines and approved-vendor lists extracted into the IR playbook.
- [ ] Critical vendor inventory: function, security commitments, breach-notification SLA, your manual workaround, alternate provider.
- [ ] Contracts reviewed for right to disconnect a compromised vendor and to receive forensic cooperation.

## Defender sustainability (marathon rules)

- Rotation roster for incident duty; no single-person dependencies for containment/restore.
- Surge capacity via MDR/IR retainer — your team directs, they augment.
- Pre-agreed internal comms cadence to reduce ad-hoc escalation noise.
