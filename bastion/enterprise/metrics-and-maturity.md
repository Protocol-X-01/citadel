# Metrics, Thresholds & Maturity

## Board/SOC dashboard (report monthly; thresholds trigger action, not just discussion)

| Metric | Green | Amber (action plan) | Red (exec escalation) |
|---|---|---|---|
| EDR coverage (endpoints + servers) | 100% | ≥98% with dated remediation | <98% or any server uncovered |
| Phishing-resistant MFA (remote + admin + backup console) | 100% | ≥98% | <98%, or backup console <100% at any value |
| Internet-facing KEV items open >7 days | 0 | 1–2 with compensating control + expiry | ≥3, or any >30 days |
| Restore tests passed (monthly count) | All scheduled pass | 1 fail, retest ≤14 days | Any fail untested, or 2 consecutive fails |
| Immutable/offline backup copy verified | Daily verification OK | Verification gap ≤3 days | No verified immutable copy |
| Server egress violations blocked (not just logged) | 100% of non-allowlisted blocked | Logging-only on non-critical segment | Any critical server internet-egress open |
| Privileged accounts outside tiering | 0 standing | Exceptions with expiry ≤30d | Unmanaged standing global admin |
| MTTD / MTTR (rolling quarter, incidents + exercises) | Trending down vs. baseline | Flat | Rising, or no measurement |
| Tabletop/restore exercises | Quarterly tabletop, semiannual restore | 1 missed | 2+ missed |

## Maturity model

- **Level 1 — Reactive:** backups exist (untested), MFA partial, EDR partial. Ransomware is an existential risk.
- **Level 2 — Defined:** policies adopted, owners named, KEV patching routine, immutable backup with a passed restore test, playbooks written.
- **Level 3 — Managed:** metrics dashboard live with thresholds, segmentation + egress enforced, quarterly exercises, vendor evidence current, insurance conditions met with evidence.
- **Level 4 — Assured:** independent assessment, purple-team/adversary-emulation loop (offensive models under lab guardrails), enforced edge deception (MIRAGE pilot graduated), recovery demonstrated against RTO in exercises.

**Enterprise-ready bar = Level 3 sustained for two consecutive quarters.** Level 4 evidence is what insurers and regulated customers increasingly ask for.

## Reporting template (one page)

Risk headline (maturity level + trajectory) · top 3 red/amber metrics with owners & dates · restore-test last result + RTO achieved · KEV exceptions expiring ≤30 days · vendor incidents affecting us · exercise schedule · decisions needed from executives.
