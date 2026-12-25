# Enterprise Governance & Roles

Rampart is owned as a business-risk program, not an IT project. It was published as BASTION. Every control has a named owner; unowned controls are aspirations.

## Roles

| Role | Owns | Key decisions |
|---|---|---|
| Executive sponsor (C-suite/board delegate) | Risk appetite, funding, incident authority | Accept residual risk; approve extortion posture with counsel |
| CISO / security lead | Program, metrics, roadmap, control evidence | Detection tuning, enforcement timing (shadow → enforce) |
| CIO / infrastructure lead | Identity, network, backup platforms | Segmentation changes, restore priorities, change windows |
| Business continuity owner | Degraded operations, manual fallbacks | When to switch to manual payroll/payments/comms |
| Incident lead (pre-named, deputy named) | Response execution per playbook | Containment actions in the first hour |
| Legal + external retainers (IR, negotiator, insurer broker) | Privilege, notification, negotiation, claims | Regulator/customer notification; any payment question |

## RACI (core controls)

R = Responsible (does), A = Accountable (owns outcome), C = Consulted, I = Informed

| Control | CISO | CIO/Infra | Continuity | Exec sponsor | Legal/Retainer |
|---|---|---|---|---|---|
| Phishing-resistant MFA & tiered admin | A | R | I | I | — |
| Edge patching ≤7 days (KEV) | A | R | I | I | — |
| EDR coverage & triage | A | R | I | I | — |
| Egress allowlisting & DNS control | A | R | C | I | — |
| Immutable backups & restore tests | C | A/R | C | I | I (insurance evidence) |
| Degraded-ops fallbacks & call tree | C | C | A/R | I | C |
| Incident declaration & comms | C | C | C | A | R (legal wording) |
| Vendor security requirements | A | R | C | I | C (contract terms) |

## Operating cadence

- **Monthly:** control-evidence review (metrics dashboard, § metrics doc), patch/KEV exceptions with expiry dates.
- **Quarterly:** restore test results, tabletop or partial exercise, vendor evidence refresh, insurance-condition check.
- **Annually:** full restore + domain-recovery exercise, independent assessment against the control mapping, board risk report.
- **On incident:** playbook cadence — updates to exec sponsor at agreed intervals; single spokesperson; timed decision log.

## Policy set to adopt (minimum)

1. Identity & privileged access (MFA standard, tiering, break-glass).
2. Vulnerability & patch management (KEV-first SLAs, exception process ≤30 days with compensating controls).
3. Backup & recovery (3-2-1-1-0, immutability, restore-test evidence, RTO/RPO per service tier).
4. Network egress (default-deny servers, approved destinations, DNS control).
5. Incident response & extortion (retainers, legal privilege, no-payment-without-counsel rule).
6. Third-party security (onboarding evidence, notification SLAs, exit/manual fallback).
7. Data handling for degraded ops (paper/offline records are sensitive data: storage, retention, destruction).
