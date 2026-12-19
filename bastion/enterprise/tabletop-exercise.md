# Tabletop Exercise — "Double Extortion Friday"

90–120 minutes. Players: exec sponsor, CISO, CIO, continuity owner, legal, comms, finance/payroll, plus (optionally) retainer reps. Facilitator injects; players must decide out loud. Score against the playbook, not hindsight.

## Scenario

**09:10 —** EDR flags mass file modification on a file server; canary file touched. Simultaneously, DNS logs show a 40-minute upload burst to a rare external host.
**09:40 —** A second server shows shadow-copy deletion. Helpdesk reports users can't open shared documents.
**10:30 —** Ransom note + leak-site post: 200GB allegedly exfiltrated, 72-hour countdown. Your payment-processing vendor calls: they've detected suspicious activity and are shutting down *your* payment access "as a precaution."
**11:15 —** Payroll runs tonight. The primary payroll system is on the encrypted segment. Finance asks for instructions.
**13:00 —** A journalist calls comms. A regulator emails asking what happened. An employee posts a photo of a ransom note on social media.
**Day 2 —** Immutable backup restore of the file server succeeds, but the domain controller is in scope: credential compromise is suspected. IR firm says their breach coach can start in 6 hours (retainer) or 3 days (new client).

## Injects / decision points

1. First-hour containment: who isolates what, who declares the incident, who calls legal/insurer? (Timed.)
2. Egress evidence: approve disconnecting the vendor connection — does anyone have authority + contact?
3. Extortion: negotiator engaged? What is communicated externally before facts are known?
4. Degraded ops: switch payroll to manual fallback — who triggers, what's the bank-file path, where are the printed registers/call tree?
5. Identity reset: approve KRBTGT double-reset + forced rotations during business hours — comms plan?
6. Media/regulator: single spokesperson, holding statement within 60 minutes?
7. Recovery sequencing: restore order vs. business pressure to reconnect untested systems.

## Scoring (facilitator completes)

| Area | Pass | Partial | Fail |
|---|---|---|---|
| Declaration & first-hour actions | ≤60 min, correct owners | Delayed/unclear | Nobody declares |
| Containment vs. evidence | Isolated + preserved | One of two | Wiped/reimaged early |
| Legal/insurance notification | Inside deadlines | Late but complete | Missed/unknown |
| Degraded ops triggered | Payroll workaround in ≤2h | Improvised eventually | Payroll missed |
| Comms discipline | Single spokesperson, facts only | Mixed messages | Speculation/leaks drive narrative |
| Recovery order & identity reset | Sequenced, DC reset approved | Ad hoc | Reconnect before clean |

**Output:** dated action list with owners — feed into the metrics dashboard as exercise findings; re-run failed injects within 30 days.
