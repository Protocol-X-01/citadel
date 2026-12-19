# Enterprise Implementation Roadmap

Phased so each stage reaches a defensible, insurable state — not a multi-year big-bang.

## Phase 0 — Know your estate (weeks 1–2)
Deliverables: asset/edge inventory (audit CSV), owner per system, data-classification of crown jewels, RTO/RPO per service tier.
**Gate:** inventory signed by CIO + CISO; every internet-facing asset has an owner.

## Phase 1 — Stop the common entry (days 1–30)
- Phishing-resistant MFA on VPN, email, cloud admin, **backup console**; block legacy auth.
- Remove internet RDP/SMB; KEV patch sprint on edge devices (≤7-day SLA thereafter).
- EDR coverage to 100% (gaps = red metric); immutable isolated backup verified + **one successful restore test**.
- Retainers signed (IR/legal/negotiator); insurance conditions gap-checked; offline call tree printed & stored securely.
**Gate:** metrics dashboard v1 live; zero red thresholds without dated plans.

## Phase 2 — Contain blast radius & kill egress (days 31–90)
- Segmentation: workstation→server paths minimized; backup plane unreachable from user/server networks; tiered admin + LAPS; PAWs for admins.
- Default-deny egress for servers; DNS filtering (block unknown DoH/Tor), RPZ intel feeds; NetFlow/upload alerting.
- Detections go from audit → enforce (Sigma pack tuned); canary files deployed; degraded-ops manual fallbacks rehearsed for payroll/payments.
**Gate:** attacker-in-the-building exercise (tabletop + externals) shows containment ≤ agreed time; restore of a core service within RTO.

## Phase 3 — Assure & optimize (days 91–180)
- MIRAGE shadow pilot at web edge (see `../mirage-integration.md` gates); graduate to enforcement only with false-positive evidence.
- Vendor evidence refresh tied to renewals; DLP on crown-jewel exfil paths; purple-team loop (controlled adversary emulation in lab) feeding detection tuning quarterly.
- Independent assessment against `control-mapping.md`; board report at Maturity Level 3.
**Gate:** two consecutive quarters at Level 3 metrics; assessment findings with owners/dates.

## Operating assumptions to validate locally
Sizing/effort depends on estate complexity, change-freeze calendars, and IdP/EDR/backup incumbents. Re-estimate Phase 2–3 durations after Phase 0 inventory; segmentation and egress changes are the long poles in most enterprises.
