# Rampart — Ransomware Shield Defense Blueprint

Rampart is the public name of this blueprint. It was published as BASTION.

**Goal:** Prevent ransomware encryption ("paralysis") and data theft ("exfiltration"), detect C2/exfiltration early, and recover in hours — not weeks.

**Honest premise:** There is no absolute shield. Industry-leading defense (CISA StopRansomware, NIST CSF 2.0, CIS Controls) is layered: assume one layer fails, the next still stops or contains it. This blueprint uses public threat intel only — CISA advisories, MITRE ATT&CK, Sigma/YARA rules, IOC feeds (hashes/domains, not samples). No live ransomware is collected or run.

## 1. Identity — close the #1 entry path

- Phishing-resistant MFA (FIDO2/WebAuthn) for VPN, email, cloud admin, backup console; block legacy auth.
- Tiered admin model: no Domain Admin login on workstations/servers it doesn't administer. LAPS for local admin, unique passwords, vaulted break-glass accounts (monitored, tested).
- Privileged Access Workstations for admins; just-in-time elevation, no standing global admin where avoidable.
- Disable unused accounts, especially dormant/vendor accounts. Alert on new admin creation, MFA reset, and token replay.

## 2. Edge & attack surface

- No RDP/SMB exposed to the internet. VPN/zero-trust gateway patched first — edge devices are the most exploited entry point.
- Patch SLA: critical edge/internet-facing CVEs in days, not months. Inventory = what you can't see, you can't patch.
- Email security: external-sender tagging, block macro/auto-run attachments, detonation. Disable Office macros by policy.
- Application allowlisting on servers and hardened workstations for high-risk users.

## 3. Endpoint — stop encryption from spreading

- EDR/XDR on *every* endpoint and server, tamper protection on, managed centrally, alerts triaged 24/7 (internal or MDR).
- Controlled Folder Access / ransomware behavioral blocking, exploit mitigation.
- Remove local admin from standard users; least privilege everywhere.
- Canary/honey files in user shares and servers: any encryption/touch = high-severity alert and auto-isolate. Decoy credentials that alert on use.

## 4. Network — segmentation + egress control (the anti-exfiltration core)

Ransomware gangs now steal first, encrypt second. If data can't leave and C2 can't talk, extortion fails.

**Segmentation:**
- Zones: internet / DMZ / user / server / backup / OT-IoT. Workstations cannot SMB/RDP to servers they don't need; server-to-server only on documented ports. Backup network is isolated — no route from user/server networks.

**Egress (default-deny, allowlist):**
- Servers and workstations have *no* direct internet egress. Only approved destinations via proxy/gateway (updates, SaaS). This single control breaks most C2 and exfiltration.
- DNS through your resolver only: RPZ/threat-intel filtering, block DoH to unknown resolvers and Tor. Alert on NXDOMAIN spikes (DGA), high-entropy/long DNS queries, TXT/NULL tunneling.
- Block direct-to-IP connections, newly registered domains (<30 days), and known C2/exfiltration categories at the proxy/firewall.
- TLS inspection on egress where lawful/possible; otherwise SNI/JA3 + destination-reputation monitoring.
- NetFlow baseline: alert on large/unusual uploads, uploads to personal cloud storage, and off-hours exfiltration-sized transfers. DLP on email/cloud uploads for crown-jewel data.
- Suricata/Zeek (or firewall IDS) with Sigma/ET Open rules for beaconing patterns: periodic small connections, unusual ports, known bad IPs from intel feeds.

## 5. Data & backup — make "paralysis" impossible

Follow **3-2-1-1-0**: 3 copies, 2 media, 1 offsite, 1 immutable/offline, 0 errors on tested recovery.

- Immutable backups: object-lock / air-gapped copy, separate credentials + MFA + separate admin plane from production AD. Backup console unreachable from user/server networks.
- Encrypt backups, versioning on (ransomware encrypts the live copy; yesterday's version must survive).
- Protect the hypervisor/backup control plane like crown jewels — attackers target it first (MITRE T1490: Inhibit System Recovery).
- **Test restores monthly** (file, VM, and full AD/domain recovery). Untested backup = no backup. Measure RTO/RPO and publish them.
- Alert on: backup job failures/deletions, snapshot deletion, shadow-copy deletion (`vssadmin` abuse), mass file renames/extensions.

## 6. Detection — ransomware & C2 behavior (MITRE ATT&CK)

Deploy Sigma/EDR detections for behavior, not just known hashes (new variants evade hash lists):

| Behavior | ATT&CK | Signal |
|---|---|---|
| Mass file encryption/rename | T1486 Data Encrypted for Impact | Canary touch, entropy spike, mass file modify |
| Shadow copy / backup deletion | T1490 Inhibit System Recovery | `vssadmin`, `bcdedit`, snapshot delete |
| C2 beaconing | T1071 Application Layer Protocol | Periodic connections, rare destination |
| Exfiltration to cloud/web | T1567 Exfiltration Over Web Service | Large upload to rare/abusive service |
| Credential theft | T1003 OS Credential Dumping | LSASS access, DCSync |
| Lateral movement | T1021 Remote Services | SMB/RDP fan-out from one host |
| Defense evasion | T1562 Impair Defenses | EDR disable/uninstall attempts |

Feed these with current intel: CISA AA ransomware advisories (LockBit, BlackCat/ALPHV, Akira, Royal, etc. IOCs are republished per-incident), abuse.ch feeds, and SigmaHQ rules — hashes/domains/IPs only, refreshed automatically, never executed samples.

## 7. Response & recovery playbook (pre-agreed, rehearsed)

1. **Contain:** isolate affected hosts (EDR network containment), disable compromised accounts, revoke sessions/tokens/refresh tokens, block C2/exfil domains/IPs at proxy+DNS+firewall.
2. **Preserve:** snapshot/isolate before wiping; don't let "cleaning" destroy evidence needed for insurance/law enforcement.
3. **Eradicate:** rebuild from known-good images. Assume domain credentials are compromised if a DC is hit — reset KRBTGT twice, rotate all privileged secrets, reissue certs.
4. **Recover:** restore from immutable backups in priority order (AD/DNS → core servers → user data). Verify clean before reconnection in waves.
5. **Notify:** legal/insurance/cyber counsel and law enforcement early (FBI/CISA) — extortion decisions are legal decisions, not IT decisions. Never pay without counsel; payment does not guarantee decryption or deletion.
6. Tabletop exercise quarterly, full restore exercise twice a year.

## 30 / 60 / 90-day rollout

- **Days 1–30:** MFA everywhere incl. backup console; kill internet RDP; patch edge; EDR coverage audit; verify one immutable, isolated backup + one successful test restore; default-deny egress for servers.
- **Days 31–60:** Segmentation (workstation→server, backup isolation); DNS filtering + DoH/Tor block; canary files; Sigma pack (table above); tiered admin + LAPS.
- **Days 61–90:** Egress allowlisting for workstations; NetFlow/DLP exfiltration alerts; privileged-access workstations; tabletop + domain-recovery exercise; metrics review.

## Success metrics

EDR coverage 100% · phishing-resistant MFA on all remote/admin paths · critical edge patch time < 7 days · monthly restore tests passing · egress violations blocked (not just logged) · MTTD/MTTR trending down · zero standing internet-exposed admin services.

## 8. Evidence base — published malware analysis, CVE & attack-history audits

Analyzing *real* ransomware is legitimate and how most detections are built — but there are tiers, and they carry very different risk:

**Tier 1 (default — use this): published analysis of real malware.**
- Vendor/CISA/researcher reverse-engineering reports, sandbox detonation reports, and joint advisories (e.g. CISA #StopRansomware AA-series) already did the dangerous lab work. Extract from them: TTP sequence (initial access → privilege escalation → lateral movement → exfiltration → encryption), affiliate tooling (mostly living-off-the-land binaries), C2/exfil patterns, mutexes, file extensions/ransom-note markers, and config-derived IOCs (domains, IPs, hashes).
- This gives ~90% of defensive value — detection rules (§6), egress patterns (§4), and audit questions below — with zero samples on your network.

**Tier 2 (do this next): CVE + attack-history audit of your own estate.**
- Ransomware initial access is dominated by *known, patched-years-ago* flaws on edge/VPN/backup systems, not novel zero-days. Example, per CISA advisory AA24-109A (Akira): CVE-2020-3259 and CVE-2023-20269 (Cisco ASA/FTD VPN), CVE-2024-40766 (SonicWall) were used for initial access — years-old CVEs still working because edge devices stayed unpatched or exposed.
- Audit method: inventory every internet-facing device (VPN, firewall, remote-access, backup console, hypervisor management); check each against (a) CISA Known Exploited Vulnerabilities catalog, ransomware-flagged entries first, and (b) the CVE lists in current #StopRansomware advisories. Any hit = patch or remove from internet *before* any other hardening.
- Also audit attack history patterns, not just CVEs: stolen/valid VPN credentials, brute-forced RDP, phished MFA fatigue — controls in §1–2 exist because these recur in incident after incident.

**Tier 3 (dedicated isolated lab): handling live samples.**
- Possible, but *only* under strict conditions: a dedicated, isolated host/VM with no production credentials or network route, fake-internet services (e.g. INetSim/FakeNet-class), snapshot-and-revert workflow, dedicated analyst account, hash-verified sources, and explicit organizational/legal authorization. Never on a daily-driver machine, never from random GitHub "malware collection" repos (untrusted provenance — samples are frequently trojaned, mislabeled, or still live against real C2).
- If that lab doesn't exist, Tier 1 + Tier 2 get the same detections and audit findings without the risk.

**Rule for this project:** Live samples were used during research and have been removed. None are in this repository or on the development machine. Further work stays on published analysis and estate audit unless a separate isolated lab is stood up again.

## 9. Where MIRAGE fits (and where it doesn't)

MIRAGE (`~/MIRAGE`, Go) is the local, safe experimentation layer for §2/§4/§6: public NGINX edge admission limits → core gateway → deterministic Go Sentinel scoring (sensitive path/query +35, encoded traversal up to 64 layers +60, missing/scanner User-Agent +25, rate +25, threshold 60) → in enforcement mode, eligible threshold-crossing `GET`/`HEAD` requests diverted to Labyrinth, an isolated synthetic decoy on its own credential/network with no real data; writes/body-bearing threshold-crossers get 403 instead. Shadow mode (default) records `decision` + `would_decide` without diverting — measure before enforcing. Its smoke suites are loopback-only synthetic probes: attacker-shaped traffic with no live malware and no third-party targets. This is the Tier-1/2 research pattern applied to a product: learn from probes, incidents, and advisories, not from running samples.

**Honest limits (per MIRAGE's own docs):** it is a local single-edge prototype, not a mature WAF and not a ransomware shield by itself. It covers selected HTTP edge reconnaissance signals only — it cannot establish identity, stop valid-account misuse, prevent application/dependency exploitation, contain lateral movement, stop endpoint encryption or non-web exfiltration, or recover services (deception routing is not access control). Rates/scores are single-process in-memory (8,192-client cap); logs are local stdout, not an evidentiary store; auth/authz stays with the protected app.

**Pilot gates before any real deployment** (from MIRAGE's incident-driven requirements): approved TLS edge behind trusted proxies + WAF/DDoS/IdP alongside; shadow-mode run on representative, privacy-reviewed traffic with false-diversion limits; session-aware signals so essential journeys aren't diverted on IP/User-Agent alone; decoy egress blocked and data synthetic-only; central integrity-protected telemetry; per-service outage posture (`fail_closed`/`degraded`), canary rollout, kill switch, and rollback rehearsed.

## 10. Current threat climate — WSJ, 18 Dec 2026

Source: WSJ, "Cyberattacks Are Suddenly Everywhere — and CEOs Are Freaking Out" (read via Hindustan Times syndication, 19 Dec 2026; direct WSJ fetch was paywalled). Reportage of executive posture and vendor claims, not an independent measurement of global attack rates — treat figures as attributed:

- **Tempo is machine-speed.** CrowdStrike reported (per WSJ) a 91-fold increase in AI-assisted intrusions in November vs. July, accelerating from October. Whether or not that exact ratio generalizes, the operational consequence matches MIRAGE's Countershift crosswalk: human-only triage won't scale. Pre-approve deterministic, automated responses (edge rate/decoy policy, EDR auto-isolation, egress blocks) with humans owning consequential posture changes — shadow-mode telemetry first, enforcement second.
- **Help will be scarce when you need it.** WSJ reports IR firms (Sygnia) turning clients away and incident law firms swamped. Retain IR/legal/negotiator support *before* an incident, and rehearse calling them. Companies in the piece now keep cyber negotiators on retainer — do the same, and review cyber-insurance fine print now (MFA/EDR/backup conditions and exclusions are where claims fail).
- **Plan to operate degraded, not just restore.** Illinois' payment vendor shut down state payments on suspicious activity; teams improvised manual checks. Prep manual fallbacks for payroll, payments, and customer access; cross-region cover if one site is down; and an offline/printed call tree (contact numbers, retainer details, vendor escalation paths) — stored securely, since paper records are still sensitive data.
- **Vendors are an entry and a dependency.** Inventory critical vendors (payments, identity, IT services), their security/notification commitments, and your manual workaround if they shut you out.
- **Sustain the defenders.** UK NCSC's CTO (per WSJ) calls the surge the "new normal," lasting months, and warns of burnout — treat response as a marathon: rotation, MDR/retainer surge capacity, and pre-agreed comms templates for board, staff, customers, and regulators.

## 11. Enterprise adoption

The [`enterprise/`](enterprise/) folder turns this blueprint into an auditable business program: named owners and RACI, CIS/NIST/ISO control mapping, a metrics dashboard with red/amber/green thresholds and maturity levels (enterprise-ready = Level 3 sustained two quarters), a phased roadmap with acceptance gates, vendor/insurance contract requirements, a scored tabletop exercise, and a risk-register template. Adopt the controls in roadmap order; evidence comes from the metrics, not from documents alone.

## References

- WSJ (18 Dec 2026), via Hindustan Times syndication (19 Dec 2026): https://www.hindustantimes.com/world-news/cyberattacks-are-suddenly-everywhere-and-ceos-are-freaking-out-101797647616848.html — original: https://www.wsj.com/tech/cybersecurity/cyberattacks-are-suddenly-everywhereand-ceos-are-freaking-out-7e3dd131
- MIRAGE (local): `~/MIRAGE/README.md`, `docs/ARCHITECTURE.md`, `docs/INCIDENT-DRIVEN-REQUIREMENTS.md`, `docs/REVIEWER-BRIEF.md`
- CISA — Stop Ransomware Guide: https://www.cisa.gov/stopransomware
- CISA — #StopRansomware: Akira (AA24-109A): https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a
- CISA Known Exploited Vulnerabilities Catalog (prioritize ransomware-flagged entries)
- MITRE ATT&CK: https://attack.mitre.org
- NIST Cybersecurity Framework 2.0; CIS Critical Security Controls v8 (controls 3, 5, 10, 11 are highest-leverage here)
