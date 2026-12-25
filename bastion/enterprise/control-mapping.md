# Control Mapping — Rampart ↔ Recognized Frameworks

Purpose: let auditors, insurers, and procurement teams trace every Rampart control to a recognized standard. Mappings are guidance for assessors, not a certification claim. Rampart was published as BASTION.

| Rampart control (blueprint §) | CIS Controls v8 | NIST CSF 2.0 | NIST SP 800-53 (Rev.5) | ISO/IEC 27001:2022 Annex A |
|---|---|---|---|---|
| Phishing-resistant MFA, tiered admin, LAPS (§1) | 5 (Account Mgmt), 6 (Access Control) | PR.AA, GV.SC | IA-2, AC-2, AC-6 | 5.15 Access control, 5.17 Authentication, 8.2 Privileged access |
| Edge patching, KEV-first SLAs (§2, audit kit) | 7 (Vuln Mgmt) | ID.IM, PR.PS | RA-5, SI-2 | 8.8 Management of technical vulnerabilities |
| EDR coverage, tamper protection, canaries (§3, §6) | 10 (Malware Defenses), 13 (Network Monitoring) | PR.PS, DE.CM | SI-3, SI-4 | 8.7 Protection against malware, 8.16 Monitoring |
| Segmentation + default-deny egress + DNS control (§4) | 3 (Data Protection), 13 (Network Monitoring) | PR.IR, DE.CM | AC-4, SC-7 | 8.20 Networks security, 8.22 Segregation of networks |
| Immutable backups, restore tests, RTO/RPO (§5) | 11 (Data Recovery) | PR.IR, RC.RP | CP-2, CP-4, CP-9 | 8.13 Backup, 5.30 ICT readiness |
| Detections: T1486/T1490/T1071/T1567 + MIRAGE edge (§6, §9) | 8 (Audit Log Mgmt), 13 | DE.AE, DE.CM | SI-4, AU-6 | 8.15 Logging, 8.16 Monitoring |
| Incident playbook, retainers, comms (§7, playbooks) | 17 (Incident Response Mgmt) | RS.MA, RS.AN, ID.IM | IR-1..IR-8, CP-2 | 5.24–5.28 Incident management |
| Degraded ops & manual fallbacks (playbooks) | 11, 17 | RC.RP, PR.IR | CP-2, CP-10 | 5.29 Information security during disruption, 5.30 |
| Vendor requirements & inventory (audit, playbooks) | 15 (Service Provider Mgmt) | GV.SC | SR-3, CA-3 | 5.19–5.23 Supplier relationships |
| Governance, metrics, board reporting (this folder) | 1 (Inventory), 2 (Software Inventory) | GV.RM, GV.OV, ID.AM | CA-5, PM-14 program monitoring | 5.1 Policies, 5.35 Independent review, 9.x performance |

Notes for assessors:
- CIS numbers refer to the v8 safeguard families; map to your selected Implementation Group (IG1→IG3) in your scope statement.
- SP 800-53 and ISO references are the closest control analogues; your assessor should confirm tailoring.
- Insurance alignment: evidence from the metrics dashboard (EDR coverage, MFA %, restore-test pass rate, patch latency) maps directly to common cyber-insurance application questions — keep it current, inaccurate applications void coverage.
