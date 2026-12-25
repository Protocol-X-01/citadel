# Lantern Integration — Edge Deception & Detection Layer

Lantern is the public name of the gateway in `~/MIRAGE`. It was published as MIRAGE. Environment variables remain `MIRAGE_*`.

MIRAGE lives at `~/MIRAGE` (Go + NGINX) and is used **as-is** by this pack — nothing here modifies it. Its role in the shield: the web-edge layer (§2/§4/§6 of the blueprint), providing deterministic scoring, shadow-mode measurement, and decoy diversion with synthetic-only data.

## Signal mapping: Sentinel reasons → detections & response

Verified against `~/MIRAGE/internal/sentinel/sentinel.go` (`score()`):

| Sentinel reason | Points | Detection-pack counterpart | Response |
|---|---|---|---|
| `sensitive_path_probe` | +35 | Suricata sensitive-path rules; SIEM alert on repeated reason | Shadow: log. Enforce+rate: candidate for Labyrinth |
| `encoded_path_probe` | +60 | Suricata/SIEM traversal pattern | Threshold alone — eligible GET/HEAD diverted to Labyrinth in enforce mode |
| `sensitive_query_probe` | +35 | Same as path probe | Log; escalates when combined |
| `automation_or_missing_user_agent` | +25 | Suricata scanner-UA rules (`sqlmap`/`nikto`/`masscan`) | Never divert on this alone (startup rejects rate/UA-only thresholds) |
| `large_body_upload` | +25 | `T1567` / Suricata large HTTP upload (`>= 1 MiB` when trusted length is forwarded) | Escalates body-bearing probes to **403** (`deny`) |
| `chunked_upload` | +10 | Chunked transfer encoding carries no Content-Length, so it bypasses length-based upload scoring; the NGINX body cap still applies | Below threshold alone; escalates when combined with rate or probe signals |
| `ambiguous_framing_headers` | +35 | Content-Length + Transfer-Encoding together is a request-smuggling precursor (NGINX rejects it with 400 in the bundled stack) | Escalates probes to threshold; body-bearing crossers get **403** (`deny`) |
| `request_rate_threshold` | +25 (config) | Edge rate limiter 429s; NetFlow/aggregate alerts | Shed load; escalates a sensitive probe to the 60 threshold; returning evicted peers retain penalty via count-aware ban list |
| `rate_state_capacity_open` | 0 | Capacity alert if rate state cannot track a peer | Ops alert: investigate saturation |

Defaults: threshold 60 (`MIRAGE_THRESHOLD`), rate score 25. Only threshold-crossing `GET`/`HEAD` with no body divert; unsafe/body-bearing threshold-crossers get **403** in enforce mode and stay on-origin with `would_decide=deny` in shadow.

## Universal SIEM & environment adaptation

1. Probe the host environment (`python3 integrations/env_probe.py`) to detect available collectors (`auditd`, `sysmon`, `suricata`, `zeek`, `wazuh`, `vector`) and select the matching SIEM profile (`ecs`, `sysmon`, `splunk`, `kql`, `wazuh`).
2. Export Rampart Sigma rules for that profile (`python3 integrations/siem_export.py --profile ecs` or `--all-profiles`).
3. Normalize MIRAGE Sentinel audit NDJSON streams into ECS, OCSF, or Splunk HEC events via `~/MIRAGE/scripts/audit-to-siem.py` for central correlation.

## Pilot path (shadow first — no exceptions)

1. Run MIRAGE locally as documented in `~/MIRAGE/README.md`.
2. Exercise it with its own suites (from `~/MIRAGE`): `scripts/red-team-smoke.sh` (probes/routing/privacy), `scripts/continuity-smoke.sh` (journeys + `fail_closed`/`degraded` outage), `scripts/rate-limit-smoke.sh` (429 shed + recovery), `scripts/verify-local-posture.sh` (network/credential posture).
3. Before any production cutover: enforce approved TLS edge + trusted proxies, Host allowlists, WAF/DDoS/IdP alongside, ship normalized audit streams to central integrity-protected SIEM storage, block decoy egress, and rehearse per-service outage posture + kill switch + rollback. See `~/MIRAGE/docs/INCIDENT-DRIVEN-REQUIREMENTS.md` gates 1–8.

## Honest scope

MIRAGE covers selected HTTP edge reconnaissance signals. It does not establish identity, stop valid-account misuse or application exploitation, contain lateral movement, stop endpoint encryption/non-web exfiltration, or recover services. It is one layer — identity (§1), endpoint (§3), egress (§4), backups (§5), and response (§7) carry the rest of the shield.
