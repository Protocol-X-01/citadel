# MIRAGE Integration — Edge Deception & Detection Layer

MIRAGE lives at `~/MIRAGE` (Go + NGINX) and is used **as-is** by this pack — nothing here modifies it. Its role in the shield: the web-edge layer (§2/§4/§6 of the blueprint), providing deterministic scoring, shadow-mode measurement, and decoy diversion with synthetic-only data.

## Signal mapping: Sentinel reasons → detections & response

Verified against `~/MIRAGE/internal/sentinel/sentinel.go` (`score()`):

| Sentinel reason | Points | Detection-pack counterpart | Response |
|---|---|---|---|
| `sensitive_path_probe` | +35 | Suricata sensitive-path rules; SIEM alert on repeated reason | Shadow: log. Enforce+rate: candidate for Labyrinth |
| `encoded_path_probe` | +60 | Suricata/SIEM traversal pattern | Threshold alone — eligible GET/HEAD diverted to Labyrinth in enforce mode |
| `sensitive_query_probe` | +35 | Same as path probe | Log; escalates when combined |
| `automation_or_missing_user_agent` | +25 | Suricata scanner-UA rules (`sqlmap`/`nikto`/`masscan`) | Never divert on this alone (startup rejects rate/UA-only thresholds) |
| `request_rate_threshold` | +25 (config) | Edge rate limiter 429s; NetFlow/aggregate alerts | Shed load; escalates a sensitive probe to the 60 threshold |
| `rate_state_capacity_open` | 0 | Capacity alert (8,192-client table full) | Ops alert: new peers lose rate scoring — investigate saturation |

Defaults: threshold 60 (`MIRAGE_THRESHOLD`), rate score 25. Only threshold-crossing `GET`/`HEAD` with no body divert; unsafe/body-bearing threshold-crossers get **403** in enforce mode and stay on-origin with `would_decide=deny` in shadow.

## Pilot path (shadow first — no exceptions)

1. Run MIRAGE locally as documented in `~/MIRAGE/README.md` (loopback Compose demo, synthetic data).
2. Exercise it with its own suites (from `~/MIRAGE`): `scripts/red-team-smoke.sh` (probes/routing/privacy), `scripts/continuity-smoke.sh` (journeys + `fail_closed`/`degraded` outage), `scripts/rate-limit-smoke.sh` (429 shed + recovery), `scripts/verify-local-posture.sh` (network/credential posture). All loopback/synthetic — no live malware, no external targets.
3. Before any real traffic: approved TLS edge + trusted proxies, Host allowlists, WAF/DDoS/IdP alongside, central integrity-protected logs (current stdout logs are prototype-grade), decoy egress blocked, per-service outage posture + kill switch + rollback rehearsed. See `~/MIRAGE/docs/INCIDENT-DRIVEN-REQUIREMENTS.md` gates 1–8.

## Honest scope

MIRAGE covers selected HTTP edge reconnaissance signals. It does not establish identity, stop valid-account misuse or application exploitation, contain lateral movement, stop endpoint encryption/non-web exfiltration, or recover services. It is one layer — identity (§1), endpoint (§3), egress (§4), backups (§5), and response (§7) carry the rest of the shield.
