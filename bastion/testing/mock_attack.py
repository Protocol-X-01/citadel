#!/usr/bin/env python3
"""BASTION mock ransomware-attack simulator (no malware, ever).

Simulates -- in an isolated /tmp sandbox only -- the *behaviors* BASTION
detects, then runs the matching detection logic over the generated telemetry:

  T1071   periodic beaconing        -> loopback HTTP sink (127.0.0.1 only)
  T1486   mass modification         -> dummy files renamed, contents untouched
  T1567   exfiltration-shaped upload-> 1 MiB of dummy bytes to the loopback sink
  T1490   shadow-copy deletion      -> SYNTHETIC telemetry row only (never run)
  T1003   LSASS access              -> SYNTHETIC telemetry row only (never run)
  T1071.004 DNS tunneling           -> SYNTHETIC telemetry rows only (no DNS sent)
  T1021   lateral movement          -> SYNTHETIC telemetry row only (never run)
  T1562   impair defenses           -> SYNTHETIC telemetry row only (never run)
  T1489   service stop              -> SYNTHETIC telemetry row only (never run)

Safety guards: sandbox must live under /tmp/opencode; no subprocesses; the
only network traffic is to 127.0.0.1; dummy-file hashes are verified unchanged
and original names restored afterwards (unless --keep is passed).

Usage: python3 mock_attack.py [--scenario full|benign|slow] [--keep]

Scenarios:
  full    the complete mock attack; every detection must fire (10 techniques).
  benign  normal file reads + irregular browsing only; NOTHING may alert
          (false-positive control).
  slow    low-and-slow variant under the detection thresholds (10 renames,
          jittered beacon, small upload); expected to evade — this documents
          the honest detection limits, it is not a pass/fail criterion for
          the thresholds themselves.
"""

import argparse
import hashlib
import json
import statistics
import sys
import threading
import time
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SANDBOX_ROOT = Path("/tmp/opencode/bastion-mock")
MARKER = "SIMULATED_RANSOM_NOTE.txt"
events = []          # synthetic telemetry, as an EDR/SIEM would record it
http_log = []        # loopback sink observations


def log(kind, detail):
    events.append({"ts": datetime.now(timezone.utc).isoformat(),
                   "type": kind, "detail": detail})


class SinkHandler(BaseHTTPRequestHandler):
    def _record(self, size):
        http_log.append({"ts": time.time(), "method": self.command,
                         "path": self.path, "bytes": size})

    def do_GET(self):
        self._record(0)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self._record(length)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):  # silence default logging
        pass


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keep", action="store_true",
                        help="keep sandbox after the run (for inspection)")
    parser.add_argument("--scenario", choices=("full", "benign", "slow"),
                        default="full")
    args = parser.parse_args()
    scenario = args.scenario

    if SANDBOX_ROOT.exists():
        sys.exit(f"refusing to reuse existing path {SANDBOX_ROOT} (use --keep runs manually)")
    SANDBOX_ROOT.mkdir(parents=True)
    sandbox = SANDBOX_ROOT

    # --- setup: dummy victim files with known-good hashes -------------------
    originals = {}
    for i in range(60):
        p = sandbox / f"document_{i:02d}.txt"
        p.write_text(f"BASTION SIMULATION DUMMY {i}\n" * 20)
        originals[p.name] = sha256(p)
    canary = sandbox / "canary_customer_records.txt"
    canary.write_text("CANARY - touch = alert\n")

    server = ThreadingHTTPServer(("127.0.0.1", 0), SinkHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"

    try:
        # --- behavior 1: beaconing (periodic in full, irregular otherwise) --
        if scenario == "full":
            for _ in range(6):
                urllib.request.urlopen(base + "/beacon?id=sim", timeout=5).read()
                time.sleep(0.3)
        elif scenario == "slow":
            for gap in (0.9, 0.2, 1.1):
                urllib.request.urlopen(base + "/beacon?id=sim", timeout=5).read()
                time.sleep(gap)
            urllib.request.urlopen(base + "/beacon?id=sim", timeout=5).read()
        else:  # benign: two ordinary, irregular page views
            urllib.request.urlopen(base + "/index", timeout=5).read()
            time.sleep(0.9)
            urllib.request.urlopen(base + "/about", timeout=5).read()

        # --- behavior 2: upload (large in full, small in slow, none benign) -
        if scenario == "full":
            urllib.request.urlopen(urllib.request.Request(
                base + "/upload", data=b"x" * (1024 * 1024), method="POST"),
                timeout=10).read()
        elif scenario == "slow":
            urllib.request.urlopen(urllib.request.Request(
                base + "/upload", data=b"x" * (100 * 1024), method="POST"),
                timeout=10).read()

        # --- behavior 3: file activity (contents never modified) ------------
        if scenario == "benign":
            for p in sorted(sandbox.glob("document_*.txt"))[:10]:
                log("file_read", {"file": p.name})  # normal reads only
                p.read_text()
        else:
            limit = 60 if scenario == "full" else 10  # slow stays under threshold
            for p in sorted(sandbox.glob("document_*.txt"))[:limit]:
                q = p.with_suffix(".txt.bastion-simulated-locked")
                p.rename(q)
                log("file_renamed", {"from": p.name, "to": q.name})
            if scenario == "full":
                (sandbox / MARKER).write_text(
                    "SIMULATION - this is a benign BASTION mock attack. Nothing was encrypted.\n")
                log("canary_touched", {"file": MARKER})
                log("canary_touched", {"file": canary.name})

        # --- behaviors 4-9 (full only): synthetic telemetry, never executed -
        if scenario == "full":
            log("shadow_copy_delete_attempt",
                {"simulated_command": "vssadmin delete shadows /all (NOT EXECUTED)"})
            log("lsass_access_attempt",
                {"detail": "simulated EDR ProcessAccess row (NOT EXECUTED)"})
            for i in range(8):
                log("dns_query", {"qname": ("a" * 48) + f"{i}.simulated.invalid",
                                   "qtype": "TXT", "simulated": True})
            log("lateral_movement_attempt",
                {"simulated_command": "net use \\\\server01\\admin$ (NOT EXECUTED)"})
            log("impair_defenses_attempt",
                {"simulated_command": "net stop defender (NOT EXECUTED)"})
            log("service_stop_attempt",
                {"simulated_command": "sc stop vss (NOT EXECUTED)"})
    finally:
        server.shutdown()

    # --- detection pass (mirrors the Sigma/Suricata logic in ../detections) -
    alerts = []

    def alert(technique, title, evidence):
        alerts.append({"technique": technique, "title": title, "evidence": evidence})

    if (sandbox / MARKER).exists():
        alert("T1486", "Ransom-note marker present",
              f"{MARKER} appeared in the monitored folder")
    renames = [e for e in events if e["type"] == "file_renamed"]
    if len(renames) > 30:
        alert("T1486", "Mass file modification/rename",
              f"{len(renames)} files renamed in seconds (threshold: >30)")
    gets = [h["ts"] for h in http_log if h["method"] == "GET"]
    if len(gets) >= 5:
        gaps = [b - a for a, b in zip(gets, gets[1:])]
        cv = statistics.pstdev(gaps) / statistics.mean(gaps) if gaps else 9
        if cv < 0.5:
            alert("T1071", "Periodic beaconing",
                  f"{len(gets)} GETs, interval CV={cv:.2f} (threshold: <0.5)")
    uploads = [h for h in http_log if h["method"] == "POST" and h["bytes"] > 500_000]
    if uploads:
        alert("T1567", "Exfiltration-shaped upload (to loopback sink)",
              f"{uploads[0]['bytes']} bytes in one POST — in production: rare external dest")
    if any(e["type"] == "shadow_copy_delete_attempt" for e in events):
        alert("T1490", "Shadow-copy deletion attempt (synthetic telemetry)",
              "command logged, not executed, in this simulation")
    if any(e["type"] == "lsass_access_attempt" for e in events):
        alert("T1003.001", "LSASS access attempt (synthetic telemetry)",
              "synthetic EDR ProcessAccess row, nothing accessed")
    dns = [e for e in events if e["type"] == "dns_query" and len(e["detail"]["qname"]) > 55]
    if len(dns) >= 5:
        alert("T1071.004", "DNS tunneling pattern (synthetic telemetry)",
              f"{len(dns)} long TXT queries")
    if any(e["type"] == "lateral_movement_attempt" for e in events):
        alert("T1021", "Lateral movement via remote services (synthetic telemetry)",
              "command logged, not executed, in this simulation")
    if any(e["type"] == "impair_defenses_attempt" for e in events):
        alert("T1562", "Impair defenses — disable security tools (synthetic telemetry)",
              "command logged, not executed, in this simulation")
    if any(e["type"] == "service_stop_attempt" for e in events):
        alert("T1489", "Service stop — backup/recovery services (synthetic telemetry)",
              "command logged, not executed, in this simulation")

    # --- integrity proof: contents untouched (renamed or not), restorable ---
    def intact(name, digest):
        for candidate in (name, name + ".bastion-simulated-locked"):
            p = sandbox / candidate
            if p.exists():
                return sha256(p) == digest
        return False

    hashes_ok = all(intact(name, digest) for name, digest in originals.items())

    report = {"scenario": scenario, "sandbox": str(sandbox), "events": len(events),
              "http_requests": len(http_log), "alerts": alerts,
              "dummy_contents_unchanged": hashes_ok}
    (sandbox / "detection_report.json").write_text(json.dumps(report, indent=2))

    print(f"BASTION mock attack ({scenario}) complete — {len(alerts)} detections fired:\n")
    for a in alerts:
        print(f"  [{a['technique']}] {a['title']}\n      {a['evidence']}")
    print(f"\nDummy contents unchanged: {hashes_ok}"
          f" | telemetry events: {len(events)} | loopback requests: {len(http_log)}")

    if not args.keep:
        # restore original names, then remove the sandbox entirely
        for p in sandbox.glob("*.bastion-simulated-locked"):
            p.rename(p.with_suffix("").with_suffix(".txt")
                     if p.name.endswith(".txt.bastion-simulated-locked") else p)
        import shutil
        shutil.rmtree(sandbox)
        print("Sandbox restored and removed.")
    else:
        print(f"Sandbox kept at {sandbox} (report: detection_report.json)")

    full_expected = {"T1486", "T1071", "T1567", "T1490", "T1003.001", "T1071.004",
                     "T1021", "T1562", "T1489"}
    expected = full_expected if scenario == "full" else set()
    fired = {a["technique"] for a in alerts}
    ok = (expected.issubset(fired) if scenario == "full" else fired == expected) and hashes_ok
    if not ok:
        print(f"\nFAIL ({scenario}): expected {sorted(expected)}, fired {sorted(fired)}",
              file=sys.stderr)
        return 1
    if scenario == "full":
        print("\nRESULT: PASS — every simulated behavior detected, zero real encryption.")
    elif scenario == "benign":
        print("\nRESULT: PASS — benign activity produced zero alerts (no false positives).")
    else:
        print("\nRESULT: PASS (as designed) — low-and-slow activity stayed under thresholds;"
              "\nthis is the documented detection limit, not a detection success.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
