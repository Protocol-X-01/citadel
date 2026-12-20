#!/usr/bin/env python3
"""CITADEL locksmith test — BASTION x MIRAGE combined scenario, zero malware.

Three scenarios run against dummy files in separate temporary sandboxes:

  early   Sinkhole in time: C2 beacons are redirected to a loopback
          sinkhole/tarpit (BASTION egress + MIRAGE-style edge deception).
          Cable-cutter tarpit stalls the connection so the attacker gets
          silence, not tasking. The imitation lock is never applied,
          estate intact.  Verdict: CONTAINED.

  late    Too late for the sinkhole: beacons reach the mock "attacker"
          server, the imitation lock scrambles + renames the dummy files
          and drops a ransom marker. BASTION detections fire across all
          techniques (T1486, T1071, T1490, T1003.001, T1021, T1562, T1489).
          Then the locksmith path — restore from the pre-lock immutable
          snapshot (BASTION §5), remove lock artifacts, verify hashes.
          Verdict: RECOVERED — no attacker key, no payment.

  combined  Single coordinated run: cable-cutter tarpit first (early
          phase). If beacons still get through (sinkhole bypassed), the
          imitation lock applies, BASTION detections fire, then the
          locksmith restores from the immutable snapshot. Models the real
          doctrine: contain first, if containment fails, recover.

The "lock" is a reversible byte scramble of dummy text files created by
this script, in the sandbox only. Real ransomware keys are NOT recoverable
this way; the locksmith method is backup restoration, exactly as in
production. The scramble exists only to prove destruction + restoration.

Optionally (when ~/MIRAGE is present) runs MIRAGE's Sentinel Go tests as
the edge-deception integration check; skips cleanly when MIRAGE is absent.

Usage: python3 locksmith.py [--scenario all|early|late|combined] [--skip-mirage]
"""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from worm_vault import LocalS3WormServer, S3WormProvider, WormVault, WormConfig, make_s3_client

LOCK_SUFFIX = ".citadel-locked"
MARKER = "LOCKED_BY_SIMULATION.txt"
KEY = 0x5A  # simulator-only; used to scramble/unscramble TEST dummies on purpose
hits = []   # loopback server observations

# Cable-cutter tarpit modes. Each makes C2 communication useless in a
# different way: stall, drip, drop, reset. The attacker never gets useful
# tasking back — only silence or garbage.
TARPIT_MODES = ("stall", "drip", "drop", "reset")


class MockServer(BaseHTTPRequestHandler):
    tarpit = False
    tarpit_mode = "stall"

    def _handle(self):
        started = time.time()
        contained = type(self).tarpit
        if contained:
            self._tarpit()
        else:
            length = int(self.headers.get("Content-Length", 0))
            if length:
                self.rfile.read(length)
        hits.append({"path": self.path, "method": self.command,
                     "delay_s": round(time.time() - started, 2)})
        if contained:
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def _tarpit(self):
        mode = type(self).tarpit_mode
        if mode == "stall":
            # Stall: hold the connection open, send nothing useful.
            time.sleep(1.0)
        elif mode == "drip":
            # Drip: trickle a few bytes very slowly, never complete.
            try:
                self.wfile.write(b".")
                self.wfile.flush()
                time.sleep(2.0)
            except Exception:
                pass
        elif mode == "drop":
            # Drop: accept the TCP, read the request, never respond.
            try:
                time.sleep(0.5)
            except Exception:
                pass
        elif mode == "reset":
            # Reset: close abruptly after a short delay.
            try:
                time.sleep(0.3)
            except Exception:
                pass
            # Force-close without a clean HTTP response.
            try:
                self.request.close()
            except Exception:
                pass
            return

    do_GET = _handle
    do_POST = _handle

    def log_message(self, *args):
        pass


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_estate(base):
    estate = base / "estate"
    estate.mkdir(parents=True)
    manifest = {}
    for i in range(40):
        p = estate / f"record_{i:02d}.txt"
        p.write_text(f"CITADEL TEST RECORD {i}\n" * 15)
        manifest[p.name] = sha256(p)
    return estate, manifest


def take_snapshot(estate, base, manifest):
    vault = base / "immutable-vault"
    vault.mkdir()
    for name in manifest:
        src = estate / name
        dst = vault / name
        shutil.copyfile(src, dst)
        dst.chmod(0o444)  # immutability, simulated
    return vault


def apply_imitation_lock(estate):
    locked = []
    for p in sorted(estate.glob("record_*.txt")):
        scrambled = bytes(b ^ KEY for b in p.read_bytes())
        q = p.with_name(p.name + LOCK_SUFFIX)
        q.write_bytes(scrambled)
        p.unlink()
        locked.append(q.name)
    (estate / MARKER).write_text(
        "SIMULATION ONLY — your files are NOT encrypted. "
        "Do not pay: BASTION restores from immutable backup.\n"
        "simulated payment address: 1MITATIONNOTREAL\n")
    return locked


def detect(estate, estate_manifest, telemetry=None):
    """Run BASTION-style detections over estate state + optional telemetry.

    Returns (alerts, intact_count). Telemetry is a list of dicts with
    "type" and "detail" keys — synthetic rows that mirror what EDR/Sysmon
    would produce, never executed on a real host.
    """
    alerts = []
    locked_files = list(estate.glob(f"*{LOCK_SUFFIX}"))
    if (estate / MARKER).exists():
        alerts.append("[T1486] ransom marker present (" + MARKER + ")")
    if len(locked_files) > 30:
        alerts.append(f"[T1486] mass locking: {len(locked_files)} files "
                      "scrambled+renamed")

    # T1071 Application Layer Protocol — beaconing to C2.
    beacons = [h for h in (telemetry or []) if h.get("type") == "beacon"]
    if len(beacons) >= 3:
        alerts.append(f"[T1071] C2 beaconing: {len(beacons)} periodic "
                      "connections to loopback sink")

    # T1490 Inhibit System Recovery — shadow copy / backup deletion (synthetic).
    if any(e.get("type") == "shadow_copy_delete" for e in (telemetry or [])):
        alerts.append("[T1490] shadow-copy deletion attempt (synthetic "
                      "telemetry, not executed)")

    # T1003.001 OS Credential Dumping — LSASS access (synthetic).
    if any(e.get("type") == "lsass_access" for e in (telemetry or [])):
        alerts.append("[T1003.001] LSASS access attempt (synthetic telemetry, "
                      "not executed)")

    # T1021 Remote Services — lateral movement (synthetic).
    if any(e.get("type") == "lateral_movement" for e in (telemetry or [])):
        alerts.append("[T1021] lateral movement via remote services "
                      "(synthetic telemetry, not executed)")

    # T1562 Impair Defenses — disable security tools (synthetic).
    if any(e.get("type") == "impair_defenses" for e in (telemetry or [])):
        alerts.append("[T1562] impair defenses — disable security tools "
                      "(synthetic telemetry, not executed)")

    # T1489 Service Stop — stop backup/recovery services (synthetic).
    if any(e.get("type") == "service_stop" for e in (telemetry or [])):
        alerts.append("[T1489] service stop — backup/recovery services "
                      "(synthetic telemetry, not executed)")

    # Cross-layer MIRAGE edge correlation (Sentinel JSON audit events).
    mirage_events = [e for e in (telemetry or []) if e.get("type") == "mirage_audit"]
    for ev in mirage_events:
        reasons = set(ev.get("reasons") or [])
        if "encoded_path_probe" in reasons:
            alerts.append("[T1190] MIRAGE edge encoded traversal probe correlated")
        if "large_body_upload" in reasons:
            alerts.append("[T1567] MIRAGE edge large upload (>=1 MiB) correlated")
        if "request_rate_threshold" in reasons:
            alerts.append("[T1499] MIRAGE edge rate threshold correlated")

    intact = sum(1 for name, digest in estate_manifest.items()
                 if (estate / name).exists() and sha256(estate / name) == digest)
    return alerts, intact


def beacon(base_url, count=3):
    ok = 0
    for _ in range(count):
        try:
            urllib.request.urlopen(base_url + "/beacon", timeout=5).read()
            ok += 1
        except Exception:
            pass
        time.sleep(0.2)
    return ok


def statistics_mean():
    return sum(h["delay_s"] for h in hits) / len(hits) if hits else 0.0


def run_early_phase(base_url, estate, manifest):
    """Cable-cutter sinkhole: stall C2 beacons so attacker gets silence."""
    results = {}
    for mode in TARPIT_MODES:
        MockServer.tarpit = True
        MockServer.tarpit_mode = mode
        hits.clear()
        contacted = beacon(base_url)
        avg_delay = statistics_mean()
        alerts, intact = detect(None, manifest, telemetry=[
            {"type": "beacon"} for _ in range(contacted)
        ])
        results[mode] = {
            "contacted": contacted,
            "avg_delay": avg_delay,
            "intact": intact,
            "alerts": alerts,
        }
        # If the tarpit stopped all beacons (contacted == 0) or the estate
        # is fully intact, this mode contained the C2 channel.
        if contacted == 0 and intact == len(manifest):
            break
    MockServer.tarpit = False
    return results


def run_late_phase(base_url, estate, manifest, vault):
    """Sinkhole too late: beacon reaches attacker, lock applies, recover."""
    contacted = beacon(base_url)
    locked = apply_imitation_lock(estate)
    telemetry = [
        {"type": "shadow_copy_delete",
         "simulated_command": "vssadmin delete shadows /all (NOT EXECUTED)"},
        {"type": "lsass_access",
         "detail": "simulated EDR ProcessAccess row (NOT EXECUTED)"},
        {"type": "lateral_movement",
         "simulated_command": "net use \\\\\\\\server01\\\\admin$ (NOT EXECUTED)"},
        {"type": "impair_defenses",
         "simulated_command": "net stop defender (NOT EXECUTED)"},
        {"type": "service_stop",
         "simulated_command": "sc stop vss (NOT EXECUTED)"},
    ]
    telemetry.extend({"type": "beacon"} for _ in range(contacted))
    for i in range(8):
        telemetry.append({"type": "dns_query",
                          "qname": ("a" * 48) + f"{i}.simulated.invalid",
                          "qtype": "TXT", "simulated": True})
    alerts, intact_before = detect(estate, manifest, telemetry=telemetry)

    # --- locksmith: restore from immutable snapshot, verify hashes --
    t0 = time.time()
    for p in estate.glob(f"*{LOCK_SUFFIX}"):
        p.unlink()
    (estate / MARKER).unlink(missing_ok=True)
    for name_ in manifest:
        restored = estate / name_
        if restored.exists():
            restored.chmod(0o644)
            restored.unlink()
        shutil.copyfile(vault / name_, restored)
    restore_s = time.time() - t0
    _, intact_after = detect(estate, manifest)
    scrambled_proof = len(locked) == len(manifest)

    for a in alerts:
        print(f"[late] {a}")
    print(f"[late] attacker contact (no sinkhole)={contacted} "
          f"locked={len(locked)} intact_before_restore={intact_before}")
    print(f"[late] locksmith restore: {intact_after}/{len(manifest)} hashes "
          f"match, {restore_s:.2f}s, key NOT used, payment NOT made")

    expected_techniques = {"T1486", "T1071", "T1490", "T1003.001", "T1021", "T1562", "T1489"}
    observed_techniques = {alert.split("]", 1)[0][1:] for alert in alerts}
    verdict_ok = (expected_techniques <= observed_techniques
                  and intact_after == len(manifest) and scrambled_proof)
    print("[late] VERDICT:",
          "RECOVERED via immutable backup (locksmith path)"
          if verdict_ok else "FAIL")
    return verdict_ok, contacted, len(alerts), intact_after


def run_worm_phase():
    """Verify S3 Object Lock WORM snapshot, delete rejection, and SHA-256 restore."""
    with tempfile.TemporaryDirectory(prefix="citadel-worm-") as tmp:
        base = Path(tmp)
        estate, manifest = build_estate(base)
        with LocalS3WormServer(bucket="citadel-worm-vault") as s3_srv:
            cfg = WormConfig(
                bucket="citadel-worm-vault",
                endpoint_url=s3_srv.endpoint_url,
                mode="GOVERNANCE",
                retain_days=30,
                access_key="citadel-test",
                secret_key="citadel-test-secret",
            )
            client = make_s3_client(cfg)
            provider = S3WormProvider(client, cfg.bucket, mode=cfg.mode, retain_days=cfg.retain_days)
            vault = WormVault(provider, manifest_key=b"citadel-worm-exercise-manifest-key-0123456789")
            prefix = "snapshot-v1"
            vault.upload_snapshot(estate, prefix)
            delete_blocked = vault.attempt_locked_delete(f"{prefix}/record_00.txt")
            overwrite_blocked = vault.attempt_locked_overwrite(f"{prefix}/record_00.txt")
            locked = apply_imitation_lock(estate)
            alerts, intact_before = detect(
                estate,
                manifest,
                telemetry=[
                    {"type": "mirage_audit", "reasons": ["encoded_path_probe", "large_body_upload"]},
                    {"type": "shadow_copy_delete"},
                ],
            )
            verified, expected = vault.restore_snapshot(prefix, estate)
            _, intact_after = detect(estate, manifest)
            ok = (
                delete_blocked
                and overwrite_blocked
                and len(locked) == len(manifest)
                and intact_before == 0
                and verified == expected == len(manifest)
                and intact_after == len(manifest)
                and any("[T1190]" in a for a in alerts)
                and any("[T1567]" in a for a in alerts)
            )
            print(
                f"[worm] S3 Object Lock GOVERNANCE delete_blocked={delete_blocked} "
                f"overwrite_blocked={overwrite_blocked} "
                f"restored={verified}/{expected} intact_after={intact_after}/{len(manifest)} "
                f"correlated_alerts={len(alerts)}"
            )
            print("[worm] VERDICT:", "WORM-VERIFIED" if ok else "FAIL")
            return ok


def run_scenario(name):
    if name == "worm":
        return run_worm_phase()
    with tempfile.TemporaryDirectory(prefix="citadel-test-") as sandbox:
        return run_scenario_in_sandbox(name, Path(sandbox))


def run_scenario_in_sandbox(name, sandbox):
    global hits
    hits = []
    estate, manifest = build_estate(sandbox)
    vault = take_snapshot(estate, sandbox, manifest)

    server = ThreadingHTTPServer(("127.0.0.1", 0), MockServer)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base_url = f"http://127.0.0.1:{port}"
    started_all = time.time()
    try:
        if name == "early":
            MockServer.tarpit = True   # sinkhole via loopback redirect
            MockServer.tarpit_mode = "stall"
            contacted = beacon(base_url)
            alerts, intact = detect(estate, manifest)
            # Early phase: beacons reach the contained sinkhole (that's the
            # cable-cutter working). Estate must be intact with no lock markers.
            ransomware_alerts = [a for a in alerts if "T1486" in a]
            verdict_ok = (bool(hits) and contacted == 0
                          and intact == len(manifest) and not ransomware_alerts)
            print(f"[early] tarpit hits={len(hits)} successful responses={contacted} "
                  f"avg_delay={statistics_mean():.1f}s intact={intact}/{len(manifest)} "
                  f"alerts={len(alerts)}")
            print("[early] VERDICT:",
                  "CONTAINED — no tasking, nothing locked"
                  if verdict_ok else "FAIL")
            return verdict_ok

        elif name == "late":
            MockServer.tarpit = False  # sinkhole too late: attacker reachable
            return run_late_phase(base_url, estate, manifest, vault)[0]

        else:  # combined
            # Phase 1: cable-cutter tarpit — try to contain.
            MockServer.tarpit = True
            MockServer.tarpit_mode = "stall"
            contacted = beacon(base_url)
            observed_hits = len(hits)
            hits.clear()

            if contacted == 0:
                # Tarpit stopped all beacons: contained, no lock needed.
                alerts, intact = detect(estate, manifest)
                print(f"[combined] phase 1 tarpit: {contacted} beacons got "
                      f"through, intact={intact}/{len(manifest)}")
                verdict_ok = observed_hits > 0 and intact == len(manifest) and not alerts
                print("[combined] VERDICT:", "CONTAINED" if verdict_ok else "FAIL")
                return verdict_ok

            # Phase 2: sinkhole bypassed — beacons got through, lock applies.
            MockServer.tarpit = False
            print(f"[combined] phase 1: {contacted} beacon(s) reached the "
                  "mock attacker — tarpit bypassed, proceeding to lock + recover")
            verdict_ok, _, n_alerts, _ = run_late_phase(base_url, estate, manifest, vault)
            print(f"[combined] total detections fired: {n_alerts}")
            return verdict_ok
    finally:
        server.shutdown()
        server.server_close()
        print(f"[{name}] completed in {time.time()-started_all:.1f}s")


def _resolve_mirage_dir():
    env_dir = os.environ.get("MIRAGE_DIR", "").strip()
    candidates = ([Path(env_dir)] if env_dir else []) + [
        Path(__file__).resolve().parent.parent / "MIRAGE",
        Path.home() / "MIRAGE",
    ]
    for candidate in candidates:
        if (candidate / "internal" / "sentinel").exists():
            return candidate
    return None


def mirage_check(skip):
    if skip:
        print("[mirage] skipped by request")
        return None
    mirage = _resolve_mirage_dir()
    if mirage is None:
        print("[mirage] skipped (set MIRAGE_DIR or clone MIRAGE alongside citadel)")
        return None
    print("[mirage] running Sentinel Go unit tests…")
    proc = subprocess.run(["go", "test", "./internal/sentinel/"],
                          cwd=mirage, capture_output=True, text=True, timeout=300)
    ok = proc.returncode == 0
    print("[mirage]", "PASS" if ok else f"FAIL\n{proc.stdout}\n{proc.stderr}")
    return ok


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=("all", "early", "late", "combined", "worm"),
                        default="all")
    parser.add_argument("--skip-mirage", action="store_true")
    args = parser.parse_args()

    results = {}
    names = ("early", "late", "combined", "worm") if args.scenario == "all" else (args.scenario,)
    for n in names:
        results[n] = run_scenario(n)
    results["mirage"] = mirage_check(args.skip_mirage)

    print("\n== CITADEL locksmith summary ==")
    labels = {True: "PASS", False: "FAIL", None: "SKIP"}
    for name, result in results.items():
        print(f"  {name}: {labels[result]}")
    return 1 if False in results.values() else 0


if __name__ == "__main__":
    sys.exit(main())
