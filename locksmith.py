#!/usr/bin/env python3
"""CITADEL locksmith test — BASTION x MIRAGE combined scenario, zero malware.

Two runs against a dummy estate in an isolated /tmp sandbox:

  early   Sinkhole in time: C2 beacons are redirected to a loopback
          sinkhole/tarpit (BASTION egress + MIRAGE-style edge deception).
          No tasking arrives, the imitation lock is never applied,
          estate intact.  Verdict: CONTAINED.

  late    Too late for the sinkhole: beacons reach the mock "attacker"
          server, the imitation lock scrambles + renames the dummy files
          and drops a ransom marker. BASTION detections fire. Then the
          locksmith path — restore from the pre-lock immutable snapshot
          (BASTION §5), remove lock artifacts, verify hashes.
          Verdict: RECOVERED — no attacker key, no payment.

The "lock" is a reversible byte scramble of dummy text files created by
this script, in the sandbox only. Real ransomware keys are NOT recoverable
this way; the locksmith method is backup restoration, exactly as in
production. The scramble exists only to prove destruction + restoration.

Optionally (when ~/MIRAGE is present) runs MIRAGE's Sentinel Go tests as
the edge-deception integration check; skips cleanly when MIRAGE is absent.

Usage: python3 locksmith.py [--scenario early|late|combined] [--skip-mirage]
"""

import argparse
import hashlib
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path("/tmp/opencode/citadel-test")
LOCK_SUFFIX = ".citadel-locked"
MARKER = "LOCKED_BY_SIMULATION.txt"
KEY = 0x5A  # simulator-only; used to scramble/unscramble TEST dummies on purpose
hits = []   # loopback server observations


class MockServer(BaseHTTPRequestHandler):
    tarpit = False

    def _handle(self):
        started = time.time()
        if type(self).tarpit:
            time.sleep(1.0)  # cable-cutter tarpit: stall, drip nothing useful
        length = int(self.headers.get("Content-Length", 0))
        if length:
            self.rfile.read(length)
        hits.append({"path": self.path, "method": self.command,
                     "delay_s": round(time.time() - started, 2)})
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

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


def detect(estate, estate_manifest):
    alerts = []
    locked_files = list(estate.glob(f"*{LOCK_SUFFIX}"))
    if (estate / MARKER).exists():
        alerts.append(f"[T1486] ransom marker present ({MARKER})")
    if len(locked_files) > 30:
        alerts.append(f"[T1486] mass locking: {len(locked_files)} files scrambled+renamed")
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


def run_scenario(name):
    global hits
    hits = []
    if ROOT.exists():
        shutil.rmtree(ROOT)
    ROOT.mkdir(parents=True)
    estate, manifest = build_estate(ROOT)
    vault = take_snapshot(estate, ROOT, manifest)

    server = ThreadingHTTPServer(("127.0.0.1", 0), MockServer)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base_url = f"http://127.0.0.1:{port}"
    started_all = time.time()
    try:
        if name == "early":
            MockServer.tarpit = True   # sinkhole via loopback redirect
            contacted = beacon(base_url)
            alerts, intact = detect(estate, manifest)
            verdict_ok = contacted >= 3 and intact == len(manifest) and not alerts
            print(f"[early] sinkhole/tarpit hits={contacted} "
                  f"avg_delay={statistics_mean():.1f}s intact={intact}/{len(manifest)} "
                  f"alerts={len(alerts)}")
            print("[early] VERDICT:", "CONTAINED — no tasking, nothing locked"
                  if verdict_ok else "FAIL")
            return verdict_ok
        else:
            MockServer.tarpit = False  # sinkhole too late: attacker/server reachable
            contacted = beacon(base_url)
            locked = apply_imitation_lock(estate)
            alerts, intact_before = detect(estate, manifest)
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
            verdict_ok = (len(alerts) >= 2 and intact_after == len(manifest)
                          and scrambled_proof)
            print("[late] VERDICT:", "RECOVERED via immutable backup (locksmith path)"
                  if verdict_ok else "FAIL")
            return verdict_ok
    finally:
        server.shutdown()
        shutil.rmtree(ROOT, ignore_errors=True)
        print(f"[{'early' if name=='early' else 'late'}] sandbox removed "
              f"({time.time()-started_all:.1f}s total)")


def statistics_mean():
    return sum(h["delay_s"] for h in hits) / len(hits) if hits else 0.0


def mirage_check(skip):
    mirage = Path.home() / "MIRAGE"
    sentinel = mirage / "internal" / "sentinel"
    if skip or not sentinel.exists():
        print("[mirage] skipped (~/MIRAGE not present) — integration is docs + this harness")
        return True
    print("[mirage] running Sentinel Go tests (edge-deception integration check)…")
    proc = subprocess.run(["go", "test", "./internal/sentinel/"],
                          cwd=mirage, capture_output=True, text=True, timeout=300)
    ok = proc.returncode == 0
    print("[mirage]", "PASS" if ok else f"FAIL\n{proc.stdout}\n{proc.stderr}")
    return ok


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=("early", "late", "combined"),
                        default="combined")
    parser.add_argument("--skip-mirage", action="store_true")
    args = parser.parse_args()

    results = {}
    names = ["early", "late"] if args.scenario == "combined" else [args.scenario]
    for n in names:
        results[n] = run_scenario(n)
    results["mirage"] = mirage_check(args.skip_mirage)

    print("\n== CITADEL locksmith summary ==")
    for k, v in results.items():
        print(f"  {k}: {'PASS' if v else 'FAIL'}")
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
