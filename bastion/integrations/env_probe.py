#!/usr/bin/env python3
"""Read-only environment probe for adapting BASTION detections and MIRAGE telemetry."""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
from pathlib import Path


def probe_environment() -> dict:
    """Inspect local OS, telemetry collectors, and SIEM/container tooling."""
    system = platform.system().lower()
    binaries = {
        name: shutil.which(name)
        for name in (
            "docker", "podman", "yara", "suricata", "zeek", "jq",
            "vector", "fluent-bit", "filebeat", "wazuh-agentd", "auditctl",
            "sysmon", "osqueryd",
        )
    }

    telemetry_paths = {
        "auditd_log": Path("/var/log/audit/audit.log").exists(),
        "suricata_eve": Path("/var/log/suricata/eve.json").exists(),
        "zeek_logs": Path("/opt/zeek/logs").exists() or Path("/var/log/zeek").exists(),
        "wazuh_ossec": Path("/var/ossec/etc/ossec.conf").exists(),
        "vector_cfg": Path("/etc/vector/vector.toml").exists() or Path("/etc/vector/vector.yaml").exists(),
        "systemd_journal": Path("/run/systemd/journal").exists(),
    }

    py_modules = {}
    for mod in ("yaml", "sigma", "yara", "boto3"):
        try:
            __import__(mod)
            py_modules[mod] = True
        except ImportError:
            py_modules[mod] = False

    # Recommend SIEM schema target based on discovered stack, defaulting to universal ECS.
    if telemetry_paths["wazuh_ossec"] or binaries["wazuh-agentd"]:
        recommended_siem = "wazuh"
    elif telemetry_paths["vector_cfg"] or binaries["filebeat"]:
        recommended_siem = "ecs"
    else:
        recommended_siem = "ecs"

    gaps = []
    if not (binaries["suricata"] or binaries["zeek"] or telemetry_paths["suricata_eve"]):
        gaps.append("network_ids_missing (Suricata/Zeek not detected locally for DNS/C2 network rules)")
    if system == "linux" and not (telemetry_paths["auditd_log"] or binaries["sysmon"] or binaries["osqueryd"]):
        gaps.append("endpoint_telemetry_missing (install auditd, Sysmon for Linux, or osqueryd)")

    return {
        "os": system,
        "arch": platform.machine(),
        "hostname": platform.node(),
        "binaries": {k: v for k, v in binaries.items() if v},
        "telemetry_paths": telemetry_paths,
        "python_modules": py_modules,
        "recommended_siem_profile": recommended_siem,
        "available_siem_profiles": ["ecs", "sysmon", "splunk", "kql", "wazuh"],
        "detected_gaps": gaps,
        "mirage_present": (Path.home() / "MIRAGE").exists(),
        "env_hints": {
            k: bool(os.environ.get(k))
            for k in ("CITADEL_S3_BUCKET", "CITADEL_S3_ENDPOINT", "SIEM_HEC_URL", "ELASTIC_URL")
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Emit JSON report (default)")
    args = parser.parse_args()
    report = probe_environment()
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
