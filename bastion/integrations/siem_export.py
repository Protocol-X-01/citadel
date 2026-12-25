#!/usr/bin/env python3
"""Compile BASTION Sigma rules into universal SIEM query profiles (ECS, Sysmon, Splunk, KQL, Wazuh)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from sigma.backends.test import TextQueryTestBackend
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation

DEFAULT_SIGMA_DIR = Path(__file__).resolve().parent.parent / "detections" / "sigma"

FIELD_PROFILES: dict[str, dict[str, str]] = {
    "ecs": {
        "Image": "process.executable",
        "OriginalFileName": "process.pe.original_file_name",
        "CommandLine": "process.command_line",
        "TargetImage": "winlog.event_data.TargetImage",
        "SourceImage": "winlog.event_data.SourceImage",
        "GrantedAccess": "winlog.event_data.GrantedAccess",
        "CallTrace": "winlog.event_data.CallTrace",
        "TargetFilename": "file.path",
        "QueryName": "dns.question.name",
        "QueryType": "dns.question.type",
        "ServiceName": "winlog.event_data.ServiceName",
        "StartType": "winlog.event_data.StartType",
    },
    "sysmon": {},
    "splunk": {
        "Image": "process_path",
        "OriginalFileName": "original_file_name",
        "CommandLine": "process",
        "TargetFilename": "file_path",
        "QueryName": "query",
        "QueryType": "query_type",
    },
    "kql": {
        "Image": "FolderPath",
        "OriginalFileName": "ProcessVersionInfoOriginalFileName",
        "CommandLine": "ProcessCommandLine",
        "TargetFilename": "FolderPath",
        "QueryName": "RemoteUrl",
        "QueryType": "ActionType",
        "TargetImage": "TargetProcessName",
        "SourceImage": "InitiatingProcessFileName",
    },
    "wazuh": {
        "Image": "data.win.eventdata.image",
        "OriginalFileName": "data.win.eventdata.originalFileName",
        "CommandLine": "data.win.eventdata.commandLine",
        "TargetImage": "data.win.eventdata.targetImage",
        "SourceImage": "data.win.eventdata.sourceImage",
        "GrantedAccess": "data.win.eventdata.grantedAccess",
        "CallTrace": "data.win.eventdata.callTrace",
        "TargetFilename": "data.win.eventdata.targetFilename",
        "QueryName": "data.win.eventdata.queryName",
        "QueryType": "data.win.eventdata.queryType",
        "ServiceName": "data.win.eventdata.serviceName",
        "StartType": "data.win.eventdata.startType",
    },
}


def build_pipeline(profile: str) -> ProcessingPipeline:
    if profile not in FIELD_PROFILES:
        raise ValueError(f"Unsupported profile {profile!r}; expected one of {sorted(FIELD_PROFILES)}")
    mapping = FIELD_PROFILES[profile]
    items = [ProcessingItem(identifier=f"map_{profile}", transformation=FieldMappingTransformation(mapping))] if mapping else []
    return ProcessingPipeline(name=f"bastion-{profile}", items=items)


def export_rules(sigma_dir: Path, profile: str) -> list[dict]:
    rules = SigmaCollection.load_ruleset([str(sigma_dir)])
    backend = TextQueryTestBackend(processing_pipeline=build_pipeline(profile))
    compiled = []
    for rule in rules.rules:
        queries = backend.convert_rule(rule)
        compiled.append({
            "id": str(rule.id),
            "title": rule.title,
            "level": str(rule.level.name).lower() if rule.level else "medium",
            "status": str(rule.status.name).lower() if rule.status else "test",
            "tags": [str(t) for t in rule.tags],
            "logsource": {
                "category": rule.logsource.category,
                "product": rule.logsource.product,
                "service": rule.logsource.service,
            },
            "profile": profile,
            "queries": queries,
        })
    return compiled


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sigma-dir", type=Path, default=DEFAULT_SIGMA_DIR)
    parser.add_argument("--profile", choices=sorted(FIELD_PROFILES), default="ecs")
    parser.add_argument("--all-profiles", action="store_true")
    args = parser.parse_args()

    if args.all_profiles:
        out = {p: export_rules(args.sigma_dir, p) for p in sorted(FIELD_PROFILES)}
    else:
        out = export_rules(args.sigma_dir, args.profile)
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
