# Extension burst count

`mass-file-modification-encryption.yml` matches one file. It is a low signal. Page only when one process touches many such names in a short window. This pack does not ship that count, because the installed compiler turns each Sigma file into one query and does not emit a correlation rule.

Plant `BASTION-CANARY-DO-NOT-ENCRYPT.txt` for the single-event signal. Use the count below for the extension signal. Five minutes and 50 distinct names is a starting point. Tune it to the host.

The field names match `integrations/siem_export.py`.

| Profile | Count |
|---|---|
| ecs | `file.path` ends with one of `.locked`, `.encrypted`, `.enc`, `.crypt`, `.darkside`. Group by `process.entity_id` over 5 minutes. Alert above 50 distinct `file.path` values. |
| sysmon | `TargetFilename` with the same suffixes. Group by `Image` over 5 minutes. Alert above 50 distinct `TargetFilename` values. |
| splunk | `file_path` with the same suffixes. `stats dc(file_path) as n by process_path` over 5 minutes. Alert when `n` is above 50. |
| kql | `FolderPath` with the same suffixes. `summarize dcount(FolderPath) by InitiatingProcessFolderPath, bin(TimeGenerated, 5m)`. Alert above 50. The KQL profile maps `TargetFilename` to `FolderPath`. |
| wazuh | `data.win.eventdata.targetFilename` with the same suffixes. Group by `data.win.eventdata.image` over 5 minutes. Alert above 50 distinct names. |

Do not allowlist by image name. A dump or encryption tool can reuse a trusted file name. Allowlist a verified signer.
