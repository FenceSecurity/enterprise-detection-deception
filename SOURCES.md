# Sources and implementation references

Checked on **2026-11-27**. These primary sources support product behavior and the telemetry/technique mappings. Original code, fixture expectations and threat assessments are project design decisions.

| Source | Why it matters |
|---|---|
| [Rapid7 Honey Files](https://docs.rapid7.com/insightidr/honey-files/) | Native registration, monitored network access and local/hidden-share limitations |
| [Rapid7 File Access Activity Monitoring](https://docs.rapid7.com/insightidr/file-access-activity-monitoring/) | File-share audit collection path |
| [Rapid7 Custom Detection Rules FAQ](https://docs.rapid7.com/insightidr/custom-detection-rules-faq/) | Eligibility limits on ingestion paths, including direct Log Search ingestion |
| [Rapid7 detections as code](https://docs.rapid7.com/insightidr/detections-as-code/) | Reviewed Terraform deployment workflow |
| [Rapid7 provider](https://registry.terraform.io/providers/rapid7/rapid7/latest/docs) | Provider source and documented authentication environment variables |
| [Rapid7 detection-rule resource](https://registry.terraform.io/providers/rapid7/rapid7/latest/docs/resources/siem_detection_rule) | `logic.leql`, provider-side testcases, actions and priorities; inspected version 1.1.0 |
| [Microsoft event 5145](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145) | Share names, relative targets and access-check semantics |
| [Microsoft event 4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663) | SACL prerequisite, used access rights, raw access tokens and compound masks |
| [Microsoft event 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102) | Security audit-log clear event and UserData payload |
| [Microsoft Windows PowerShell logging](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging?view=powershell-5.1) | 4104 script-block telemetry and sensitive-log considerations |
| [Sigma Rules Specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html) | Rule structure, conditions, logsource and modifier semantics |
| [pySigma getting started](https://sigmahq-pysigma.readthedocs.io/en/stable/getting_started.html) and [official PyPI package](https://pypi.org/project/pySigma/) | Upstream parsing API and the 2.1.2 validation dependency |
| [MITRE T1552.001](https://attack.mitre.org/techniques/T1552/001/) | Credential files as an attacker objective |
| [MITRE T1059.001](https://attack.mitre.org/techniques/T1059/001/) | PowerShell behavior mapping |
| [MITRE T1083](https://attack.mitre.org/techniques/T1083/) | File discovery in the attack-path hypothesis |
| [MITRE T1685.005](https://attack.mitre.org/techniques/T1685/005/) | Current Clear Windows Event Logs mapping |
| [MITRE April 2026 changes](https://attack.mitre.org/resources/updates/updates-april-2026/) | Revocation/replacement of the earlier T1070.001 mapping |
| [PowerShell 7.7.0 release](https://github.com/PowerShell/PowerShell/releases/tag/v7.7.0) | Official runtime used for Linux syntax parsing; archive verified against release checksums |

Version-sensitive configurations are pinned in the source. Recheck provider schemas, event-field mappings and ATT&CK changes during maintenance. The links using `latest` may show a newer version than the pinned module.
