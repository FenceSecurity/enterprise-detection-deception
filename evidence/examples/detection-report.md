# Detection regression evidence

**Data: synthetic.**
Offline Python Sigma subset evaluator; no Windows host or SIEM tested

Generated: 2026-11-28T02:38:10.834586+00:00

30/30 fixture cases passed; 120 rule/event evaluations; 4 rules.

| Rule | Positive cases | Negative cases |
|---|---:|---:|
| PowerShell Script Block Referencing a Lab Decoy Read | 2 | 28 |
| Windows Security Audit Log Cleared | 1 | 29 |
| Read Data Access to a Lab Decoy File | 3 | 27 |
| Access Check Against a Registered Lab Decoy Share File | 4 | 26 |

## Cases

| Case | Result |
|---|---|
| share-decoy-access | PASS |
| share-second-decoy | PASS |
| share-mixed-case | PASS |
| share-unrelated-file | PASS |
| share-same-name-other-share | PASS |
| share-hidden-share | PASS |
| share-decoy-name-substring | PASS |
| share-wrong-event-type | PASS |
| share-wrong-source | PASS |
| share-attribute-only-is-still-access-check | PASS |
| share-nested-decoy-not-in-inventory | PASS |
| local-read-data | PASS |
| local-compound-read-mask | PASS |
| local-write-only | PASS |
| local-attribute-only | PASS |
| local-unrelated-file | PASS |
| local-key-is-not-file | PASS |
| local-missing-accesslist | PASS |
| local-handle-request-is-not-read | PASS |
| local-mixed-case | PASS |
| powershell-direct-decoy-read | PASS |
| powershell-dotnet-read | PASS |
| powershell-unrelated-read | PASS |
| powershell-file-name-only | PASS |
| powershell-non-scriptblock-event | PASS |
| powershell-known-alias-blindspot | PASS |
| security-log-cleared | PASS |
| event-log-service-stopped | PASS |
| wrong-channel-log-clear | PASS |
| missing-source-context | PASS |

## Boundaries

Passing fixtures establish expected behavior of this evaluator against these samples. They do not establish backend conversion parity, Windows event collection, host coverage, Rapid7 registration, alert delivery, or production precision and recall.
