# Validation record

## Performed locally on 2026-11-27

| Check | Outcome | Scope |
|---|---|---|
| `python -m unittest discover -s tests -v` | **18 tests passed** | Logic regressions, boundary mutation, invalid Sigma rejection, XML normalization and evidence |
| `python -m detection_lab validate` | **4 rules validated** | Explicit local Sigma subset; not a full Sigma compiler |
| `python scripts/validate_sigma.py` with pySigma 2.1.2 | **4 rules and conditions parsed** | Upstream Sigma parser; no backend conversion |
| `python -m detection_lab test --output evidence/examples` | **30/30 fixture cases passed; 120 rule/event evaluations** | Hand-authored synthetic data only |
| PowerShell 7.7.0 AST parser | **4 files parsed without syntax errors** | Linux parse of three Windows implementation scripts and one Windows smoke test |
| `terraform fmt -check` | **Passed** | HCL formatting/parser acceptance |
| `terraform init -backend=false -input=false` | **Passed** | Downloaded pinned Rapid7 1.1.0 provider; dependency lockfile generated |
| `terraform validate` | **Blocked by local runtime** | Provider could not open its required local Unix socket: `socket: operation not permitted` |

The committed example report is generated from the actual local fixture run and records input hashes. It is not live Rapid7 evidence. The local Terraform validation error was an execution-environment restriction; the later hosted check below completed provider validation successfully.

The upstream parser and all 18 unit tests were also rerun in a fresh Python 3.12 environment synchronized with `uv pip sync --require-hashes tools/requirements.txt`. That recognized lockfile contains all 15 resolved validation-tool dependencies, including pySigma, and is used by CI so dependency scanning can cover the complete validation environment. This records functional verification, not a claim that the dependency vulnerability gate is clear.

## Hosted follow-up on 2026-11-27

[Detection CI run 46103607125](https://github.com/FenceSecurity/enterprise-detection-deception/actions/runs/46103607125) completed successfully at **10:36 p.m. Eastern** (`2026-11-28T03:36:38Z`) for commit [`37b8518008e0715e17706de0a351bd2d369bacb4`](https://github.com/FenceSecurity/enterprise-detection-deception/commit/37b8518008e0715e17706de0a351bd2d369bacb4).

| Hosted job | Observed result | Scope |
|---|---|---|
| [Detection tests](https://github.com/FenceSecurity/enterprise-detection-deception/actions/runs/46103607125/job/140851326758) | **Passed** | Hash-locked installation, upstream Sigma parsing, unit tests, labeled fixture evaluation and evidence artifact upload |
| [Windows filesystem tests](https://github.com/FenceSecurity/enterprise-detection-deception/actions/runs/46103607125/job/140851326718) | **Passed** | Windows Server 2025, Windows PowerShell, isolated temporary directory; preview, WhatIf, install, idempotence, verification, tamper refusal, rollback, unmanaged-file preservation and approval guards |
| [Rapid7 module validation](https://github.com/FenceSecurity/enterprise-detection-deception/actions/runs/46103607125/job/140851326882) | **Passed** | Terraform format, locked provider initialization and provider-backed `terraform validate`; no tenant credentials, plan or apply |

The [initial run](https://github.com/FenceSecurity/enterprise-detection-deception/actions/runs/46103210384/job/140850100629) failed on Windows when PowerShell converted the `$null` backup-path argument to an empty string in `File.Replace`. The reviewed fix passes `[System.Management.Automation.Language.NullString]::Value` and adds assertions that the manifest reaches `Installed` and `Removed`. The follow-up job's log records the complete lifecycle PASS. The original failure remains visible in GitHub rather than being represented as an initially successful test.

## Not performed

- Live-host SACL evaluation or effective ACL validation outside the disposable Windows filesystem test.
- A live 5145/4663/4104/1102 collection test.
- Rapid7 registration, LEQL conversion parity, provider testcase execution, tenant plan or apply.
- Alert delivery, latency measurement, analyst triage or enterprise coverage validation.

`tests/Windows-Smoke.ps1` exercised default preview, install without Apply, WhatIf, explicit install, repeat/idempotence, validation, tamper-safe rollback refusal, normal rollback, repeat rollback, unmanaged-file preservation and unapproved-target refusal on the disposable Windows runner. It made no auditing or share changes.

## Acceptance evidence to add

Next, record a one-host live event-to-alert pilot using the private coverage register. Preserve the hosted CI run as engineering evidence, record operational failures honestly, add sanitized regression fixtures, and keep real telemetry and incident evidence separate from the synthetic portfolio example.
