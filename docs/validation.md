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

The committed example report is generated from the actual local fixture run and records input hashes. It is not live Rapid7 evidence. The local Terraform validation error was an execution-environment restriction; it does not establish that the provider schema or configuration passes validation. GitHub CI includes that check for a normal runner.

The upstream parser and all 18 unit tests were also rerun in a fresh Python 3.12 environment synchronized with `uv pip sync --require-hashes tools/requirements.txt`. That recognized lockfile contains all 15 resolved validation-tool dependencies, including pySigma, and is used by CI so dependency scanning can cover the complete validation environment. This records functional verification, not a claim that the dependency vulnerability gate is clear.

## Not performed

- Windows install/verify/rollback execution, SACL evaluation or effective ACL validation.
- A live 5145/4663/4104/1102 collection test.
- Rapid7 registration, LEQL conversion parity, provider testcase execution, tenant plan or apply.
- Alert delivery, latency measurement, analyst triage or enterprise coverage validation.
- Remote GitHub workflow execution at the time this record was authored.

`tests/Windows-Smoke.ps1` is ready to exercise default preview, install without Apply, WhatIf, explicit install, repeat/idempotence, validation, tamper-safe rollback refusal, normal rollback, repeat rollback, unmanaged-file preservation and unapproved-target refusal on a disposable Windows runner. It makes no auditing or share changes.

## Acceptance evidence to add

Link a successful GitHub run after publishing. Then record the Windows filesystem test and a one-host live event-to-alert pilot using the private coverage register. Record failures honestly, add sanitized regression fixtures, and keep operational evidence separate from this synthetic portfolio example.
