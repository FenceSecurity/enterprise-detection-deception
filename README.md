# Enterprise Detection & Deception

**Windows tripwires, Sigma detections, and evidence you can reproduce.**

This security engineering lab turns decoy files into a controlled detection workflow: approve a host, preview placement, install inert decoys, verify telemetry, and investigate an access alert. It is designed for a small Windows security team using Rapid7, with a fully offline demonstration that requires no SIEM license.

**Status:** the offline detection lab, Windows file lifecycle, and Rapid7 Terraform module validation have passed in GitHub Actions. Live audit collection and SIEM integration still require environment-specific validation. No enterprise rollout has been performed. See [validation evidence](docs/validation.md).

## What is implemented

| Component | What you can run | Verification boundary |
|---|---|---|
| Detection lab | Four Sigma rules, 30 labeled synthetic scenarios, exact match-set assertions, JSON/Markdown evidence | 120 offline rule/event comparisons; 18 regression tests passed |
| Windows placement | Approved local-host inventory, preview-first installation, content verification, ownership-checked rollback | Lifecycle smoke test passed on a hosted Windows Server 2025 runner; audit collection and effective ACL validation remain separate |
| Event normalization | Raw Windows Event XML to explicit source context and named fields | 4663 and 1102 XML regression tests passed |
| Rapid7 as code | Provider-pinned Terraform module with an explicit enable flag and positive/negative provider testcases | Hosted format, initialization and Terraform validation passed; no tenant plan/apply |
| Engineering workflow | CI tests, isolated Windows filesystem smoke test, Terraform validation, dependency updates | Hosted Detection CI passed for the linked commit; check the current branch's runs after changes |
| Security design | Threat model, ATT&CK mapping, audit prerequisites, rollout/rollback and incident runbooks | Documented design and operator acceptance criteria |

The [passing Detection CI run](https://github.com/FenceSecurity/enterprise-detection-deception/actions/runs/46103607125) verified commit [`37b8518`](https://github.com/FenceSecurity/enterprise-detection-deception/commit/37b8518008e0715e17706de0a351bd2d369bacb4). The first Windows run exposed a null-string compatibility issue in atomic manifest replacement; the fix and explicit installed/removed-state assertions passed in the follow-up run. These results cover the disposable test environment, not enterprise telemetry or alert delivery.

## Architecture

```mermaid
flowchart TD
    subgraph Control[Security control plane]
        I[Approved private inventory] --> P[Preview and review]
        P --> D[Local deployment runner]
    end
    subgraph Endpoint[Windows host]
        D --> F[Inert decoy files]
        F --> W[Windows audit telemetry]
    end
    subgraph Detection[Detection pipeline]
        W --> S[Verified SIEM ingestion]
        R[Sigma rules and fixtures] --> T[Detection CI]
        T --> M[Reviewed backend mapping]
        M --> S
        S --> A[Alert and human triage]
    end
```

Deployment produces files and private state. Monitoring, Rapid7 honey-file registration, rule conversion, and alert delivery are separate acceptance steps. An inert string does not alert on its own.

## Run the offline demonstration

Requirements: Python 3.11 or newer. Commands below run from the repository root.

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python -m detection_lab validate
python -m detection_lab test --output evidence/local
```

For the additional upstream Sigma syntax check used by CI, use Python 3.12 and the complete validation-tool dependency lock:

```bash
python -m pip install --require-hashes -r tools/requirements.txt
python scripts/validate_sigma.py
```

The supplied rules also passed parsing with upstream pySigma 2.1.2. Syntax acceptance and backend equivalence are separate checks.

Expected fixture summary:

```json
{"rules": 4, "cases": 30, "passed": 30, "failed": 0, "rule_event_evaluations": 120}
```

Read `evidence/local/detection-report.md` or inspect the [committed example](evidence/examples/detection-report.md). Each report labels its data as synthetic and hashes the rule and fixture inputs. The mutation test removes a share restriction and proves that the labeled scenarios catch the resulting false positives.

Normalize a synthetic raw event:

```bash
python -m detection_lab normalize fixtures/windows/file_read.xml
```

The local evaluator deliberately supports a [small, explicit Sigma subset](docs/detection-contract.md). It is not a substitute for pySigma conversion or SIEM replay. Unsupported syntax fails validation.

## Detection library

| Rule | Event | Interpretation | ATT&CK |
|---|---:|---|---|
| Decoy share access | 5145 | Access check against an exact decoy on the approved share | T1552.001 |
| Decoy file read | 4663 | ReadData access to an exact decoy path | T1552.001 |
| PowerShell decoy read text | 4104 | Script text contains a read primitive and a decoy name | T1059.001, T1552.001 |
| Security audit log cleared | 1102 | Security log was cleared; review maintenance context | T1685.005 |

Rules are marked **experimental** because synthetic replay does not establish production signal quality. The log-clear mapping follows the current MITRE technique; older content may use the revoked T1070.001 mapping. Sources and exact telemetry assumptions are in [SOURCES.md](SOURCES.md) and the [field contract](docs/detection-contract.md).

## Windows placement

The installer operates only on the current computer's explicitly approved inventory entry. Its default mode is a preview. It does not open remote sessions, create shares, grant rights, alter auditing, or register anything with Rapid7.

1. Read the [Windows rollout guide](docs/windows-rollout.md).
2. Copy `inventory/lab.example.json` to `inventory/lab.private.json`; set a new deployment GUID, the actual approved lab hostname and paths, and `approved: true`.
3. Create separate, secured directories for decoys and private state. Keep normal readers from writing to either directory and keep private state inaccessible to decoy readers.
4. Preview, inspect, then install on one disposable Windows lab host:

```powershell
.\scripts\windows\Invoke-DecoyDeployment.ps1 `
  -InventoryPath .\inventory\lab.private.json `
  -StateDirectory C:\ProgramData\FenceSecurityTripwireState

# Explicit opt-in; -WhatIf remains available.
.\scripts\windows\Invoke-DecoyDeployment.ps1 `
  -InventoryPath .\inventory\lab.private.json `
  -StateDirectory C:\ProgramData\FenceSecurityTripwireState `
  -Mode Install -Apply
```

The decoys contain no usable credentials. Their deterministic ownership marker and hash allow repeat runs and safe removal. A changed or unmanaged file is preserved and causes the operation to stop. Multi-host placement can use an existing endpoint management tool to invoke this same local script against a privately approved inventory; this repo does not supply a domain-wide remote execution launcher.

## Rapid7 integration

Rapid7's native honey-file path needs a monitored, non-hidden network share. A local open does not trigger that native detection. Local file reads use a separate audit/SIEM path. Follow [the integration guide](integrations/rapid7/README.md) to validate each path.

The Terraform module manages zero rules by default. It accepts **tenant-validated LEQL**, not raw Sigma. This repository does not assume direct Sigma import or invent an event-field mapping for your tenant.

## Start with these documents

- [Threat model and ATT&CK coverage](docs/threat-model.md)
- [Windows deployment and rollback](docs/windows-rollout.md)
- [Detection field contract and limitations](docs/detection-contract.md)
- [Alert investigation runbook](docs/incident-runbook.md)
- [GRC evidence and coverage](docs/grc-evidence.md)
- [Validation record](docs/validation.md)
- [Security pipeline and merge controls](docs/ci-security.md)
- [Contribution guide](CONTRIBUTING.md) and [security policy](SECURITY.md)

## Portfolio demonstration

A useful recording shows: a passing fixture run; the mutation regression catching an overly broad rule; the generated evidence; a Windows `-WhatIf` preview; and, after your lab setup, one live event followed by a Rapid7 alert. Keep live hostnames, identities, paths, tenant details and alert payloads out of public demonstrations.

This project is authored for the [FenceSecurity](https://github.com/FenceSecurity) security engineering portfolio. Results describe this lab; they do not claim production deployment or organization-wide ATT&CK coverage.

## 2027 development roadmap

Follow the [project-specific 2027 roadmap](docs/roadmap-2027.md) for the planned milestones and selected daily tasks. The [central portfolio plan](https://github.com/FenceSecurity/FenceSecurity/tree/main/roadmap/2027) holds the complete calendar and evidence-linked progress tracker. Planned work is separate from the implementation and validation results above.
