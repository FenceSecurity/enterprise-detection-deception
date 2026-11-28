# GRC evidence and operational coverage

This project supplies evidence of control engineering, test execution and change review. It does not establish that an organization meets SOC 2, ISO 27001 or another framework. Control owners and auditors determine the applicable scope and criteria.

| Control objective | Repository evidence | Evidence still required from an operating environment |
|---|---|---|
| Security changes are reviewed and reproducible | Pull requests, pinned workflows, fixtures, Terraform lockfile | Protected branch settings, actual approval and deployment records |
| Suspicious resource access is detected | Sigma logic, threat model, synthetic results | Live event, backend replay, alert receipt and response record |
| Deception artifacts are inventoried and removable | Approved-inventory contract, manifest/hash verification, rollback script | Protected private inventory and successful Windows lifecycle test |
| Detection health is monitored | Acceptance/runbook requirements | Recurring end-to-end validation and ingestion-health evidence |
| Evidence is accurate and scoped | Data classification, input hashes, limitations and source references | Retention/access policy, reviewers, trusted timestamps and evidence custody |

The JSON evidence report contains rule hashes, a fixture hash, expected/actual matches and the declared validation scope. A hash detects accidental content changes when compared with a trusted record; the report is not signed and does not prove who ran it or when. CI provenance and protected storage are separate controls.

## Coverage register

Keep the following fields in a private register, linked to the approval and incident systems:

| Field | Meaning |
|---|---|
| deployment_id / host_id / decoy_id | Unique approved placement and ownership |
| owner / change_id / approval_time | Accountable authorization |
| installed_at / verified_at / content_hash | File placement status |
| telemetry_type / collector / last_event_at | Actual collection path and freshness |
| backend_rule_id / rule_commit | Exact deployed logic |
| last_positive_test / last_negative_test | Backend behavior validation |
| alert_id / received_at / triage_owner | Delivered alert and response readiness |
| exception_owner / exception_expiry | Scoped noise management |
| removed_at / removal_change_id | Lifecycle completion |

Count **placed**, **collecting**, and **end-to-end validated** hosts separately. The most useful headline is `hosts with a passing, recent end-to-end test / approved in-scope hosts`. Define a freshness window privately before using the metric. The public report contains no live enterprise denominator, so it makes no production coverage claim.

## Vanta handoff

The companion cloud project describes a Vanta/evidence workflow. For this project, attach or link sanitized change/test evidence to the relevant approved control inside your licensed workspace. Keep private manifests and security logs in your approved evidence location. There is no Vanta API connection in this repository, and an uploaded report does not automatically satisfy a control.
