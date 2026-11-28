# Runbook: decoy access alert

**Purpose:** decide whether an access is an approved test, expected automation, a control failure or suspicious activity. Alerts are investigation signals; this repository does not automatically disable users or isolate endpoints.

## Triage

1. Confirm the deployment ID and exact decoy against the private manifest. Check the latest placement verification and live alert test. A stale registration may point to a repurposed file.
2. Preserve the original source event, alert identifier, timestamps, rule version and collector identity. Keep a copy in the restricted incident system; public GitHub issues must not contain the payload.
3. Identify the account, source host/IP, target host/path and relevant process or script context. Resolve the identity using the organization's authoritative directory.
4. Distinguish a 5145 access check, a 4663 ReadData operation and a 4104 text match. Do not label a metadata-only check as proven exfiltration.
5. Check approved validation/maintenance records and known backup/scanner schedules. Validate the exact source and scope rather than trusting the account name alone.

## Investigate

Correlate the same identity/logon session and source host with nearby authentication events, other share access, process execution and endpoint detections. Use a bounded time window initially and expand based on findings. Preserve unusual 1102 log-clear evidence and determine whether forwarding captured preceding events.

Look for repeated decoy access, access from an unusual host, a reader that should never use the share, or unexpected modifications. A changed decoy should be preserved: the deployment tool's refusal to overwrite/delete it is intentional.

## Decide and respond

| Finding | Response |
|---|---|
| Approved test, matched expected context | Record the successful end-to-end result and close with the exercise ID |
| Expected automation with excessive noise | Document the narrowest reviewed exception, owner and expiry; replay positive/negative cases |
| Mapping/collector/registration error | Open a control-gap task, fix the path, and repeat the end-to-end test |
| Unexplained access or related compromise indicators | Escalate through the incident process; consider scoped containment with incident lead approval |
| Missing telemetry after a deliberate test | Treat monitoring as degraded; do not mark the host covered |

Capture the decision, evidence, analyst and next action. Do not send real credentials to an alert channel or attempt a live token login as a validation shortcut.

## Closure and improvement

Record detection and ingestion latency, rule version, affected hosts, false-positive reason and any residual gap. Turn a sanitized version of the failure mode into a fixture. Maintain real investigation records outside the public repo. Update the private coverage register only after a successful repeated validation.
