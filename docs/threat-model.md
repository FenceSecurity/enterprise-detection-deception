# Threat model: controlled enterprise deception

## Scope and assets

The design places inert text decoys on approved Windows hosts, records private deployment state, and routes file telemetry into a SIEM. Public artifacts include source code, synthetic fixtures and sanitized evidence. Private assets include the actual inventory, decoy locations, deployment approvals, collected identities, SIEM credentials and incident records.

The attacker may hold a normal domain account, browse accessible shares, invoke PowerShell, or attempt to tamper with local telemetry. A malicious repository contributor, compromised runner, or mistaken administrator is also in scope. Kernel compromise, a malicious local administrator and a compromised SIEM control plane are residual risks; this tool cannot make their evidence trustworthy.

## Trust boundaries

```mermaid
flowchart TD
    C[Untrusted contribution] --> R[Reviewed repository]
    R --> CI[CI without enterprise secrets]
    CI --> Q[Review of tests and change]
    Q --> P[Privileged local runner]
    I[Private approved inventory] --> P
    P --> M[Private deployment manifest]
    P --> F[Decoy in readable directory]
    U[Reader or compromised identity] --> F
    F --> E[Host audit events]
    E --> K[Trusted collection path]
    K --> S[SIEM and analyst]
```

Repository CI is deliberately separate from enterprise deployment. Event records cross a host-to-collector boundary; the SIEM must know the real host and collection source. A decoy marker is an ownership aid, not an authentication mechanism.

## STRIDE register

| ID | Threat and STRIDE category | Control in this repo | Required operational control | Residual risk |
|---|---|---|---|---|
| TM-01 | A forged inventory authorizes a valuable file path; spoofing/tampering | Exact local hostname, explicit boolean approval, GUID, simple filenames, local paths and reparse-point checks | Change approval and administrator-controlled inventory distribution | A privileged operator can change the approved inventory |
| TM-02 | Rollback deletes a business file; tampering/denial of service | No overwrite/adoption; recompute deterministic content, marker and hash; refuse modified content | Keep the original inventory and protect state | A privileged concurrent writer can race checks; this is not an adversarial filesystem transaction |
| TM-03 | A compromised reader learns every decoy location; information disclosure | Public examples use synthetic locations; private inventory/state ignored by Git | State outside shares with restricted ACLs; review archives before publication | Decoy content is recognizable and an attacker can avoid it |
| TM-04 | An alert claims more than telemetry proves; repudiation | Source-aware fixtures, exact event meaning, explicit 5145/4663 distinction | Preserve original events, collection identity, time sync and alert records | Forged or lost host events can mislead downstream analysis |
| TM-05 | CI becomes a privileged enterprise launcher; elevation of privilege | Read-only repository permissions, pinned Actions, no tenant/endpoint credentials in CI | Protected branch reviews; use managed local deployment separately | Compromised dependencies can alter test output |
| TM-06 | Audit volume or recursive discovery floods the pipeline; denial of service | Small approved host/decoy scope and dry-run preview | Pilot ingestion cost, rate/retention and health checks; scoped exceptions | File-share auditing may generate substantial unrelated traffic |
| TM-07 | Legitimate backup/scanner reads create alert fatigue; denial of service | Negative fixtures and documented false positives; no broad built-in suppressions | Baseline and validate explicit source + target + time exceptions | Compromised trusted scanner identity can resemble normal access |
| TM-08 | Real credentials are placed as bait; information disclosure/elevation of privilege | Generated contents are inert and contain no service credential | Prohibit usable keys in the decoy program; scan public artifacts | An operator can separately place unsafe content outside this tool |
| TM-09 | Windows/SIEM integration silently stops; repudiation | Explicit untested/unknown status and staged acceptance checklist | Recurring synthetic access, telemetry heartbeat, response owner | Detection failure is possible between checks |
| TM-10 | A flawed Sigma conversion broadens or narrows the rule; tampering | Fail-closed subset validation, backend-mapping contract, provider positive/negative tests | Tenant replay and reviewer sign-off before enabling | Backend semantics and schemas can change |

## ATT&CK mapping and coverage boundaries

```mermaid
flowchart TD
    A[Compromised reader] --> B[File discovery T1083]
    B --> C[Credential-file access T1552.001]
    B --> D[PowerShell execution T1059.001]
    D --> C
    C --> E[5145 share check or 4663 read]
    D --> F[4104 script-text heuristic]
    A --> G[Log clearing T1685.005]
    G --> H[1102 plus forwarded evidence]
    E --> I[Analyst investigation]
    F --> I
    H --> I
```

| Technique | Relationship to this project | Evidence needed before claiming coverage |
|---|---|---|
| [T1552.001 Credentials In Files](https://attack.mitre.org/techniques/T1552/001/) | Primary hypothesis behind a credential-themed decoy | Verified live file event, exact mapping and delivered alert |
| [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/) | A narrow text heuristic for direct decoy reads | Script-block collection and replay; include alias/obfuscation limits |
| [T1685.005 Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/) | Supporting defense-impairment signal | 1102 collection/alert test in a disposable lab; do not clear real logs to demo |
| [T1083 File and Directory Discovery](https://attack.mitre.org/techniques/T1083/) | An attack-path assumption; no general discovery detector supplied | A separate behavioral detector and validation plan |

A file access does not prove malicious intent, credential theft, privilege escalation or ransomware. ATT&CK tags communicate hypotheses, not attribution. T1685.005 replaces the older T1070.001 mapping; mapping was checked on 2026-11-27.

## Acceptance decisions

Before any broader rollout, a reviewer must see a dry-run plan, protected inventory/state permissions, one successful install/verify/rollback cycle, a real source event, positive and negative backend results, an alert with reliable identity context, and a named response owner. Expansion should stop if telemetry is missing, a decoy is modified unexpectedly, or the pilot exceeds the approved ingestion budget.

Risk acceptance belongs in the private change record. The repository does not assign a compliance status to an organization.
