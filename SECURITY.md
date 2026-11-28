# Security policy

This is an authorized-lab project with inert decoys and synthetic fixtures. Do not test against systems you do not own or administer with permission.

Use GitHub private vulnerability reporting if it is enabled for this repository. Otherwise, contact the maintainer through a verified private channel before sharing exploit details. Do not open a public issue containing real credentials, usernames, hostnames, decoy locations, tenant identifiers, raw logs or incident evidence.

For a report, include the affected commit, reproducible synthetic input, expected/observed behavior and impact. Avoid live enterprise payloads. If a real credential is exposed, revoke or rotate it through the owner's process; deleting a commit does not invalidate the credential.

PowerShell state and target directories require administrator-controlled write permissions. The scripts reject known unsafe paths and preserve modified files, but are not designed to withstand a hostile local administrator racing filesystem operations. Defaults do not configure auditing, grant permissions, call a SIEM API or deploy remotely.

The Python evaluator supports only the subset documented in `docs/detection-contract.md`. Do not use it as an unrestricted Sigma runtime. A rule passing synthetic tests is not a production guarantee.
