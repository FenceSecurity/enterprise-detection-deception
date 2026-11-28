# Windows rollout and rollback

## Operating model

Use the same local script through your established endpoint management system when expanding beyond a lab. The script has no domain discovery, credential collection, WinRM launcher or remote execution loop. Every host must appear exactly once in the private inventory and be explicitly approved. The example is intentionally unapproved.

The first production milestone is **one** approved file server, one controlled decoy access and one confirmed alert. Expand only after recording a complete lifecycle and an ingestion baseline.

## 1. Prepare a private inventory

Copy `inventory/lab.example.json` to `inventory/lab.private.json`. Generate a fresh deployment identifier using `[guid]::NewGuid()`. Use the local NetBIOS computer name from `$env:COMPUTERNAME`. Set the precise root, decoy IDs and `.txt` filenames. Set `approved` to `true` only after the host owner approves the change.

The file is declarative input, not a permission grant. A signed change record and trusted distribution mechanism establish authorization. `shareName` records the intended share for operators; the deployment script does not create or verify that share. Keep the original private inventory until removal is complete; changing the decoy list under an existing deployment ID causes a refusal.

## 2. Prepare directories and permissions

Create the chosen decoy directory and a separate private state directory. For the public example, these are `C:\SecurityLab\Decoys` and `C:\ProgramData\FenceSecurityTripwireState`. Both must already exist before previewing.

Set ACLs through your normal change process. Authorized test readers may read the decoy directory, while only administrators/the designated deployment identity may write it. The private state directory must not be readable by ordinary decoy readers and must be writable only by the deployment identity and administrators. This tool deliberately preserves existing ACLs. It verifies path shape and existing reparse points; it does not claim to prove effective permissions for every domain identity.

Avoid personal profiles, application folders, operating-system paths and any directory used by a real service. Do not enable a new share solely to make a demo look complete on an uncontrolled machine.

## 3. Check telemetry prerequisites without changing them

```powershell
.\scripts\windows\Get-TripwirePrerequisites.ps1 -DecoyRoot C:\SecurityLab\Decoys
```

This collects audit policy output, available SACL information, overlapping share names and the local Rapid7 agent service state. Insufficient privileges appear as **Unknown**, not as a pass. A running service does not prove successful ingestion.

For native Rapid7 honey files, use its [documented registration and testing procedure](https://docs.rapid7.com/insightidr/honey-files/): a monitored non-hidden share, the appropriate audit policy, and the actual local file path registered against the correct asset. Test from a different authorized network host. A local open or hidden-share path is not an equivalent native test.

For local file reads, verify Audit File System success auditing and a file SACL that audits ReadData for the intended test identity. Confirm the resulting 4663 event and that the ingestion path retains the fields in [the detection contract](detection-contract.md). The script does not alter audit policy or SACLs. Do not enable broad audit changes without sizing their volume.

## 4. Preview and install

```powershell
$inventory = '.\inventory\lab.private.json'
$state = 'C:\ProgramData\FenceSecurityTripwireState'

# Read-only preview. No files or state are created.
.\scripts\windows\Invoke-DecoyDeployment.ps1 -InventoryPath $inventory -StateDirectory $state

# Install mode also stays a preview without -Apply.
.\scripts\windows\Invoke-DecoyDeployment.ps1 -InventoryPath $inventory -StateDirectory $state -Mode Install

# Confirm the intended action; -WhatIf is also honored.
.\scripts\windows\Invoke-DecoyDeployment.ps1 -InventoryPath $inventory -StateDirectory $state -Mode Install -Apply

# Repeat install to verify idempotence, then check content ownership.
.\scripts\windows\Invoke-DecoyDeployment.ps1 -InventoryPath $inventory -StateDirectory $state -Mode Validate
```

Only generated inert content is accepted. An existing unrelated file is not adopted or overwritten. Changed markers, hashes, IDs, paths or reparse points fail closed. State updates use a temporary file and replace/rename; a per-deployment file lock serializes participating deployment processes. Intent is recorded before creating decoys so an interrupted run can be retried with the same approved inventory.

The lock does not protect against a privileged process that ignores it. Do not run while another administrator or process is changing these directories. If an interruption leaves a uniquely named `.tmp` file, investigate and reconcile it using the change record; the rollback routine does not delete unknown temporary files.

## 5. Validate the entire alert path

Record: deployment ID, host, inventory version, rule version, test identity, UTC start time, expected event, collected source event ID/time, SIEM ingestion time, alert ID/time and operator result. Keep this evidence private.

Run a permitted read of the exact decoy, then a read of an unrelated file. The positive test should generate the expected source event and alert; the negative test should not match the decoy rule. Use a maintenance window or private test label to distinguish the exercise. Do not install an automatic account-disable or host-isolation response at this stage.

Validate backups, antivirus and indexing behavior. Document any exception with the exact source identity/process, exact destination, justification, owner and expiry. Monitor the coverage pipeline independently so a quiet rule is not mistaken for a healthy one.

## 6. Roll back

```powershell
# Preview removal.
.\scripts\windows\Invoke-DecoyDeployment.ps1 -InventoryPath $inventory -StateDirectory $state -Mode Rollback

# Remove only unchanged decoys owned by the manifest and approved inventory.
.\scripts\windows\Invoke-DecoyDeployment.ps1 -InventoryPath $inventory -StateDirectory $state -Mode Rollback -Apply
```

Removal preserves root directories, the private manifest and lock file. It refuses to delete modified or unmanaged files. Treat a modified decoy as a possible incident: preserve it and investigate instead of forcing deletion. Repeating rollback after successful removal is safe.

Disable or unregister the matching SIEM configuration through its reviewed change process. If you introduced audit/SACL/share changes separately, restore those separately from the documented original values. File removal alone does not revert monitoring configuration.

## Enterprise acceptance record

| Gate | Required evidence | Owner |
|---|---|---|
| Scope | Approved host list and directory permissions | Host owner / security engineer |
| Placement | Preview, install, repeat, verify and rollback on one lab host | Deployment operator |
| Collection | Actual expected event and ingestion receipt | SIEM engineer |
| Detection | Positive/negative replay and delivered alert | Detection engineer |
| Response | Analyst runbook exercised and owner reachable | SOC / security engineer |
| Expansion | Pilot volume, false positives and maintenance cost accepted | Change approver |

Do not count an asset as covered until its most recent live end-to-end validation passes within your chosen freshness window. A successful installation is only placement evidence.
