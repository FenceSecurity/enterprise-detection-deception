#Requires -Version 5.1
<#
.SYNOPSIS
Plans, installs, verifies or removes inert decoys on this approved Windows host.
.DESCRIPTION
No remote sessions, audit-policy changes, shares, secrets or SIEM API calls.
Install and Rollback are previews unless -Apply is explicitly supplied.
All mutations also honor -WhatIf and ShouldProcess. The destination and private
state directories must already exist with administrator-controlled write ACLs.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)][string]$InventoryPath,
    [Parameter(Mandatory = $true)][string]$StateDirectory,
    [ValidateSet('Plan', 'Install', 'Validate', 'Rollback')][string]$Mode = 'Plan',
    [switch]$Apply
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Tripwire.psm1') -Force

if ($env:OS -ne 'Windows_NT') {
    throw 'Deployment requires Windows. Run the Python fixture lab on other systems.'
}
if ($Apply -and $Mode -notin @('Install', 'Rollback')) {
    throw '-Apply is valid only with -Mode Install or Rollback.'
}

$context = Get-TripwireContext -InventoryPath $InventoryPath -StateDirectory $StateDirectory
$operation = if ($Mode -eq 'Rollback') { 'Remove' } else { 'Install' }
$plan = @(Get-TripwirePlan -Context $context -Operation $operation)

if ($Mode -eq 'Validate') {
    $failed = @($plan | Where-Object { $_.Action -ne 'Unchanged' })
    $plan
    if ($failed.Count -gt 0) { throw "Validation failed: $($failed.Count) decoy(s) missing or unmanaged." }
    return
}

$mutate = $Apply -and ($Mode -in @('Install', 'Rollback'))
if (-not $mutate) {
    $plan | Select-Object Id, Path, Action, @{ Name = 'Mode'; Expression = { 'Preview' } }
    return
}
if ($PSCmdlet.ShouldProcess($context.Root, "$Mode approved inert decoys and update private state")) {
    Invoke-TripwireChange -Context $context -Operation $operation -Apply -Confirm:$false
}
