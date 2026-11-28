#Requires -Version 5.1
<# Functional filesystem tests on a disposable Windows runner; no shares or audit changes. #>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'This smoke test requires Windows.' }
$repo = Split-Path $PSScriptRoot -Parent
$script = Join-Path $repo 'scripts\windows\Invoke-DecoyDeployment.ps1'
$sandbox = Join-Path ([IO.Path]::GetTempPath()) ('fencesecurity-test-' + [Guid]::NewGuid().ToString('N'))
$root = Join-Path $sandbox 'decoys'
$state = Join-Path $sandbox 'state'
$inventoryPath = Join-Path $sandbox 'inventory.json'
$deploymentId = [Guid]::NewGuid().ToString('D')
function Assert-True { param([bool]$Value, [string]$Message); if (-not $Value) { throw $Message } }
function Expect-Throw { param([scriptblock]$Body); $caught = $false; try { & $Body | Out-Null } catch { $caught = $true }; Assert-True $caught 'Expected refusal did not occur.' }
try {
    New-Item -ItemType Directory -Path $root, $state | Out-Null
    $inventory = @{ schemaVersion = 1; deploymentId = $deploymentId; targets = @(@{
        computerName = $env:COMPUTERNAME; approved = $true; rootPath = $root;
        decoys = @(@{ id = 'credential-file'; fileName = 'decoy-credentials.txt' }) }) }
    $inventory | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $inventoryPath -Encoding UTF8
    $file = Join-Path $root 'decoy-credentials.txt'
    & $script -InventoryPath $inventoryPath -StateDirectory $state | Out-Null
    Assert-True (-not (Test-Path -LiteralPath $file)) 'Default Plan wrote a decoy.'
    & $script -InventoryPath $inventoryPath -StateDirectory $state -Mode Install | Out-Null
    Assert-True (-not (Test-Path -LiteralPath $file)) 'Install without -Apply wrote a decoy.'
    & $script -InventoryPath $inventoryPath -StateDirectory $state -Mode Install -Apply -WhatIf | Out-Null
    Assert-True (-not (Test-Path -LiteralPath $file)) '-WhatIf wrote a decoy.'
    & $script -InventoryPath $inventoryPath -StateDirectory $state -Mode Install -Apply -Confirm:$false | Out-Null
    Assert-True (Test-Path -LiteralPath $file) 'Install did not create the decoy.'
    $manifestPath = Join-Path $state ($deploymentId + '.json')
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-True ($manifest.state -eq 'Installed') 'Atomic manifest replacement did not finalize installation.'
    $originalBytes = [IO.File]::ReadAllBytes($file)
    $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    & $script -InventoryPath $inventoryPath -StateDirectory $state -Mode Install -Apply -Confirm:$false | Out-Null
    Assert-True ($hash -eq (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash) 'Repeated install changed the decoy.'
    & $script -InventoryPath $inventoryPath -StateDirectory $state -Mode Validate | Out-Null
    [IO.File]::AppendAllText($file, 'unapproved-content-change')
    Expect-Throw { & $script -InventoryPath $inventoryPath -StateDirectory $state -Mode Rollback -Apply -Confirm:$false }
    Assert-True (Test-Path -LiteralPath $file) 'Modified decoy was deleted.'
    [IO.File]::WriteAllBytes($file, $originalBytes)
    & $script -InventoryPath $inventoryPath -StateDirectory $state -Mode Rollback -Apply -Confirm:$false | Out-Null
    Assert-True (-not (Test-Path -LiteralPath $file)) 'Rollback failed to remove owned decoy.'
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-True ($manifest.state -eq 'Removed') 'Atomic manifest replacement did not finalize removal.'
    & $script -InventoryPath $inventoryPath -StateDirectory $state -Mode Rollback -Apply -Confirm:$false | Out-Null
    [IO.File]::WriteAllText($file, 'Unmanaged pre-existing business file')
    Expect-Throw { & $script -InventoryPath $inventoryPath -StateDirectory $state -Mode Install -Apply -Confirm:$false }
    Assert-True ([IO.File]::ReadAllText($file) -eq 'Unmanaged pre-existing business file') 'Unmanaged file was overwritten.'
    $inventory.targets[0].approved = $false
    $inventory | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $inventoryPath -Encoding UTF8
    Expect-Throw { & $script -InventoryPath $inventoryPath -StateDirectory $state }
    Write-Output 'PASS: Windows preview, WhatIf, install, idempotency, validation, tamper refusal, rollback and approval guards.'
}
finally {
    if (Test-Path -LiteralPath $sandbox) { Remove-Item -LiteralPath $sandbox -Recurse -Force }
}
