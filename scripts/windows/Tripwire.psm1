#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-Sha256Bytes {
    param([Parameter(Mandatory = $true)][byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Assert-SafeLocalPath {
    param([Parameter(Mandatory = $true)][string]$Path, [switch]$MustExist)
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path.Substring(2).Contains(':') -or
        $Path.IndexOfAny([char[]]'*?') -ge 0 -or $Path -match '[ .](\\|$)' -or
        $Path -match '(^|\\)\.{1,2}(\\|$)') {
        throw "Only canonical local drive paths without traversal, ADS or wildcards are accepted: $Path"
    }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ($full.Length -le 3) { throw 'A drive root is not an approved deployment directory.' }
    $cursor = $full
    while ($cursor) {
        if (Test-Path -LiteralPath $cursor) {
            $item = Get-Item -LiteralPath $cursor -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Reparse points are not accepted: $cursor"
            }
        }
        $parent = [IO.Path]::GetDirectoryName($cursor)
        if ($parent -eq $cursor) { break }
        $cursor = $parent
    }
    if ($MustExist -and -not (Test-Path -LiteralPath $full -PathType Container)) {
        throw "Create and secure the approved directory before use: $full"
    }
    return $full
}

function Get-TripwireContext {
    [CmdletBinding()]
    param([string]$InventoryPath, [string]$StateDirectory)
    $inventoryBytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $InventoryPath).Path)
    if ($inventoryBytes.Length -gt 1048576) { throw 'Inventory exceeds the 1 MiB limit.' }
    $inventory = [Text.Encoding]::UTF8.GetString($inventoryBytes).TrimStart([char]0xFEFF) | ConvertFrom-Json
    if ($inventory.schemaVersion -ne 1) { throw 'Unsupported inventory schemaVersion.' }
    $deploymentGuid = [Guid]::Parse($inventory.deploymentId)
    if ($deploymentGuid -eq [Guid]::Empty) { throw 'deploymentId must not be the empty GUID.' }
    $deploymentId = $deploymentGuid.ToString('D')
    $targets = @($inventory.targets | Where-Object { $_.computerName -ieq $env:COMPUTERNAME })
    if ($targets.Count -ne 1) { throw 'Inventory must contain exactly one entry for this computer.' }
    $target = $targets[0]
    if ($target.approved -isnot [bool] -or -not $target.approved) { throw 'This target is not explicitly approved.' }
    $root = Assert-SafeLocalPath -Path $target.rootPath -MustExist
    $state = Assert-SafeLocalPath -Path $StateDirectory -MustExist
    if ($root -ieq $state -or $state.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase) -or
        $root.StartsWith($state + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Private state and decoy directories must be separate, non-nested directories.'
    }
    foreach ($systemRoot in @($env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ($systemRoot -and ($root -ieq $systemRoot -or $root.StartsWith($systemRoot + '\', [StringComparison]::OrdinalIgnoreCase))) {
            throw 'Operating-system and application directories are not accepted as decoy roots.'
        }
    }
    $entries = @()
    $ids = @{}
    $names = @{}
    foreach ($decoy in @($target.decoys)) {
        if ($decoy.id -notmatch '^[a-z0-9][a-z0-9-]{1,63}$') { throw 'Invalid decoy id.' }
        if ($decoy.fileName -notmatch '^[A-Za-z0-9][A-Za-z0-9_-]{1,80}\.txt$' -or
            $decoy.fileName -match '^(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])\.') {
            throw 'A simple nonreserved .txt filename is required; paths and ADS are prohibited.'
        }
        if ($ids.ContainsKey($decoy.id) -or $names.ContainsKey($decoy.fileName)) { throw 'Duplicate decoy id or filename.' }
        $ids[$decoy.id] = $true
        $names[$decoy.fileName] = $true
        $path = Assert-SafeLocalPath -Path (Join-Path $root $decoy.fileName)
        $marker = "FenceSecurity-Decoy:v1:$deploymentId`:$($decoy.id)"
        $content = "$marker`nSynthetic security exercise artifact.`nNo working password, API key or recovery code is stored here.`nReference: training-only-$($decoy.id)`n"
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes($content)
        $entries += [pscustomobject]@{ Id = $decoy.id; FileName = $decoy.fileName; Path = $path; Marker = $marker;
            Bytes = $bytes; Sha256 = Get-Sha256Bytes -Bytes $bytes }
    }
    if ($entries.Count -lt 1 -or $entries.Count -gt 20) { throw 'Each host must specify between 1 and 20 decoys.' }
    $manifestPath = Join-Path $state ($deploymentId + '.json')
    Assert-SafeLocalPath -Path $manifestPath | Out-Null
    return [pscustomobject]@{ DeploymentId = $deploymentId; ComputerName = $env:COMPUTERNAME; Root = $root;
        StateDirectory = $state; ManifestPath = $manifestPath; Entries = $entries;
        InventorySha256 = Get-Sha256Bytes -Bytes $inventoryBytes }
}

function Read-TripwireManifest {
    param($Context)
    if (-not (Test-Path -LiteralPath $Context.ManifestPath)) { return $null }
    Assert-SafeLocalPath -Path $Context.ManifestPath | Out-Null
    $manifest = Get-Content -LiteralPath $Context.ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($manifest.schemaVersion -ne 1 -or $manifest.deploymentId -cne $Context.DeploymentId -or
        $manifest.computerName -ine $Context.ComputerName -or $manifest.rootPath -ine $Context.Root) {
        throw 'Manifest does not belong to this approved deployment context.'
    }
    $recorded = @($manifest.entries)
    if ($recorded.Count -ne $Context.Entries.Count) { throw 'Inventory entries changed. Roll back the old inventory first.' }
    foreach ($entry in $Context.Entries) {
        $match = @($recorded | Where-Object { $_.id -ceq $entry.Id })
        if ($match.Count -ne 1 -or $match[0].path -ine $entry.Path -or $match[0].sha256 -cne $entry.Sha256) {
            throw 'Manifest entries differ from the deterministic approved decoy contents.'
        }
    }
    return $manifest
}

function Get-TripwirePlan {
    [CmdletBinding()]
    param($Context, [ValidateSet('Install', 'Remove')][string]$Operation = 'Install')
    Assert-SafeLocalPath -Path $Context.Root -MustExist | Out-Null
    Assert-SafeLocalPath -Path $Context.StateDirectory -MustExist | Out-Null
    $manifest = Read-TripwireManifest -Context $Context
    foreach ($entry in $Context.Entries) {
        Assert-SafeLocalPath -Path $entry.Path | Out-Null
        $exists = Test-Path -LiteralPath $entry.Path
        if ($exists) {
            if (-not $manifest) { throw "Refusing to adopt or overwrite an unmanaged path: $($entry.Path)" }
            if (-not (Test-Path -LiteralPath $entry.Path -PathType Leaf)) { throw 'Decoy path is not a regular file.' }
            $item = Get-Item -LiteralPath $entry.Path -Force
            if ($item.Length -gt 65536) { throw "Decoy content changed; preserve and investigate: $($entry.Path)" }
            $actual = [IO.File]::ReadAllBytes($entry.Path)
            $actualHash = Get-Sha256Bytes -Bytes $actual
            $actualText = [Text.Encoding]::UTF8.GetString($actual)
            if ($actualHash -cne $entry.Sha256 -or -not $actualText.StartsWith($entry.Marker + "`n", [StringComparison]::Ordinal)) {
                throw "Ownership marker or content hash changed; no file will be removed: $($entry.Path)"
            }
        }
        $action = if ($Operation -eq 'Remove') { if ($exists) { 'Remove' } else { 'AlreadyAbsent' } }
                  else { if ($exists) { 'Unchanged' } else { 'Create' } }
        [pscustomobject]@{ Id = $entry.Id; Path = $entry.Path; Action = $action; Sha256 = $entry.Sha256 }
    }
}

function Write-TripwireManifest {
    param($Context, [string]$State)
    $manifest = [ordered]@{ schemaVersion = 1; deploymentId = $Context.DeploymentId;
        computerName = $Context.ComputerName; rootPath = $Context.Root; inventorySha256 = $Context.InventorySha256;
        updatedAt = [DateTime]::UtcNow.ToString('o'); state = $State;
        entries = @($Context.Entries | ForEach-Object { [ordered]@{ id = $_.Id; path = $_.Path; sha256 = $_.Sha256 } }) }
    $temp = Join-Path $Context.StateDirectory ([Guid]::NewGuid().ToString('N') + '.tmp')
    try {
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($manifest | ConvertTo-Json -Depth 6))
        $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
        Assert-SafeLocalPath -Path $Context.ManifestPath | Out-Null
        if (Test-Path -LiteralPath $Context.ManifestPath) {
            # Windows PowerShell converts $null to an empty string for this .NET
            # string parameter; NullString passes the actual null required for
            # an atomic replacement without a backup filename.
            [IO.File]::Replace($temp, $Context.ManifestPath, [System.Management.Automation.Language.NullString]::Value)
        }
        else { [IO.File]::Move($temp, $Context.ManifestPath) }
    }
    finally { if (Test-Path -LiteralPath $temp) { [IO.File]::Delete($temp) } }
}

function Invoke-TripwireChange {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param($Context, [ValidateSet('Install', 'Remove')][string]$Operation, [switch]$Apply)
    if (-not $Apply) { Get-TripwirePlan -Context $Context -Operation $Operation; return }
    if (-not $PSCmdlet.ShouldProcess($Context.Root, "$Operation approved decoy files")) { return }
    # A file lock serializes separate processes and sessions for this deployment.
    $lockPath = Join-Path $Context.StateDirectory ($Context.DeploymentId + '.lock')
    Assert-SafeLocalPath -Path $lockPath | Out-Null
    $lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try {
        # Recheck all files before any mutation, including after obtaining the lock.
        $plan = @(Get-TripwirePlan -Context $Context -Operation $Operation)
        $changes = @($plan | Where-Object { $_.Action -in @('Create', 'Remove') })
        if ($changes.Count -eq 0) {
            $existing = Read-TripwireManifest -Context $Context
            $finalState = if ($Operation -eq 'Install') { 'Installed' } else { 'Removed' }
            if ($existing -and $existing.state -cne $finalState) { Write-TripwireManifest -Context $Context -State $finalState }
            $plan; return
        }
        # Persist intent first; interrupted installation can be resumed by this inventory.
        Write-TripwireManifest -Context $Context -State ($Operation + 'Pending')
        foreach ($entry in $Context.Entries) {
            $item = @($plan | Where-Object { $_.Id -ceq $entry.Id })[0]
            if ($item.Action -eq 'Create') {
                Assert-SafeLocalPath -Path $Context.Root -MustExist | Out-Null
                Assert-SafeLocalPath -Path $entry.Path | Out-Null
                $temp = Join-Path $Context.Root ([Guid]::NewGuid().ToString('N') + '.tmp')
                try {
                    $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
                    try { $stream.Write($entry.Bytes, 0, $entry.Bytes.Length); $stream.Flush($true) }
                    finally { $stream.Dispose() }
                    [IO.File]::Move($temp, $entry.Path) # Move without overwrite; a race fails closed.
                }
                finally { if (Test-Path -LiteralPath $temp) { [IO.File]::Delete($temp) } }
            }
            elseif ($item.Action -eq 'Remove') {
                # Repeat marker/hash ownership checks immediately before each delete.
                Get-TripwirePlan -Context $Context -Operation Remove | Out-Null
                [IO.File]::Delete($entry.Path)
            }
        }
        Write-TripwireManifest -Context $Context -State $(if ($Operation -eq 'Install') { 'Installed' } else { 'Removed' })
        Get-TripwirePlan -Context $Context -Operation $Operation
    }
    finally { $lock.Dispose() }
}

Export-ModuleMember -Function Get-TripwireContext, Get-TripwirePlan, Invoke-TripwireChange
