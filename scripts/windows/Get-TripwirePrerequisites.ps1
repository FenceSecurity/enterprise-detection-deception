#Requires -Version 5.1
<# Read-only inventory: missing access is reported as unknown, never as healthy. #>
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$DecoyRoot)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows is required.' }
$result = [ordered]@{ computer = $env:COMPUTERNAME; capturedAt = [DateTime]::UtcNow.ToString('o');
    auditPolicy = $null; auditPolicyStatus = 'Unknown'; sacl = $null; saclStatus = 'Unknown';
    matchingShares = @(); shareStatus = 'Unknown'; insightAgentService = @();
    note = 'Read-only observations. Collector ingestion, SIEM registration and live alerts require separate validation.' }
try {
    $policy = & auditpol.exe /get /category:* /r 2>&1
    if ($LASTEXITCODE -ne 0) { throw 'auditpol returned a nonzero exit code' }
    $result.auditPolicy = $policy -join "`n"
    $result.auditPolicyStatus = 'Collected; operator must inspect File System and Detailed File Share'
} catch { $result.auditPolicyStatus = 'Unknown: ' + $_.Exception.Message }
try {
    $acl = Get-Acl -LiteralPath $DecoyRoot -Audit
    $result.sacl = $acl.Sddl
    $result.saclStatus = 'Collected; operator must inspect effective file ReadData audit entries'
} catch { $result.saclStatus = 'Unknown: ' + $_.Exception.Message }
try {
    $result.matchingShares = @(Get-SmbShare | Where-Object {
        $_.Path -and ($DecoyRoot -ieq $_.Path -or $DecoyRoot.StartsWith($_.Path + '\', [StringComparison]::OrdinalIgnoreCase))
    } | Select-Object Name, Path, Special)
    $result.shareStatus = 'Collected; native honey-file validation requires a non-hidden monitored share'
} catch { $result.shareStatus = 'Unknown: ' + $_.Exception.Message }
$result.insightAgentService = @(Get-Service -Name ir_agent -ErrorAction SilentlyContinue | Select-Object Name, Status)
$result | ConvertTo-Json -Depth 6
