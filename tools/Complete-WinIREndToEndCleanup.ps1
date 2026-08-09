#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$RegistrationPath,
    [Parameter(Mandatory = $true)][string]$ExpectedWorkingRoot,
    [string]$OutputPath = '',
    [switch]$RequireAdministrator
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Import-Module (Join-Path $repositoryRoot 'src\Runtime\WinIR.Runtime.psm1') -Force
Import-Module (Join-Path $repositoryRoot 'src\Packaging\WinIR.Package.psm1') -Force
$isAdministrator = (New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($RequireAdministrator -and (-not $isAdministrator)) {
    throw 'Interrupted E2E cleanup requires an elevated Administrator token.'
}

$resolvedRegistrationPath = [IO.Path]::GetFullPath($RegistrationPath)
$resolvedExpectedWorkingRoot = [IO.Path]::GetFullPath($ExpectedWorkingRoot).TrimEnd('\')
$resolvedOutputPath = if ([string]::IsNullOrWhiteSpace($OutputPath)) { '' } else { [IO.Path]::GetFullPath($OutputPath) }
if (-not [string]::IsNullOrWhiteSpace($resolvedOutputPath) -and (Test-Path -LiteralPath $resolvedOutputPath)) {
    throw "Refusing to overwrite an existing cleanup result: $resolvedOutputPath"
}

$failure = $null
$result = [ordered]@{
    schemaVersion = '1.0.0'
    observedUtc = [DateTime]::UtcNow.ToString('o')
    passed = $false
    registrationFound = $false
    markerVerified = $false
    ledgerCount = 0
    snapshotCandidateCount = 0
    snapshotRemovedCount = 0
    snapshotAlreadyAbsentCount = 0
    runRootRemoved = $false
    registrationRemoved = $false
    failureType = ''
    failureMessage = ''
}

try {
    if (-not (Test-Path -LiteralPath $resolvedRegistrationPath -PathType Leaf)) {
        $result.passed = $true
        $result.registrationRemoved = $true
    }
    else {
        $result.registrationFound = $true
        $registrationItem = Get-Item -LiteralPath $resolvedRegistrationPath -Force
        if ([int64]$registrationItem.Length -le 0 -or [int64]$registrationItem.Length -gt 32768) {
            throw 'E2E cleanup registration is empty or oversized.'
        }
        $registrationText = [IO.File]::ReadAllText($resolvedRegistrationPath, (New-Object Text.UTF8Encoding($false, $true)))
        $registration = ConvertFrom-WinIRBoundedJson -Text $registrationText -MaximumCharacters 32768 -MaximumDepth 8 -MaximumStructuralTokens 128 -MaximumStringCharacters 4096
        $requiredProperties = @('schemaVersion', 'nonce', 'workingRoot', 'runRoot')
        $actualProperties = @($registration.PSObject.Properties | ForEach-Object { $_.Name })
        if (-not ($registration -is [PSCustomObject]) -or
            $actualProperties.Count -ne $requiredProperties.Count) {
            throw 'E2E cleanup registration has an invalid object contract.'
        }
        foreach ($propertyName in $requiredProperties) {
            if ($propertyName -cnotin $actualProperties -or
                (-not ($registration.$propertyName -is [string]))) {
                throw 'E2E cleanup registration has an invalid property contract.'
            }
        }
        if ([string]$registration.schemaVersion -cne '1.0.0' -or
            [string]$registration.nonce -notmatch '^[a-f0-9]{32}$') {
            throw 'E2E cleanup registration identity is invalid.'
        }
        $nonce = [string]$registration.nonce
        $registeredWorkingRoot = [IO.Path]::GetFullPath([string]$registration.workingRoot).TrimEnd('\')
        $registeredRunRoot = [IO.Path]::GetFullPath([string]$registration.runRoot).TrimEnd('\')
        if ($registeredWorkingRoot -cne $resolvedExpectedWorkingRoot -or
            [IO.Path]::GetFullPath((Split-Path -Parent $registeredRunRoot)).TrimEnd('\') -cne $resolvedExpectedWorkingRoot -or
            [IO.Path]::GetFileName($registeredRunRoot) -cne ('WinIR-E2E-' + $nonce)) {
            throw 'E2E cleanup registration escaped its exact expected working root.'
        }
        if (-not [string]::IsNullOrWhiteSpace($resolvedOutputPath) -and
            (($resolvedOutputPath -eq $registeredRunRoot) -or
             $resolvedOutputPath.StartsWith(($registeredRunRoot + '\'), [StringComparison]::OrdinalIgnoreCase))) {
            throw 'Cleanup result must be outside the sensitive E2E run root.'
        }
        if (-not (Test-Path -LiteralPath $registeredRunRoot -PathType Container)) {
            Remove-Item -LiteralPath $resolvedRegistrationPath -Force -ErrorAction Stop
            $result.runRootRemoved = $true
            $result.registrationRemoved = $true
            $result.passed = $true
        }
        else {
            $runRootItem = Get-Item -LiteralPath $registeredRunRoot -Force
            if (($runRootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw 'E2E cleanup run root is a reparse point.'
            }
            $markerPath = Join-Path $registeredRunRoot '.winir_e2e_smoke'
            if (-not (Test-Path -LiteralPath $markerPath -PathType Leaf) -or
                [IO.File]::ReadAllText($markerPath) -cne ('Nonce=' + $nonce)) {
                throw 'E2E cleanup marker does not match the registration nonce.'
            }
            $result.markerVerified = $true
            $rootPrefix = $registeredRunRoot + '\'
            $reparseItem = @(
                Get-ChildItem -LiteralPath $registeredRunRoot -Recurse -Force -ErrorAction Stop |
                    Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 } |
                    Select-Object -First 1
            )
            if ($reparseItem.Count -gt 0) { throw 'E2E cleanup root contains a reparse point.' }
            $ledgerFiles = @(
                Get-ChildItem -LiteralPath $registeredRunRoot -Recurse -File -Filter 'vss_operations.tsv' -Force -ErrorAction Stop
            )
            if ($ledgerFiles.Count -gt 16) { throw 'E2E cleanup found too many VSS ledgers.' }
            $result.ledgerCount = $ledgerFiles.Count
            foreach ($ledgerFile in $ledgerFiles) {
                $resolvedLedgerPath = [IO.Path]::GetFullPath($ledgerFile.FullName)
                if (-not $resolvedLedgerPath.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase) -or
                    [int64]$ledgerFile.Length -gt 4MB) {
                    throw 'E2E cleanup found an unsafe or oversized VSS ledger.'
                }
                $snapshotResults = @(Remove-WinIROrphanedShadowsFromLedger -LedgerPath $resolvedLedgerPath)
                $result.snapshotCandidateCount += $snapshotResults.Count
                $result.snapshotRemovedCount += @($snapshotResults | Where-Object { $_.Status -eq 'Removed' }).Count
                $result.snapshotAlreadyAbsentCount += @($snapshotResults | Where-Object { $_.Status -eq 'AlreadyAbsent' }).Count
                if (@($snapshotResults | Where-Object { $_.Status -eq 'Failed' }).Count -gt 0) {
                    throw 'One or more collector-created VSS snapshots could not be removed.'
                }
            }
            Remove-Item -LiteralPath $registeredRunRoot -Recurse -Force -ErrorAction Stop
            $result.runRootRemoved = -not (Test-Path -LiteralPath $registeredRunRoot)
            if (-not $result.runRootRemoved) { throw 'Interrupted E2E run root still exists after cleanup.' }
            Remove-Item -LiteralPath $resolvedRegistrationPath -Force -ErrorAction Stop
            $result.registrationRemoved = -not (Test-Path -LiteralPath $resolvedRegistrationPath)
            $result.passed = $result.registrationRemoved
        }
    }
}
catch {
    $failure = $_
    $result.failureType = $_.Exception.GetType().FullName
    $message = [regex]::Replace([string]$_.Exception.Message, '[\x00-\x1F\x7F-\x9F\u202A-\u202E\u2066-\u2069]', '?')
    if ($message.Length -gt 1024) { $message = $message.Substring(0, 1024) + '...[truncated]' }
    $result.failureMessage = $message
}

$result.observedUtc = [DateTime]::UtcNow.ToString('o')
if (-not [string]::IsNullOrWhiteSpace($resolvedOutputPath)) {
    $outputParent = Split-Path -Parent $resolvedOutputPath
    if (-not (Test-Path -LiteralPath $outputParent -PathType Container)) { [void][IO.Directory]::CreateDirectory($outputParent) }
    [IO.File]::WriteAllText($resolvedOutputPath, (($result | ConvertTo-Json -Depth 6) + "`n"), (New-Object Text.UTF8Encoding($false)))
}
if ($null -ne $failure) { throw $failure }
[PSCustomObject]$result
