#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutputPath = '',

    [switch]$RequireAdministrator,

    [switch]$SanitizeForSharing
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Import-Module (Join-Path $repositoryRoot 'src\Execution\WinIR.Execution.psm1') -Force
Import-Module (Join-Path $repositoryRoot 'src\Capability\WinIR.Capability.psm1') -Force
Import-Module (Join-Path $repositoryRoot 'src\Collectors\WinIR.Collectors.psm1') -Force

$operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
$computerSystem = if ($SanitizeForSharing) { $null } else { Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop }
$isAdministrator = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$support = Get-WinIRWindowsSupportDecision `
    -BuildNumber ([int]$operatingSystem.BuildNumber) `
    -PowerShellVersion $PSVersionTable.PSVersion `
    -Is64BitOperatingSystem ([Environment]::Is64BitOperatingSystem) `
    -Is64BitProcess ([Environment]::Is64BitProcess) `
    -ProductType ([int]$operatingSystem.ProductType) `
    -Caption ([string]$operatingSystem.Caption)
if ($support.State -ne 'Supported') {
    throw "Platform smoke test rejected this host: $($support.Reasons -join '; ')"
}
if ($RequireAdministrator -and (-not $isAdministrator)) {
    throw 'Platform smoke test requires an elevated Administrator token.'
}

$capabilities = @(Get-WinIRHostCapabilityMatrix)
$capabilityIds = @($capabilities | ForEach-Object { [string]$_.CapabilityId })
if (($capabilities.Count -eq 0) -or
    (@($capabilityIds | Sort-Object -Unique).Count -ne $capabilityIds.Count) -or
    (@($capabilities | Where-Object { [string]$_.State -notin @('Available', 'Unavailable', 'Unknown') }).Count -gt 0)) {
    throw 'Capability matrix contains no rows, duplicate IDs, or invalid states.'
}
$contracts = @(Get-WinIRBuiltInCollectorContracts)
$allOptionalRequests = @{
    Communications = $true
    Indicators = $true
    StandardOrDeep = $true
    Deep = $true
}
$plans = @(
    foreach ($contract in $contracts) {
        New-WinIRCollectorPlan -Contract $contract -CapabilityRecords $capabilities -Requests $allOptionalRequests
    }
)
if (($contracts.Count -eq 0) -or ($plans.Count -ne $contracts.Count) -or
    (@($plans | Where-Object { [string]$_.PlanState -notin @('Ready', 'Degraded', 'Unsupported', 'NotRequested') }).Count -gt 0)) {
    throw 'Collector contract planning failed the platform smoke invariant.'
}

$hostResult = [ordered]@{}
if (-not $SanitizeForSharing) {
    $hostResult['computerName'] = [string]$env:COMPUTERNAME
}
$hostResult['caption'] = [string]$operatingSystem.Caption
$hostResult['version'] = [string]$operatingSystem.Version
$hostResult['buildNumber'] = [int]$operatingSystem.BuildNumber
$hostResult['productType'] = [int]$operatingSystem.ProductType
if (-not $SanitizeForSharing) {
    $hostResult['manufacturer'] = [string]$computerSystem.Manufacturer
    $hostResult['model'] = [string]$computerSystem.Model
}
$hostResult['architecture'] = [string]$operatingSystem.OSArchitecture
$hostResult['powershellVersion'] = [string]$PSVersionTable.PSVersion
$hostResult['is64BitProcess'] = [Environment]::Is64BitProcess
$hostResult['isAdministrator'] = $isAdministrator

$result = [ordered]@{
    schemaVersion = '1.0.0'
    observedUtc = [DateTime]::UtcNow.ToString('o')
    sanitizedForSharing = [bool]$SanitizeForSharing
    host = $hostResult
    support = $support
    capabilitySummary = @(
        $capabilities |
            Group-Object State |
            Sort-Object Name |
            ForEach-Object { [ordered]@{ state = $_.Name; count = $_.Count } }
    )
    capabilities = $capabilities
    collectorPlanSummary = @(
        $plans |
            Group-Object PlanState |
            Sort-Object Name |
            ForEach-Object { [ordered]@{ state = $_.Name; count = $_.Count } }
    )
    plans = $plans
    passed = $true
}
$json = $result | ConvertTo-Json -Depth 12
if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    $resolvedOutputPath = [IO.Path]::GetFullPath($OutputPath)
    $parent = Split-Path -Parent $resolvedOutputPath
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        [void][IO.Directory]::CreateDirectory($parent)
    }
    [IO.File]::WriteAllText($resolvedOutputPath, $json, (New-Object Text.UTF8Encoding($false)))
}
[PSCustomObject]$result
