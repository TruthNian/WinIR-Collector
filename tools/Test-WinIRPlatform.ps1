#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutputPath = '',

    [switch]$RequireAdministrator
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Import-Module (Join-Path $repositoryRoot 'src\Execution\WinIR.Execution.psm1') -Force
Import-Module (Join-Path $repositoryRoot 'src\Capability\WinIR.Capability.psm1') -Force
Import-Module (Join-Path $repositoryRoot 'src\Collectors\WinIR.Collectors.psm1') -Force

$operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
$computerSystem = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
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

$result = [ordered]@{
    schemaVersion = '1.0.0'
    observedUtc = [DateTime]::UtcNow.ToString('o')
    host = [ordered]@{
        computerName = [string]$env:COMPUTERNAME
        caption = [string]$operatingSystem.Caption
        version = [string]$operatingSystem.Version
        buildNumber = [int]$operatingSystem.BuildNumber
        productType = [int]$operatingSystem.ProductType
        manufacturer = [string]$computerSystem.Manufacturer
        model = [string]$computerSystem.Model
        architecture = [string]$operatingSystem.OSArchitecture
        powershellVersion = [string]$PSVersionTable.PSVersion
        is64BitProcess = [Environment]::Is64BitProcess
        isAdministrator = $isAdministrator
    }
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
