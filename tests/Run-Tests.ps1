#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$TestPath = $PSScriptRoot
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($TestPath)) {
    $TestPath = Split-Path -Parent $MyInvocation.MyCommand.Path
}
$TestPath = [IO.Path]::GetFullPath($TestPath)
$requiredPesterVersion = [version]'3.4.0'
$pester = Get-Module -ListAvailable -Name Pester |
    Where-Object { $_.Version -eq $requiredPesterVersion } |
    Select-Object -First 1
if ($null -eq $pester) {
    throw "Pester $requiredPesterVersion is required. Install that exact module version before running tests."
}
Remove-Module -Name Pester -Force -ErrorAction SilentlyContinue
Import-Module -Name $pester.Path -Force
$loadedPester = Get-Module -Name Pester |
    Where-Object { $_.Version -eq $requiredPesterVersion } |
    Select-Object -First 1
if ($null -eq $loadedPester) {
    throw "Pester $requiredPesterVersion was found but could not be loaded exactly."
}

$pesterOutput = @(Invoke-Pester -Path $TestPath -PassThru)
$result = @(
    $pesterOutput |
        Where-Object {
            ($null -ne $_) -and
            (($null -ne $_.PSObject.Properties['FailedCount']) -or
             ($null -ne $_.PSObject.Properties['Failed']))
        } |
        Select-Object -Last 1
)
if ($result.Count -ne 1) {
    throw 'Unable to locate the Pester run summary.'
}
$failedCount = if ($null -ne $result[0].PSObject.Properties['FailedCount']) {
    [int]$result[0].FailedCount
}
elseif ($null -ne $result[0].PSObject.Properties['Failed']) {
    [int]$result[0].Failed
}
else {
    throw 'Unable to determine the Pester failure count.'
}
if ($failedCount -gt 0) {
    exit 1
}
exit 0
