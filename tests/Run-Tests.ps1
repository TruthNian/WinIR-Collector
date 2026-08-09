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
$pester = Get-Module -ListAvailable -Name Pester |
    Sort-Object Version -Descending |
    Select-Object -First 1
if ($null -eq $pester) {
    throw 'Pester is required. Install a compatible Pester module before running tests.'
}
Import-Module $pester.Path -Force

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
