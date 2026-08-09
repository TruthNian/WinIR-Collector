#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ReleaseZipPath,

    [string]$HashManifestPath = '',

    [string]$SignaturePath = '',

    [string]$AllowedSignersPath = '',

    [string]$SignerIdentity = '',

    [switch]$RequireSshSignature,

    [switch]$AllowDirtyBuild
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Import-Module (Join-Path $repositoryRoot 'src\Packaging\WinIR.Package.psm1') -Force
Import-Module (Join-Path $repositoryRoot 'src\Release\WinIR.Release.psm1') -Force

try {
    $result = Test-WinIRReleaseBundle @PSBoundParameters
    $result | Format-List
    exit 0
}
catch {
    Write-Error $_
    exit 1
}
