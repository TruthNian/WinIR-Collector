#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ZipPath,

    [string]$ReceiptPath = '',

    [string]$ZipHashPath = '',

    [string]$ReceiptHashPath = '',

    [string]$ReceiptSignaturePath = '',

    [string[]]$TrustedSignerThumbprint = @(),

    [string[]]$TrustedSignerCertificatePath = @(),

    [switch]$RequireSignedReceipt,

    [switch]$RequirePinnedSigner,

    [switch]$RequireReleaseIdentity
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$modulePath = Join-Path $PSScriptRoot '..\src\Packaging\WinIR.Package.psm1'
Import-Module $modulePath -Force -ErrorAction Stop

try {
    $verification = Test-WinIREvidencePackage @PSBoundParameters
    $verification | Format-List
    if (@($verification.Warnings).Count -gt 0) {
        Write-Warning ($verification.Warnings -join [Environment]::NewLine)
    }
    exit 0
}
catch {
    Write-Error $_
    exit 1
}
