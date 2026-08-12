# Copyright 2026 TruthNian
# SPDX-License-Identifier: Apache-2.0
#requires -Version 5.1
<#
.SYNOPSIS
    WinIR Collector: Windows live-response and forensic triage collector.

.DESCRIPTION
    Collects volatile state, high-value Windows logs, execution and persistence artifacts, browser download history, optional messaging-client delivery traces, and recent suspicious files for offline analysis.

    Design constraints:
      * No intentional remote connection, network scan, or indicator resolution.
      * No malware removal, quarantine, persistence deletion, or EDR installation.
      * No execution of collected files.
      * Every copied/generated evidence file is limited to MaxFileMB.
      * The staging directory is limited to MaxTotalMB.
      * All copied files are hashed and recorded in a manifest.
      * Oversized, inaccessible, duplicate, and failed artifacts are recorded.

    This is a live-triage collector, not a substitute for a forensic disk image. It intentionally does not acquire physical memory, pagefile.sys, hiberfil.sys, full PST/OST mailboxes, $MFT, or the full USN journal because those artifacts commonly exceed the portable collection limits.

.PARAMETER OutputDirectory
    Required directory on a local or removable evidence drive. Both staging and the final ZIP are written there to avoid large writes to the examined system volume. UNC paths, mapped drives, and reparse-point directories are rejected.

.PARAMETER CaseId
    Short case identifier used in package names. Default: WinIR.

.PARAMETER LookbackDays
    Lookback window for event-log exports and recent-file collection.

.PARAMETER MaxFileMB
    Maximum size of any individual evidence file. Default: 512 MiB. This retains common SOFTWARE hives and large browser/WebCache databases while remaining practical for external-drive acquisition. Values above 512 are rejected; larger sources are recorded for a separate targeted acquisition.

.PARAMETER MaxTotalMB
    Maximum uncompressed staging size. Default: 6144 MiB. FAT/FAT32 output requires an explicitly reduced value between 2048 and 3072 MiB so that the final ZIP remains safely below the 4 GiB single-file limit.

.PARAMETER IncludeSensitiveArtifacts
    One-step opt-in for all built-in privacy-sensitive evidence scopes. This enables sensitive registry hives, messaging metadata, and selected sensitive messaging databases. It does not bypass the built-in sensitive-data policy or system-volume safety switches.

.PARAMETER IncludeSensitiveRegistryHives
    Also save the SAM and SECURITY registry hives. These contain sensitive credential-related material and should only be used when required.

.PARAMETER IncludeMessagingArtifacts
    Also scan supported messaging-client roots for recent delivery candidates, logs, and bounded directory metadata. This application-specific layer is disabled by default to avoid unnecessary collection on unrelated incidents.

.PARAMETER IncludeSensitiveMessagingData
    Also collect selected supported messaging-client database files. These can contain private message content or tokens. This switch implicitly enables IncludeMessagingArtifacts.

.PARAMETER MaxRuntimeMinutes
    Best-effort acquisition runtime budget. Bounded enumerators and native child processes stop at the deadline. A blocked in-process Windows provider, file read, hashing, ZIP creation, or ZIP verification can extend wall-clock time.

.PARAMETER Indicator
    Optional operator-supplied indicator value or array. Supported values include IP addresses, IP:port endpoints, domains, URLs, SHA-256 values, and exact file names. Values are matched locally and are never resolved or contacted.

.PARAMETER IndicatorFile
    Optional local CSV or text file containing case indicators. CSV files may contain Type, Value, Role, Confidence, and Context columns. Role distinguishes malicious, honeypot, watch, allowlist, and benign observations. Text files contain one watch-role value per line and support comments beginning with #.

.PARAMETER DisableVssFallback
    Disable the on-demand Volume Shadow Copy fallback for locked local files. By default the collector creates a temporary shadow copy only after normal shared-read and ESE copy methods fail, then removes collector-created shadows.

.PARAMETER KeepStaging
    Keep the local staging directory after a successful ZIP creation.

.PARAMETER ResumeFrom
    Resume an interrupted acquisition from an explicitly selected WinIR staging directory. The committed checkpoint is configuration-bound; uncommitted files and writer tails are rolled back before the interrupted stage reruns.

.PARAMETER AllowSystemVolumeOutput
    Explicitly allow staging/output on the examined Windows system volume. This enables a reduced-impact mode capped at 2048 MiB and disables optional messaging collection unless AllowHighImpactSystemVolumeCollection is also set.

.PARAMETER AllowHighImpactSystemVolumeCollection
    Permit explicitly requested messaging collection and the configured total budget when output is on the examined Windows system volume. This creates substantially more forensic pollution and should be an emergency-only option.

.PARAMETER ReceiptSigningCertificateThumbprint
    Optional SHA-1 thumbprint of a certificate with a private key used to create a detached CMS signature for the authoritative external final receipt.

.PARAMETER ReceiptSigningCertificateStoreLocation
    Certificate-store location used with ReceiptSigningCertificateThumbprint. CurrentUser is the default; LocalMachine is also supported.

.PARAMETER CollectionProfile
    Versioned Quick, Standard, or Deep acquisition profile. Deep is the default so that OutputDirectory alone requests the most comprehensive built-in non-sensitive collection. The profile controls event queries, optional execution context, platform expansion, candidate enumeration, and protected candidate-copy budgets.

.PARAMETER CandidatePolicyPath
    Optional local path to a custom version-1 candidate-ranking policy.

.PARAMETER CandidatePolicySignaturePath
    Detached CMS signature for CandidatePolicyPath. Custom policies are rejected unless the signature validates to an explicitly pinned signer or the unsafe emergency exception AllowUnsignedCustomPolicy is supplied.

.PARAMETER TrustedPolicySignerThumbprint
    One or more explicitly trusted certificate thumbprints for custom candidate, sensitive-data, and event-profile policy signatures.

.PARAMETER TrustedPolicySignerCertificatePath
    One or more local certificate files used as explicit signer pins for custom policy signature validation.

.PARAMETER AllowUnsignedCustomPolicy
    Explicit emergency exception allowing an unsigned custom candidate policy. The exception is recorded in package metadata.

.PARAMETER SensitiveDataPolicyPath
    Optional local path to a custom policy governing user, application, data class, and lookback scope for privacy-sensitive evidence.

.PARAMETER SensitiveDataPolicySignaturePath
    Detached CMS signature for SensitiveDataPolicyPath.

.PARAMETER AllowUnsignedSensitiveDataPolicy
    Explicit emergency exception allowing an unsigned custom sensitive-data policy. The exception is recorded and does not expand denied policy scopes.

.PARAMETER EventProfilePath
    Optional local path to a version-1 event-query profile for Quick, Standard, or Deep collection.

.PARAMETER EventProfileSignaturePath
    Detached CMS signature for EventProfilePath.

.PARAMETER AllowUnsignedEventProfile
    Explicit emergency exception allowing an unsigned custom event profile. The exception is recorded in package metadata.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WinIRCollector.ps1 -OutputDirectory E:\Evidence

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WinIRCollector.ps1 -OutputDirectory E:\Evidence -IndicatorFile .\case-indicators.txt

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WinIRCollector.ps1 -OutputDirectory E:\Evidence -IncludeSensitiveArtifacts

.NOTES
    Run from an elevated Administrator PowerShell prompt. Do not run antivirus scans, install EDR, reboot, or clean the host first. The resulting package contains sensitive host and user metadata. Encrypt and control access to it during transport and analysis.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputDirectory,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$CaseId = 'WinIR',

    [Parameter()]
    [ValidateRange(1, 3650)]
    [int]$LookbackDays = 90,

    [Parameter()]
    [ValidateRange(64, 512)]
    [int]$MaxFileMB = 512,

    [Parameter()]
    [ValidateRange(2048, 8192)]
    [int]$MaxTotalMB = 6144,

    [Parameter()]
    [ValidateRange(15, 480)]
    [int]$MaxRuntimeMinutes = 120,

    [Parameter()]
    [string[]]$Indicator = @(),

    [Parameter()]
    [Alias('IocFile')]
    [string]$IndicatorFile = '',

    [Parameter()]
    [switch]$IncludeSensitiveArtifacts,

    [Parameter()]
    [switch]$IncludeSensitiveRegistryHives,

    [Parameter()]
    [switch]$IncludeMessagingArtifacts,

    [Parameter()]
    [switch]$IncludeSensitiveMessagingData,

    [Parameter()]
    [switch]$DisableVssFallback,

    [Parameter()]
    [switch]$KeepStaging,

    [Parameter()]
    [string]$ResumeFrom = '',

    [Parameter()]
    [switch]$AllowSystemVolumeOutput,

    [Parameter()]
    [switch]$AllowHighImpactSystemVolumeCollection,

    [Parameter()]
    [string]$ReceiptSigningCertificateThumbprint = '',

    [Parameter()]
    [ValidateSet('CurrentUser', 'LocalMachine')]
    [string]$ReceiptSigningCertificateStoreLocation = 'CurrentUser',

    [Parameter()]
    [ValidateSet('Quick', 'Standard', 'Deep')]
    [string]$CollectionProfile = 'Deep',

    [Parameter()]
    [string]$CandidatePolicyPath = '',

    [Parameter()]
    [string]$CandidatePolicySignaturePath = '',

    [Parameter()]
    [string[]]$TrustedPolicySignerThumbprint = @(),

    [Parameter()]
    [string[]]$TrustedPolicySignerCertificatePath = @(),

    [Parameter()]
    [switch]$AllowUnsignedCustomPolicy,

    [Parameter()]
    [string]$SensitiveDataPolicyPath = '',

    [Parameter()]
    [string]$SensitiveDataPolicySignaturePath = '',

    [Parameter()]
    [switch]$AllowUnsignedSensitiveDataPolicy,

    [Parameter()]
    [string]$EventProfilePath = '',

    [Parameter()]
    [string]$EventProfileSignaturePath = '',

    [Parameter()]
    [switch]$AllowUnsignedEventProfile
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# WINIR-BUNDLE:CORE-START
$coreModulePath = Join-Path $PSScriptRoot 'src\Core\WinIR.Core.psm1'
if (-not (Test-Path -LiteralPath $coreModulePath -PathType Leaf)) {
    throw "Required collector core module is missing: $coreModulePath"
}
Import-Module $coreModulePath -Force -ErrorAction Stop
# WINIR-BUNDLE:CORE-END

# WINIR-BUNDLE:PACKAGING-START
$packagingModulePath = Join-Path $PSScriptRoot 'src\Packaging\WinIR.Package.psm1'
if (-not (Test-Path -LiteralPath $packagingModulePath -PathType Leaf)) {
    throw "Required collector packaging module is missing: $packagingModulePath"
}
Import-Module $packagingModulePath -Force -ErrorAction Stop
# WINIR-BUNDLE:PACKAGING-END

# WINIR-BUNDLE:EVIDENCE-START
$evidenceModulePath = Join-Path $PSScriptRoot 'src\Evidence\WinIR.Evidence.psm1'
if (-not (Test-Path -LiteralPath $evidenceModulePath -PathType Leaf)) {
    throw "Required collector evidence module is missing: $evidenceModulePath"
}
Import-Module $evidenceModulePath -Force -ErrorAction Stop
# WINIR-BUNDLE:EVIDENCE-END

# WINIR-BUNDLE:RUNTIME-START
$runtimeModulePath = Join-Path $PSScriptRoot 'src\Runtime\WinIR.Runtime.psm1'
if (-not (Test-Path -LiteralPath $runtimeModulePath -PathType Leaf)) {
    throw "Required collector runtime module is missing: $runtimeModulePath"
}
Import-Module $runtimeModulePath -Force -ErrorAction Stop
# WINIR-BUNDLE:RUNTIME-END

# WINIR-BUNDLE:COLLECTORS-START
$collectorsModulePath = Join-Path $PSScriptRoot 'src\Collectors\WinIR.Collectors.psm1'
if (-not (Test-Path -LiteralPath $collectorsModulePath -PathType Leaf)) {
    throw "Required collector contract module is missing: $collectorsModulePath"
}
Import-Module $collectorsModulePath -Force -ErrorAction Stop
# WINIR-BUNDLE:COLLECTORS-END

# WINIR-BUNDLE:CAPABILITY-START
$capabilityModulePath = Join-Path $PSScriptRoot 'src\Capability\WinIR.Capability.psm1'
if (-not (Test-Path -LiteralPath $capabilityModulePath -PathType Leaf)) {
    throw "Required collector capability module is missing: $capabilityModulePath"
}
Import-Module $capabilityModulePath -Force -ErrorAction Stop
# WINIR-BUNDLE:CAPABILITY-END

# WINIR-BUNDLE:EXECUTION-CONTEXT-START
$executionModulePath = Join-Path $PSScriptRoot 'src\Execution\WinIR.Execution.psm1'
if (-not (Test-Path -LiteralPath $executionModulePath -PathType Leaf)) {
    throw "Required execution-context module is missing: $executionModulePath"
}
Import-Module $executionModulePath -Force -ErrorAction Stop
# WINIR-BUNDLE:EXECUTION-CONTEXT-END

# WINIR-BUNDLE:PERSISTENCE-PARSER-START
$persistenceParserModulePath = Join-Path $PSScriptRoot 'src\Parsing\WinIR.Persistence.psm1'
if (-not (Test-Path -LiteralPath $persistenceParserModulePath -PathType Leaf)) {
    throw "Required persistence parser module is missing: $persistenceParserModulePath"
}
Import-Module $persistenceParserModulePath -Force -ErrorAction Stop
# WINIR-BUNDLE:PERSISTENCE-PARSER-END

# WINIR-BUNDLE:EVENTING-START
$eventingModulePath = Join-Path $PSScriptRoot 'src\Eventing\WinIR.Eventing.psm1'
if (-not (Test-Path -LiteralPath $eventingModulePath -PathType Leaf)) {
    throw "Required event-profile module is missing: $eventingModulePath"
}
Import-Module $eventingModulePath -Force -ErrorAction Stop
# WINIR-BUNDLE:EVENTING-END

# WINIR-BUNDLE:POLICY-MODULE-START
$policyModulePath = Join-Path $PSScriptRoot 'src\Policy\WinIR.Policy.psm1'
if (-not (Test-Path -LiteralPath $policyModulePath -PathType Leaf)) {
    throw "Required collector policy module is missing: $policyModulePath"
}
Import-Module $policyModulePath -Force -ErrorAction Stop
# WINIR-BUNDLE:POLICY-MODULE-END

# WINIR-BUNDLE:SCHEMAS-START
$script:EmbeddedSchemaDocuments = @{}
# WINIR-BUNDLE:SCHEMAS-END

# WINIR-BUNDLE:POLICIES-START
$script:EmbeddedPolicyDocuments = @{}
# WINIR-BUNDLE:POLICIES-END
$PSDefaultParameterValues['Get-CimInstance:OperationTimeoutSec'] = 30

$CollectorVersion = '0.1.4'
$CollectorSourceCommit = 'development'
$effectiveCollectionOptions = Resolve-WinIRCollectionOptions `
    -CollectionProfile $CollectionProfile `
    -IncludeSensitiveArtifacts ([bool]$IncludeSensitiveArtifacts) `
    -IncludeSensitiveRegistryHives ([bool]$IncludeSensitiveRegistryHives) `
    -IncludeMessagingArtifacts ([bool]$IncludeMessagingArtifacts) `
    -IncludeSensitiveMessagingData ([bool]$IncludeSensitiveMessagingData)
$CollectionProfile = [string]$effectiveCollectionOptions.CollectionProfile
$IncludeSensitiveRegistryHives = [bool]$effectiveCollectionOptions.IncludeSensitiveRegistryHives
$IncludeMessagingArtifacts = [bool]$effectiveCollectionOptions.IncludeMessagingArtifacts
$IncludeSensitiveMessagingData = [bool]$effectiveCollectionOptions.IncludeSensitiveMessagingData
$script:ReceiptSigningCertificate = $null
if (-not [string]::IsNullOrWhiteSpace($ReceiptSigningCertificateThumbprint)) {
    $script:ReceiptSigningCertificate = Get-WinIRCertificateByThumbprint -Thumbprint $ReceiptSigningCertificateThumbprint -StoreLocation $ReceiptSigningCertificateStoreLocation -RequirePrivateKey
}
$script:CandidatePolicySignatureVerification = $null
$script:CandidatePolicySourcePath = ''
if (-not [string]::IsNullOrWhiteSpace($CandidatePolicyPath)) {
    $script:CandidatePolicySourcePath = [IO.Path]::GetFullPath($CandidatePolicyPath)
    if ($script:CandidatePolicySourcePath.StartsWith('\\')) {
        throw 'Candidate policy must be a local file; UNC paths are not allowed.'
    }
    if (-not (Test-Path -LiteralPath $script:CandidatePolicySourcePath -PathType Leaf)) {
        throw "Candidate policy is missing: $($script:CandidatePolicySourcePath)"
    }
    if (-not [string]::IsNullOrWhiteSpace($CandidatePolicySignaturePath)) {
        $script:CandidatePolicySignatureVerification = Test-WinIRDetachedCmsSignature -ContentPath $script:CandidatePolicySourcePath -SignaturePath $CandidatePolicySignaturePath -TrustedSignerThumbprint $TrustedPolicySignerThumbprint -TrustedSignerCertificatePath $TrustedPolicySignerCertificatePath
        if (-not $script:CandidatePolicySignatureVerification.Trusted) {
            throw 'The custom candidate policy signature is valid but its signer is not trusted or explicitly pinned.'
        }
    }
    elseif (-not $AllowUnsignedCustomPolicy) {
        throw 'A custom candidate policy requires a trusted detached CMS signature. Use -AllowUnsignedCustomPolicy only for an explicitly accepted emergency exception.'
    }
    $script:CandidatePolicy = Import-WinIRCandidatePolicy -Path $script:CandidatePolicySourcePath -Profile $CollectionProfile
}
else {
    $defaultPolicyPath = Join-Path $PSScriptRoot 'policies\candidate-policy-v1.json'
    if (Test-Path -LiteralPath $defaultPolicyPath -PathType Leaf) {
        $script:CandidatePolicySourcePath = $defaultPolicyPath
        $script:CandidatePolicy = Import-WinIRCandidatePolicy -Path $defaultPolicyPath -Profile $CollectionProfile
    }
    elseif ($script:EmbeddedPolicyDocuments.ContainsKey('candidate-policy-v1.json')) {
        $defaultPolicyJson = (New-Object Text.UTF8Encoding($false, $true)).GetString([Convert]::FromBase64String([string]$script:EmbeddedPolicyDocuments['candidate-policy-v1.json']))
        $script:CandidatePolicy = Import-WinIRCandidatePolicy -Json $defaultPolicyJson -Profile $CollectionProfile
    }
    else {
        throw 'The built-in candidate policy is unavailable.'
    }
}
$script:SensitiveDataPolicySignatureVerification = $null
$script:SensitiveDataPolicySourcePath = ''
if (-not [string]::IsNullOrWhiteSpace($SensitiveDataPolicyPath)) {
    $script:SensitiveDataPolicySourcePath = [IO.Path]::GetFullPath($SensitiveDataPolicyPath)
    if ($script:SensitiveDataPolicySourcePath.StartsWith('\')) {
        throw 'Sensitive-data policy must be a local file; UNC paths are not allowed.'
    }
    if (-not (Test-Path -LiteralPath $script:SensitiveDataPolicySourcePath -PathType Leaf)) {
        throw "Sensitive-data policy is missing: $($script:SensitiveDataPolicySourcePath)"
    }
    if (-not [string]::IsNullOrWhiteSpace($SensitiveDataPolicySignaturePath)) {
        $script:SensitiveDataPolicySignatureVerification = Test-WinIRDetachedCmsSignature -ContentPath $script:SensitiveDataPolicySourcePath -SignaturePath $SensitiveDataPolicySignaturePath -TrustedSignerThumbprint $TrustedPolicySignerThumbprint -TrustedSignerCertificatePath $TrustedPolicySignerCertificatePath
        if (-not $script:SensitiveDataPolicySignatureVerification.Trusted) {
            throw 'The custom sensitive-data policy signature is valid but its signer is not trusted or explicitly pinned.'
        }
    }
    elseif (-not $AllowUnsignedSensitiveDataPolicy) {
        throw 'A custom sensitive-data policy requires a trusted detached CMS signature. Use -AllowUnsignedSensitiveDataPolicy only for an explicitly accepted emergency exception.'
    }
    $script:SensitiveDataPolicy = Import-WinIRSensitiveDataPolicy -Path $script:SensitiveDataPolicySourcePath
}
else {
    $defaultSensitivePolicyPath = Join-Path $PSScriptRoot 'policies\sensitive-data-policy-v1.json'
    if (Test-Path -LiteralPath $defaultSensitivePolicyPath -PathType Leaf) {
        $script:SensitiveDataPolicySourcePath = $defaultSensitivePolicyPath
        $script:SensitiveDataPolicy = Import-WinIRSensitiveDataPolicy -Path $defaultSensitivePolicyPath
    }
    elseif ($script:EmbeddedPolicyDocuments.ContainsKey('sensitive-data-policy-v1.json')) {
        $defaultSensitivePolicyJson = (New-Object Text.UTF8Encoding($false, $true)).GetString([Convert]::FromBase64String([string]$script:EmbeddedPolicyDocuments['sensitive-data-policy-v1.json']))
        $script:SensitiveDataPolicy = Import-WinIRSensitiveDataPolicy -Json $defaultSensitivePolicyJson
    }
    else {
        throw 'The built-in sensitive-data policy is unavailable.'
    }
}
$script:EventProfileSignatureVerification = $null
$script:EventProfileSourcePath = ''
if (-not [string]::IsNullOrWhiteSpace($EventProfilePath)) {
    $script:EventProfileSourcePath = [IO.Path]::GetFullPath($EventProfilePath)
    if ($script:EventProfileSourcePath.StartsWith('\')) {
        throw 'Event profile must be a local file; UNC paths are not allowed.'
    }
    if (-not (Test-Path -LiteralPath $script:EventProfileSourcePath -PathType Leaf)) {
        throw "Event profile is missing: $($script:EventProfileSourcePath)"
    }
    if (-not [string]::IsNullOrWhiteSpace($EventProfileSignaturePath)) {
        $script:EventProfileSignatureVerification = Test-WinIRDetachedCmsSignature -ContentPath $script:EventProfileSourcePath -SignaturePath $EventProfileSignaturePath -TrustedSignerThumbprint $TrustedPolicySignerThumbprint -TrustedSignerCertificatePath $TrustedPolicySignerCertificatePath
        if (-not $script:EventProfileSignatureVerification.Trusted) {
            throw 'The custom event profile signature is valid but its signer is not trusted or explicitly pinned.'
        }
    }
    elseif (-not $AllowUnsignedEventProfile) {
        throw 'A custom event profile requires a trusted detached CMS signature. Use -AllowUnsignedEventProfile only for an explicitly accepted emergency exception.'
    }
    $script:EventProfile = Import-WinIREventProfile -Path $script:EventProfileSourcePath -Profile $CollectionProfile
}
else {
    $defaultEventProfilePath = Join-Path $PSScriptRoot 'policies\event-profile-v1.json'
    if (Test-Path -LiteralPath $defaultEventProfilePath -PathType Leaf) {
        $script:EventProfileSourcePath = $defaultEventProfilePath
        $script:EventProfile = Import-WinIREventProfile -Path $defaultEventProfilePath -Profile $CollectionProfile
    }
    elseif ($script:EmbeddedPolicyDocuments.ContainsKey('event-profile-v1.json')) {
        $defaultEventProfileJson = (New-Object Text.UTF8Encoding($false, $true)).GetString([Convert]::FromBase64String([string]$script:EmbeddedPolicyDocuments['event-profile-v1.json']))
        $script:EventProfile = Import-WinIREventProfile -Json $defaultEventProfileJson -Profile $CollectionProfile
    }
    else {
        throw 'The built-in event profile is unavailable.'
    }
}
$CollectionStartLocal = Get-Date
$CollectionStartUtc = $CollectionStartLocal.ToUniversalTime()
$script:CollectionDeadlineUtc = $CollectionStartUtc.AddMinutes($MaxRuntimeMinutes)
$script:CollectorScriptPath = $PSCommandPath
$script:CollectMessagingArtifacts = (
    [bool]$IncludeMessagingArtifacts -or
    [bool]$IncludeSensitiveMessagingData
)

function Test-LocalEvidencePath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [switch]$AllowMissingLeaf,

        [switch]$AllowLeafReparsePoint
    )

    try {
        if ([string]::IsNullOrWhiteSpace($Path)) {
            return $false
        }
        $expanded = [Environment]::ExpandEnvironmentVariables($Path.Trim().Trim('"'))
        if ($expanded.StartsWith('\\') -or (-not [IO.Path]::IsPathRooted($expanded))) {
            return $false
        }

        $fullPath = [IO.Path]::GetFullPath($expanded)
        $rootPath = [IO.Path]::GetPathRoot($fullPath)
        if ([string]::IsNullOrWhiteSpace($rootPath)) {
            return $false
        }
        $driveInfo = New-Object IO.DriveInfo($rootPath)
        if (($driveInfo.DriveType -ne [IO.DriveType]::Fixed) -and
            ($driveInfo.DriveType -ne [IO.DriveType]::Removable)) {
            return $false
        }

        $relative = $fullPath.Substring($rootPath.Length)
        $current = $rootPath
        $components = @($relative -split '\\' | Where-Object { $_.Length -gt 0 })
        for ($index = 0; $index -lt $components.Count; $index++) {
            $current = [IO.Path]::Combine($current, $components[$index])
            if (Test-Path -LiteralPath $current) {
                $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
                $isLeaf = ($index -eq ($components.Count - 1))
                if ((($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) -and
                    (-not ($AllowLeafReparsePoint -and $isLeaf))) {
                    return $false
                }
            }
            elseif (-not $AllowMissingLeaf) {
                return $false
            }
            else {
                # Once a path component is missing, all remaining components are necessarily a not-yet-created tail. Existing ancestors have already been checked for reparse points.
                break
            }
        }
        return $true
    }
    catch {
        return $false
    }
}

function Get-StagingNamePlan {
    param(
        [Parameter(Mandatory = $true)]
        [string]$StagingBase,

        [Parameter(Mandatory = $true)]
        [string]$PreferredName,

        [Parameter(Mandatory = $true)]
        [string]$RunStamp,

        [Parameter(Mandatory = $true)]
        [string]$RunNonce,

        [ValidateRange(80, 220)]
        [int]$MaximumRootLength = 130
    )

    $preferredRoot = [IO.Path]::GetFullPath((Join-Path $StagingBase $PreferredName))
    if ($preferredRoot.Length -le $MaximumRootLength) {
        return [PSCustomObject]@{
            Name = $PreferredName
            Root = $preferredRoot
            Compacted = $false
        }
    }

    $compactName = 'WF_{0}_{1}' -f $RunStamp, $RunNonce
    $compactRoot = [IO.Path]::GetFullPath((Join-Path $StagingBase $compactName))
    if ($compactRoot.Length -gt $MaximumRootLength) {
        throw (
            "OutputDirectory leaves insufficient path budget for reliable Windows PowerShell 5.1 collection. " +
            "StagingBase='$StagingBase'; CompactRootLength=$($compactRoot.Length); " +
            "MaximumRootLength=$MaximumRootLength. Use a shorter OutputDirectory."
        )
    }
    return [PSCustomObject]@{
        Name = $compactName
        Root = $compactRoot
        Compacted = $true
    }
}

function Test-IsAdministrator {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

if (-not (Test-IsAdministrator)) {
    throw 'This collector must be run from an elevated Administrator PowerShell prompt.'
}

if ([Environment]::Is64BitOperatingSystem -and (-not [Environment]::Is64BitProcess)) {
    throw 'Run the collector with 64-bit Windows PowerShell. A 32-bit process would miss 64-bit registry and System32 evidence.'
}
if ($IncludeSensitiveMessagingData -and ($MaxTotalMB -lt 5120)) {
    throw 'IncludeSensitiveMessagingData requires MaxTotalMB of at least 5120 MiB so protected messaging evidence has a usable budget.'
}

$safeCaseId = [Regex]::Replace($CaseId, '[^A-Za-z0-9._-]', '_')
if ($safeCaseId.Length -gt 40) {
    $safeCaseId = $safeCaseId.Substring(0, 40)
}
$safeComputerName = [Regex]::Replace($env:COMPUTERNAME, '[^A-Za-z0-9._-]', '_')
$runStamp = $CollectionStartLocal.ToString('yyyyMMdd_HHmmss', [Globalization.CultureInfo]::InvariantCulture)
$runNonce = [Guid]::NewGuid().ToString('N').Substring(0, 8)
$script:IsResume = (-not [string]::IsNullOrWhiteSpace($ResumeFrom))
$script:ResumeCheckpoint = $null
$script:ResumeBoundaryResult = $null
$script:ResumeShadowCleanupResults = @()
$script:ResumeAttempt = 0

$outputFullPath = [IO.Path]::GetFullPath($OutputDirectory)
if ($outputFullPath.Length -gt 120) {
    throw 'OutputDirectory is too long. Use a short evidence-drive path such as E:\ForensicEvidence.'
}
if ($outputFullPath.StartsWith('\\')) {
    throw 'UNC/network output paths are not allowed. Use a local disk or removable USB drive.'
}
$outputPathRoot = [IO.Path]::GetPathRoot($outputFullPath)
try {
    $outputDriveInfo = New-Object IO.DriveInfo($outputPathRoot)
}
catch {
    throw "Unable to validate output drive '$outputPathRoot': $($_.Exception.Message)"
}
if (($outputDriveInfo.DriveType -ne [IO.DriveType]::Fixed) -and
    ($outputDriveInfo.DriveType -ne [IO.DriveType]::Removable)) {
    $driveFormat = ''
    $volumeLabel = ''
    try {
        if ($outputDriveInfo.IsReady) {
            $driveFormat = [string]$outputDriveInfo.DriveFormat
            $volumeLabel = [string]$outputDriveInfo.VolumeLabel
        }
    }
    catch {
        Write-Verbose ("Drive metadata lookup failed; drive type remains sufficient for rejection: {0}" -f $_.Exception.Message)
    }
    throw (
        "OutputDirectory is not on an allowed local evidence drive. " +
        "OutputDirectory='$outputFullPath'; Root='$outputPathRoot'; " +
        "DriveType='$($outputDriveInfo.DriveType)'; IsReady='$($outputDriveInfo.IsReady)'; " +
        "DriveFormat='$driveFormat'; VolumeLabel='$volumeLabel'. " +
        "Mapped network drives, UNC paths, optical drives, and unknown drive types are rejected. " +
        "Use a local Fixed/Removable evidence drive, or stage on the system volume only with -AllowSystemVolumeOutput."
    )
}
$systemVolumeRoot = [IO.Path]::GetPathRoot([Environment]::GetFolderPath('Windows'))
$outputOnSystemVolume = ($outputPathRoot.TrimEnd('\') -ieq $systemVolumeRoot.TrimEnd('\'))
if ($outputOnSystemVolume -and (-not $AllowSystemVolumeOutput)) {
    throw 'Output/staging on the examined system volume is refused by default. Use an external evidence drive, or explicitly pass -AllowSystemVolumeOutput.'
}
$configuredMaxTotalMB = $MaxTotalMB
$effectiveMaxRuntimeMinutes = $MaxRuntimeMinutes
$systemVolumeLowImpactMode = (
    $outputOnSystemVolume -and
    (-not [bool]$AllowHighImpactSystemVolumeCollection)
)
if ($systemVolumeLowImpactMode -and $script:CollectMessagingArtifacts) {
    throw (
        'Messaging collection is disabled in reduced-impact system-volume mode. ' +
        'Use an external evidence drive, or explicitly add ' +
        '-AllowHighImpactSystemVolumeCollection after considering the additional writes.'
    )
}
if ($systemVolumeLowImpactMode) {
    $MaxTotalMB = [Math]::Min($MaxTotalMB, 2048)
    $effectiveMaxRuntimeMinutes = [Math]::Min($MaxRuntimeMinutes, 60)
    $script:CollectionDeadlineUtc = $CollectionStartUtc.AddMinutes($effectiveMaxRuntimeMinutes)
}
if (-not (Test-LocalEvidencePath $outputFullPath -AllowMissingLeaf)) {
    throw 'The output path must have only local, non-reparse ancestors on a fixed or removable evidence drive.'
}
$outputPathExists = Test-Path -LiteralPath $outputFullPath
if ($outputPathExists -and (-not (Test-Path -LiteralPath $outputFullPath -PathType Container))) {
    throw 'OutputDirectory exists but is not a directory.'
}

$minimumFreeBytes = ([int64]$MaxTotalMB * 2MB) + 256MB
if ([int64]$outputDriveInfo.AvailableFreeSpace -lt $minimumFreeBytes) {
    throw ("Insufficient free space on the evidence drive. Required at least {0:N0} bytes for staging plus ZIP; available {1:N0}." -f $minimumFreeBytes, $outputDriveInfo.AvailableFreeSpace)
}
$fat32BoundedMode = ($outputDriveInfo.DriveFormat -match '^(?i:FAT|FAT32)$')
$fat32SafeMaxTotalMB = 3072
if ($fat32BoundedMode -and ($MaxTotalMB -gt $fat32SafeMaxTotalMB)) {
    throw (
        "FAT/FAT32 has a 4 GiB single-file limit and cannot safely hold a ZIP " +
        "for MaxTotalMB=$MaxTotalMB. Use an NTFS/exFAT evidence drive, or rerun " +
        "this FAT32 drive with -MaxTotalMB $fat32SafeMaxTotalMB. The reduced mode " +
        "collects less evidence and records any resulting bounds."
    )
}
if (-not $outputPathExists) {
    [IO.Directory]::CreateDirectory($outputFullPath) | Out-Null
}
if (-not (Test-LocalEvidencePath $outputFullPath)) {
    throw 'The output directory must be a local, non-reparse directory on a fixed or removable evidence drive.'
}

$script:System32Path = Join-Path $env:SystemRoot 'System32'
$script:RegExe = Join-Path $script:System32Path 'reg.exe'
$script:WevtutilExe = Join-Path $script:System32Path 'wevtutil.exe'
$script:SchtasksExe = Join-Path $script:System32Path 'schtasks.exe'
$script:FsutilExe = Join-Path $script:System32Path 'fsutil.exe'
$script:NetExe = Join-Path $script:System32Path 'net.exe'

$stagingBase = Join-Path $outputFullPath '.WinIRCollector_Staging'
if (-not (Test-LocalEvidencePath $stagingBase -AllowMissingLeaf)) {
    throw 'The staging-base path has an unsafe or reparse-point ancestor.'
}
[IO.Directory]::CreateDirectory($stagingBase) | Out-Null
if (-not (Test-LocalEvidencePath $stagingBase)) {
    throw 'The staging base is a reparse point and is not allowed.'
}
$configurationBindingText = @(
    'WinIRCheckpointConfiguration/1',
    ('CaseId={0}' -f $safeCaseId),
    ('ComputerName={0}' -f $safeComputerName),
    ('OutputDirectory={0}' -f $outputFullPath.ToLowerInvariant()),
    ('LookbackDays={0}' -f $LookbackDays),
    ('MaxFileMB={0}' -f $MaxFileMB),
    ('MaxTotalMB={0}' -f $MaxTotalMB),
    ('IncludeSensitiveArtifacts={0}' -f [bool]$IncludeSensitiveArtifacts),
    ('IncludeSensitiveRegistryHives={0}' -f [bool]$IncludeSensitiveRegistryHives),
    ('IncludeMessagingArtifacts={0}' -f [bool]$IncludeMessagingArtifacts),
    ('IncludeSensitiveMessagingData={0}' -f [bool]$IncludeSensitiveMessagingData),
    ('DisableVssFallback={0}' -f [bool]$DisableVssFallback),
    ('CollectionProfile={0}' -f $CollectionProfile),
    ('CandidatePolicySHA256={0}' -f $script:CandidatePolicy.SHA256),
    ('SensitiveDataPolicySHA256={0}' -f $script:SensitiveDataPolicy.SHA256),
    ('EventProfileSHA256={0}' -f $script:EventProfile.SHA256)
) -join "`n"
$script:CheckpointConfigurationHash = Get-WinIRCheckpointSha256 $configurationBindingText

if ($script:IsResume) {
    $resumeRoot = [IO.Path]::GetFullPath($ResumeFrom)
    if (Test-Path -LiteralPath $resumeRoot -PathType Leaf) {
        if ([IO.Path]::GetFileName($resumeRoot) -ne '.winir_checkpoint.json') {
            throw 'ResumeFrom must name a WinIR staging directory or its .winir_checkpoint.json file.'
        }
        $resumeRoot = Split-Path -Parent $resumeRoot
    }
    $stagingPrefix = [IO.Path]::GetFullPath($stagingBase).TrimEnd('\') + '\'
    if ((-not $resumeRoot.StartsWith($stagingPrefix, [StringComparison]::OrdinalIgnoreCase)) -or
        (-not (Test-LocalEvidencePath $resumeRoot))) {
        throw 'ResumeFrom must be an existing, non-reparse staging directory below the selected OutputDirectory.'
    }
    $stagingRoot = $resumeRoot.TrimEnd('\')
    $stagingName = [IO.Path]::GetFileName($stagingRoot)
    $stagingNameCompacted = $stagingName.StartsWith('WF_', [StringComparison]::OrdinalIgnoreCase)
    $resumeCheckpointPath = Join-Path $stagingRoot '.winir_checkpoint.json'
    $script:ResumeCheckpoint = Read-WinIRCheckpoint $resumeCheckpointPath
    if ([string]$script:ResumeCheckpoint.configurationHash -ne $script:CheckpointConfigurationHash) {
        throw 'Resume checkpoint configuration does not match this invocation. Evidence-affecting options must remain identical.'
    }
    if (([string]$script:ResumeCheckpoint.caseId -ne $safeCaseId) -or
        ([string]$script:ResumeCheckpoint.computerName -ne $safeComputerName)) {
        throw 'Resume checkpoint case or host identity does not match this invocation.'
    }
    $runStamp = [string]$script:ResumeCheckpoint.runStamp
    $runNonce = [string]$script:ResumeCheckpoint.runNonce
    if (($runStamp -notmatch '^\d{8}_\d{6}$') -or ($runNonce -notmatch '^[0-9a-f]{8}$')) {
        throw 'Resume checkpoint run stamp or nonce is invalid.'
    }
    $CollectionStartUtc = [DateTime]::Parse(
        [string]$script:ResumeCheckpoint.collectionStartUtc,
        [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::RoundtripKind
    ).ToUniversalTime()
    $CollectionStartLocal = $CollectionStartUtc.ToLocalTime()
    $script:ResumeAttempt = [int]$script:ResumeCheckpoint.resumeAttempt + 1
}
else {
    $preferredStagingName = '{0}_{1}_{2}_{3}' -f $safeCaseId, $safeComputerName, $runStamp, $runNonce
    $stagingNamePlan = Get-StagingNamePlan $stagingBase $preferredStagingName $runStamp $runNonce 130
    $stagingName = $stagingNamePlan.Name
    $stagingRoot = $stagingNamePlan.Root
    $stagingNameCompacted = [bool]$stagingNamePlan.Compacted
    if (-not (Test-LocalEvidencePath $stagingRoot -AllowMissingLeaf)) {
        throw 'The computed staging path has an unsafe or reparse-point ancestor.'
    }
    [IO.Directory]::CreateDirectory($stagingRoot) | Out-Null
    if (-not (Test-LocalEvidencePath $stagingRoot)) {
        throw 'The newly-created staging directory failed the local-path safety check.'
    }
}
$script:CollectionDeadlineUtc = [DateTime]::UtcNow.AddMinutes($effectiveMaxRuntimeMinutes)
try {
    if ((-not $script:IsResume) -and ($outputDriveInfo.DriveFormat -eq 'NTFS')) {
        $stagingAcl = New-Object Security.AccessControl.DirectorySecurity
        $stagingAcl.SetAccessRuleProtection($true, $false)
        $systemRule = New-Object Security.AccessControl.FileSystemAccessRule(
            (New-Object Security.Principal.SecurityIdentifier('S-1-5-18')),
            [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow
        )
        $adminRule = New-Object Security.AccessControl.FileSystemAccessRule(
            (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')),
            [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow
        )
        $stagingAcl.AddAccessRule($systemRule)
        $stagingAcl.AddAccessRule($adminRule)
        Set-Acl -LiteralPath $stagingRoot -AclObject $stagingAcl
    }
}
catch {
    throw "Unable to secure the NTFS staging directory ACL: $($_.Exception.Message)"
}
$stagingMarkerPath = Join-Path $stagingRoot '.winir_collector_staging'
$script:CheckpointPath = Join-Path $stagingRoot '.winir_checkpoint.json'
if ($script:IsResume) {
    if (-not (Test-Path -LiteralPath $stagingMarkerPath -PathType Leaf)) {
        throw 'Resume staging marker is missing.'
    }
    $resumeMarker = [IO.File]::ReadAllText($stagingMarkerPath)
    if ($resumeMarker -notmatch [Regex]::Escape("Nonce=$runNonce")) {
        throw 'Resume staging marker does not match the checkpoint nonce.'
    }
}
else {
    [IO.File]::WriteAllText(
        $stagingMarkerPath,
        ("CaseId={0}`r`nNonce={1}`r`nCreatedUtc={2}" -f $safeCaseId, $runNonce, [DateTime]::UtcNow.ToString('o')),
        (New-Object Text.UTF8Encoding($true))
    )
}

$script:StagingRoot = $stagingRoot
$script:MaxFileBytes = [int64]$MaxFileMB * 1MB
$script:HardMaxTotalBytes = [int64]$MaxTotalMB * 1MB
$script:FinalizationReserveBytes = [Math]::Min([int64]256MB, [int64]($script:HardMaxTotalBytes / 8))
$script:MaxTotalBytes = $script:HardMaxTotalBytes - $script:FinalizationReserveBytes
$script:CriticalReserveBytes = [Math]::Min([int64]128MB, [int64]($script:MaxTotalBytes / 16))
$script:CriticalCollectionCompleted = $false
$script:CollectedBytes = [int64]0
$script:CategoryBytes = @{}
$script:OperationBytes = @{}
$script:CopiedSources = @{}
$script:CollectedHashes = @{}
$script:RegisteredDestinations = @{}
$script:ManifestCount = 0
$script:SkippedCount = 0
$script:ErrorCount = 0
$script:CriticalErrorCount = 0
$script:NonCriticalErrorCount = 0
$script:FileLeadCount = 0
$script:IndicatorMatchCount = 0
$script:StageFailureCount = 0
$script:CriticalStageFailureCount = 0
$script:NonCriticalStageFailureCount = 0
$script:CurrentStageAffectsCompleteness = $true
$script:PartialCollection = $false
$script:RequestedOptionalBounds = $false
$script:StageResults = New-Object 'System.Collections.Generic.List[object]'
$script:OperationResults = New-Object 'System.Collections.Generic.List[object]'
$script:ArtifactSetRows = New-Object 'System.Collections.Generic.List[object]'
$script:RunId = if ($script:IsResume) {
    [string]$script:ResumeCheckpoint.runId
}
else {
    ('{0}_{1}_{2}_{3}' -f $safeCaseId, $safeComputerName, $runStamp, $runNonce)
}
$script:EnumerationSeed = $runNonce
$script:CompletedStageNames = @{}
$script:CheckpointSequence = 0
$script:CollectorContracts = @(Get-WinIRBuiltInCollectorContracts)
$script:CollectorContractsByStage = @{}
foreach ($collectorContract in $script:CollectorContracts) {
    if ($script:CollectorContractsByStage.ContainsKey([string]$collectorContract.StageName)) {
        throw "Duplicate collector contract stage: $($collectorContract.StageName)"
    }
    $script:CollectorContractsByStage[[string]$collectorContract.StageName] = $collectorContract
}
$script:CapabilityRecords = @()
$script:CollectorPlanRows = New-Object 'System.Collections.Generic.List[object]'
$script:CollectorPlansByStage = @{}
$script:WindowsSupportDecision = $null
$script:SourceCoverageById = @{}
$script:CoverageEventRows = New-Object 'System.Collections.Generic.List[object]'
$script:CoverageSequence = 0
$script:CollectionObjectiveRows = @()
$script:SourceCoverageSnapshot = @()
$script:WriterTruncated = @{}
$script:NativeSequence = 0
$script:EventExportSequence = 0
$script:EventQueryFailureKeys = @{}
$script:EventQueryRows = New-Object 'System.Collections.Generic.List[object]'
$script:EventQuerySequence = 0
$script:SecurityCoreExportResults = @()
$script:DefenderCmdletCoverageRows = New-Object 'System.Collections.Generic.List[object]'
$script:SecurityProductCount = 0
$script:DefenderUnexpectedFailureCount = 0
$script:FinalMissingCount = 0
$script:FinalChangedCount = 0
$script:FinalHashMismatchCount = 0
$script:NativeTerminationFailure = $false
$script:AlternateDataStreamBytes = [int64]0
$script:MaxAlternateDataStreamBytes = [Math]::Min([int64]128MB, [int64]($script:MaxTotalBytes / 32))
$script:CleanupWarning = $false
$script:VssFallbackEnabled = (-not [bool]$DisableVssFallback)
$script:ShadowCopies = @{}
$script:TrustedExecutableCache = @{}
$script:CaseIndicators = @()
$script:NetworkIndicatorKeys = @{}
$script:DomainIndicatorKeys = @{}
$script:HashIndicatorKeys = @{}
$script:FileNameIndicatorKeys = @{}
$script:IndicatorMetadataByValue = @{}
$script:IndicatorRecordsById = @{}
$script:FileTrustAssessmentCache = @{}
$script:FileCandidates = @{}
$script:CandidateSequence = 0
$script:CandidateCollectionCompleted = $false
$script:CandidateTotalCount = 0
$script:CandidateCollectedCount = 0
$script:CandidateMetadataOnlyCount = 0
$script:CandidateBudgetSkippedCount = 0
$script:CandidateUncertaintyCollectedCount = 0
$script:CandidateHighestSkippedScore = $null
$script:SelectionCoverageRows = New-Object 'System.Collections.Generic.List[object]'
$script:BrowserHistorySourceIds = New-Object 'System.Collections.Generic.List[string]'
$script:SensitiveScopeRows = New-Object 'System.Collections.Generic.List[object]'
$script:SensitiveScopeById = @{}
$script:InitialDnsCache = @()
$script:InitialProcessRecords = @()
$script:InitialTcp = @()
$script:InitialUdp = @()
$script:DriverRecords = @()
$script:ServiceRecords = @()
$script:StartupRecords = @()
$script:TaskActionReferences = @()
$script:TaskRecords = @()
$script:TsvFieldTruncationCount = 0
$script:TsvRowTruncationCount = 0
$script:MaxNativeTextBytes = [Math]::Min([int64]16MB, $script:MaxFileBytes)
$script:MaxTsvBytes = [Math]::Max(
    [int64]256KB,
    [Math]::Min([int64]16MB, [Math]::Min($script:MaxFileBytes, [int64]($script:FinalizationReserveBytes / 10)))
)
$script:CategoryLimits = @{
    'Metadata' = [int64]128MB
    'VolatileCore' = [int64]96MB
    'ProcessArtifacts' = [int64]384MB
    'Volatile' = [int64]128MB
    'System' = [int64]192MB
    'Network' = [int64]128MB
    'Accounts' = [int64]96MB
    'Persistence' = [int64]384MB
    'PersistenceBinaries' = [int64]384MB
    'EventLogs' = [int64]1536MB
    'Registry' = [int64]1280MB
    'ExecutionArtifacts' = [int64]1536MB
    'Browsers' = [int64]1024MB
    'Communications' = [int64]512MB
    'CommunicationsSensitive' = [int64]512MB
    'RecentFiles' = [int64]768MB
    'Defender' = [int64]256MB
    'LateralMovement' = [int64]128MB
    'Inventory' = [int64]96MB
    'IndicatorMatching' = [int64]32MB
    'NTFSStreams' = [int64]128MB
}
$script:ProtectedCategories = @{
    'VolatileCore' = $true
    'Persistence' = $true
    'PersistenceBinaries' = $true
    'Browsers' = $true
    'RecentFiles' = $true
    'Defender' = $true
}
$desiredProtectedReserveBytes = [int64]2048MB
$script:ProtectedReserveBytes = [Math]::Min($desiredProtectedReserveBytes, [int64]($script:MaxTotalBytes / 2))
$script:ProtectedReserveReleased = $false
$script:CommunicationsReserveBytes = if ($script:CollectMessagingArtifacts) {
    [Math]::Min([int64]384MB, [Math]::Max([int64]64MB, [int64]($script:MaxTotalBytes / 10)))
}
else {
    [int64]0
}
$script:CommunicationsCollectionCompleted = (-not [bool]$script:CollectMessagingArtifacts)
$script:SensitiveCommunicationsReserveBytes = if ($IncludeSensitiveMessagingData) {
    [Math]::Min([int64]512MB, [Math]::Max([int64]64MB, [int64]($script:MaxTotalBytes / 8)))
}
else {
    [int64]0
}
$script:SensitiveCommunicationsCollectionCompleted = (-not [bool]$IncludeSensitiveMessagingData)
$script:CollectorLogPath = Join-Path $stagingRoot '99_Logs\collector.log'
$script:ManifestPath = Join-Path $stagingRoot '99_Logs\evidence_manifest.tsv'
$script:SkippedPath = Join-Path $stagingRoot '99_Logs\skipped_artifacts.tsv'
$script:ErrorsPath = Join-Path $stagingRoot '99_Logs\collection_errors.tsv'
$script:FileLeadsPath = Join-Path $stagingRoot '99_Logs\file_leads.tsv'
$script:IndicatorMatchesPath = Join-Path $stagingRoot '99_Logs\indicator_matches.tsv'
$script:VssOperationsPath = Join-Path $stagingRoot '99_Logs\vss_operations.tsv'
$script:FileProvenancePath = Join-Path $stagingRoot '99_Logs\file_provenance.tsv'
$script:NtfsStreamsPath = Join-Path $stagingRoot '99_Logs\ntfs_streams.tsv'
$script:ArtifactSetsPath = Join-Path $stagingRoot '99_Logs\artifact_sets.tsv'
$script:Writers = @()
$script:WriterPathMap = [ordered]@{
    CollectorLog = $script:CollectorLogPath
    EvidenceManifest = $script:ManifestPath
    SkippedArtifacts = $script:SkippedPath
    CollectionErrors = $script:ErrorsPath
    FileLeads = $script:FileLeadsPath
    IndicatorMatches = $script:IndicatorMatchesPath
    VssOperations = $script:VssOperationsPath
    FileProvenance = $script:FileProvenancePath
    NtfsStreams = $script:NtfsStreamsPath
    ArtifactSets = $script:ArtifactSetsPath
}

function Get-CollectionCheckpointState {
    $scalarNames = @(
        'AlternateDataStreamBytes', 'CandidateBudgetSkippedCount',
        'CandidateCollectedCount', 'CandidateCollectionCompleted',
        'CandidateHighestSkippedScore', 'CandidateMetadataOnlyCount',
        'CandidateSequence', 'CandidateTotalCount',
        'CandidateUncertaintyCollectedCount', 'CleanupWarning',
        'CollectedBytes', 'CommunicationsCollectionCompleted',
        'CoverageSequence', 'CriticalCollectionCompleted',
        'CriticalErrorCount', 'CriticalStageFailureCount', 'ErrorCount',
        'EventExportSequence', 'EventQuerySequence', 'FileLeadCount', 'FinalChangedCount',
        'FinalHashMismatchCount', 'FinalMissingCount', 'IndicatorMatchCount',
        'ManifestCount', 'NativeSequence', 'NonCriticalErrorCount',
        'NonCriticalStageFailureCount', 'PartialCollection',
        'ProtectedReserveReleased', 'RequestedOptionalBounds',
        'SecurityProductCount', 'SkippedCount', 'StageFailureCount',
        'TsvFieldTruncationCount', 'TsvRowTruncationCount'
    )
    $scalars = [ordered]@{}
    foreach ($name in $scalarNames) {
        $variable = Get-Variable -Name $name -Scope Script -ErrorAction SilentlyContinue
        $scalars[$name] = if ($null -ne $variable) { $variable.Value } else { $null }
    }

    return [ordered]@{
        scalars = $scalars
        maps = [ordered]@{
            CategoryBytes = $script:CategoryBytes
            OperationBytes = $script:OperationBytes
            CopiedSources = $script:CopiedSources
            CollectedHashes = $script:CollectedHashes
            RegisteredDestinations = $script:RegisteredDestinations
            EventQueryFailureKeys = $script:EventQueryFailureKeys
            FileCandidates = $script:FileCandidates
            FileTrustAssessmentCache = $script:FileTrustAssessmentCache
            NetworkIndicatorKeys = $script:NetworkIndicatorKeys
            DomainIndicatorKeys = $script:DomainIndicatorKeys
            HashIndicatorKeys = $script:HashIndicatorKeys
            FileNameIndicatorKeys = $script:FileNameIndicatorKeys
            IndicatorMetadataByValue = $script:IndicatorMetadataByValue
            IndicatorRecordsById = $script:IndicatorRecordsById
            SensitiveScopeById = $script:SensitiveScopeById
            CollectorPlansByStage = $script:CollectorPlansByStage
        }
        arrays = [ordered]@{
            ArtifactSetRows = $script:ArtifactSetRows.ToArray()
            BrowserHistorySourceIds = $script:BrowserHistorySourceIds.ToArray()
            CaseIndicators = @($script:CaseIndicators)
            CollectionObjectiveRows = @($script:CollectionObjectiveRows)
            CoverageEventRows = $script:CoverageEventRows.ToArray()
            DefenderCmdletCoverageRows = $script:DefenderCmdletCoverageRows.ToArray()
            InitialDnsCache = @($script:InitialDnsCache)
            InitialProcessRecords = @($script:InitialProcessRecords)
            InitialTcp = @($script:InitialTcp)
            InitialUdp = @($script:InitialUdp)
            OperationResults = $script:OperationResults.ToArray()
            SecurityCoreExportResults = @($script:SecurityCoreExportResults)
            SelectionCoverageRows = $script:SelectionCoverageRows.ToArray()
            SourceCoverageSnapshot = @($script:SourceCoverageSnapshot)
            StageResults = $script:StageResults.ToArray()
            SensitiveScopeRows = $script:SensitiveScopeRows.ToArray()
            CollectorPlanRows = $script:CollectorPlanRows.ToArray()
            CapabilityRecords = @($script:CapabilityRecords)
            WindowsSupportDecision = @($script:WindowsSupportDecision)
            EventQueryRows = $script:EventQueryRows.ToArray()
            DriverRecords = @($script:DriverRecords)
            ServiceRecords = @($script:ServiceRecords)
            StartupRecords = @($script:StartupRecords)
            TaskActionReferences = @($script:TaskActionReferences)
            TaskRecords = @($script:TaskRecords)
        }
        sourceCoverageById = $script:SourceCoverageById
    }
}

function New-CheckpointObjectList {
    param([AllowNull()]$Items)

    $list = New-Object 'System.Collections.Generic.List[object]'
    foreach ($item in @($Items)) {
        if ($null -ne $item) {
            $list.Add($item)
        }
    }
    return $list
}

function New-CheckpointStringList {
    param([AllowNull()]$Items)

    $list = New-Object 'System.Collections.Generic.List[string]'
    foreach ($item in @($Items)) {
        if ($null -ne $item) {
            $list.Add([string]$item)
        }
    }
    return $list
}

function Restore-CollectionCheckpointState {
    param(
        [Parameter(Mandatory = $true)]
        $Checkpoint
    )

    $state = $Checkpoint.state
    $scalars = ConvertTo-WinIRCheckpointHashtable $state.scalars
    foreach ($name in $scalars.Keys) {
        Set-Variable -Name $name -Scope Script -Value $scalars[$name]
    }
    $maps = ConvertTo-WinIRCheckpointHashtable $state.maps
    foreach ($name in $maps.Keys) {
        Set-Variable -Name $name -Scope Script -Value (ConvertTo-WinIRCheckpointHashtable $maps[$name])
    }
    $script:SourceCoverageById = ConvertTo-WinIRCheckpointHashtable $state.sourceCoverageById

    $arrays = ConvertTo-WinIRCheckpointHashtable $state.arrays
    $script:ArtifactSetRows = New-CheckpointObjectList $arrays['ArtifactSetRows']
    $script:BrowserHistorySourceIds = New-CheckpointStringList $arrays['BrowserHistorySourceIds']
    $script:CoverageEventRows = New-CheckpointObjectList $arrays['CoverageEventRows']
    $script:DefenderCmdletCoverageRows = New-CheckpointObjectList $arrays['DefenderCmdletCoverageRows']
    $script:OperationResults = New-CheckpointObjectList $arrays['OperationResults']
    $script:SelectionCoverageRows = New-CheckpointObjectList $arrays['SelectionCoverageRows']
    $script:StageResults = New-CheckpointObjectList $arrays['StageResults']
    $script:SensitiveScopeRows = New-CheckpointObjectList $arrays['SensitiveScopeRows']
    $script:CollectorPlanRows = New-CheckpointObjectList $arrays['CollectorPlanRows']
    $script:CapabilityRecords = @($arrays['CapabilityRecords'])
    $script:EventQueryRows = New-CheckpointObjectList $arrays['EventQueryRows']
    $supportDecisions = @($arrays['WindowsSupportDecision'])
    $script:WindowsSupportDecision = if ($supportDecisions.Count -gt 0) { $supportDecisions[0] } else { $null }
    foreach ($name in @(
        'CaseIndicators', 'CollectionObjectiveRows', 'InitialDnsCache',
        'InitialProcessRecords', 'InitialTcp', 'InitialUdp',
        'SecurityCoreExportResults', 'SourceCoverageSnapshot', 'DriverRecords',
        'ServiceRecords', 'StartupRecords', 'TaskActionReferences', 'TaskRecords'
    )) {
        Set-Variable -Name $name -Scope Script -Value @($arrays[$name])
    }

    $script:CompletedStageNames = @{}
    foreach ($stageName in @($Checkpoint.completedStages)) {
        $script:CompletedStageNames[[string]$stageName] = $true
    }
    $script:CheckpointSequence = [int]$Checkpoint.sequence
    # A checkpoint may describe a prior live VSS object, but CIM instances are process-bound. Resume cleanup handles ledger-owned snapshots explicitly.
    $script:ShadowCopies = @{}
    $script:WriterTruncated = @{}
}

function Save-CollectionCheckpoint {
    param(
        [ValidateSet('InProgress', 'Interrupted', 'AcquisitionComplete')]
        [string]$Status = 'InProgress',

        [string]$CurrentStage = ''
    )

    foreach ($writer in $script:Writers) {
        $writer.Flush()
    }
    $offsets = [ordered]@{}
    foreach ($writerName in $script:WriterPathMap.Keys) {
        $offsets[$writerName] = [int64](Get-Item -LiteralPath $script:WriterPathMap[$writerName] -Force).Length
    }
    $script:CheckpointSequence++
    $document = [ordered]@{
        schemaVersion = '1.0.0'
        runId = $script:RunId
        caseId = $safeCaseId
        computerName = $safeComputerName
        runStamp = $runStamp
        runNonce = $runNonce
        collectionStartUtc = $CollectionStartUtc.ToString('o')
        configurationHash = $script:CheckpointConfigurationHash
        collectorVersion = $CollectorVersion
        collectorSourceCommit = $CollectorSourceCommit
        sequence = $script:CheckpointSequence
        resumeAttempt = $script:ResumeAttempt
        updatedUtc = [DateTime]::UtcNow.ToString('o')
        status = $Status
        currentStage = $CurrentStage
        completedStages = @($script:CompletedStageNames.Keys | Sort-Object)
        writerOffsets = $offsets
        state = Get-CollectionCheckpointState
    }
    $checkpointWrite = Write-WinIRAtomicJson -Path $script:CheckpointPath -InputObject $document -Depth 40 -Compress
    if ([int64]$checkpointWrite.SizeBytes -gt 64MB) {
        throw "Checkpoint exceeded its 64 MiB resumability boundary: $($checkpointWrite.SizeBytes) bytes."
    }
}

$categoryDirectories = @(
    '00_Metadata',
    '01_Volatile',
    '02_System',
    '03_Network',
    '04_Accounts',
    '05_Persistence',
    '06_EventLogs',
    '07_Registry',
    '08_ExecutionArtifacts',
    '09_Browsers',
    '10_Communications',
    '11_RecentFiles',
    '12_Defender',
    '13_LateralMovement',
    '14_NTFS',
    '99_Logs'
)
foreach ($categoryDirectory in $categoryDirectories) {
    New-Item -ItemType Directory -Path (Join-Path $stagingRoot $categoryDirectory) -Force | Out-Null
}

if ($script:IsResume) {
    $script:ResumeShadowCleanupResults = @(
        Remove-WinIROrphanedShadowsFromLedger -LedgerPath $script:VssOperationsPath
    )
    if (@($script:ResumeShadowCleanupResults | Where-Object { $_.Status -eq 'Failed' }).Count -gt 0) {
        throw 'Resume refused because a collector-created VSS snapshot could not be cleaned up.'
    }
    $script:ResumeBoundaryResult = Restore-WinIRCheckpointBoundary `
        -StagingRoot $stagingRoot `
        -Checkpoint $script:ResumeCheckpoint `
        -WriterPaths $script:WriterPathMap `
        -CheckpointPath $script:CheckpointPath `
        -MarkerPath $stagingMarkerPath
    Restore-CollectionCheckpointState $script:ResumeCheckpoint
}

$utf8Bom = New-Object Text.UTF8Encoding($true)
$utf8NoBom = New-Object Text.UTF8Encoding($false)
$script:LogWriter = New-Object IO.StreamWriter($script:CollectorLogPath, $script:IsResume, $utf8Bom)
$script:ManifestWriter = New-Object IO.StreamWriter($script:ManifestPath, $script:IsResume, $utf8Bom)
$script:SkippedWriter = New-Object IO.StreamWriter($script:SkippedPath, $script:IsResume, $utf8Bom)
$script:ErrorWriter = New-Object IO.StreamWriter($script:ErrorsPath, $script:IsResume, $utf8Bom)
$script:FileLeadWriter = New-Object IO.StreamWriter($script:FileLeadsPath, $script:IsResume, $utf8Bom)
$script:IndicatorMatchWriter = New-Object IO.StreamWriter($script:IndicatorMatchesPath, $script:IsResume, $utf8Bom)
$script:VssOperationWriter = New-Object IO.StreamWriter($script:VssOperationsPath, $script:IsResume, $utf8Bom)
$script:FileProvenanceWriter = New-Object IO.StreamWriter($script:FileProvenancePath, $script:IsResume, $utf8Bom)
$script:NtfsStreamWriter = New-Object IO.StreamWriter($script:NtfsStreamsPath, $script:IsResume, $utf8Bom)
$script:ArtifactSetWriter = New-Object IO.StreamWriter($script:ArtifactSetsPath, $script:IsResume, $utf8Bom)
$script:Writers = @(
    $script:LogWriter,
    $script:ManifestWriter,
    $script:SkippedWriter,
    $script:ErrorWriter,
    $script:FileLeadWriter,
    $script:IndicatorMatchWriter,
    $script:VssOperationWriter,
    $script:FileProvenanceWriter,
    $script:NtfsStreamWriter,
    $script:ArtifactSetWriter
)
foreach ($writer in $script:Writers) {
    $writer.AutoFlush = $true
}

function ConvertTo-TsvValue {
    param([AllowNull()]$Value)

    if ($null -eq $Value) {
        return ''
    }
    $text = ([string]$Value).Replace("`t", ' ').Replace("`r", ' ').Replace("`n", ' ')
    if ($text.Length -gt 16384) {
        $text = $text.Substring(0, 16384) + '...[FIELD_TRUNCATED]'
        $script:TsvFieldTruncationCount++
        $script:PartialCollection = $true
    }
    return $text
}

function Write-TsvLine {
    param(
        [Parameter(Mandatory = $true)]
        [IO.StreamWriter]$Writer,

        [Parameter(Mandatory = $true)]
        [object[]]$Values
    )

    $writerKey = [Runtime.CompilerServices.RuntimeHelpers]::GetHashCode($Writer).ToString()
    if ($script:WriterTruncated.ContainsKey($writerKey)) {
        return
    }
    if ($Writer.BaseStream.Length -ge ($script:MaxTsvBytes - 65536)) {
        $Writer.WriteLine('TRUNCATED: writer byte limit reached; subsequent rows were omitted.')
        $script:WriterTruncated[$writerKey] = $true
        $script:PartialCollection = $true
        return
    }

    $escaped = New-Object 'System.Collections.Generic.List[string]'
    foreach ($value in $Values) {
        $escaped.Add((ConvertTo-TsvValue $value))
    }
    $line = $escaped -join "`t"
    if ($line.Length -gt 65536) {
        $line = $line.Substring(0, 65536) + "`t...[ROW_TRUNCATED]"
        $script:TsvRowTruncationCount++
        $script:PartialCollection = $true
    }
    $Writer.WriteLine($line)
}

if (-not $script:IsResume) {
Write-TsvLine $script:ManifestWriter @(
    'CollectedUtc', 'AcquisitionStartUtc', 'AcquisitionEndUtc', 'Category',
    'SourcePath', 'DestinationRelativePath', 'SizeBytes',
    'InitialSourceSizeBytes', 'FinalSourceSizeBytes', 'SourceChangedDuringCopy',
    'SourceCreationUtc', 'SourceLastWriteUtc', 'SourceLastAccessUtc',
    'SHA256', 'Status', 'Notes', 'ArtifactSetId', 'SnapshotId',
    'ConsistencyMode', 'SourceVolumeSerialNumber', 'SourceFileId',
    'SourceFileSystem', 'SourceLinkCount', 'SourceChangeUtc', 'SourceOwner',
    'SourceSddlSHA256', 'SourceReadSHA256', 'HashRelationship'
)
Write-TsvLine $script:SkippedWriter @(
    'ObservedUtc', 'Category', 'SourcePath', 'SizeBytes', 'CreationUtc',
    'LastWriteUtc', 'LastAccessUtc', 'Attributes', 'Reason',
    'AffectsCompleteness'
)
Write-TsvLine $script:ErrorWriter @(
    'ObservedUtc', 'Stage', 'Target', 'FailureClass', 'ExceptionType', 'Message',
    'PositionMessage', 'ScriptStackTrace', 'AnalyticalImpact', 'AffectsCompleteness'
)
Write-TsvLine $script:FileLeadWriter @(
    'ObservedUtc', 'Reason', 'SourcePath', 'SizeBytes', 'CreationUtc',
    'LastWriteUtc', 'LastAccessUtc', 'Attributes', 'Extension', 'SHA256',
    'HashStatus', 'SignerSubject', 'ZoneId', 'HostUrl', 'ReferrerUrl',
    'CollectedRelativePath'
)
Write-TsvLine $script:IndicatorMatchWriter @(
    'ObservedUtc', 'MatchedVariant', 'IndicatorIds', 'IndicatorTypes',
    'OriginalValues', 'Role', 'Confidence', 'MetadataConflict',
    'NormalizationRules', 'Source', 'Context'
)
Write-TsvLine $script:VssOperationWriter @(
    'ObservedUtc', 'Action', 'VolumeRoot', 'ShadowId', 'DeviceObject',
    'SourcePath', 'Result', 'Details'
)
Write-TsvLine $script:FileProvenanceWriter @(
    'ObservedUtc', 'SourcePath', 'DestinationRelativePath', 'ArtifactSetId',
    'SnapshotId', 'ConsistencyMode', 'FileSystem', 'VolumeSerialNumber',
    'FileId', 'IdentityMethod', 'LinkCount', 'CreationTimeUtc', 'ChangeTimeUtc',
    'LastWriteTimeUtc', 'LastAccessTimeUtc', 'Attributes', 'NativeAttributes',
    'IsSparseFile', 'IsReparsePoint', 'IsCompressed', 'IsEncrypted',
    'ReparseTag', 'Owner', 'Sddl', 'SddlSHA256', 'StreamCount', 'MetadataErrors'
)
Write-TsvLine $script:NtfsStreamWriter @(
    'ObservedUtc', 'SourcePath', 'DestinationRelativePath', 'ArtifactSetId',
    'StreamName', 'LengthBytes', 'State', 'CollectedRelativePath', 'SHA256', 'Message'
)
Write-TsvLine $script:ArtifactSetWriter @(
    'ArtifactSetId', 'CollectorId', 'LogicalName', 'SourceRoot', 'SnapshotId',
    'ConsistencyMode', 'AcquisitionStartUtc', 'AcquisitionEndUtc', 'State',
    'RequestedMembers', 'Discovered', 'Attempted', 'Collected', 'Bytes',
    'MissingMembers', 'Errors'
)
}

function Write-Log {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,

        [ValidateSet('INFO', 'WARN', 'ERROR')]
        [string]$Level = 'INFO'
    )

    if ($Message.Length -gt 8192) {
        $Message = $Message.Substring(0, 8192) + '...[TRUNCATED]'
    }
    $line = '{0} [{1}] {2}' -f ((Get-Date).ToString('o')), $Level, $Message
    try {
        if ($script:LogWriter.BaseStream.Length -lt ($script:MaxTsvBytes - 16384)) {
            $script:LogWriter.WriteLine($line)
        }
    }
    catch {
        Write-Verbose ("Collector log writer failed; console output remains available: {0}" -f $_.Exception.Message)
    }
    Write-Host $line
}

function Test-CollectionDeadline {
    return ([DateTime]::UtcNow -ge $script:CollectionDeadlineUtc)
}

function Register-SensitiveScopeRequest {
    param(
        [Parameter(Mandatory = $true)]
        [string]$DataClass,

        [string]$UserSid = 'UNKNOWN',

        [Parameter(Mandatory = $true)]
        [string]$Application,

        [bool]$Requested = $true,

        [int]$RequestedLookbackDays = 0,

        [Parameter(Mandatory = $true)]
        [string]$DestinationPrefix
    )

    if ([string]::IsNullOrWhiteSpace($UserSid)) {
        $UserSid = 'UNKNOWN'
    }
    $decision = Get-WinIRSensitiveDataDecision `
        -Policy $script:SensitiveDataPolicy `
        -DataClass $DataClass `
        -UserSid $UserSid `
        -Application $Application `
        -Requested $Requested `
        -RequestedLookbackDays $RequestedLookbackDays
    $scopeId = Get-WinIRStableId 'scope' ('{0}|{1}|{2}|{3}|{4}' -f
        $script:SensitiveDataPolicy.PolicyId,
        $DataClass,
        $UserSid,
        $Application,
        $DestinationPrefix) 24
    if ($script:SensitiveScopeById.ContainsKey($scopeId)) {
        return $script:SensitiveScopeById[$scopeId]
    }
    $record = [PSCustomObject]@{
        SchemaVersion = '1.0.0'
        ScopeId = $scopeId
        PolicyId = $decision.PolicyId
        PolicySHA256 = $decision.PolicySHA256
        RuleId = $decision.RuleId
        DataClass = $decision.DataClass
        UserSid = $decision.UserSid
        Application = $decision.Application
        Requested = $decision.Requested
        Allowed = $decision.Allowed
        Decision = $decision.Decision
        RequestedLookbackDays = $decision.RequestedLookbackDays
        MaximumLookbackDays = $decision.MaximumLookbackDays
        EffectiveLookbackDays = $decision.EffectiveLookbackDays
        TimeScopeMethod = $decision.TimeScopeMethod
        DestinationPrefix = $DestinationPrefix.Replace('\', '/')
        Justification = $decision.Justification
        EvaluatedUtc = [DateTime]::UtcNow.ToString('o')
    }
    $script:SensitiveScopeById[$scopeId] = $record
    $script:SensitiveScopeRows.Add($record)
    if (-not $record.Allowed) {
        $scopeSourceId = Get-WinIRStableId 'source' ('sensitive-scope|{0}' -f $scopeId) 24
        [void](Register-SourceCoverage -SourceId $scopeSourceId -CollectorId 'SensitiveDataPolicy' -State 'NotRequested' -Target ("$DataClass/$UserSid/$Application") -Requested:$Requested -Required:$false -Attempted 0 -ConsistencyMode 'PolicyDecision' -Message $record.Decision)
    }
    return $record
}

function Get-SensitiveScopeReconciliationRows {
    $rows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($scope in @($script:SensitiveScopeRows | Sort-Object ScopeId)) {
        $normalizedPrefix = ([string]$scope.DestinationPrefix).Trim('/').ToLowerInvariant()
        $matchedFiles = New-Object 'System.Collections.Generic.List[object]'
        foreach ($registeredRecord in $script:RegisteredDestinations.Values) {
            $relativePath = (Get-RelativePathFromRoot $script:StagingRoot ([string]$registeredRecord.FullPath)).Replace('\', '/').ToLowerInvariant()
            if (($relativePath -eq $normalizedPrefix) -or
                $relativePath.StartsWith(($normalizedPrefix + '/'), [StringComparison]::OrdinalIgnoreCase) -or
                $relativePath.StartsWith(($normalizedPrefix + '_'), [StringComparison]::OrdinalIgnoreCase)) {
                $matchedFiles.Add($registeredRecord)
            }
        }
        $collectedBytes = [int64]0
        foreach ($matchedFile in $matchedFiles) {
            $collectedBytes += [int64]$matchedFile.SizeBytes
        }
        $policyViolation = ((-not [bool]$scope.Allowed) -and ($matchedFiles.Count -gt 0))
        if ($policyViolation) {
            $script:PartialCollection = $true
        }
        $outcome = if ($policyViolation) {
            'POLICY_VIOLATION'
        }
        elseif (-not [bool]$scope.Requested) {
            'NotRequested'
        }
        elseif (-not [bool]$scope.Allowed) {
            'ExcludedByPolicy'
        }
        elseif ($matchedFiles.Count -gt 0) {
            'Collected'
        }
        else {
            'EmptyOrUnavailable'
        }
        $rows.Add([PSCustomObject]@{
            SchemaVersion = '1.0.0'
            ScopeId = $scope.ScopeId
            PolicyId = $scope.PolicyId
            PolicySHA256 = $scope.PolicySHA256
            RuleId = $scope.RuleId
            DataClass = $scope.DataClass
            UserSid = $scope.UserSid
            Application = $scope.Application
            Requested = $scope.Requested
            Allowed = $scope.Allowed
            Decision = $scope.Decision
            RequestedLookbackDays = $scope.RequestedLookbackDays
            EffectiveLookbackDays = $scope.EffectiveLookbackDays
            TimeScopeMethod = $scope.TimeScopeMethod
            DestinationPrefix = $scope.DestinationPrefix
            CollectedFileCount = $matchedFiles.Count
            CollectedBytes = $collectedBytes
            Outcome = $outcome
            ReconciledUtc = [DateTime]::UtcNow.ToString('o')
        })
    }
    return $rows.ToArray()
}

function Register-SourceCoverage {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourceId,

        [Parameter(Mandatory = $true)]
        [string]$CollectorId,

        [Parameter(Mandatory = $true)]
        [ValidateSet('Collected', 'Empty', 'Unavailable', 'Bounded', 'Failed', 'NotApplicable', 'NotRequested')]
        [string]$State,

        [string]$Target = '',
        [bool]$Requested = $true,
        [bool]$Required = $false,
        [long]$Discovered = 0,
        [long]$Attempted = 0,
        [long]$Collected = 0,
        [long]$Bytes = 0,
        [string]$SnapshotId = '',
        [string]$ConsistencyMode = 'LiveBestEffort',
        [string]$ErrorIds = '',
        [string]$Message = '',
        [string]$AnalyticalImpact = ''
    )

    $normalizedSourceId = $SourceId.Trim().ToLowerInvariant()
    if ([string]::IsNullOrWhiteSpace($normalizedSourceId)) {
        throw 'SourceId must not be empty.'
    }
    $script:CoverageSequence++
    $observedUtc = [DateTime]::UtcNow.ToString('o')
    $record = [PSCustomObject]@{
        SchemaVersion = '1.0.0'
        EventSequence = $script:CoverageSequence
        SourceId = $normalizedSourceId
        CollectorId = $CollectorId
        Target = $Target
        Requested = $Requested
        Required = $Required
        State = $State
        Discovered = $Discovered
        Attempted = $Attempted
        Collected = $Collected
        Bytes = $Bytes
        SnapshotId = $SnapshotId
        ConsistencyMode = $ConsistencyMode
        ErrorIds = $ErrorIds
        Message = $Message
        AnalyticalImpact = $AnalyticalImpact
        ObservedUtc = $observedUtc
    }
    $script:SourceCoverageById[$normalizedSourceId] = $record
    $script:CoverageEventRows.Add($record)
    return $record
}

function Get-SourceCoverageRows {
    return @(
        $script:SourceCoverageById.Values |
            Sort-Object CollectorId, SourceId
    )
}

function Set-ArtifactSetCoverage {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourceId,

        [Parameter(Mandatory = $true)]
        [string]$CollectorId,

        [Parameter(Mandatory = $true)]
        [string[]]$RelativePaths,

        [ValidateSet('All', 'Any')]
        [string]$MatchMode = 'All',

        [bool]$Required = $true,

        [string]$AnalyticalImpact = ''
    )

    $found = New-Object 'System.Collections.Generic.List[string]'
    $missing = New-Object 'System.Collections.Generic.List[string]'
    $bytes = [int64]0
    foreach ($relativePath in @($RelativePaths)) {
        $fullPath = Join-Path $script:StagingRoot $relativePath
        if (Test-Path -LiteralPath $fullPath -PathType Leaf) {
            $found.Add($relativePath)
            $bytes += [int64](Get-Item -LiteralPath $fullPath -Force).Length
        }
        else {
            $missing.Add($relativePath)
        }
    }

    $satisfied = if ($MatchMode -eq 'Any') {
        $found.Count -gt 0
    }
    else {
        ($RelativePaths.Count -gt 0) -and ($missing.Count -eq 0)
    }
    $state = if ($satisfied) {
        'Collected'
    }
    elseif ($found.Count -gt 0) {
        'Failed'
    }
    else {
        'Failed'
    }
    $message = 'Found={0}; Missing={1}; Mode={2}' -f ($found -join ';'), ($missing -join ';'), $MatchMode
    return Register-SourceCoverage -SourceId $SourceId -CollectorId $CollectorId -State $state -Target ($RelativePaths -join ';') -Required:$Required -Discovered $RelativePaths.Count -Attempted $RelativePaths.Count -Collected $found.Count -Bytes $bytes -ConsistencyMode 'GeneratedOrCopiedArtifactSet' -Message $message -AnalyticalImpact $AnalyticalImpact
}

function Get-CollectionFailureClass {
    param([Management.Automation.ErrorRecord]$ErrorRecord)

    if ($null -eq $ErrorRecord) {
        return 'Unknown'
    }
    $exceptionType = if ($null -ne $ErrorRecord.Exception) {
        $ErrorRecord.Exception.GetType().FullName
    }
    else {
        ''
    }
    $message = if ($null -ne $ErrorRecord.Exception) {
        [string]$ErrorRecord.Exception.Message
    }
    else {
        [string]$ErrorRecord
    }
    if ($null -ne $ErrorRecord.Exception) {
        $baseException = $ErrorRecord.Exception.GetBaseException()
        if (($null -ne $baseException) -and
            ($baseException -ne $ErrorRecord.Exception)) {
            $exceptionType = $exceptionType + '|' + $baseException.GetType().FullName
            $message = $message + '|' + $baseException.Message
        }
    }
    if (($exceptionType -match 'PropertyNotFoundException') -or
        ($message -match '(?i)property.+not found')) {
        return 'Compatibility'
    }
    if (($exceptionType -match 'UnauthorizedAccess|SecurityException') -or
        ($message -match '(?i)access.+denied|unauthorized')) {
        return 'AccessDenied'
    }
    if (($exceptionType -match 'EventLogInvalidDataException') -or
        ($message -match '(?i)specified query is invalid|query.+invalid|15001') -or
        ($ErrorRecord.FullyQualifiedErrorId -match '(?i)EventLogInvalidData')) {
        return 'QuerySyntax'
    }
    if (($exceptionType -match 'TimeoutException') -or
        ($message -match '(?i)timed? ?out|timeout')) {
        return 'Timeout'
    }
    if (($null -ne $ErrorRecord.Exception) -and
        (Test-IsFileLockException $ErrorRecord.Exception)) {
        return 'Locked'
    }
    if ($exceptionType -match 'IOException') {
        return 'IO'
    }
    if ($exceptionType -match 'ItemNotFound|FileNotFound|DirectoryNotFound') {
        return 'Unavailable'
    }
    if ($exceptionType -match 'CimException|ManagementException') {
        return 'Provider'
    }
    return 'Unknown'
}

function Write-CollectionError {
    param(
        [string]$Stage,
        [string]$Target,
        [Management.Automation.ErrorRecord]$ErrorRecord,
        [Nullable[bool]]$MarksPartial = $null,
        [string]$AnalyticalImpact = ''
    )

    $effectiveMarksPartial = if ($PSBoundParameters.ContainsKey('MarksPartial')) {
        [bool]$MarksPartial
    }
    else {
        [bool]$script:CurrentStageAffectsCompleteness
    }
    $exceptionType = ''
    $message = ''
    $positionMessage = ''
    $scriptStackTrace = ''
    if ($null -ne $ErrorRecord) {
        if ($null -ne $ErrorRecord.Exception) {
            $exceptionType = $ErrorRecord.Exception.GetType().FullName
            $message = $ErrorRecord.Exception.Message
        }
        else {
            $message = [string]$ErrorRecord
        }
        if ($null -ne $ErrorRecord.InvocationInfo) {
            $positionMessage = [string]$ErrorRecord.InvocationInfo.PositionMessage
        }
        $scriptStackTrace = [string]$ErrorRecord.ScriptStackTrace
    }
    Write-TsvLine $script:ErrorWriter @(
        [DateTime]::UtcNow.ToString('o'),
        $Stage,
        $Target,
        (Get-CollectionFailureClass $ErrorRecord),
        $exceptionType,
        $message,
        $positionMessage,
        $scriptStackTrace,
        $AnalyticalImpact,
        $effectiveMarksPartial
    )
    $script:ErrorCount++
    if ($effectiveMarksPartial) {
        $script:CriticalErrorCount++
        $script:PartialCollection = $true
    }
    else {
        $script:NonCriticalErrorCount++
    }
    $errorSourceId = Get-WinIRStableId 'source' ('error|{0}|{1}' -f $Stage, $Target) 24
    $errorId = if ($null -ne $ErrorRecord) { [string]$ErrorRecord.FullyQualifiedErrorId } else { '' }
    [void](Register-SourceCoverage -SourceId $errorSourceId -CollectorId $Stage -State 'Failed' -Target $Target -Required:$effectiveMarksPartial -Attempted 1 -ErrorIds $errorId -Message $message -AnalyticalImpact $AnalyticalImpact)
}

function Write-SkippedArtifact {
    param(
        [string]$Category,
        [string]$SourcePath,
        [AllowNull()][long]$SizeBytes,
        [string]$Reason,
        [switch]$MarksPartial
    )

    $creationUtc = ''
    $lastWriteUtc = ''
    $lastAccessUtc = ''
    $attributes = ''
    try {
        if ((Test-LocalEvidencePath $SourcePath) -and (Test-Path -LiteralPath $SourcePath)) {
            $skippedItem = Get-Item -LiteralPath $SourcePath -Force -ErrorAction Stop
            $creationUtc = $skippedItem.CreationTimeUtc.ToString('o')
            $lastWriteUtc = $skippedItem.LastWriteTimeUtc.ToString('o')
            $lastAccessUtc = $skippedItem.LastAccessTimeUtc.ToString('o')
            $attributes = [string]$skippedItem.Attributes
            if (($SizeBytes -eq 0) -and (-not $skippedItem.PSIsContainer)) {
                $SizeBytes = [int64]$skippedItem.Length
            }
        }
    }
    catch {
        Write-Verbose ("Skipped-path metadata lookup failed and was omitted: {0}" -f $_.Exception.Message)
    }
    Write-TsvLine $script:SkippedWriter @(
        [DateTime]::UtcNow.ToString('o'),
        $Category,
        $SourcePath,
        $SizeBytes,
        $creationUtc,
        $lastWriteUtc,
        $lastAccessUtc,
        $attributes,
        $Reason,
        [bool]$MarksPartial
    )
    $script:SkippedCount++
    if ($MarksPartial) {
        if ($Category -eq 'CommunicationsSensitive') {
            $script:RequestedOptionalBounds = $true
        }
        else {
            $script:PartialCollection = $true
        }
    }
    $coverageState = if ($Reason -match '(?i)duplicate source already collected') {
        'Collected'
    }
    elseif ($Reason -match '(?i)\bno events\b|\bempty\b') {
        'Empty'
    }
    elseif ($Reason -match '(?i)no operator-supplied|not requested') {
        'NotRequested'
    }
    elseif ($Reason -match '(?i)intentionally not copied|inventory only') {
        'NotApplicable'
    }
    elseif ($Reason -match '(?i)not found|not present|does not exist') {
        'NotApplicable'
    }
    elseif ($Reason -match '(?i)budget|limit|bounded|deadline|truncat|exceed|oversize') {
        'Bounded'
    }
    elseif ($Reason -match '(?i)unavailable|unsafe|reparse|access denied|rejected') {
        'Unavailable'
    }
    elseif ($MarksPartial) {
        'Failed'
    }
    else {
        'NotApplicable'
    }
    $artifactSourceId = Get-WinIRStableId 'source' ('artifact|{0}|{1}' -f $Category, $SourcePath) 24
    $coveredCount = if ($coverageState -eq 'Collected') { 1 } else { 0 }
    [void](Register-SourceCoverage -SourceId $artifactSourceId -CollectorId $Category -State $coverageState -Target $SourcePath -Required:([bool]$MarksPartial) -Discovered ([int]($SizeBytes -gt 0)) -Attempted ([int]($coverageState -in @('Collected', 'Failed', 'Bounded'))) -Collected $coveredCount -Bytes ([Math]::Max([long]0, [long]$SizeBytes)) -Message $Reason)
}

function Write-IndicatorMatch {
    param(
        [string]$IndicatorValue,
        [string]$Source,
        [string]$Context
    )

    if ($null -ne $Context -and $Context.Length -gt 4096) {
        $Context = $Context.Substring(0, 4096) + '...[CONTEXT_TRUNCATED]'
    }
    $indicatorMetadata = Get-IndicatorMetadata $IndicatorValue
    Write-TsvLine $script:IndicatorMatchWriter @(
        [DateTime]::UtcNow.ToString('o'),
        $indicatorMetadata.MatchedVariant,
        $indicatorMetadata.IndicatorIds,
        $indicatorMetadata.IndicatorTypes,
        $indicatorMetadata.OriginalValues,
        $indicatorMetadata.Role,
        $indicatorMetadata.Confidence,
        $indicatorMetadata.MetadataConflict,
        $indicatorMetadata.NormalizationRules,
        $Source,
        $Context
    )
    $script:IndicatorMatchCount++
}

function Write-VssOperation {
    param(
        [string]$Action,
        [string]$VolumeRoot,
        [string]$ShadowId,
        [string]$DeviceObject,
        [string]$SourcePath,
        [string]$Result,
        [string]$Details = ''
    )

    Write-TsvLine $script:VssOperationWriter @(
        [DateTime]::UtcNow.ToString('o'),
        $Action,
        $VolumeRoot,
        $ShadowId,
        $DeviceObject,
        $SourcePath,
        $Result,
        $Details
    )
}

function Get-ExceptionWin32ErrorCode {
    param([Exception]$Exception)

    $current = $Exception
    $depth = 0
    while (($null -ne $current) -and ($depth -lt 12)) {
        if ($current.PSObject.Properties.Name -contains 'NativeErrorCode') {
            $nativeCode = [int64]$current.NativeErrorCode
            if ($nativeCode -gt 0) {
                return [int]$nativeCode
            }
        }
        $hresultCode = ([int64]$current.HResult -band 0xFFFF)
        if ($hresultCode -in @(32, 33)) {
            return [int]$hresultCode
        }
        $current = $current.InnerException
        $depth++
    }
    return 0
}

function Test-IsFileLockException {
    param([Exception]$Exception)

    return ((Get-ExceptionWin32ErrorCode $Exception) -in @(32, 33))
}

function Test-TrustedSystemExecutable {
    param([string]$Path)

    try {
        $resolvedExecutable = [IO.Path]::GetFullPath($Path)
        $cacheKey = $resolvedExecutable.ToLowerInvariant()
        if ($script:TrustedExecutableCache.ContainsKey($cacheKey)) {
            return [bool]$script:TrustedExecutableCache[$cacheKey]
        }

        $system32Prefix = [IO.Path]::GetFullPath($script:System32Path).TrimEnd('\') + '\'
        $trusted = (
            $resolvedExecutable.StartsWith($system32Prefix, [StringComparison]::OrdinalIgnoreCase) -and
            (Test-LocalEvidencePath $resolvedExecutable -AllowLeafReparsePoint) -and
            (Test-Path -LiteralPath $resolvedExecutable -PathType Leaf)
        )
        if ($trusted) {
            $signature = Get-AuthenticodeSignature -LiteralPath $resolvedExecutable -ErrorAction Stop
            $subject = if ($null -ne $signature.SignerCertificate) {
                [string]$signature.SignerCertificate.Subject
            }
            else {
                ''
            }
            $trusted = (
                ([string]$signature.Status -eq 'Valid') -and
                ($subject -match '(?i)O=Microsoft Corporation|CN=Microsoft Windows')
            )
        }
        $script:TrustedExecutableCache[$cacheKey] = [bool]$trusted
        return [bool]$trusted
    }
    catch {
        return $false
    }
}

function Get-OrCreateShadowCopy {
    param(
        [string]$SourcePath
    )

    $createdShadowId = ''
    if (-not $script:VssFallbackEnabled) {
        return $null
    }
    try {
        $fullSourcePath = [IO.Path]::GetFullPath($SourcePath)
        $volumeRoot = [IO.Path]::GetPathRoot($fullSourcePath)
        if ([string]::IsNullOrWhiteSpace($volumeRoot)) {
            return $null
        }
        $volumeKey = $volumeRoot.TrimEnd('\').ToLowerInvariant()
        if ($script:ShadowCopies.ContainsKey($volumeKey)) {
            return $script:ShadowCopies[$volumeKey]
        }

        $driveInfo = New-Object IO.DriveInfo($volumeRoot)
        if (($driveInfo.DriveType -ne [IO.DriveType]::Fixed) -or
            ($driveInfo.DriveFormat -ne 'NTFS')) {
            Write-VssOperation 'Create' $volumeRoot '' '' $SourcePath 'Unavailable' 'VSS fallback requires a fixed NTFS source volume'
            $script:ShadowCopies[$volumeKey] = $null
            return $null
        }

        Write-Log "Creating an on-demand VSS snapshot for locked evidence on $volumeRoot." 'WARN'
        $createResult = Invoke-CimMethod `
            -ClassName Win32_ShadowCopy `
            -MethodName Create `
            -Arguments @{ Volume = $volumeRoot; Context = 'ClientAccessible' } `
            -ErrorAction Stop
        if (($null -eq $createResult) -or ([int]$createResult.ReturnValue -ne 0)) {
            $returnValue = if ($null -eq $createResult) { 'NoResult' } else { [string]$createResult.ReturnValue }
            Write-VssOperation 'Create' $volumeRoot '' '' $SourcePath 'Failed' ("Win32_ShadowCopy.Create ReturnValue=$returnValue")
            $script:ShadowCopies[$volumeKey] = $null
            return $null
        }

        $shadowId = [string]$createResult.ShadowID
        $createdShadowId = $shadowId
        $shadow = Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction Stop |
            Where-Object { [string]$_.ID -eq $shadowId } |
            Select-Object -First 1
        if (($null -eq $shadow) -or [string]::IsNullOrWhiteSpace([string]$shadow.DeviceObject)) {
            Write-VssOperation 'Create' $volumeRoot $shadowId '' $SourcePath 'Failed' 'Created shadow could not be reopened'
            $cleanupShadow = $shadow
            if ($null -eq $cleanupShadow) {
                $cleanupShadow = Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction SilentlyContinue |
                    Where-Object { [string]$_.ID -eq $shadowId } |
                    Select-Object -First 1
            }
            if ($null -ne $cleanupShadow) {
                Remove-CimInstance -InputObject $cleanupShadow -ErrorAction SilentlyContinue
            }
            $script:ShadowCopies[$volumeKey] = $null
            return $null
        }

        $record = [PSCustomObject]@{
            VolumeRoot = $volumeRoot
            ShadowId = $shadowId
            DeviceObject = [string]$shadow.DeviceObject
            CimInstance = $shadow
            CreatedByCollector = $true
        }
        $script:ShadowCopies[$volumeKey] = $record
        Write-VssOperation 'Create' $volumeRoot $record.ShadowId $record.DeviceObject $SourcePath 'Success'
        return $record
    }
    catch {
        $vssErrorRecord = $_
        if (-not [string]::IsNullOrWhiteSpace($createdShadowId)) {
            try {
                $orphanShadow = Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction SilentlyContinue |
                    Where-Object { [string]$_.ID -eq $createdShadowId } |
                    Select-Object -First 1
                if ($null -ne $orphanShadow) {
                    Remove-CimInstance -InputObject $orphanShadow -ErrorAction SilentlyContinue
                }
            }
            catch {
                Write-Verbose ("Immediate orphan VSS cleanup failed; final cleanup will retry registered snapshots: {0}" -f $_.Exception.Message)
            }
        }
        Write-VssOperation 'Create' '' '' '' $SourcePath 'Failed' $vssErrorRecord.Exception.Message
        Write-Log "VSS fallback unavailable for '$SourcePath': $($vssErrorRecord.Exception.Message)" 'WARN'
        return $null
    }
}

function Get-ShadowCopySourcePath {
    param([string]$SourcePath)

    $record = Get-OrCreateShadowCopy $SourcePath
    if ($null -eq $record) {
        return ''
    }
    $fullSourcePath = [IO.Path]::GetFullPath($SourcePath)
    $relativePath = $fullSourcePath.Substring($record.VolumeRoot.Length).TrimStart('\')
    return ($record.DeviceObject.TrimEnd('\') + '\' + $relativePath)
}

function Remove-CollectorShadowCopies {
    foreach ($entry in @($script:ShadowCopies.GetEnumerator())) {
        $record = $entry.Value
        if (($null -eq $record) -or (-not $record.CreatedByCollector)) {
            continue
        }
        try {
            Remove-CimInstance -InputObject $record.CimInstance -ErrorAction Stop
            Write-VssOperation 'Delete' $record.VolumeRoot $record.ShadowId $record.DeviceObject '' 'Success'
            Write-Log "Removed collector-created VSS snapshot $($record.ShadowId)."
            $record.CreatedByCollector = $false
        }
        catch {
            Write-VssOperation 'Delete' $record.VolumeRoot $record.ShadowId $record.DeviceObject '' 'Failed' $_.Exception.Message
            Write-Log "Unable to remove collector-created VSS snapshot $($record.ShadowId): $($_.Exception.Message)" 'ERROR'
            $script:CleanupWarning = $true
            $script:PartialCollection = $true
        }
    }
}

function Get-SafeFileName {
    param([string]$Name)

    if ([string]::IsNullOrWhiteSpace($Name)) {
        return '_empty_'
    }
    $invalidChars = [IO.Path]::GetInvalidFileNameChars()
    $safeName = $Name
    foreach ($invalidChar in $invalidChars) {
        $safeName = $safeName.Replace([string]$invalidChar, '_')
    }
    $safeName = $safeName.Trim().TrimEnd([char[]]@('.', ' '))
    if ([string]::IsNullOrWhiteSpace($safeName)) {
        $safeName = '_empty_'
    }
    if ($safeName -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)') {
        $safeName = '_' + $safeName
    }
    if ($safeName.Length -gt 120) {
        $hashAlgorithm = [Security.Cryptography.SHA256]::Create()
        try {
            $hashBytes = $hashAlgorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($safeName))
            $shortHash = (($hashBytes | Select-Object -First 6 | ForEach-Object { $_.ToString('x2') }) -join '')
        }
        finally {
            $hashAlgorithm.Dispose()
        }
        $safeName = $safeName.Substring(0, 100).TrimEnd([char[]]@('.', ' ')) + '_' + $shortHash
    }
    return $safeName
}

function Get-SafeRelativePath {
    param([string]$RelativePath)

    $clean = $RelativePath.Replace('/', '\').TrimStart('\')
    if ([IO.Path]::IsPathRooted($clean) -or $clean -match '(^|\\)\.\.(\\|$)') {
        throw "Unsafe relative destination path: $RelativePath"
    }
    return $clean
}

function Get-StagingDestination {
    param([string]$RelativePath)

    $safeRelative = Get-SafeRelativePath $RelativePath
    $safeComponents = New-Object 'System.Collections.Generic.List[string]'
    foreach ($component in ($safeRelative -split '\\')) {
        if ($component.Length -gt 0) {
            $safeComponents.Add((Get-SafeFileName $component))
        }
    }
    $safeRelative = $safeComponents -join '\'
    $destination = [IO.Path]::GetFullPath((Join-Path $script:StagingRoot $safeRelative))
    if ($destination.Length -gt 240) {
        $hashAlgorithm = [Security.Cryptography.SHA256]::Create()
        try {
            $hashBytes = $hashAlgorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($safeRelative))
            $pathHash = (($hashBytes | Select-Object -First 10 | ForEach-Object { $_.ToString('x2') }) -join '')
        }
        finally {
            $hashAlgorithm.Dispose()
        }
        $topLevel = if ($safeComponents.Count -gt 0) { $safeComponents[0] } else { 'LongPath' }
        $leafName = if ($safeComponents.Count -gt 0) { $safeComponents[$safeComponents.Count - 1] } else { 'artifact' }
        if ($leafName.Length -gt 60) {
            $leafName = $leafName.Substring(0, 60).TrimEnd([char[]]@('.', ' '))
        }
        $safeRelative = Join-Path $topLevel (Join-Path '_LongPath' ("{0}_{1}" -f $pathHash, $leafName))
        $destination = [IO.Path]::GetFullPath((Join-Path $script:StagingRoot $safeRelative))
        if ($destination.Length -gt 248) {
            throw "Destination remains too long after safe shortening: $RelativePath"
        }
    }
    $expectedPrefix = $script:StagingRoot.TrimEnd('\') + '\'
    if (-not $destination.StartsWith($expectedPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Destination escaped staging root: $destination"
    }
    return $destination
}

function Test-CategoryOmissionMarksPartial {
    param([string]$Category)

    if ($Category -eq 'CommunicationsSensitive') {
        return [bool]$IncludeSensitiveMessagingData
    }
    return ($Category -in @(
        'Metadata',
        'VolatileCore',
        'Persistence',
        'PersistenceBinaries',
        'EventLogs',
        'Registry',
        'Browsers',
        'Defender'
    ))
}

function Get-EffectiveTotalCeiling {
    param([string]$Category)

    $budgetCeiling = Get-WinIRBudgetCeiling -MaximumBytes $script:MaxTotalBytes -Category $Category -CriticalPending:(-not $script:CriticalCollectionCompleted) -CriticalReserveBytes $script:CriticalReserveBytes -ProtectedPending:(-not $script:ProtectedReserveReleased) -ProtectedReserveBytes $script:ProtectedReserveBytes -ProtectedCategories @($script:ProtectedCategories.Keys) -CommunicationsPending:(-not $script:CommunicationsCollectionCompleted) -CommunicationsReserveBytes $script:CommunicationsReserveBytes -SensitiveCommunicationsPending:(-not $script:SensitiveCommunicationsCollectionCompleted) -SensitiveCommunicationsReserveBytes $script:SensitiveCommunicationsReserveBytes
    return [int64]$budgetCeiling.CeilingBytes
}

function Test-CategoryBudget {
    param(
        [string]$Category,
        [long]$AdditionalBytes,
        [long]$CategoryLimitBytes = 0,
        [string]$BudgetKey = ''
    )

    $effectiveTotalCeiling = Get-EffectiveTotalCeiling $Category
    if (($script:CollectedBytes + $AdditionalBytes) -gt $effectiveTotalCeiling) {
        return $false
    }
    $effectiveCategoryLimit = [int64]0
    if ($script:CategoryLimits.ContainsKey($Category)) {
        $effectiveCategoryLimit = [int64]$script:CategoryLimits[$Category]
    }
    if ($effectiveCategoryLimit -gt 0) {
        $currentCategoryBytes = [int64]0
        if ($script:CategoryBytes.ContainsKey($Category)) {
            $currentCategoryBytes = [int64]$script:CategoryBytes[$Category]
        }
        if (($currentCategoryBytes + $AdditionalBytes) -gt $effectiveCategoryLimit) {
            return $false
        }
    }
    if ($CategoryLimitBytes -gt 0) {
        if ([string]::IsNullOrWhiteSpace($BudgetKey)) {
            if ($AdditionalBytes -gt $CategoryLimitBytes) {
                return $false
            }
        }
        else {
            $operationKey = ($Category + '|' + $BudgetKey).ToLowerInvariant()
            $currentOperationBytes = [int64]0
            if ($script:OperationBytes.ContainsKey($operationKey)) {
                $currentOperationBytes = [int64]$script:OperationBytes[$operationKey]
            }
            if (($currentOperationBytes + $AdditionalBytes) -gt $CategoryLimitBytes) {
                return $false
            }
        }
    }
    return $true
}

function Get-MaximumAdditionalBytes {
    param(
        [string]$Category,
        [long]$CategoryLimitBytes = 0,
        [string]$BudgetKey = ''
    )

    $effectiveTotalCeiling = Get-EffectiveTotalCeiling $Category
    $remainingTotal = [Math]::Max([int64]0, ($effectiveTotalCeiling - $script:CollectedBytes))
    $effectiveCategoryLimit = [int64]0
    if ($script:CategoryLimits.ContainsKey($Category)) {
        $effectiveCategoryLimit = [int64]$script:CategoryLimits[$Category]
    }
    $remainingCategory = [int64]::MaxValue
    if ($effectiveCategoryLimit -gt 0) {
        $currentCategoryBytes = [int64]0
        if ($script:CategoryBytes.ContainsKey($Category)) {
            $currentCategoryBytes = [int64]$script:CategoryBytes[$Category]
        }
        $remainingCategory = [Math]::Max([int64]0, ($effectiveCategoryLimit - $currentCategoryBytes))
    }
    $remainingOperation = [int64]::MaxValue
    if ($CategoryLimitBytes -gt 0) {
        if ([string]::IsNullOrWhiteSpace($BudgetKey)) {
            $remainingOperation = [int64]$CategoryLimitBytes
        }
        else {
            $operationKey = ($Category + '|' + $BudgetKey).ToLowerInvariant()
            $currentOperationBytes = [int64]0
            if ($script:OperationBytes.ContainsKey($operationKey)) {
                $currentOperationBytes = [int64]$script:OperationBytes[$operationKey]
            }
            $remainingOperation = [Math]::Max([int64]0, ($CategoryLimitBytes - $currentOperationBytes))
        }
    }
    return [Math]::Min(
        $script:MaxFileBytes,
        [Math]::Min($remainingTotal, [Math]::Min($remainingCategory, $remainingOperation))
    )
}

function Add-RegisteredBytes {
    param(
        [string]$Category,
        [string]$DestinationPath,
        [long]$SizeBytes,
        [string]$SHA256 = '',
        [string]$BudgetKey = ''
    )

    $destinationKey = $DestinationPath.ToLowerInvariant()
    if ($script:RegisteredDestinations.ContainsKey($destinationKey)) {
        return
    }
    $script:RegisteredDestinations[$destinationKey] = [PSCustomObject]@{
        FullPath = $DestinationPath
        SizeBytes = [int64]$SizeBytes
        Category = $Category
        SHA256 = $SHA256
    }
    $script:CollectedBytes += $SizeBytes
    if (-not $script:CategoryBytes.ContainsKey($Category)) {
        $script:CategoryBytes[$Category] = [int64]0
    }
    $script:CategoryBytes[$Category] = [int64]$script:CategoryBytes[$Category] + $SizeBytes
    if (-not [string]::IsNullOrWhiteSpace($BudgetKey)) {
        $operationKey = ($Category + '|' + $BudgetKey).ToLowerInvariant()
        if (-not $script:OperationBytes.ContainsKey($operationKey)) {
            $script:OperationBytes[$operationKey] = [int64]0
        }
        $script:OperationBytes[$operationKey] = [int64]$script:OperationBytes[$operationKey] + $SizeBytes
    }
}

function Copy-FileWithSharedRead {
    param(
        [string]$SourcePath,
        [string]$DestinationPath,

        [long]$MaximumBytes
    )

    $sourceStream = $null
    $destinationStream = $null
    $hashAlgorithm = [Security.Cryptography.SHA256]::Create()
    try {
        $sourceStream = Open-WinIRSharedReadStream -Path $SourcePath
        $destinationStream = New-Object IO.FileStream(
            $DestinationPath,
            [IO.FileMode]::Create,
            [IO.FileAccess]::Write,
            [IO.FileShare]::None
        )
        $buffer = New-Object byte[] (1MB)
        $totalWritten = [int64]0
        while (($bytesRead = $sourceStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            if (Test-CollectionDeadline) {
                throw 'Overall runtime budget reached during streamed file copy.'
            }
            if (($totalWritten + $bytesRead) -gt $MaximumBytes) {
                throw "Source grew beyond the remaining per-file, category, or total byte limit during collection."
            }
            $destinationStream.Write($buffer, 0, $bytesRead)
            [void]$hashAlgorithm.TransformBlock($buffer, 0, $bytesRead, $buffer, 0)
            $totalWritten += $bytesRead
        }
        $destinationStream.Flush()
        [void]$hashAlgorithm.TransformFinalBlock((New-Object byte[] 0), 0, 0)
        return [PSCustomObject]@{
            Bytes = $totalWritten
            SourceReadSHA256 = ([BitConverter]::ToString($hashAlgorithm.Hash)).Replace('-', '')
        }
    }
    finally {
        if ($null -ne $destinationStream) {
            $destinationStream.Dispose()
        }
        if ($null -ne $sourceStream) {
            $sourceStream.Dispose()
        }
        $hashAlgorithm.Dispose()
    }
}

function Copy-ForensicFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcePath,

        [Parameter(Mandatory = $true)]
        [string]$DestinationRelativePath,

        [Parameter(Mandatory = $true)]
        [string]$Category,

        [string]$Notes = '',

        [long]$CategoryLimitBytes = 0,

        [switch]$AllowDuplicateSource,

        [string]$BudgetKey = '',

        [Nullable[bool]]$AffectsCompleteness = $null,

        [string]$ArtifactSetId = '',

        [AllowNull()]$SnapshotRecord = $null,

        [string]$ConsistencyMode = ''
    )

    $destinationCreatedByThisCall = $false
    $destination = ''
    $shadowSourcePath = ''
    $copySnapshotId = ''
    $copyConsistencyMode = if ([string]::IsNullOrWhiteSpace($ConsistencyMode)) { 'LiveSharedRead' } else { $ConsistencyMode }
    $copyInputPath = ''
    $sourceDisplayPath = ''
    $sourceReadSha256 = ''
    $sourceProvenance = $null
    $marksPartial = if ($PSBoundParameters.ContainsKey('AffectsCompleteness')) {
        [bool]$AffectsCompleteness
    }
    else {
        Test-CategoryOmissionMarksPartial $Category
    }
    try {
        if (Test-CollectionDeadline) {
            Write-SkippedArtifact $Category $SourcePath 0 'Overall runtime budget reached before file copy' -MarksPartial:$marksPartial
            return $null
        }
        # Preserve the original name in the manifest, but make executable content harder to launch accidentally on the analysis workstation.
        if (($DestinationRelativePath -notmatch '(?i)\.evidence$') -and
            ($DestinationRelativePath -match '(?i)\.(exe|dll|sys|scr|com|pif|cpl|msi|msp|msix|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|url|jar|zip|rar|7z|iso|img|pdf|doc|docx|docm|xls|xlsx|xlsm|xlam|ppt|pptx|pptm|html|htm|chm|rtf|one|onepkg|svg|xps|appref-ms|settingcontent-ms|ahk|py|pyc)$')) {
            $DestinationRelativePath += '.evidence'
        }

        $sourcePathIsLocal = if ($null -ne $SnapshotRecord) {
            Test-LocalEvidencePath $SourcePath -AllowMissingLeaf
        }
        else {
            Test-LocalEvidencePath $SourcePath
        }
        if (-not $sourcePathIsLocal) {
            Write-SkippedArtifact $Category $SourcePath 0 'Non-local, missing, or reparse-path source rejected'
            return $null
        }
        $sourceDisplayPath = [IO.Path]::GetFullPath(
            [Environment]::ExpandEnvironmentVariables($SourcePath.Trim().Trim('"'))
        )
        $copyInputPath = $sourceDisplayPath
        if ($null -ne $SnapshotRecord) {
            $readPlan = Resolve-WinIRArtifactSetReadPath -SourcePath $sourceDisplayPath -SnapshotRecord $SnapshotRecord
            $copyInputPath = [string]$readPlan.ReadPath
            $copySnapshotId = [string]$readPlan.SnapshotId
            $copyConsistencyMode = [string]$readPlan.ConsistencyMode
        }
        if (-not (Test-Path -LiteralPath $copyInputPath -PathType Leaf)) {
            if ($null -ne $SnapshotRecord) {
                throw "Source is absent from the selected VSS snapshot: $sourceDisplayPath"
            }
            Write-SkippedArtifact $Category $sourceDisplayPath 0 'Not found or not a regular file'
            return $null
        }

        # For an artifact set, all byte and metadata reads are intentionally anchored to one snapshot path. The live path remains only the label and a post-copy divergence signal.
        $sourceItem = Get-Item -LiteralPath $copyInputPath -Force
        $sourceProvenance = Get-WinIRFileProvenance -Path $copyInputPath
        if (($sourceItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            Write-SkippedArtifact $Category $sourceDisplayPath $sourceItem.Length 'Reparse-point file skipped'
            return $null
        }
        if ($DestinationRelativePath -notmatch '(?i)\.evidence$') {
            $magicStream = $null
            try {
                $magicStream = New-Object IO.FileStream(
                    $copyInputPath,
                    [IO.FileMode]::Open,
                    [IO.FileAccess]::Read,
                    ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
                )
                if ($magicStream.Length -ge 2) {
                    $firstByte = $magicStream.ReadByte()
                    $secondByte = $magicStream.ReadByte()
                    if (($firstByte -eq 0x4D) -and ($secondByte -eq 0x5A)) {
                        $DestinationRelativePath += '.evidence'
                        $Notes = ($Notes + '; PE/MZ magic detected regardless of extension').Trim([char[]]@(';', ' '))
                    }
                }
            }
            catch {
                Write-Verbose ("PE magic-byte inspection failed; bounded copying continues: {0}" -f $_.Exception.Message)
            }
            finally {
                if ($null -ne $magicStream) {
                    $magicStream.Dispose()
                }
            }
        }

        $sourceKey = $sourceDisplayPath.ToLowerInvariant()
        if ((-not $AllowDuplicateSource) -and $script:CopiedSources.ContainsKey($sourceKey)) {
            Write-SkippedArtifact $Category $sourceDisplayPath $sourceItem.Length 'Duplicate source already collected'
            return $script:CopiedSources[$sourceKey]
        }

        if ($sourceItem.Length -gt $script:MaxFileBytes) {
            Write-SkippedArtifact $Category $sourceDisplayPath $sourceItem.Length ('Exceeds MaxFileMB={0}' -f $MaxFileMB) -MarksPartial:$marksPartial
            return $null
        }

        $maximumCopyBytes = Get-MaximumAdditionalBytes $Category $CategoryLimitBytes $BudgetKey
        if (($sourceItem.Length -gt $maximumCopyBytes) -or
            (-not (Test-CategoryBudget $Category $sourceItem.Length $CategoryLimitBytes $BudgetKey))) {
            Write-SkippedArtifact $Category $sourceDisplayPath $sourceItem.Length 'Total or category collection budget reached' -MarksPartial:$marksPartial
            return $null
        }

        $destination = Get-StagingDestination $DestinationRelativePath
        $destinationKey = $destination.ToLowerInvariant()
        if ($script:RegisteredDestinations.ContainsKey($destinationKey) -or
            (Test-Path -LiteralPath $destination)) {
            $hashAlgorithm = [Security.Cryptography.SHA256]::Create()
            try {
                $sourcePathHashBytes = $hashAlgorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($sourceDisplayPath))
                $sourcePathHash = (($sourcePathHashBytes | Select-Object -First 8 | ForEach-Object { $_.ToString('x2') }) -join '')
            }
            finally {
                $hashAlgorithm.Dispose()
            }
            if ($DestinationRelativePath -match '(?i)\.evidence$') {
                $DestinationRelativePath = $DestinationRelativePath.Substring(0, $DestinationRelativePath.Length - 9) + "_src_$sourcePathHash.evidence"
            }
            else {
                $DestinationRelativePath += "_src_$sourcePathHash"
            }
            $destination = Get-StagingDestination $DestinationRelativePath
            $destinationKey = $destination.ToLowerInvariant()
            if ($script:RegisteredDestinations.ContainsKey($destinationKey) -or
                (Test-Path -LiteralPath $destination)) {
                throw "Unable to create a unique evidence destination for source: $sourceDisplayPath"
            }
        }
        $destinationDirectory = Split-Path -Parent $destination
        if (-not (Test-Path -LiteralPath $destinationDirectory -PathType Container)) {
            New-Item -ItemType Directory -Path $destinationDirectory -Force | Out-Null
        }

        $acquisitionStartUtc = [DateTime]::UtcNow
        $initialSourceLength = [int64]$sourceItem.Length
        $initialSourceLastWriteUtc = $sourceItem.LastWriteTimeUtc
        $destinationCreatedByThisCall = $true
        $copyError = $null
        $copiedBytes = [int64]0
        $copySucceeded = $false
        foreach ($retryDelayMilliseconds in @(0, 250, 750)) {
            if ($retryDelayMilliseconds -gt 0) {
                Start-Sleep -Milliseconds $retryDelayMilliseconds
            }
            try {
                $copyResult = Copy-FileWithSharedRead $copyInputPath $destination $maximumCopyBytes
                $copiedBytes = [int64]$copyResult.Bytes
                $sourceReadSha256 = [string]$copyResult.SourceReadSHA256
                $copySucceeded = $true
                break
            }
            catch {
                $copyError = $_
                if (-not (Test-IsFileLockException $_.Exception)) {
                    throw
                }
            }
        }

        if (($null -eq $SnapshotRecord) -and
            (-not $copySucceeded) -and
            ($null -ne $copyError) -and
            (Test-IsFileLockException $copyError.Exception)) {
            $esentutlExe = Join-Path $script:System32Path 'esentutl.exe'
            if (Test-Path -LiteralPath $esentutlExe -PathType Leaf) {
                $fallbackResult = Invoke-NativeProcess `
                    $esentutlExe `
                    @('/y', $sourceDisplayPath, '/d', $destination, '/o') `
                    120 `
                    $destination `
                    $maximumCopyBytes
                if (($fallbackResult.ExitCode -eq 0) -and
                    (-not $fallbackResult.TimedOut) -and
                    (-not $fallbackResult.DeadlineReached) -and
                    (-not $fallbackResult.OutputLimitExceeded) -and
                    (-not $fallbackResult.CaptureLimitExceeded) -and
                    (-not $fallbackResult.TerminationFailed) -and
                    (Test-Path -LiteralPath $destination -PathType Leaf)) {
                    $copiedBytes = [int64](Get-Item -LiteralPath $destination -Force).Length
                    $copySucceeded = $true
                    $copyConsistencyMode = 'EsentutlLogicalCopy'
                    $Notes = ($Notes + '; copied with esentutl /y after file-lock error').Trim([char[]]@(';', ' '))
                }
            }
        }

        if (($null -eq $SnapshotRecord) -and
            (-not $copySucceeded) -and
            ($null -ne $copyError) -and
            (Test-IsFileLockException $copyError.Exception)) {
            if (Test-Path -LiteralPath $destination -PathType Leaf) {
                Remove-Item -LiteralPath $destination -Force -ErrorAction SilentlyContinue
            }
            $shadowSourcePath = Get-ShadowCopySourcePath $sourceDisplayPath
            if ((-not [string]::IsNullOrWhiteSpace($shadowSourcePath)) -and
                (Test-Path -LiteralPath $shadowSourcePath -PathType Leaf)) {
                $copyResult = Copy-FileWithSharedRead $shadowSourcePath $destination $maximumCopyBytes
                $copiedBytes = [int64]$copyResult.Bytes
                $sourceReadSha256 = [string]$copyResult.SourceReadSHA256
                $copySucceeded = $true
                $copyConsistencyMode = 'VolumeShadowCopy'
                $sourceVolumeRoot = [IO.Path]::GetPathRoot($sourceDisplayPath)
                $sourceVolumeKey = $sourceVolumeRoot.TrimEnd('\').ToLowerInvariant()
                $shadowRecord = if ($script:ShadowCopies.ContainsKey($sourceVolumeKey)) {
                    $script:ShadowCopies[$sourceVolumeKey]
                }
                else {
                    $null
                }
                if ($null -ne $shadowRecord) {
                    $copySnapshotId = [string]$shadowRecord.ShadowId
                }
                $Notes = ($Notes + '; copied from collector-created VSS snapshot after file-lock error').Trim([char[]]@(';', ' '))
                Write-VssOperation 'Copy' $sourceVolumeRoot $copySnapshotId $(if ($null -ne $shadowRecord) { [string]$shadowRecord.DeviceObject } else { '' }) $sourceDisplayPath 'Success' $shadowSourcePath
            }
        }

        if (-not $copySucceeded) {
            if ($null -ne $copyError) {
                throw $copyError
            }
            throw "Unable to copy source file: $sourceDisplayPath"
        }
        $acquisitionEndUtc = [DateTime]::UtcNow
        $destinationItem = Get-Item -LiteralPath $destination -Force
        if ($copiedBytes -ne $destinationItem.Length) {
            throw "Copied byte count mismatch: expected $copiedBytes, found $($destinationItem.Length)."
        }
        if ($destinationItem.Length -gt $script:MaxFileBytes) {
            Remove-Item -LiteralPath $destination -Force
            Write-SkippedArtifact $Category $sourceDisplayPath $destinationItem.Length 'Copied output exceeded hard per-file limit and was removed' -MarksPartial:$marksPartial
            return $null
        }

        [IO.File]::SetCreationTimeUtc($destination, $sourceItem.CreationTimeUtc)
        [IO.File]::SetLastWriteTimeUtc($destination, $sourceItem.LastWriteTimeUtc)
        [IO.File]::SetLastAccessTimeUtc($destination, $sourceItem.LastAccessTimeUtc)

        $sha256 = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash
        $hashRelationship = if ([string]::IsNullOrWhiteSpace($sourceReadSha256)) {
            'SourceReadHashUnavailable'
        }
        elseif ($sourceReadSha256 -eq $sha256) {
            'Match'
        }
        else {
            throw "Source-read SHA-256 does not match the collected file SHA-256 for $sourceDisplayPath."
        }
        $finalSourceLength = $initialSourceLength
        $sourceChangedDuringCopy = $false
        try {
            $finalSourceItem = Get-Item -LiteralPath $sourceDisplayPath -Force -ErrorAction Stop
            $finalSourceLength = [int64]$finalSourceItem.Length
            $sourceChangedDuringCopy = (($finalSourceLength -ne $initialSourceLength) -or
                ($finalSourceItem.LastWriteTimeUtc -ne $initialSourceLastWriteUtc))
        }
        catch {
            $sourceChangedDuringCopy = $true
        }
        $effectiveConsistencyMode = if ($sourceChangedDuringCopy) {
            $copyConsistencyMode + ';LiveSourceChangedDuringCopy'
        }
        else {
            $copyConsistencyMode
        }
        $relativeDestination = $destination.Substring($script:StagingRoot.TrimEnd('\').Length).TrimStart('\')
        Add-RegisteredBytes $Category $destination $destinationItem.Length $sha256 $BudgetKey
        $script:CopiedSources[$sourceKey] = $relativeDestination
        $script:CollectedHashes[$relativeDestination.ToLowerInvariant()] = $sha256

        Write-TsvLine $script:ManifestWriter @(
            $acquisitionEndUtc.ToString('o'),
            $acquisitionStartUtc.ToString('o'),
            $acquisitionEndUtc.ToString('o'),
            $Category,
            $sourceDisplayPath,
            $relativeDestination,
            $destinationItem.Length,
            $initialSourceLength,
            $finalSourceLength,
            $sourceChangedDuringCopy,
            $sourceItem.CreationTimeUtc.ToString('o'),
            $sourceItem.LastWriteTimeUtc.ToString('o'),
            $sourceItem.LastAccessTimeUtc.ToString('o'),
            $sha256,
            'Collected',
            $Notes,
            $ArtifactSetId,
            $copySnapshotId,
            $effectiveConsistencyMode,
            $(if ($null -ne $sourceProvenance) { $sourceProvenance.VolumeSerialNumber } else { '' }),
            $(if ($null -ne $sourceProvenance) { $sourceProvenance.FileId } else { '' }),
            $(if ($null -ne $sourceProvenance) { $sourceProvenance.FileSystem } else { '' }),
            $(if ($null -ne $sourceProvenance) { $sourceProvenance.LinkCount } else { 0 }),
            $(if ($null -ne $sourceProvenance) { $sourceProvenance.ChangeTimeUtc } else { '' }),
            $(if ($null -ne $sourceProvenance) { $sourceProvenance.Owner } else { '' }),
            $(if ($null -ne $sourceProvenance) { $sourceProvenance.SddlSHA256 } else { '' }),
            $sourceReadSha256,
            $hashRelationship
        )
        $script:ManifestCount++
        if ($null -ne $sourceProvenance) {
            Write-TsvLine $script:FileProvenanceWriter @(
                [DateTime]::UtcNow.ToString('o'),
                $sourceDisplayPath,
                $relativeDestination,
                $ArtifactSetId,
                $copySnapshotId,
                $effectiveConsistencyMode,
                $sourceProvenance.FileSystem,
                $sourceProvenance.VolumeSerialNumber,
                $sourceProvenance.FileId,
                $sourceProvenance.IdentityMethod,
                $sourceProvenance.LinkCount,
                $sourceProvenance.CreationTimeUtc,
                $sourceProvenance.ChangeTimeUtc,
                $sourceProvenance.LastWriteTimeUtc,
                $sourceProvenance.LastAccessTimeUtc,
                $sourceProvenance.Attributes,
                $sourceProvenance.NativeAttributes,
                $sourceProvenance.IsSparseFile,
                $sourceProvenance.IsReparsePoint,
                $sourceProvenance.IsCompressed,
                $sourceProvenance.IsEncrypted,
                $sourceProvenance.ReparseTag,
                $sourceProvenance.Owner,
                $sourceProvenance.Sddl,
                $sourceProvenance.SddlSHA256,
                @($sourceProvenance.Streams).Count,
                (@($sourceProvenance.MetadataErrors) -join ';')
            )
            foreach ($sourceStreamRecord in @($sourceProvenance.Streams)) {
                if ([string]$sourceStreamRecord.Stream -in @(':$DATA', '::$DATA')) {
                    Write-TsvLine $script:NtfsStreamWriter @(
                        [DateTime]::UtcNow.ToString('o'),
                        $sourceDisplayPath,
                        $relativeDestination,
                        $ArtifactSetId,
                        $sourceStreamRecord.Stream,
                        $sourceStreamRecord.Length,
                        'MainDataStreamCollected',
                        $relativeDestination,
                        $sha256,
                        ''
                    )
                }
                else {
                    [void](Copy-WinIRAlternateDataStream -SourcePath $sourceDisplayPath -ReadPath $copyInputPath -MainDestinationRelativePath $relativeDestination -StreamName ([string]$sourceStreamRecord.Stream) -StreamLength ([int64]$sourceStreamRecord.Length) -ArtifactSetId $ArtifactSetId -SnapshotId $copySnapshotId -ConsistencyMode $effectiveConsistencyMode -SourceProvenance $sourceProvenance -AffectsCompleteness $marksPartial)
                }
            }
        }
        $copiedSourceId = Get-WinIRStableId 'source' ('artifact|{0}|{1}' -f $Category, $sourceDisplayPath) 24
        [void](Register-SourceCoverage -SourceId $copiedSourceId -CollectorId $Category -State 'Collected' -Target $sourceDisplayPath -Required:$marksPartial -Discovered 1 -Attempted 1 -Collected 1 -Bytes $destinationItem.Length -SnapshotId $copySnapshotId -ConsistencyMode $effectiveConsistencyMode -Message $Notes)
        return $relativeDestination
    }
    catch {
        $copyErrorRecord = $_
        try {
            if ($destinationCreatedByThisCall -and
                (-not [string]::IsNullOrWhiteSpace($destination)) -and
                (Test-Path -LiteralPath $destination -PathType Leaf)) {
                Remove-Item -LiteralPath $destination -Force -ErrorAction SilentlyContinue
            }
        }
        catch {
            Write-Verbose ("Cleanup after a failed forensic copy also failed: {0}" -f $_.Exception.Message)
        }
        $failureClass = Get-CollectionFailureClass $copyErrorRecord
        if ((-not $marksPartial) -and ($failureClass -in @('AccessDenied', 'Unavailable'))) {
            Write-SkippedArtifact $Category $SourcePath 0 ("Supplemental source could not be copied; FailureClass={0}; Message={1}" -f $failureClass, $copyErrorRecord.Exception.Message)
        }
        else {
            Write-CollectionError 'Copy-ForensicFile' $SourcePath $copyErrorRecord -MarksPartial:$marksPartial
        }
        $failedCopySourceId = Get-WinIRStableId 'source' ('artifact|{0}|{1}' -f $Category, $SourcePath) 24
        [void](Register-SourceCoverage -SourceId $failedCopySourceId -CollectorId $Category -State 'Failed' -Target $SourcePath -Required:$marksPartial -Attempted 1 -ErrorIds ([string]$copyErrorRecord.FullyQualifiedErrorId) -Message $copyErrorRecord.Exception.Message)
        return $null
    }
}

function Copy-WinIRAlternateDataStream {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcePath,

        [Parameter(Mandatory = $true)]
        [string]$ReadPath,

        [Parameter(Mandatory = $true)]
        [string]$MainDestinationRelativePath,

        [Parameter(Mandatory = $true)]
        [string]$StreamName,

        [long]$StreamLength,

        [string]$ArtifactSetId = '',

        [string]$SnapshotId = '',

        [string]$ConsistencyMode = 'LiveSharedRead',

        [AllowNull()]$SourceProvenance = $null,

        [bool]$AffectsCompleteness = $true
    )

    $streamSourceLabel = $SourcePath + ':' + $StreamName
    if ($StreamLength -eq 0) {
        Write-TsvLine $script:NtfsStreamWriter @(
            [DateTime]::UtcNow.ToString('o'), $SourcePath, $MainDestinationRelativePath,
            $ArtifactSetId, $StreamName, 0, 'Empty', '', '', 'Alternate stream exists but is empty'
        )
        return $true
    }
    if (($StreamLength -lt 0) -or
        ($StreamLength -gt $script:MaxFileBytes) -or
        (($script:AlternateDataStreamBytes + $StreamLength) -gt $script:MaxAlternateDataStreamBytes) -or
        (-not (Test-CategoryBudget 'NTFSStreams' $StreamLength $script:MaxAlternateDataStreamBytes))) {
        Write-TsvLine $script:NtfsStreamWriter @(
            [DateTime]::UtcNow.ToString('o'), $SourcePath, $MainDestinationRelativePath,
            $ArtifactSetId, $StreamName, $StreamLength, 'Bounded', '', '',
            'Alternate stream body exceeded the per-stream or aggregate ADS budget'
        )
        $adsBoundedSourceId = Get-WinIRStableId 'source' ('ads|{0}|{1}' -f $SourcePath, $StreamName) 24
        [void](Register-SourceCoverage -SourceId $adsBoundedSourceId -CollectorId 'NTFSStreams' -State 'Bounded' -Target $streamSourceLabel -Required:$AffectsCompleteness -Discovered 1 -Attempted 0 -ConsistencyMode $ConsistencyMode -Message 'Alternate stream body exceeded the ADS budget')
        if ($AffectsCompleteness) {
            $script:PartialCollection = $true
        }
        return $false
    }

    $sourceId = Get-WinIRStableId 'stream-owner' $SourcePath 24
    $streamId = Get-WinIRStableId 'stream' ($SourcePath + '|' + $StreamName) 24
    $safeStreamName = Get-SafeFileName $StreamName
    $destinationRelativePath = "14_NTFS\AlternateDataStreams\$sourceId\${safeStreamName}_${streamId}.ads.evidence"
    $destinationPath = Get-StagingDestination $destinationRelativePath
    $destinationDirectory = Split-Path -Parent $destinationPath
    if (-not (Test-Path -LiteralPath $destinationDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $destinationDirectory -Force | Out-Null
    }
    $streamReadPath = $ReadPath + ':' + $StreamName
    try {
        $maximumBytes = Get-MaximumAdditionalBytes 'NTFSStreams' $script:MaxAlternateDataStreamBytes
        $copyResult = Copy-FileWithSharedRead $streamReadPath $destinationPath $maximumBytes
        $destinationItem = Get-Item -LiteralPath $destinationPath -Force
        if ([int64]$copyResult.Bytes -ne [int64]$destinationItem.Length) {
            throw 'Alternate stream byte count differs from the collected stream body.'
        }
        $sha256 = (Get-FileHash -LiteralPath $destinationPath -Algorithm SHA256).Hash
        if ([string]$copyResult.SourceReadSHA256 -ne $sha256) {
            throw 'Alternate stream source-read hash differs from the collected stream body hash.'
        }
        $script:AlternateDataStreamBytes += [int64]$destinationItem.Length
        Add-RegisteredBytes 'NTFSStreams' $destinationPath $destinationItem.Length $sha256
        Write-TsvLine $script:ManifestWriter @(
            [DateTime]::UtcNow.ToString('o'),
            [DateTime]::UtcNow.ToString('o'),
            [DateTime]::UtcNow.ToString('o'),
            'NTFSStreams',
            $streamSourceLabel,
            $destinationRelativePath,
            $destinationItem.Length,
            $StreamLength,
            $StreamLength,
            $false,
            $(if ($null -ne $SourceProvenance) { $SourceProvenance.CreationTimeUtc } else { '' }),
            $(if ($null -ne $SourceProvenance) { $SourceProvenance.LastWriteTimeUtc } else { '' }),
            $(if ($null -ne $SourceProvenance) { $SourceProvenance.LastAccessTimeUtc } else { '' }),
            $sha256,
            'Collected',
            'NTFS alternate data stream body preserved as inert evidence',
            $ArtifactSetId,
            $SnapshotId,
            $ConsistencyMode,
            $(if ($null -ne $SourceProvenance) { $SourceProvenance.VolumeSerialNumber } else { '' }),
            $(if ($null -ne $SourceProvenance) { $SourceProvenance.FileId } else { '' }),
            $(if ($null -ne $SourceProvenance) { $SourceProvenance.FileSystem } else { '' }),
            $(if ($null -ne $SourceProvenance) { $SourceProvenance.LinkCount } else { 0 }),
            $(if ($null -ne $SourceProvenance) { $SourceProvenance.ChangeTimeUtc } else { '' }),
            $(if ($null -ne $SourceProvenance) { $SourceProvenance.Owner } else { '' }),
            $(if ($null -ne $SourceProvenance) { $SourceProvenance.SddlSHA256 } else { '' }),
            $copyResult.SourceReadSHA256,
            'Match'
        )
        $script:ManifestCount++
        Write-TsvLine $script:NtfsStreamWriter @(
            [DateTime]::UtcNow.ToString('o'), $SourcePath, $MainDestinationRelativePath,
            $ArtifactSetId, $StreamName, $StreamLength, 'Collected',
            $destinationRelativePath, $sha256, 'Alternate stream body preserved as inert evidence'
        )
        $adsSourceId = Get-WinIRStableId 'source' ('ads|{0}|{1}' -f $SourcePath, $StreamName) 24
        [void](Register-SourceCoverage -SourceId $adsSourceId -CollectorId 'NTFSStreams' -State 'Collected' -Target $streamSourceLabel -Required:$AffectsCompleteness -Discovered 1 -Attempted 1 -Collected 1 -Bytes $destinationItem.Length -SnapshotId $SnapshotId -ConsistencyMode $ConsistencyMode)
        return $true
    }
    catch {
        $adsErrorRecord = $_
        if (Test-Path -LiteralPath $destinationPath -PathType Leaf) {
            Remove-Item -LiteralPath $destinationPath -Force -ErrorAction SilentlyContinue
        }
        Write-TsvLine $script:NtfsStreamWriter @(
            [DateTime]::UtcNow.ToString('o'), $SourcePath, $MainDestinationRelativePath,
            $ArtifactSetId, $StreamName, $StreamLength, 'Failed', '', '', $adsErrorRecord.Exception.Message
        )
        Write-CollectionError 'NTFSStreams' $streamSourceLabel $adsErrorRecord -MarksPartial:$AffectsCompleteness -AnalyticalImpact 'An existing alternate data stream body could not be preserved'
        return $false
    }
}

function Copy-ForensicArtifactSet {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourceRoot,

        [Parameter(Mandatory = $true)]
        [string]$DestinationRelativeRoot,

        [Parameter(Mandatory = $true)]
        [string]$Category,

        [Parameter(Mandatory = $true)]
        [string]$LogicalName,

        [Parameter(Mandatory = $true)]
        [string[]]$MemberNames,

        [string[]]$RequiredMemberNames = @(),

        [string]$Notes = '',

        [long]$CategoryLimitBytes = 0,

        [Nullable[bool]]$AffectsCompleteness = $null,

        [string]$AnalyticalImpact = ''
    )

    if (($RequiredMemberNames.Count -eq 0) -and ($MemberNames.Count -gt 0)) {
        $RequiredMemberNames = @($MemberNames[0])
    }
    $marksPartial = if ($PSBoundParameters.ContainsKey('AffectsCompleteness')) {
        [bool]$AffectsCompleteness
    }
    else {
        Test-CategoryOmissionMarksPartial $Category
    }
    $descriptor = New-WinIRArtifactSetDescriptor -RunId $script:RunId -CollectorId $Category -LogicalName $LogicalName -SourceRoot $SourceRoot -RequestedMembers $MemberNames
    $descriptor.AcquisitionStartUtc = [DateTime]::UtcNow.ToString('o')
    $missingMembers = New-Object 'System.Collections.Generic.List[string]'
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $existingMembers = New-Object 'System.Collections.Generic.List[object]'
    $collectedMembers = New-Object 'System.Collections.Generic.List[string]'
    $collectedBytes = [int64]0

    if ((-not (Test-LocalEvidencePath $SourceRoot)) -or
        (-not (Test-Path -LiteralPath $SourceRoot -PathType Container))) {
        $descriptor.State = 'NotApplicable'
        foreach ($memberName in @($MemberNames)) {
            $missingMembers.Add($memberName)
        }
    }
    else {
        foreach ($memberName in @($MemberNames)) {
            $memberPath = Join-Path $SourceRoot $memberName
            if (Test-Path -LiteralPath $memberPath -PathType Leaf) {
                $existingMembers.Add([PSCustomObject]@{
                    Name = $memberName
                    Path = $memberPath
                    Required = ($memberName -in $RequiredMemberNames)
                })
            }
            else {
                $missingMembers.Add($memberName)
            }
        }
        $descriptor.Discovered = $existingMembers.Count

        $snapshotRecord = $null
        if (($existingMembers.Count -gt 0) -and $script:VssFallbackEnabled) {
            $snapshotRecord = Get-OrCreateShadowCopy $existingMembers[0].Path
        }
        if ($null -ne $snapshotRecord) {
            $descriptor.SnapshotId = [string]$snapshotRecord.ShadowId
            $descriptor.ConsistencyMode = 'VolumeShadowCopy'
        }
        else {
            $descriptor.ConsistencyMode = 'LiveBoundedWindow'
        }

        foreach ($member in $existingMembers) {
            if (Test-CollectionDeadline) {
                $errors.Add('Overall runtime budget reached before all artifact-set members were attempted.')
                break
            }
            $descriptor.Attempted++
            $destinationRelativePath = Join-Path $DestinationRelativeRoot $member.Name
            $collectedRelativePath = Copy-ForensicFile -SourcePath $member.Path -DestinationRelativePath $destinationRelativePath -Category $Category -Notes $Notes -CategoryLimitBytes $CategoryLimitBytes -AffectsCompleteness ([bool]($marksPartial -and $member.Required)) -ArtifactSetId $descriptor.ArtifactSetId -SnapshotRecord $snapshotRecord -ConsistencyMode $descriptor.ConsistencyMode
            if (-not [string]::IsNullOrWhiteSpace([string]$collectedRelativePath)) {
                $collectedMembers.Add($member.Name)
                $descriptor.Collected++
                $collectedPath = Join-Path $script:StagingRoot $collectedRelativePath
                if (Test-Path -LiteralPath $collectedPath -PathType Leaf) {
                    $collectedBytes += [int64](Get-Item -LiteralPath $collectedPath -Force).Length
                }
            }
            else {
                $errors.Add("Member collection failed or was bounded: $($member.Name)")
            }
        }

        $requiredPresent = @($RequiredMemberNames | Where-Object { $_ -in @($existingMembers | ForEach-Object { $_.Name }) })
        $requiredCollected = @($RequiredMemberNames | Where-Object { $_ -in $collectedMembers })
        if ((Test-CollectionDeadline) -and ($descriptor.Attempted -lt $descriptor.Discovered)) {
            $descriptor.State = 'Bounded'
        }
        elseif ($requiredPresent.Count -eq 0) {
            $descriptor.State = 'Empty'
        }
        elseif ($requiredCollected.Count -ne $RequiredMemberNames.Count) {
            $descriptor.State = 'Failed'
        }
        elseif ($errors.Count -gt 0) {
            $descriptor.State = 'Failed'
        }
        else {
            $descriptor.State = 'Collected'
        }
    }

    $descriptor.Bytes = $collectedBytes
    $descriptor.MissingMembers = $missingMembers.ToArray()
    $descriptor.Errors = $errors.ToArray()
    $descriptor.AcquisitionEndUtc = [DateTime]::UtcNow.ToString('o')
    $script:ArtifactSetRows.Add($descriptor)
    Write-TsvLine $script:ArtifactSetWriter @(
        $descriptor.ArtifactSetId,
        $descriptor.CollectorId,
        $descriptor.LogicalName,
        $descriptor.SourceRoot,
        $descriptor.SnapshotId,
        $descriptor.ConsistencyMode,
        $descriptor.AcquisitionStartUtc,
        $descriptor.AcquisitionEndUtc,
        $descriptor.State,
        (@($descriptor.RequestedMembers) -join ';'),
        $descriptor.Discovered,
        $descriptor.Attempted,
        $descriptor.Collected,
        $descriptor.Bytes,
        (@($descriptor.MissingMembers) -join ';'),
        (@($descriptor.Errors) -join ';')
    )
    $artifactSetSourceId = Get-WinIRStableId 'source' ('artifact-set|{0}' -f $descriptor.ArtifactSetId) 24
    [void](Register-SourceCoverage -SourceId $artifactSetSourceId -CollectorId $Category -State $descriptor.State -Target $descriptor.SourceRoot -Required:$marksPartial -Discovered $descriptor.Discovered -Attempted $descriptor.Attempted -Collected $descriptor.Collected -Bytes $descriptor.Bytes -SnapshotId $descriptor.SnapshotId -ConsistencyMode $descriptor.ConsistencyMode -Message ((@($descriptor.Errors) + @($descriptor.MissingMembers)) -join ';') -AnalyticalImpact $AnalyticalImpact)
    return $descriptor
}

function Register-GeneratedFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$Category,

        [string]$Notes = '',

        [long]$CategoryLimitBytes = 0
    )

    try {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            Write-SkippedArtifact $Category $Path 0 'Generated evidence disappeared before registration' -MarksPartial:(Test-CategoryOmissionMarksPartial $Category)
            return $false
        }
        $item = Get-Item -LiteralPath $Path -Force
        if ($item.Length -gt $script:MaxFileBytes) {
            Write-SkippedArtifact $Category $Path $item.Length 'Generated file exceeded hard per-file limit and was removed' -MarksPartial:(Test-CategoryOmissionMarksPartial $Category)
            Remove-Item -LiteralPath $Path -Force
            return $false
        }
        if (-not (Test-CategoryBudget $Category $item.Length $CategoryLimitBytes)) {
            Write-SkippedArtifact $Category $Path $item.Length 'Generated file exceeded total or category budget and was removed' -MarksPartial:(Test-CategoryOmissionMarksPartial $Category)
            Remove-Item -LiteralPath $Path -Force
            return $false
        }
        $sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
        $relativeDestination = $item.FullName.Substring($script:StagingRoot.TrimEnd('\').Length).TrimStart('\')
        Add-RegisteredBytes $Category $item.FullName $item.Length $sha256
        Write-TsvLine $script:ManifestWriter @(
            [DateTime]::UtcNow.ToString('o'),
            '',
            '',
            $Category,
            '[generated]',
            $relativeDestination,
            $item.Length,
            '',
            '',
            '',
            $item.CreationTimeUtc.ToString('o'),
            $item.LastWriteTimeUtc.ToString('o'),
            $item.LastAccessTimeUtc.ToString('o'),
            $sha256,
            'Generated',
            $Notes,
            '',
            '',
            'GeneratedLiveSnapshot',
            '',
            '',
            '',
            0,
            '',
            '',
            '',
            '',
            'Generated'
        )
        $script:ManifestCount++
        $generatedSourceId = Get-WinIRStableId 'source' ('generated|{0}|{1}' -f $Category, $relativeDestination) 24
        $generatedState = if ($item.Length -eq 0) { 'Empty' } else { 'Collected' }
        [void](Register-SourceCoverage -SourceId $generatedSourceId -CollectorId $Category -State $generatedState -Target $relativeDestination -Required:(Test-CategoryOmissionMarksPartial $Category) -Discovered 1 -Attempted 1 -Collected 1 -Bytes $item.Length -ConsistencyMode 'GeneratedLiveSnapshot' -Message $Notes)
        return $true
    }
    catch {
        Write-CollectionError 'Register-GeneratedFile' $Path $_ -MarksPartial:(Test-CategoryOmissionMarksPartial $Category)
        return $false
    }
}

function Write-TextArtifact {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RelativePath,

        [Parameter(Mandatory = $true)]
        [scriptblock]$ScriptBlock,

        [Parameter(Mandatory = $true)]
        [string]$Category,

        [string]$Notes = ''
    )

    $destination = Get-StagingDestination $RelativePath
    $writer = $null
    $truncated = $false
    $lineTruncated = $false
    try {
        $parent = Split-Path -Parent $destination
        if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        $writer = New-Object IO.StreamWriter($destination, $false, $utf8Bom)
        $writer.AutoFlush = $true
        try {
            & $ScriptBlock 2>&1 |
                Out-String -Stream -Width 8192 |
                ForEach-Object {
                    $line = [string]$_
                    if ($line.Length -gt 65536) {
                        $line = $line.Substring(0, 65536) + '...[LINE_TRUNCATED]'
                        $lineTruncated = $true
                    }
                    if ($writer.BaseStream.Length -ge ($script:MaxFileBytes - 131072)) {
                        $writer.WriteLine('TRUNCATED: generated text reached the configured per-file byte limit.')
                        $truncated = $true
                        throw (New-Object OperationCanceledException('__FORENSIC_TEXT_BYTE_LIMIT__'))
                    }
                    $writer.WriteLine($line)
                }
        }
        catch {
            if (-not $truncated) {
                throw
            }
        }
        $writer.Dispose()
        $writer = $null
        if ($truncated) {
            Write-SkippedArtifact $Category $RelativePath 0 'Generated text was truncated at the per-file byte limit' -MarksPartial:(Test-CategoryOmissionMarksPartial $Category)
        }
        if ($lineTruncated) {
            Write-SkippedArtifact $Category $RelativePath 0 'Generated text contained line(s) truncated at 65536 characters' -MarksPartial:(Test-CategoryOmissionMarksPartial $Category)
        }
        [void](Register-GeneratedFile $destination $Category $Notes)
    }
    catch {
        Write-CollectionError 'Write-TextArtifact' $RelativePath $_ -MarksPartial:(Test-CategoryOmissionMarksPartial $Category)
    }
    finally {
        if ($null -ne $writer) {
            $writer.Dispose()
        }
    }
}

function Export-CsvArtifact {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RelativePath,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$InputObject,

        [Parameter(Mandatory = $true)]
        [string]$Category,

        [string]$Notes = ''
    )

    $destination = Get-StagingDestination $RelativePath
    $writer = $null
    $truncated = $false
    $lineTruncated = $false
    try {
        $parent = Split-Path -Parent $destination
        if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        $writer = New-Object IO.StreamWriter($destination, $false, $utf8Bom)
        $writer.AutoFlush = $true
        try {
            @($InputObject) |
                ConvertTo-Csv -NoTypeInformation |
                ForEach-Object {
                    $line = [string]$_
                    if ($line.Length -gt 65536) {
                        $line = $line.Substring(0, 65536) + '...[LINE_TRUNCATED]"'
                        $lineTruncated = $true
                    }
                    if ($writer.BaseStream.Length -ge ($script:MaxFileBytes - 131072)) {
                        $writer.WriteLine('"TRUNCATED: generated CSV reached the configured per-file byte limit."')
                        $truncated = $true
                        throw (New-Object OperationCanceledException('__FORENSIC_CSV_BYTE_LIMIT__'))
                    }
                    $writer.WriteLine($line)
                }
        }
        catch {
            if (-not $truncated) {
                throw
            }
        }
        $writer.Dispose()
        $writer = $null
        if ($truncated) {
            Write-SkippedArtifact $Category $RelativePath 0 'Generated CSV was truncated at the per-file byte limit' -MarksPartial:(Test-CategoryOmissionMarksPartial $Category)
        }
        if ($lineTruncated) {
            Write-SkippedArtifact $Category $RelativePath 0 'Generated CSV contained line(s) truncated at 65536 characters' -MarksPartial:(Test-CategoryOmissionMarksPartial $Category)
        }
        [void](Register-GeneratedFile $destination $Category $Notes)
    }
    catch {
        Write-CollectionError 'Export-CsvArtifact' $RelativePath $_ -MarksPartial:(Test-CategoryOmissionMarksPartial $Category)
    }
    finally {
        if ($null -ne $writer) {
            $writer.Dispose()
        }
    }
}

function Export-ClixmlArtifact {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RelativePath,

        [Parameter(Mandatory = $true)]
        [AllowNull()]
        $InputObject,

        [Parameter(Mandatory = $true)]
        [string]$Category,

        [string]$Notes = ''
    )

    $destination = Get-StagingDestination $RelativePath
    try {
        $parent = Split-Path -Parent $destination
        if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        $serializedXml = [Management.Automation.PSSerializer]::Serialize($InputObject, 6)
        $serializedBytes = $utf8Bom.GetByteCount($serializedXml)
        if ($serializedBytes -gt $script:MaxNativeTextBytes) {
            Write-SkippedArtifact $Category $RelativePath $serializedBytes 'CLIXML serialization exceeded the bounded text limit and was not written' -MarksPartial:(Test-CategoryOmissionMarksPartial $Category)
            return
        }
        [IO.File]::WriteAllText($destination, $serializedXml, $utf8Bom)
        [void](Register-GeneratedFile $destination $Category $Notes)
    }
    catch {
        Write-CollectionError 'Export-ClixmlArtifact' $RelativePath $_ -MarksPartial:(Test-CategoryOmissionMarksPartial $Category)
    }
}

function ConvertTo-ProcessArgument {
    param(
        [AllowNull()]
        [string]$Argument
    )

    return ConvertTo-WinIRProcessArgument $Argument
}

function Invoke-NativeProcess {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [string[]]$Arguments = @(),

        [int]$TimeoutSeconds = 60,

        [string]$MonitoredOutputPath = '',

        [long]$MonitoredOutputLimitBytes = 0
    )

    $result = [ordered]@{
        FilePath = $FilePath
        Arguments = ($Arguments -join ' ')
        ExitCode = $null
        TimedOut = $false
        OutputLimitExceeded = $false
        CaptureLimitExceeded = $false
        CaptureTruncated = $false
        DeadlineReached = $false
        TerminationFailed = $false
        JobAssigned = $false
        JobProcessId = $null
        JobTerminationAttempted = $false
        JobTerminationReason = ''
        JobProcessIdsBeforeTermination = ''
        JobActiveProcessesAfterTermination = $null
        ResidualProcessIds = ''
        StdOut = ''
        StdErr = ''
    }

    $process = $null
    $stdoutPath = ''
    $stderrPath = ''
    $stdoutCopyStream = $null
    $stderrCopyStream = $null
    $stdoutCopyTask = $null
    $stderrCopyTask = $null
    try {
        $resolvedExecutable = [IO.Path]::GetFullPath($FilePath)
        if (-not (Test-TrustedSystemExecutable $resolvedExecutable)) {
            throw "Native executable is not a valid Microsoft-signed file in the trusted local System32 directory: $FilePath"
        }

        $script:NativeSequence++
        $nativeTempRoot = Get-StagingDestination '99_Logs\NativeTemp'
        if (-not (Test-Path -LiteralPath $nativeTempRoot -PathType Container)) {
            New-Item -ItemType Directory -Path $nativeTempRoot -Force | Out-Null
        }
        $nativeToken = '{0:D6}_{1}' -f $script:NativeSequence, ([Guid]::NewGuid().ToString('N').Substring(0, 8))
        $stdoutPath = Join-Path $nativeTempRoot ($nativeToken + '.stdout.tmp')
        $stderrPath = Join-Path $nativeTempRoot ($nativeToken + '.stderr.tmp')
        $argumentText = (($Arguments | ForEach-Object { ConvertTo-ProcessArgument $_ }) -join ' ')
        $result.Arguments = $argumentText

        $commandLine = ConvertTo-ProcessArgument $resolvedExecutable
        if (-not [string]::IsNullOrWhiteSpace($argumentText)) {
            $commandLine += ' ' + $argumentText
        }
        $process = Start-WinIRJobProcess `
            -ApplicationPath $resolvedExecutable `
            -CommandLine $commandLine `
            -WorkingDirectory ([IO.Path]::GetDirectoryName($resolvedExecutable))
        $result.JobAssigned = $true
        $result.JobProcessId = [int]$process.ProcessId
        $stdoutCopyStream = New-Object IO.FileStream(
            $stdoutPath,
            [IO.FileMode]::Create,
            [IO.FileAccess]::Write,
            [IO.FileShare]::Read
        )
        $stderrCopyStream = New-Object IO.FileStream(
            $stderrPath,
            [IO.FileMode]::Create,
            [IO.FileAccess]::Write,
            [IO.FileShare]::Read
        )
        $stdoutCopyTask = $process.StandardOutput.CopyToAsync($stdoutCopyStream)
        $stderrCopyTask = $process.StandardError.CopyToAsync($stderrCopyStream)

        $startedUtc = [DateTime]::UtcNow
        while ([uint32]$process.ActiveProcessCount -gt 0) {
            if (([DateTime]::UtcNow - $startedUtc).TotalSeconds -ge $TimeoutSeconds) {
                $result.TimedOut = $true
                break
            }
            if (Test-CollectionDeadline) {
                $result.DeadlineReached = $true
                break
            }

            $nativeTextBytes = [int64]0
            foreach ($capturePath in @($stdoutPath, $stderrPath)) {
                if (Test-Path -LiteralPath $capturePath -PathType Leaf) {
                    $nativeTextBytes += [int64](Get-Item -LiteralPath $capturePath -Force).Length
                }
            }
            if ($nativeTextBytes -gt $script:MaxNativeTextBytes) {
                $result.CaptureLimitExceeded = $true
                break
            }
            if ((-not [string]::IsNullOrWhiteSpace($MonitoredOutputPath)) -and
                (Test-Path -LiteralPath $MonitoredOutputPath -PathType Leaf)) {
                $monitoredLength = [int64](Get-Item -LiteralPath $MonitoredOutputPath -Force).Length
                $effectiveOutputLimit = if ($MonitoredOutputLimitBytes -gt 0) {
                    [Math]::Min($script:MaxFileBytes, $MonitoredOutputLimitBytes)
                }
                else {
                    $script:MaxFileBytes
                }
                if ($monitoredLength -gt $effectiveOutputLimit) {
                    $result.OutputLimitExceeded = $true
                    break
                }
            }
            Start-Sleep -Milliseconds 200
        }

        if ([uint32]$process.ActiveProcessCount -gt 0) {
            $result.JobTerminationAttempted = $true
            if ($result.TimedOut) {
                $result.JobTerminationReason = 'Timeout'
            }
            elseif ($result.DeadlineReached) {
                $result.JobTerminationReason = 'CollectionDeadline'
            }
            elseif ($result.CaptureLimitExceeded) {
                $result.JobTerminationReason = 'CaptureLimit'
            }
            elseif ($result.OutputLimitExceeded) {
                $result.JobTerminationReason = 'OutputLimit'
            }
            else {
                $result.JobTerminationReason = 'Watchdog'
            }
            $termination = Stop-WinIRJobProcess -JobProcess $process -WaitMilliseconds 5000
            $result.JobProcessIdsBeforeTermination = @($termination.ProcessIdsBeforeTermination) -join ','
            $result.JobActiveProcessesAfterTermination = [uint32]$termination.ActiveProcessCountAfterTermination
            $result.ResidualProcessIds = @($termination.ResidualProcessIds) -join ','
            if (-not $termination.Success) {
                $result.TerminationFailed = $true
                $script:NativeTerminationFailure = $true
                if (-not [string]::IsNullOrWhiteSpace([string]$termination.Error)) {
                    $result.StdErr = 'Job termination error: ' + [string]$termination.Error
                }
            }
        }
        else {
            $result.JobActiveProcessesAfterTermination = [uint32]0
        }
        if ($process.ParentHasExited) {
            $result.ExitCode = [int]$process.ExitCode
        }

        foreach ($copyTask in @($stdoutCopyTask, $stderrCopyTask)) {
            if (($null -ne $copyTask) -and (-not $copyTask.Wait(5000))) {
                $result.CaptureTruncated = $true
                $result.CaptureLimitExceeded = $true
            }
        }
        foreach ($copyStreamName in @('stdoutCopyStream', 'stderrCopyStream')) {
            $copyStream = Get-Variable -Name $copyStreamName -ValueOnly
            if ($null -ne $copyStream) {
                $copyStream.Flush()
                $copyStream.Dispose()
                Set-Variable -Name $copyStreamName -Value $null
            }
        }

        $finalNativeTextBytes = [int64]0
        foreach ($capturePath in @($stdoutPath, $stderrPath)) {
            if (Test-Path -LiteralPath $capturePath -PathType Leaf) {
                $finalNativeTextBytes += [int64](Get-Item -LiteralPath $capturePath -Force).Length
            }
        }
        if ($finalNativeTextBytes -gt $script:MaxNativeTextBytes) {
            $result.CaptureLimitExceeded = $true
        }
        if ((-not [string]::IsNullOrWhiteSpace($MonitoredOutputPath)) -and
            (Test-Path -LiteralPath $MonitoredOutputPath -PathType Leaf)) {
            $effectiveOutputLimit = if ($MonitoredOutputLimitBytes -gt 0) {
                [Math]::Min($script:MaxFileBytes, $MonitoredOutputLimitBytes)
            }
            else {
                $script:MaxFileBytes
            }
            if ([int64](Get-Item -LiteralPath $MonitoredOutputPath -Force).Length -gt $effectiveOutputLimit) {
                $result.OutputLimitExceeded = $true
            }
        }

        foreach ($capture in @(
            [PSCustomObject]@{ Name = 'StdOut'; Path = $stdoutPath },
            [PSCustomObject]@{ Name = 'StdErr'; Path = $stderrPath }
        )) {
            if (Test-Path -LiteralPath $capture.Path -PathType Leaf) {
                $captureLength = [int64](Get-Item -LiteralPath $capture.Path -Force).Length
                if ($captureLength -le $script:MaxNativeTextBytes) {
                    $captureText = Get-Content -LiteralPath $capture.Path -Raw -ErrorAction SilentlyContinue
                    if ($null -ne $captureText -and $captureText.Length -gt 4194304) {
                        $captureText = $captureText.Substring(0, 4194304) + '...[CAPTURE_TRUNCATED]'
                        $result.CaptureTruncated = $true
                    }
                    $result[$capture.Name] = [string]$captureText
                }
                else {
                    $result[$capture.Name] = '[CAPTURE OMITTED: native text byte limit exceeded]'
                    $result.CaptureLimitExceeded = $true
                }
            }
        }
    }
    catch {
        $result.StdErr = $_.Exception.Message
        Write-CollectionError 'Invoke-NativeProcess' $FilePath $_
    }
    finally {
        foreach ($copyStream in @($stdoutCopyStream, $stderrCopyStream)) {
            if ($null -ne $copyStream) {
                $copyStream.Dispose()
            }
        }
        if ($null -ne $process) {
            $process.Dispose()
        }
        foreach ($capturePath in @($stdoutPath, $stderrPath)) {
            if ((-not [string]::IsNullOrWhiteSpace($capturePath)) -and
                (Test-Path -LiteralPath $capturePath -PathType Leaf)) {
                Remove-Item -LiteralPath $capturePath -Force -ErrorAction SilentlyContinue
            }
        }
    }
    return [PSCustomObject]$result
}

function Invoke-NativeTextCapture {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [string[]]$Arguments = @(),

        [Parameter(Mandatory = $true)]
        [string]$RelativePath,

        [Parameter(Mandatory = $true)]
        [string]$Category,

        [int]$TimeoutSeconds = 60,

        [string]$Notes = ''
    )

    $destination = Get-StagingDestination $RelativePath
    try {
        $parent = Split-Path -Parent $destination
        if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        $result = Invoke-NativeProcess $FilePath $Arguments $TimeoutSeconds
        $content = @(
            ('Command: {0} {1}' -f $result.FilePath, $result.Arguments),
            ('ExitCode: {0}' -f $result.ExitCode),
            ('TimedOut: {0}' -f $result.TimedOut),
            ('OutputLimitExceeded: {0}' -f $result.OutputLimitExceeded),
            ('CaptureLimitExceeded: {0}' -f $result.CaptureLimitExceeded),
            ('CaptureTruncated: {0}' -f $result.CaptureTruncated),
            ('DeadlineReached: {0}' -f $result.DeadlineReached),
            ('TerminationFailed: {0}' -f $result.TerminationFailed),
            ('JobAssigned: {0}' -f $result.JobAssigned),
            ('JobProcessId: {0}' -f $result.JobProcessId),
            ('JobTerminationAttempted: {0}' -f $result.JobTerminationAttempted),
            ('JobTerminationReason: {0}' -f $result.JobTerminationReason),
            ('JobProcessIdsBeforeTermination: {0}' -f $result.JobProcessIdsBeforeTermination),
            ('JobActiveProcessesAfterTermination: {0}' -f $result.JobActiveProcessesAfterTermination),
            ('ResidualProcessIds: {0}' -f $result.ResidualProcessIds),
            '--- STDOUT ---',
            $result.StdOut,
            '--- STDERR ---',
            $result.StdErr
        ) -join [Environment]::NewLine
        $maximumContentCharacters = [Math]::Max(1024, [int](($script:MaxFileBytes - 65536) / 4))
        $maximumContentCharacters = [Math]::Min(8388608, $maximumContentCharacters)
        if ($content.Length -gt $maximumContentCharacters) {
            $content = $content.Substring(0, $maximumContentCharacters) + '...[NATIVE_CAPTURE_TRUNCATED]'
            $result.CaptureTruncated = $true
        }
        [IO.File]::WriteAllText($destination, $content, $utf8Bom)
        if ($result.TimedOut -or $result.OutputLimitExceeded -or
            $result.CaptureLimitExceeded -or $result.CaptureTruncated -or
            $result.DeadlineReached -or $result.TerminationFailed) {
            Write-SkippedArtifact $Category $RelativePath 0 'Native text capture was partial due to timeout, byte limit, or overall deadline' -MarksPartial:(Test-CategoryOmissionMarksPartial $Category)
        }
        [void](Register-GeneratedFile $destination $Category $Notes)
    }
    catch {
        Write-CollectionError 'Invoke-NativeTextCapture' $RelativePath $_ -MarksPartial:(Test-CategoryOmissionMarksPartial $Category)
    }
}

function Invoke-NativeFileExport {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [string[]]$Arguments = @(),

        [Parameter(Mandatory = $true)]
        [string]$DestinationPath,

        [Parameter(Mandatory = $true)]
        [string]$Category,

        [int]$TimeoutSeconds = 180,

        [string]$Notes = '',

        [long]$CategoryLimitBytes = 0,

        [Nullable[bool]]$AffectsCompleteness = $null
    )

    try {
        $marksPartial = if ($PSBoundParameters.ContainsKey('AffectsCompleteness')) {
            [bool]$AffectsCompleteness
        }
        else {
            Test-CategoryOmissionMarksPartial $Category
        }
        $destinationParent = Split-Path -Parent $DestinationPath
        if (-not (Test-Path -LiteralPath $destinationParent -PathType Container)) {
            New-Item -ItemType Directory -Path $destinationParent -Force | Out-Null
        }
        $maximumGeneratedBytes = Get-MaximumAdditionalBytes $Category $CategoryLimitBytes
        if ($maximumGeneratedBytes -le 0) {
            Write-SkippedArtifact $Category $DestinationPath 0 'Total or category collection budget reached before native export' -MarksPartial:$marksPartial
            return [PSCustomObject]@{ Success = $false; Status = 'Budget'; ExitCode = $null; StdErr = '' }
        }
        $nativeSafetyMargin = [Math]::Min([int64]4MB, [int64]($maximumGeneratedBytes / 10))
        $monitoredGeneratedBytes = [Math]::Max([int64]256KB, ($maximumGeneratedBytes - $nativeSafetyMargin))
        $result = Invoke-NativeProcess $FilePath $Arguments $TimeoutSeconds $DestinationPath $monitoredGeneratedBytes
        if ($result.TerminationFailed) {
            Write-SkippedArtifact $Category $DestinationPath 0 'Collector-owned native child did not terminate; packaging will be refused' -MarksPartial
            return [PSCustomObject]@{ Success = $false; Status = 'TerminationFailed'; ExitCode = $result.ExitCode; StdErr = $result.StdErr }
        }
        if ($result.CaptureLimitExceeded) {
            if (Test-Path -LiteralPath $DestinationPath -PathType Leaf) {
                Remove-Item -LiteralPath $DestinationPath -Force -ErrorAction SilentlyContinue
            }
            Write-SkippedArtifact $Category $DestinationPath 0 'Native exporter diagnostic output exceeded its limit; partial exported output was removed' -MarksPartial:$marksPartial
            return [PSCustomObject]@{ Success = $false; Status = 'CaptureLimit'; ExitCode = $result.ExitCode; StdErr = $result.StdErr }
        }
        if ($result.TimedOut -or $result.DeadlineReached) {
            if (Test-Path -LiteralPath $DestinationPath -PathType Leaf) {
                Remove-Item -LiteralPath $DestinationPath -Force -ErrorAction SilentlyContinue
            }
            Write-SkippedArtifact $Category $DestinationPath 0 'Native export timed out and partial output was removed'
            return [PSCustomObject]@{ Success = $false; Status = 'Timeout'; ExitCode = $result.ExitCode; StdErr = $result.StdErr }
        }
        if ($result.OutputLimitExceeded) {
            $oversizeBytes = [int64]0
            if (Test-Path -LiteralPath $DestinationPath -PathType Leaf) {
                $oversizeBytes = [int64](Get-Item -LiteralPath $DestinationPath -Force).Length
                Remove-Item -LiteralPath $DestinationPath -Force -ErrorAction SilentlyContinue
            }
            Write-SkippedArtifact $Category $DestinationPath $oversizeBytes 'Native export exceeded its byte limit and partial output was removed'
            return [PSCustomObject]@{ Success = $false; Status = 'Oversize'; ExitCode = $result.ExitCode; StdErr = $result.StdErr }
        }
        if (($null -ne $result.ExitCode) -and ($result.ExitCode -ne 0)) {
            if (Test-Path -LiteralPath $DestinationPath -PathType Leaf) {
                Remove-Item -LiteralPath $DestinationPath -Force -ErrorAction SilentlyContinue
            }
            if (($Category -eq 'EventLogs') -and
                ([string]$result.StdErr -match '(?i)\bno events\b|no events were found|selection criteria.*no events')) {
                return [PSCustomObject]@{ Success = $false; Status = 'EmptyOrMissing'; ExitCode = $result.ExitCode; StdErr = $result.StdErr }
            }
            $errorRecord = New-Object Management.Automation.ErrorRecord(
                (New-Object Exception("ExitCode=$($result.ExitCode); STDERR=$($result.StdErr)")),
                'NativeExportFailed',
                [Management.Automation.ErrorCategory]::NotSpecified,
                $DestinationPath
            )
            Write-CollectionError 'Invoke-NativeFileExport' $DestinationPath $errorRecord -MarksPartial:$marksPartial
            return [PSCustomObject]@{ Success = $false; Status = 'Failed'; ExitCode = $result.ExitCode; StdErr = $result.StdErr }
        }
        if (-not (Test-Path -LiteralPath $DestinationPath -PathType Leaf)) {
            if (($Category -eq 'EventLogs') -and ($result.ExitCode -eq 0)) {
                return [PSCustomObject]@{ Success = $false; Status = 'EmptyOrMissing'; ExitCode = $result.ExitCode; StdErr = $result.StdErr }
            }
            Write-SkippedArtifact $Category $DestinationPath 0 'Native exporter created no output' -MarksPartial:$marksPartial
            return [PSCustomObject]@{ Success = $false; Status = 'NoOutput'; ExitCode = $result.ExitCode; StdErr = $result.StdErr }
        }
        $registered = Register-GeneratedFile $DestinationPath $Category $Notes $CategoryLimitBytes
        if ($registered) {
            return [PSCustomObject]@{ Success = $true; Status = 'Collected'; ExitCode = $result.ExitCode; StdErr = $result.StdErr }
        }
        return [PSCustomObject]@{ Success = $false; Status = 'Budget'; ExitCode = $result.ExitCode; StdErr = $result.StdErr }
    }
    catch {
        $catchMarksPartial = if ($PSBoundParameters.ContainsKey('AffectsCompleteness')) {
            [bool]$AffectsCompleteness
        }
        else {
            Test-CategoryOmissionMarksPartial $Category
        }
        Write-CollectionError 'Invoke-NativeFileExport' $DestinationPath $_ -MarksPartial:$catchMarksPartial
        return [PSCustomObject]@{ Success = $false; Status = 'Failed'; ExitCode = $null; StdErr = $_.Exception.Message }
    }
}

function Get-RelativePathFromRoot {
    param(
        [string]$RootPath,
        [string]$ChildPath
    )

    $rootFull = [IO.Path]::GetFullPath($RootPath).TrimEnd('\')
    $childFull = [IO.Path]::GetFullPath($ChildPath)
    $prefix = $rootFull + '\'
    if ($childFull.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        return $childFull.Substring($prefix.Length)
    }
    return (Get-SafeFileName $childFull)
}

function Get-BoundedFileList {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RootPath,

        [int]$MaxDepth = 6,

        [int]$MaxFiles = 20000,

        [int]$MaxDirectories = 5000,

        [Nullable[DateTime]]$CutoffUtc = $null,

        [int]$MaxExaminedEntries = 200000,

        [bool]$BoundsAffectCompleteness = $true,

        [string]$BoundsCategory = 'Inventory',

        [hashtable]$CoverageState = $null
    )

    $results = New-Object 'System.Collections.Generic.List[IO.FileInfo]'
    $eligibleFiles = New-Object 'System.Collections.Generic.List[IO.FileInfo]'
    if ((-not (Test-LocalEvidencePath $RootPath)) -or
        (-not (Test-Path -LiteralPath $RootPath -PathType Container))) {
        return $results
    }

    $queue = New-Object 'System.Collections.Generic.Queue[object]'
    $queue.Enqueue([PSCustomObject]@{ Path = [IO.Path]::GetFullPath($RootPath); Depth = 0 })
    $visitedDirectories = 0
    $examinedEntries = 0
    $enumerationBoundReached = $false

    while (($queue.Count -gt 0) -and
        ($visitedDirectories -lt $MaxDirectories) -and
        ($examinedEntries -lt $MaxExaminedEntries)) {
        if (Test-CollectionDeadline) {
            Write-SkippedArtifact $BoundsCategory $RootPath 0 'Overall runtime budget reached during enumeration' -MarksPartial:$BoundsAffectCompleteness
            $enumerationBoundReached = $true
            break
        }
        $entry = $queue.Dequeue()
        $visitedDirectories++
        try {
            $directoryInfo = Get-Item -LiteralPath $entry.Path -Force
            if (($directoryInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                continue
            }

            foreach ($filePath in [IO.Directory]::EnumerateFiles($entry.Path)) {
                $examinedEntries++
                if ($examinedEntries -ge $MaxExaminedEntries) {
                    $enumerationBoundReached = $true
                    break
                }
                if (($examinedEntries % 256) -eq 0 -and (Test-CollectionDeadline)) {
                    $enumerationBoundReached = $true
                    break
                }
                try {
                    $fileInfo = New-Object IO.FileInfo($filePath)
                    if (($fileInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                        continue
                    }
                    if ($null -ne $CutoffUtc) {
                        if (($fileInfo.CreationTimeUtc -lt $CutoffUtc) -and
                            ($fileInfo.LastWriteTimeUtc -lt $CutoffUtc)) {
                            continue
                        }
                    }
                    $eligibleFiles.Add($fileInfo)
                }
                catch {
                    Write-CollectionError 'Get-BoundedFileList.File' $filePath $_ -MarksPartial:$BoundsAffectCompleteness
                }
            }
            if ($enumerationBoundReached) {
                break
            }

            if ($entry.Depth -lt $MaxDepth) {
                $childDirectories = New-Object 'System.Collections.Generic.List[object]'
                foreach ($directoryPath in [IO.Directory]::EnumerateDirectories($entry.Path)) {
                    $examinedEntries++
                    if ($examinedEntries -ge $MaxExaminedEntries) {
                        $enumerationBoundReached = $true
                        break
                    }
                    try {
                        $childDirectory = New-Object IO.DirectoryInfo($directoryPath)
                        if (($childDirectory.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
                            $childDirectories.Add([PSCustomObject]@{
                                Path = $childDirectory.FullName
                                Depth = $entry.Depth + 1
                                Rank = Get-WinIRSeededRank -Seed $script:EnumerationSeed -Key $childDirectory.FullName.ToLowerInvariant()
                            })
                        }
                    }
                    catch {
                        Write-CollectionError 'Get-BoundedFileList.Directory' $directoryPath $_ -MarksPartial:$BoundsAffectCompleteness
                    }
                }
                foreach ($childDirectoryRecord in @($childDirectories | Sort-Object Rank, Path)) {
                    $queue.Enqueue([PSCustomObject]@{
                        Path = $childDirectoryRecord.Path
                        Depth = $childDirectoryRecord.Depth
                    })
                }
            }
        }
        catch {
            Write-CollectionError 'Get-BoundedFileList' $entry.Path $_ -MarksPartial:$BoundsAffectCompleteness
        }
    }

    $sampledFiles = @(
        Select-WinIRStratifiedRecords -Records $eligibleFiles.ToArray() -MaxCount $MaxFiles -Seed $script:EnumerationSeed -KeyProperty 'FullName' -TimestampProperty 'LastWriteTimeUtc'
    )
    foreach ($sampledFile in $sampledFiles) {
        $results.Add($sampledFile)
    }
    $selectionBoundReached = ($eligibleFiles.Count -gt $results.Count)
    $bounded = [bool]($enumerationBoundReached -or ($queue.Count -gt 0) -or $selectionBoundReached)
    if ($bounded) {
        Write-SkippedArtifact $BoundsCategory $RootPath 0 ("Enumeration bounded at EligibleFiles={0}, SelectedFiles={1}, Directories={2}, ExaminedEntries={3}, Depth={4}; Selection=SeededTimePathStrata" -f $eligibleFiles.Count, $results.Count, $visitedDirectories, $examinedEntries, $MaxDepth) -MarksPartial:$BoundsAffectCompleteness
    }
    if ($null -ne $CoverageState) {
        $CoverageState['EnumerationWasBounded'] = $bounded
        $CoverageState['AcceptedFiles'] = $results.Count
        $CoverageState['EligibleFiles'] = $eligibleFiles.Count
        $CoverageState['VisitedDirectories'] = $visitedDirectories
        $CoverageState['ExaminedEntries'] = $examinedEntries
        $CoverageState['PopulationComplete'] = [bool]((-not $enumerationBoundReached) -and ($queue.Count -eq 0))
        $CoverageState['SelectionMethod'] = 'SeededTimePathStrata'
        $CoverageState['SelectionSeedId'] = Get-WinIRStableId 'enumeration-seed' $script:EnumerationSeed 16
    }
    return $results
}

function Write-DirectoryInventory {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RootPath,

        [Parameter(Mandatory = $true)]
        [string]$RelativeOutputPath,

        [int]$MaxDepth = 6,

        [int]$MaxFiles = 20000,

        [Nullable[DateTime]]$CutoffUtc = $null,

        [string]$Category = 'Inventory'
    )

    $destination = Get-StagingDestination $RelativeOutputPath
    $writer = $null
    try {
        $parent = Split-Path -Parent $destination
        if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        $writer = New-Object IO.StreamWriter($destination, $false, $utf8Bom)
        $inventoryWriterKey = [Runtime.CompilerServices.RuntimeHelpers]::GetHashCode($writer).ToString()
        $writer.WriteLine("FullPath`tSizeBytes`tCreationUtc`tLastWriteUtc`tLastAccessUtc`tAttributes`tExtension")
        $boundsAffectCompleteness = Test-CategoryOmissionMarksPartial $Category
        $files = Get-BoundedFileList $RootPath $MaxDepth $MaxFiles 5000 $CutoffUtc 100000 $boundsAffectCompleteness $Category
        foreach ($file in $files) {
            Write-TsvLine $writer @(
                $file.FullName,
                $file.Length,
                $file.CreationTimeUtc.ToString('o'),
                $file.LastWriteTimeUtc.ToString('o'),
                $file.LastAccessTimeUtc.ToString('o'),
                $file.Attributes,
                $file.Extension
            )
            if ($script:WriterTruncated.ContainsKey($inventoryWriterKey)) {
                Write-SkippedArtifact $Category $RootPath 0 'Directory inventory TSV writer limit reached' -MarksPartial:$boundsAffectCompleteness
                break
            }
            $writer.Flush()
            if ($writer.BaseStream.Length -ge ($script:MaxFileBytes - 131072)) {
                $writer.WriteLine('TRUNCATED: directory inventory reached the configured per-file byte limit.')
                Write-SkippedArtifact $Category $RootPath 0 'Directory inventory output reached the per-file byte limit' -MarksPartial:$boundsAffectCompleteness
                break
            }
        }
        $writer.Dispose()
        $writer = $null
        [void](Register-GeneratedFile $destination $Category ("Bounded inventory of $RootPath"))
    }
    catch {
        Write-CollectionError 'Write-DirectoryInventory' $RootPath $_ -MarksPartial:(Test-CategoryOmissionMarksPartial $Category)
    }
    finally {
        if ($null -ne $writer) {
            $writer.Dispose()
        }
    }
}

function Get-ZoneIdentifier {
    param([string]$Path)

    $result = [ordered]@{
        ZoneId = ''
        HostUrl = ''
        ReferrerUrl = ''
        Raw = ''
    }
    try {
        $stream = Get-Item -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction Stop
        if ($stream.Length -le 1MB) {
            $raw = Get-Content -LiteralPath $Path -Stream 'Zone.Identifier' -Raw -ErrorAction Stop
            $result.Raw = $raw
            foreach ($line in ($raw -split "`r?`n")) {
                if ($line -match '^ZoneId=(.*)$') {
                    $result.ZoneId = $Matches[1]
                }
                elseif ($line -match '^HostUrl=(.*)$') {
                    $result.HostUrl = $Matches[1]
                }
                elseif ($line -match '^ReferrerUrl=(.*)$') {
                    $result.ReferrerUrl = $Matches[1]
                }
            }
        }
    }
    catch {
        Write-Verbose ("Zone.Identifier is absent or unreadable: {0}" -f $_.Exception.Message)
    }
    return [PSCustomObject]$result
}

function Get-EmbeddedSignerSubject {
    param([string]$Path)

    $certificate = $null
    try {
        $certificate = [Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($Path)
        if ($null -ne $certificate) {
            return $certificate.Subject
        }
    }
    catch {
        Write-Verbose ("Embedded signer subject is unavailable: {0}" -f $_.Exception.Message)
    }
    finally {
        if ($null -ne $certificate) {
            $certificate.Reset()
        }
    }
    return ''
}

function Add-FileLead {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Reason,

        [Parameter(Mandatory = $true)]
        [IO.FileInfo]$FileInfo,

        [string]$CollectedRelativePath = ''
    )

    $sha256 = ''
    $hashStatus = 'NotCollected_NotHashed'
    $signerSubject = ''
    $zone = [PSCustomObject]@{ ZoneId = ''; HostUrl = ''; ReferrerUrl = '' }
    try {
        $zone = Get-ZoneIdentifier $FileInfo.FullName
        if (-not [string]::IsNullOrWhiteSpace($CollectedRelativePath)) {
            $collectedKey = $CollectedRelativePath.ToLowerInvariant()
            if ($script:CollectedHashes.ContainsKey($collectedKey)) {
                $sha256 = [string]$script:CollectedHashes[$collectedKey]
                $hashStatus = 'HashOfCollectedCopy'
            }
            $collectedFullPath = Get-StagingDestination $CollectedRelativePath
            if ($FileInfo.Extension -match '^\.(exe|dll|sys|scr|com|msi|msp|cpl)$') {
                $signerSubject = Get-EmbeddedSignerSubject $collectedFullPath
            }
        }
    }
    catch {
        Write-CollectionError 'Add-FileLead' $FileInfo.FullName $_ -MarksPartial:$false
    }

    Write-TsvLine $script:FileLeadWriter @(
        [DateTime]::UtcNow.ToString('o'),
        $Reason,
        $FileInfo.FullName,
        $FileInfo.Length,
        $FileInfo.CreationTimeUtc.ToString('o'),
        $FileInfo.LastWriteTimeUtc.ToString('o'),
        $FileInfo.LastAccessTimeUtc.ToString('o'),
        $FileInfo.Attributes,
        $FileInfo.Extension,
        $sha256,
        $hashStatus,
        $signerSubject,
        $zone.ZoneId,
        $zone.HostUrl,
        $zone.ReferrerUrl,
        $CollectedRelativePath
    )
    $script:FileLeadCount++
}

function Copy-SelectedFilesFromTree {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RootPath,

        [Parameter(Mandatory = $true)]
        [string]$DestinationRelativeRoot,

        [Parameter(Mandatory = $true)]
        [string]$Category,

        [string[]]$Extensions = @(),

        [string[]]$FileNames = @(),

        [string]$Reason = 'Selected artifact',

        [int]$MaxDepth = 6,

        [int]$MaxFiles = 1000,

        [Nullable[DateTime]]$CutoffUtc = $null,

        [long]$CategoryLimitBytes = 0,

        [string[]]$FileNamePrefixes = @(),

        [string[]]$ExcludedRelativePathPatterns = @(),

        [switch]$UseBalancedRiskSelection,

        [Nullable[bool]]$AffectsCompleteness = $null
    )

    $boundsAffectCompleteness = if ($PSBoundParameters.ContainsKey('AffectsCompleteness')) {
        [bool]$AffectsCompleteness
    }
    else {
        Test-CategoryOmissionMarksPartial $Category
    }
    $selectionSourceId = Get-WinIRStableId 'source' ('selection|{0}|{1}|{2}' -f $Category, $RootPath, $DestinationRelativeRoot) 24
    $rootIsLocal = Test-LocalEvidencePath $RootPath
    $rootExists = $rootIsLocal -and (Test-Path -LiteralPath $RootPath -PathType Container)
    if (-not $rootExists) {
        $missingRootState = if ($rootIsLocal) { 'NotApplicable' } else { 'Unavailable' }
        $missingRootMessage = if ($rootIsLocal) {
            'Requested root is not present on this host.'
        }
        else {
            'Requested root is not a safe local evidence path.'
        }
        $script:SelectionCoverageRows.Add([PSCustomObject]@{
            SourceId = $selectionSourceId
            State = $missingRootState
            Requested = $true
            RootPath = $RootPath
            DestinationRelativeRoot = $DestinationRelativeRoot
            Category = $Category
            SelectionMode = if ($UseBalancedRiskSelection) { 'BalancedRiskWithUncertaintyReserve' } else { 'DeterministicPriority' }
            EnumeratedCandidates = 0
            EligiblePopulation = 0
            CriteriaMatched = 0
            IndicatorPriorityMatches = 0
            HighRiskPriorityMatches = 0
            UncertaintyPriorityMatches = 0
            SelectedForAttempt = 0
            CollectedOrAlreadyPresent = 0
            RejectedOrFailed = 0
            SelectionWasBounded = $false
            MaxFiles = $MaxFiles
            MaxDepth = $MaxDepth
            CutoffUtc = ''
            EnumerationWasBounded = $false
            ExaminedEntries = 0
            PopulationComplete = $true
            EnumerationSelectionMethod = 'None'
            EnumerationSeedId = ''
            Message = $missingRootMessage
        })
        [void](Register-SourceCoverage -SourceId $selectionSourceId -CollectorId $Category -State $missingRootState -Target $RootPath -Required:$boundsAffectCompleteness -Message $missingRootMessage)
        return
    }
    $effectiveCutoffUtc = $null
    if ($PSBoundParameters.ContainsKey('CutoffUtc') -and ($null -ne $CutoffUtc)) {
        $effectiveCutoffUtc = ([DateTime]$CutoffUtc).ToUniversalTime()
    }

    $extensionLookup = @{}
    foreach ($extension in $Extensions) {
        $normalizedExtension = $extension.ToLowerInvariant()
        if (-not $normalizedExtension.StartsWith('.')) {
            $normalizedExtension = '.' + $normalizedExtension
        }
        $extensionLookup[$normalizedExtension] = $true
    }
    $fileNameLookup = @{}
    foreach ($fileName in $FileNames) {
        $fileNameLookup[$fileName.ToLowerInvariant()] = $true
    }
    $normalizedPrefixes = @(
        $FileNamePrefixes |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
            ForEach-Object { $_.ToLowerInvariant() }
    )

    $enumerationCoverage = @{}
    $candidates = @(
        Get-BoundedFileList $RootPath $MaxDepth ([Math]::Max($MaxFiles * 10, 2000)) 5000 $effectiveCutoffUtc 100000 $boundsAffectCompleteness $Category $enumerationCoverage
    )
    $matchingCandidates = New-Object 'System.Collections.Generic.List[object]'
    foreach ($candidate in $candidates) {
        $hasSelectionCriteria = (($extensionLookup.Count -gt 0) -or
            ($fileNameLookup.Count -gt 0) -or
            ($normalizedPrefixes.Count -gt 0))
        $matchesSelection = -not $hasSelectionCriteria
        if ($extensionLookup.ContainsKey($candidate.Extension.ToLowerInvariant())) {
            $matchesSelection = $true
        }
        if ($fileNameLookup.ContainsKey($candidate.Name.ToLowerInvariant())) {
            $matchesSelection = $true
        }
        foreach ($prefix in $normalizedPrefixes) {
            if ($candidate.Name.ToLowerInvariant().StartsWith($prefix)) {
                $matchesSelection = $true
                break
            }
        }
        if (-not $matchesSelection) {
            continue
        }

        $relativeSourcePath = Get-RelativePathFromRoot $RootPath $candidate.FullName
        $excluded = $false
        foreach ($excludedPattern in $ExcludedRelativePathPatterns) {
            if ((-not [string]::IsNullOrWhiteSpace($excludedPattern)) -and
                ($relativeSourcePath -match $excludedPattern)) {
                $excluded = $true
                break
            }
        }
        if ($excluded) {
            continue
        }

        $matchedIndicator = Get-FileIndicatorMatch $candidate.FullName
        $priority = 5
        if ((-not [string]::IsNullOrWhiteSpace($matchedIndicator)) -and
            (Test-IndicatorShouldPrioritize $matchedIndicator)) {
            $priority = 0
        }
        elseif ($fileNameLookup.ContainsKey($candidate.Name.ToLowerInvariant())) {
            $priority = 1
        }
        elseif (Test-RandomLikeFileName $candidate.FullName) {
            $priority = 2
        }
        elseif ($candidate.Extension -match '^(?i:\.exe|\.dll|\.sys|\.scr|\.com|\.pif|\.cpl|\.msi|\.msp|\.msix|\.bat|\.cmd|\.ps1|\.vbs|\.vbe|\.js|\.jse|\.wsf|\.hta|\.lnk|\.url|\.jar|\.ahk|\.py|\.pyc)$') {
            $priority = 3
        }
        elseif ($candidate.Extension -match '^(?i:\.zip|\.rar|\.7z|\.iso|\.img|\.pdf|\.doc|\.docx|\.docm|\.xls|\.xlsx|\.xlsm|\.xlam|\.ppt|\.pptx|\.pptm|\.html|\.htm|\.chm|\.rtf|\.one|\.onepkg|\.svg|\.xps|\.appref-ms|\.settingcontent-ms)$') {
            $priority = 4
        }
        $matchingCandidates.Add([PSCustomObject]@{
            File = $candidate
            RelativeSourcePath = $relativeSourcePath
            Priority = $priority
            MatchedIndicator = $matchedIndicator
        })
    }

    $orderedCandidates = @(
        $matchingCandidates |
            Sort-Object Priority,
                @{ Expression = { $_.File.LastWriteTimeUtc }; Descending = $true },
                @{ Expression = { [int64]$_.File.Length } },
                @{ Expression = { [string]$_.File.FullName } }
    )
    $selectionPlan = New-Object 'System.Collections.Generic.List[object]'
    $selectedKeys = @{}
    if ($UseBalancedRiskSelection) {
        foreach ($candidateRecord in ($orderedCandidates | Where-Object { $_.Priority -eq 0 })) {
            if ($selectionPlan.Count -ge $MaxFiles) {
                break
            }
            $candidateKey = $candidateRecord.File.FullName.ToLowerInvariant()
            if (-not $selectedKeys.ContainsKey($candidateKey)) {
                $selectedKeys[$candidateKey] = $true
                $selectionPlan.Add($candidateRecord)
            }
        }
        $remainingSlots = [Math]::Max(0, ($MaxFiles - $selectionPlan.Count))
        $uncertaintySlots = [int][Math]::Ceiling($remainingSlots * 0.25)
        $highRiskSlots = $remainingSlots - $uncertaintySlots
        foreach ($candidateRecord in ($orderedCandidates | Where-Object { ($_.Priority -ge 1) -and ($_.Priority -le 3) } | Select-Object -First $highRiskSlots)) {
            $candidateKey = $candidateRecord.File.FullName.ToLowerInvariant()
            if (-not $selectedKeys.ContainsKey($candidateKey)) {
                $selectedKeys[$candidateKey] = $true
                $selectionPlan.Add($candidateRecord)
            }
        }
        foreach ($candidateRecord in ($orderedCandidates | Where-Object { $_.Priority -ge 4 } | Select-Object -First $uncertaintySlots)) {
            $candidateKey = $candidateRecord.File.FullName.ToLowerInvariant()
            if (-not $selectedKeys.ContainsKey($candidateKey)) {
                $selectedKeys[$candidateKey] = $true
                $selectionPlan.Add($candidateRecord)
            }
        }
        foreach ($candidateRecord in $orderedCandidates) {
            if ($selectionPlan.Count -ge $MaxFiles) {
                break
            }
            $candidateKey = $candidateRecord.File.FullName.ToLowerInvariant()
            if (-not $selectedKeys.ContainsKey($candidateKey)) {
                $selectedKeys[$candidateKey] = $true
                $selectionPlan.Add($candidateRecord)
            }
        }
    }
    else {
        foreach ($candidateRecord in ($orderedCandidates | Select-Object -First $MaxFiles)) {
            $selectionPlan.Add($candidateRecord)
        }
    }

    $selectionWasBounded = ($matchingCandidates.Count -gt $selectionPlan.Count)
    if ($selectionWasBounded) {
        Write-SkippedArtifact $Category $RootPath 0 ("Selection bounded at MaxFiles=$MaxFiles; matched=$($matchingCandidates.Count)") -MarksPartial:$boundsAffectCompleteness
    }
    $selected = 0
    $collected = 0
    foreach ($candidateRecord in $selectionPlan) {
        if (Test-CollectionDeadline) {
            Write-SkippedArtifact $Category $RootPath 0 'Overall runtime budget reached during selected-file copying' -MarksPartial:$boundsAffectCompleteness
            break
        }
        $candidate = $candidateRecord.File
        $destinationRelative = Join-Path $DestinationRelativeRoot $candidateRecord.RelativeSourcePath
        $collectedPath = Copy-ForensicFile `
            -SourcePath $candidate.FullName `
            -DestinationRelativePath $destinationRelative `
            -Category $Category `
            -Notes $Reason `
            -CategoryLimitBytes $CategoryLimitBytes `
            -BudgetKey $DestinationRelativeRoot `
            -AffectsCompleteness $boundsAffectCompleteness
        Add-FileLead $Reason $candidate $collectedPath
        $selected++
        if (-not [string]::IsNullOrWhiteSpace($collectedPath)) {
            $collected++
        }
        if (-not [string]::IsNullOrWhiteSpace([string]$candidateRecord.MatchedIndicator)) {
            Write-IndicatorMatch `
                -IndicatorValue $candidateRecord.MatchedIndicator `
                -Source 'PrioritizedTreeCandidate' `
                -Context ('Path={0}; Root={1}; Category={2}; Collected={3}' -f $candidate.FullName, $RootPath, $Category, (-not [string]::IsNullOrWhiteSpace($collectedPath)))
        }
    }
    $selectionState = if ([bool]$enumerationCoverage['EnumerationWasBounded'] -or $selectionWasBounded) {
        'Bounded'
    }
    elseif ($selected -gt $collected) {
        'Failed'
    }
    elseif ($matchingCandidates.Count -eq 0) {
        'Empty'
    }
    else {
        'Collected'
    }
    $selectionMessage = 'SelectedFromEnumeration={0}; EligiblePopulation={1}; Matched={2}; Attempted={3}; Collected={4}; PopulationComplete={5}; EnumerationSelection={6}' -f $candidates.Count, $enumerationCoverage['EligibleFiles'], $matchingCandidates.Count, $selected, $collected, $enumerationCoverage['PopulationComplete'], $enumerationCoverage['SelectionMethod']
    $script:SelectionCoverageRows.Add([PSCustomObject]@{
        SourceId = $selectionSourceId
        State = $selectionState
        Requested = $true
        RootPath = $RootPath
        DestinationRelativeRoot = $DestinationRelativeRoot
        Category = $Category
        SelectionMode = if ($UseBalancedRiskSelection) { 'BalancedRiskWithUncertaintyReserve' } else { 'DeterministicPriority' }
        EnumeratedCandidates = $candidates.Count
        EligiblePopulation = [int]$enumerationCoverage['EligibleFiles']
        CriteriaMatched = $matchingCandidates.Count
        IndicatorPriorityMatches = @($matchingCandidates | Where-Object { $_.Priority -eq 0 }).Count
        HighRiskPriorityMatches = @($matchingCandidates | Where-Object { ($_.Priority -ge 1) -and ($_.Priority -le 3) }).Count
        UncertaintyPriorityMatches = @($matchingCandidates | Where-Object { $_.Priority -ge 4 }).Count
        SelectedForAttempt = $selected
        CollectedOrAlreadyPresent = $collected
        RejectedOrFailed = ($selected - $collected)
        SelectionWasBounded = $selectionWasBounded
        MaxFiles = $MaxFiles
        MaxDepth = $MaxDepth
        CutoffUtc = if ($null -ne $effectiveCutoffUtc) { $effectiveCutoffUtc.ToString('o') } else { '' }
        EnumerationWasBounded = [bool]$enumerationCoverage['EnumerationWasBounded']
        ExaminedEntries = [int]$enumerationCoverage['ExaminedEntries']
        PopulationComplete = [bool]$enumerationCoverage['PopulationComplete']
        EnumerationSelectionMethod = [string]$enumerationCoverage['SelectionMethod']
        EnumerationSeedId = [string]$enumerationCoverage['SelectionSeedId']
        Message = $selectionMessage
    })
    [void](Register-SourceCoverage -SourceId $selectionSourceId -CollectorId $Category -State $selectionState -Target $RootPath -Required:$boundsAffectCompleteness -Discovered $matchingCandidates.Count -Attempted $selected -Collected $collected -ConsistencyMode 'LiveBestEffortEnumeration' -Message $selectionMessage)
}

function Get-UserProfiles {
    $profiles = New-Object 'System.Collections.Generic.List[object]'
    $seenPaths = @{}
    try {
        $cimProfiles = Get-CimInstance -ClassName Win32_UserProfile -ErrorAction Stop |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_.LocalPath) }
        foreach ($userProfile in $cimProfiles) {
            $path = [Environment]::ExpandEnvironmentVariables([string]$userProfile.LocalPath)
            if ((Test-LocalEvidencePath $path) -and
                (-not $seenPaths.ContainsKey($path.ToLowerInvariant()))) {
                $profiles.Add([PSCustomObject]@{
                    SID = [string]$userProfile.SID
                    LocalPath = $path
                    Loaded = [bool]$userProfile.Loaded
                    Special = [bool]$userProfile.Special
                })
                $seenPaths[$path.ToLowerInvariant()] = $true
            }
        }
    }
    catch {
        Write-CollectionError 'Get-UserProfiles.CIM' 'Win32_UserProfile' $_
    }

    $usersRoot = Join-Path $env:SystemDrive 'Users'
    if (Test-Path -LiteralPath $usersRoot -PathType Container) {
        foreach ($directory in (Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction SilentlyContinue)) {
            if ((Test-LocalEvidencePath $directory.FullName) -and
                (-not $seenPaths.ContainsKey($directory.FullName.ToLowerInvariant()))) {
                $profiles.Add([PSCustomObject]@{
                    SID = ''
                    LocalPath = $directory.FullName
                    Loaded = $false
                    Special = $false
                })
                $seenPaths[$directory.FullName.ToLowerInvariant()] = $true
            }
        }
    }
    return $profiles
}

function Get-ExecutablePathFromCommandLine {
    param([string]$CommandLine)

    $paths = @(Get-LocalFilePathsFromCommandLine $CommandLine)
    if ($paths.Count -gt 0) {
        return [string]$paths[0]
    }
    return ''
}

function ConvertTo-NormalizedLocalPathCandidate {
    param([string]$Candidate)

    if ([string]::IsNullOrWhiteSpace($Candidate)) {
        return ''
    }
    try {
        $normalized = [Environment]::ExpandEnvironmentVariables(
            $Candidate.Trim().Trim([char[]]@('"', "'", ' ', "`t", ',', ';', '(', ')'))
        )
        if ($normalized -match '^\\\?\?\\([A-Za-z]:\\.*)$') {
            $normalized = $Matches[1]
        }
        elseif ($normalized -match '^(?i:\\SystemRoot\\)(.*)$') {
            $normalized = Join-Path $env:SystemRoot $Matches[1]
        }
        elseif ($normalized -match '^(?i:SystemRoot\\)(.*)$') {
            $normalized = Join-Path $env:SystemRoot $Matches[1]
        }
        if (-not [IO.Path]::IsPathRooted($normalized)) {
            return ''
        }
        return [IO.Path]::GetFullPath($normalized)
    }
    catch {
        return ''
    }
}

function Get-LocalFilePathsFromCommandLine {
    param(
        [string]$CommandLine,
        [string]$WorkingDirectory = ''
    )

    if ([string]::IsNullOrWhiteSpace($CommandLine)) {
        return @()
    }

    $expanded = [Environment]::ExpandEnvironmentVariables($CommandLine)
    $extensions = 'exe|dll|sys|com|scr|cpl|msi|msp|msix|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|url|jar|py|ahk'
    $rawCandidates = New-Object 'System.Collections.Generic.List[string]'
    $effectiveWorkingDirectory = ConvertTo-NormalizedLocalPathCandidate $WorkingDirectory
    if ($expanded -match '(?i)\bcd\s+/d\s+(?:"([^"]+)"|([^\s&|]+))') {
        $commandWorkingDirectory = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
        $normalizedCommandWorkingDirectory = ConvertTo-NormalizedLocalPathCandidate $commandWorkingDirectory
        if (-not [string]::IsNullOrWhiteSpace($normalizedCommandWorkingDirectory)) {
            $effectiveWorkingDirectory = $normalizedCommandWorkingDirectory
        }
    }

    foreach ($quotedMatch in [regex]::Matches($expanded, '"([^"]+)"|''([^'']+)''')) {
        $quotedValue = if ($quotedMatch.Groups[1].Success) {
            $quotedMatch.Groups[1].Value
        }
        else {
            $quotedMatch.Groups[2].Value
        }
        if ($quotedValue -match "(?i)\.($extensions)$") {
            $rawCandidates.Add($quotedValue)
        }
    }

    $pathPattern = "(?i)(?:\\\\\?\\|\\\?\?\\)?[A-Z]:\\[^`"'<>\r\n|&]*?\.($extensions)(?=\s|[`"'|&<>]|$)"
    foreach ($pathMatch in [regex]::Matches($expanded, $pathPattern)) {
        $rawCandidates.Add($pathMatch.Value)
    }
    $systemRootPattern = "(?i)(?:%SystemRoot%|\\SystemRoot|SystemRoot)\\[^`"'<>\r\n|&]*?\.($extensions)(?=\s|[`"'|&<>]|$)"
    foreach ($pathMatch in [regex]::Matches($expanded, $systemRootPattern)) {
        $rawCandidates.Add($pathMatch.Value)
    }
    $relativeFilePattern = "(?i)(?<=\s)([A-Za-z0-9._-]+\.($extensions))(?=\s|[`"'|&<>]|$)"
    foreach ($pathMatch in [regex]::Matches($expanded, $relativeFilePattern)) {
        $rawCandidates.Add($pathMatch.Groups[1].Value)
    }

    $firstToken = $expanded.Trim()
    if ($firstToken.StartsWith('"')) {
        $closingQuote = $firstToken.IndexOf('"', 1)
        if ($closingQuote -gt 1) {
            $rawCandidates.Add($firstToken.Substring(1, $closingQuote - 1))
        }
    }
    elseif ($firstToken -match "^(.*?\.($extensions))(?=\s|$)") {
        $rawCandidates.Add($Matches[1])
    }

    $results = New-Object 'System.Collections.Generic.List[string]'
    $seen = @{}
    foreach ($rawCandidate in $rawCandidates) {
        $normalized = ConvertTo-NormalizedLocalPathCandidate $rawCandidate
        if ([string]::IsNullOrWhiteSpace($normalized) -and
            (-not [string]::IsNullOrWhiteSpace($effectiveWorkingDirectory))) {
            try {
                $normalized = ConvertTo-NormalizedLocalPathCandidate (
                    Join-Path $effectiveWorkingDirectory $rawCandidate.Trim('"')
                )
            }
            catch {
                $normalized = ''
            }
        }
        if ([string]::IsNullOrWhiteSpace($normalized)) {
            continue
        }
        $key = $normalized.ToLowerInvariant()
        if (-not $seen.ContainsKey($key)) {
            $seen[$key] = $true
            $results.Add($normalized)
        }
    }
    return $results.ToArray()
}

function Test-FileHasValidMicrosoftSignature {
    param([string]$Path)

    try {
        if ((-not (Test-LocalEvidencePath $Path)) -or
            (-not (Test-Path -LiteralPath $Path -PathType Leaf))) {
            return $false
        }
        $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $subject = if ($null -ne $signature.SignerCertificate) {
            [string]$signature.SignerCertificate.Subject
        }
        else {
            ''
        }
        return (
            ([string]$signature.Status -eq 'Valid') -and
            ($subject -match '(?i)O=Microsoft Corporation|CN=Microsoft Windows')
        )
    }
    catch {
        return $false
    }
}

function Test-RandomLikeFileName {
    param([string]$Path)

    $baseName = [IO.Path]::GetFileNameWithoutExtension($Path)
    if ([string]::IsNullOrWhiteSpace($baseName)) {
        return $false
    }
    if ($baseName -match '^(?i:[a-f0-9]{8,64})$') {
        return $true
    }
    if (($baseName.Length -lt 4) -or
        ($baseName.Length -gt 8) -or
        ($baseName -notmatch '^[A-Za-z]+$')) {
        return $false
    }
    if ($baseName -cmatch '^(?:[A-Z][a-z]{1,}){2,}$') {
        return $false
    }

    $upperCount = @($baseName.ToCharArray() | Where-Object { [char]::IsUpper($_) }).Count
    $lowerCount = @($baseName.ToCharArray() | Where-Object { [char]::IsLower($_) }).Count
    $caseTransitions = 0
    for ($index = 1; $index -lt $baseName.Length; $index++) {
        $previousIsUpper = [char]::IsUpper($baseName[$index - 1])
        $currentIsUpper = [char]::IsUpper($baseName[$index])
        if ($previousIsUpper -ne $currentIsUpper) {
            $caseTransitions++
        }
    }
    return (($upperCount -ge 1) -and ($lowerCount -ge 2) -and ($caseTransitions -ge 2))
}

function Get-ServiceRegistryDetails {
    param(
        [string]$Name,
        [string]$PathName
    )

    $details = [ordered]@{
        Name = $Name
        RegistryImagePath = ''
        RegistryObjectName = ''
        RegistryStart = ''
        RegistryType = ''
        ServiceDll = ''
        ServiceMain = ''
        ServiceDllUnloadOnStop = ''
        SvchostGroup = ''
        SvchostGroupMembers = ''
        Parameters = ''
    }
    try {
        $serviceKeyPath = "Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\$Name"
        $serviceValues = Get-ItemProperty -LiteralPath $serviceKeyPath -ErrorAction Stop
        foreach ($mapping in @(
            @('ImagePath', 'RegistryImagePath'),
            @('ObjectName', 'RegistryObjectName'),
            @('Start', 'RegistryStart'),
            @('Type', 'RegistryType')
        )) {
            if ($serviceValues.PSObject.Properties.Name -contains $mapping[0]) {
                $details[$mapping[1]] = [string]$serviceValues.($mapping[0])
            }
        }

        $parameterKeyPath = Join-Path $serviceKeyPath 'Parameters'
        if (Test-Path -LiteralPath $parameterKeyPath) {
            $parameterValues = Get-ItemProperty -LiteralPath $parameterKeyPath -ErrorAction Stop
            foreach ($property in $parameterValues.PSObject.Properties) {
                if ($property.Name -like 'PS*') {
                    continue
                }
                $valueText = if ($property.Value -is [Array]) {
                    @($property.Value) -join ', '
                }
                else {
                    [string]$property.Value
                }
                if ($property.Name -eq 'ServiceDll') {
                    $expandedServiceDll = [Environment]::ExpandEnvironmentVariables($valueText)
                    $normalizedServiceDll = ConvertTo-NormalizedLocalPathCandidate $expandedServiceDll
                    if ([string]::IsNullOrWhiteSpace($normalizedServiceDll) -and
                        (-not [string]::IsNullOrWhiteSpace($expandedServiceDll)) -and
                        (-not [IO.Path]::IsPathRooted($expandedServiceDll.Trim('"')))) {
                        $normalizedServiceDll = Join-Path $script:System32Path $expandedServiceDll.Trim('"')
                    }
                    $details.ServiceDll = if (-not [string]::IsNullOrWhiteSpace($normalizedServiceDll)) {
                        $normalizedServiceDll
                    }
                    else {
                        $expandedServiceDll
                    }
                }
                elseif ($property.Name -eq 'ServiceMain') {
                    $details.ServiceMain = $valueText
                }
                elseif ($property.Name -eq 'ServiceDllUnloadOnStop') {
                    $details.ServiceDllUnloadOnStop = $valueText
                }
                $details.Parameters += ('{0}={1}; ' -f $property.Name, $valueText)
            }
            $details.Parameters = $details.Parameters.TrimEnd([char[]]@(';', ' '))
        }

        $effectivePathName = if (-not [string]::IsNullOrWhiteSpace($details.RegistryImagePath)) {
            $details.RegistryImagePath
        }
        else {
            $PathName
        }
        if ($effectivePathName -match '(?i)(?:^|\s)-k\s+(?:"([^"]+)"|([^\s]+))') {
            $details.SvchostGroup = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
            $svchostKeyPath = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost'
            $svchostValues = Get-ItemProperty -LiteralPath $svchostKeyPath -ErrorAction Stop
            if ($svchostValues.PSObject.Properties.Name -contains $details.SvchostGroup) {
                $details.SvchostGroupMembers = @($svchostValues.($details.SvchostGroup)) -join ', '
            }
        }
    }
    catch {
        Write-CollectionError 'ServiceRegistry' $Name $_
    }
    return [PSCustomObject]$details
}

function Get-IndicatorTypeFromValue {
    param([string]$Value)

    $candidate = ([string]$Value).Trim()
    if ($candidate -match '^[A-Fa-f0-9]{64}$') {
        return 'sha256'
    }
    $endpointMatch = [regex]::Match(
        $candidate,
        '^(?:(?<ipv4>\d{1,3}(?:\.\d{1,3}){3})|\[(?<ipv6>[A-Fa-f0-9:]+)\]):(?<port>\d{1,5})$'
    )
    if ($endpointMatch.Success) {
        $addressText = if ($endpointMatch.Groups['ipv4'].Success) {
            $endpointMatch.Groups['ipv4'].Value
        }
        else {
            $endpointMatch.Groups['ipv6'].Value
        }
        $parsedAddress = $null
        $port = [int]$endpointMatch.Groups['port'].Value
        if ([Net.IPAddress]::TryParse($addressText, [ref]$parsedAddress) -and
            ($port -ge 1) -and ($port -le 65535)) {
            return 'ip_port'
        }
    }
    $parsedIpAddress = $null
    if ([Net.IPAddress]::TryParse($candidate, [ref]$parsedIpAddress)) {
        return 'ip'
    }
    $parsedUri = $null
    if ([Uri]::TryCreate($candidate, [UriKind]::Absolute, [ref]$parsedUri) -and
        ($parsedUri.Scheme -in @('http', 'https'))) {
        return 'url'
    }
    if ($candidate -match '^(?i:[a-z]:\\|\\\\)') {
        $pathLeaf = [IO.Path]::GetFileName($candidate.Trim('"'))
        if (-not [string]::IsNullOrWhiteSpace($pathLeaf) -and
            ($pathLeaf -match '\.[A-Za-z0-9_-]{1,16}$')) {
            return 'file_name'
        }
    }
    if ($candidate -match '^[^\\/:*?"<>|]+\.(?i:exe|dll|sys|scr|pif|cpl|msi|msp|msix|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|url|jar|zip|rar|7z|iso|img|pdf|doc|docx|docm|xls|xlsx|xlsm|ppt|pptx|pptm|html|htm|chm|rtf|one|onepkg|svg|xps|ahk|py|pyc|dat|bin|tmp|log|json|xml|config|ini)$') {
        return 'file_name'
    }
    # IDNs must be classified before the generic file-name fallback. The wire representation is ASCII/Punycode, but operators and Windows DNS APIs can legitimately supply the Unicode form.
    if (($candidate.Length -le 254) -and
        ($candidate.IndexOf('.') -ge 0) -and
        ($candidate -notmatch '[\s\\/:*?"<>|]')) {
        try {
            $idn = New-Object Globalization.IdnMapping
            $asciiDomain = $idn.GetAscii($candidate.TrimEnd('.')).ToLowerInvariant()
            if (($asciiDomain.Length -le 253) -and
                ($asciiDomain -match '^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])$')) {
                return 'domain'
            }
        }
        catch {
            Write-Verbose ("Indicator IDN classification failed; file/text classification continues: {0}" -f $_.Exception.Message)
        }
    }
    if ($candidate -match '^[^\\/:*?"<>|]+\.[A-Za-z0-9_-]{1,16}$') {
        return 'file_name'
    }
    return 'text'
}

function ConvertTo-NormalizedIndicatorRole {
    param([string]$Role)

    $normalizedRole = ([string]$Role).Trim().ToLowerInvariant().Replace('-', '_')
    switch ($normalizedRole) {
        { $_ -in @('malicious', 'malware', 'block', 'deny') } { return 'malicious' }
        { $_ -in @('honeypot', 'sinkhole', 'decoy', 'defensive_infrastructure') } { return 'honeypot' }
        { $_ -in @('allowlist', 'allow', 'trusted') } { return 'allowlist' }
        { $_ -in @('benign', 'known_benign') } { return 'benign' }
        { $_ -in @('', 'watch', 'observe', 'unknown') } { return 'watch' }
        default { return 'watch' }
    }
}

function ConvertTo-NormalizedIndicatorConfidence {
    param([string]$Confidence)

    $normalizedConfidence = ([string]$Confidence).Trim().ToLowerInvariant()
    switch ($normalizedConfidence) {
        { $_ -in @('high', 'confirmed', 'certain') } { return 'high' }
        { $_ -in @('medium', 'moderate', 'probable') } { return 'medium' }
        { $_ -in @('low', 'possible') } { return 'low' }
        default { return 'unknown' }
    }
}

function ConvertTo-NormalizedIndicatorValue {
    param(
        [string]$Type,
        [string]$Value
    )

    $normalizedType = ConvertTo-NormalizedIndicatorType $Type $Value
    $candidate = ([string]$Value).Trim()
    switch ($normalizedType) {
        'sha256' {
            return $candidate.ToLowerInvariant()
        }
        'ip' {
            $parsedAddress = $null
            if ([Net.IPAddress]::TryParse($candidate, [ref]$parsedAddress)) {
                return $parsedAddress.ToString().ToLowerInvariant()
            }
            return $candidate.ToLowerInvariant()
        }
        'ip_port' {
            $endpointMatch = [regex]::Match(
                $candidate,
                '^(?:(?<ipv4>\d{1,3}(?:\.\d{1,3}){3})|\[(?<ipv6>[A-Fa-f0-9:]+)\]):(?<port>\d{1,5})$'
            )
            if ($endpointMatch.Success) {
                $addressText = if ($endpointMatch.Groups['ipv4'].Success) {
                    $endpointMatch.Groups['ipv4'].Value
                }
                else {
                    $endpointMatch.Groups['ipv6'].Value
                }
                $parsedAddress = $null
                if ([Net.IPAddress]::TryParse($addressText, [ref]$parsedAddress)) {
                    $normalizedAddress = $parsedAddress.ToString().ToLowerInvariant()
                    if ($normalizedAddress.Contains(':')) {
                        return ('[{0}]:{1}' -f $normalizedAddress, $endpointMatch.Groups['port'].Value)
                    }
                    return ('{0}:{1}' -f $normalizedAddress, $endpointMatch.Groups['port'].Value)
                }
            }
            return $candidate.ToLowerInvariant()
        }
        'domain' {
            $domain = $candidate.TrimEnd('.').ToLowerInvariant()
            try {
                $idn = New-Object Globalization.IdnMapping
                return $idn.GetAscii($domain).ToLowerInvariant()
            }
            catch {
                return $domain
            }
        }
        'url' {
            try {
                $uri = [Uri]$candidate
                $builder = New-Object UriBuilder($uri)
                $builder.Scheme = $builder.Scheme.ToLowerInvariant()
                $idn = New-Object Globalization.IdnMapping
                $builder.Host = $idn.GetAscii($builder.Host.TrimEnd('.')).ToLowerInvariant()
                return $builder.Uri.AbsoluteUri
            }
            catch {
                return $candidate.ToLowerInvariant()
            }
        }
        'file_name' {
            return ([IO.Path]::GetFileName($candidate.Trim('"'))).ToLowerInvariant()
        }
        default {
            return $candidate.ToLowerInvariant()
        }
    }
}

function Get-IndicatorVariantDescriptors {
    param([Parameter(Mandatory = $true)]$IndicatorRecord)

    $variants = New-Object 'System.Collections.Generic.List[object]'
    $seenVariants = @{}
    $addVariant = {
        param(
            [string]$VariantType,
            [string]$VariantValue,
            [string]$Rule
        )
        if ([string]::IsNullOrWhiteSpace($VariantValue)) {
            return
        }
        $key = ('{0}|{1}' -f $VariantType.ToLowerInvariant(), $VariantValue.ToLowerInvariant())
        if ($seenVariants.ContainsKey($key)) {
            return
        }
        $seenVariants[$key] = $true
        $variants.Add([PSCustomObject]@{
            Type = $VariantType.ToLowerInvariant()
            Value = $VariantValue
            Rule = $Rule
        })
    }

    $type = ([string]$IndicatorRecord.Type).ToLowerInvariant()
    $rawValue = ([string]$IndicatorRecord.Value).Trim()
    $normalizedValue = [string]$IndicatorRecord.NormalizedValue
    & $addVariant $type $normalizedValue 'normalized_exact'
    if ($rawValue.ToLowerInvariant() -ne $normalizedValue.ToLowerInvariant()) {
        & $addVariant $type $rawValue.ToLowerInvariant() 'raw_exact'
    }

    if ($type -eq 'ip_port') {
        $endpointMatch = [regex]::Match(
            $normalizedValue,
            '^(?:(?<ipv4>\d{1,3}(?:\.\d{1,3}){3})|\[(?<ipv6>[a-f0-9:]+)\]):(?<port>\d{1,5})$'
        )
        if ($endpointMatch.Success) {
            $address = if ($endpointMatch.Groups['ipv4'].Success) {
                $endpointMatch.Groups['ipv4'].Value
            }
            else {
                $endpointMatch.Groups['ipv6'].Value
            }
            & $addVariant 'ip' $address 'endpoint_address'
        }
    }
    elseif ($type -eq 'domain') {
        if ($normalizedValue.StartsWith('www.', [StringComparison]::OrdinalIgnoreCase)) {
            & $addVariant 'domain' $normalizedValue.Substring(4) 'strip_www'
        }
    }
    elseif ($type -eq 'url') {
        try {
            $uri = [Uri]$normalizedValue
            $normalizedHost = ConvertTo-NormalizedIndicatorValue 'domain' $uri.DnsSafeHost
            & $addVariant 'domain' $normalizedHost 'url_host'
            if ($normalizedHost.StartsWith('www.', [StringComparison]::OrdinalIgnoreCase)) {
                & $addVariant 'domain' $normalizedHost.Substring(4) 'url_host_strip_www'
            }
        }
        catch {
            Write-Verbose ("URL host variant generation failed; normalized exact matching remains available: {0}" -f $_.Exception.Message)
        }
    }

    return $variants.ToArray()
}

function Add-IndicatorMetadataVariant {
    param(
        [Parameter(Mandatory = $true)]
        [string]$VariantValue,

        [Parameter(Mandatory = $true)]
        $IndicatorRecord,

        [string]$NormalizationRule = 'normalized_exact'
    )

    $key = $VariantValue.Trim().TrimEnd('.').ToLowerInvariant()
    if ([string]::IsNullOrWhiteSpace($key)) {
        return
    }
    if (-not $script:IndicatorMetadataByValue.ContainsKey($key)) {
        $script:IndicatorMetadataByValue[$key] = New-Object 'System.Collections.Generic.List[object]'
    }
    $script:IndicatorMetadataByValue[$key].Add([PSCustomObject]@{
        IndicatorId = [string]$IndicatorRecord.IndicatorId
        Type = [string]$IndicatorRecord.Type
        Value = [string]$IndicatorRecord.Value
        Role = [string]$IndicatorRecord.Role
        Confidence = [string]$IndicatorRecord.Confidence
        NormalizationRule = $NormalizationRule
    })
}

function Get-IndicatorMetadata {
    param([string]$IndicatorValue)

    $key = ([string]$IndicatorValue).Trim().TrimEnd('.').ToLowerInvariant()
    if ($script:IndicatorMetadataByValue.ContainsKey($key)) {
        return Get-WinIRIndicatorMetadataAggregate @(
            $script:IndicatorMetadataByValue[$key].ToArray()
        ) $key
    }
    return Get-WinIRIndicatorMetadataAggregate @() $key
}

function Test-IndicatorShouldPrioritize {
    param([string]$IndicatorValue)

    $metadata = Get-IndicatorMetadata $IndicatorValue
    return ([string]$metadata.Role -notin @('allowlist', 'benign'))
}

function ConvertTo-NormalizedIndicatorType {
    param(
        [string]$Type,
        [string]$Value
    )

    $normalizedType = ([string]$Type).Trim().ToLowerInvariant().Replace('-', '_')
    switch ($normalizedType) {
        { $_ -in @('', 'auto') } { return (Get-IndicatorTypeFromValue $Value) }
        { $_ -in @('ip', 'ipv4', 'ipv6', 'ip_address') } { return 'ip' }
        { $_ -in @('ip_port', 'endpoint', 'network_endpoint') } { return 'ip_port' }
        { $_ -in @('domain', 'hostname', 'fqdn', 'dns') } { return 'domain' }
        { $_ -in @('url', 'uri') } { return 'url' }
        { $_ -in @('sha256', 'sha_256', 'hash') } { return 'sha256' }
        { $_ -in @('file_name', 'filename', 'file') } { return 'file_name' }
        'text' { return 'text' }
        default { return 'text' }
    }
}

function Import-LocalIndicatorFile {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return @()
    }
    $fullPath = [IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($Path))
    if ((-not (Test-LocalEvidencePath $fullPath)) -or
        (-not (Test-Path -LiteralPath $fullPath -PathType Leaf))) {
        throw "The indicator file is not a readable local regular file: $Path"
    }
    $indicatorFileInfo = Get-Item -LiteralPath $fullPath -Force
    if ($indicatorFileInfo.Length -gt 5MB) {
        throw 'The indicator file exceeds the 5 MiB safety limit.'
    }

    $rows = New-Object 'System.Collections.Generic.List[object]'
    if ([IO.Path]::GetExtension($fullPath) -ieq '.csv') {
        foreach ($row in @(Import-Csv -LiteralPath $fullPath -ErrorAction Stop)) {
            if ($rows.Count -ge 10000) {
                throw 'The indicator file exceeds the 10,000-record safety limit.'
            }
            $value = [string](Get-ObjectPropertyValue $row 'Value')
            if ([string]::IsNullOrWhiteSpace($value)) {
                continue
            }
            if ($value.Length -gt 2048) {
                throw 'An indicator value exceeds the 2,048-character safety limit.'
            }
            $type = [string](Get-ObjectPropertyValue $row 'Type')
            $type = ConvertTo-NormalizedIndicatorType $type $value
            $context = [string](Get-ObjectPropertyValue $row 'Context')
            $role = ConvertTo-NormalizedIndicatorRole ([string](Get-ObjectPropertyValue $row 'Role'))
            $confidence = ConvertTo-NormalizedIndicatorConfidence ([string](Get-ObjectPropertyValue $row 'Confidence'))
            $rows.Add([PSCustomObject]@{
                Type = $type
                Value = $value.Trim()
                Role = $role
                Confidence = $confidence
                Context = $context
                Source = 'IndicatorFile'
            })
        }
    }
    else {
        foreach ($line in @(Get-Content -LiteralPath $fullPath -ErrorAction Stop)) {
            if ($rows.Count -ge 10000) {
                throw 'The indicator file exceeds the 10,000-record safety limit.'
            }
            $value = [string]$line
            if ([string]::IsNullOrWhiteSpace($value) -or $value.TrimStart().StartsWith('#')) {
                continue
            }
            $value = $value.Trim()
            if ($value.Length -gt 2048) {
                throw 'An indicator value exceeds the 2,048-character safety limit.'
            }
            $rows.Add([PSCustomObject]@{
                Type = Get-IndicatorTypeFromValue $value
                Value = $value
                Role = 'watch'
                Confidence = 'unknown'
                Context = 'Operator-supplied indicator file'
                Source = 'IndicatorFile'
            })
        }
    }
    return $rows.ToArray()
}

function Initialize-CaseIndicators {
    param(
        [string[]]$Values = @(),
        [string]$Path = ''
    )

    $allIndicators = New-Object 'System.Collections.Generic.List[object]'
    foreach ($value in @($Values)) {
        if ([string]::IsNullOrWhiteSpace([string]$value)) {
            continue
        }
        $trimmedValue = ([string]$value).Trim()
        $allIndicators.Add([PSCustomObject]@{
            Type = ConvertTo-NormalizedIndicatorType '' $trimmedValue
            Value = $trimmedValue
            Role = 'watch'
            Confidence = 'unknown'
            Context = 'Operator-supplied command-line indicator'
            Source = 'CommandLine'
        })
    }
    foreach ($indicatorRecord in @(Import-LocalIndicatorFile $Path)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$indicatorRecord.Value)) {
            $allIndicators.Add($indicatorRecord)
        }
    }

    $seen = @{}
    $uniqueIndicators = New-Object 'System.Collections.Generic.List[object]'
    foreach ($indicatorRecord in $allIndicators) {
        $value = ([string]$indicatorRecord.Value).Trim()
        $type = ConvertTo-NormalizedIndicatorType ([string]$indicatorRecord.Type) $value
        $normalizedValue = ConvertTo-NormalizedIndicatorValue $type $value
        $role = ConvertTo-NormalizedIndicatorRole ([string]$indicatorRecord.Role)
        $confidence = ConvertTo-NormalizedIndicatorConfidence ([string]$indicatorRecord.Confidence)
        $source = [string]$indicatorRecord.Source
        $context = [string]$indicatorRecord.Context
        $idMaterial = ('{0}|{1}|{2}|{3}|{4}|{5}' -f $type, $normalizedValue, $role, $confidence, $source, $context)
        $indicatorId = Get-WinIRStableId 'ioc' $idMaterial 24
        if ($seen.ContainsKey($indicatorId)) {
            continue
        }
        $seen[$indicatorId] = $true
        $normalizedRecord = [PSCustomObject]@{
            IndicatorId = $indicatorId
            Type = $type
            Value = $value
            NormalizedValue = $normalizedValue
            Role = $role
            Confidence = $confidence
            Context = $context
            Source = $source
            MatchVariants = ''
        }
        $variantDescriptors = @(Get-IndicatorVariantDescriptors $normalizedRecord)
        $normalizedRecord.MatchVariants = @(
            $variantDescriptors |
                ForEach-Object { '{0}:{1}({2})' -f $_.Type, $_.Value, $_.Rule }
        ) -join ';'
        $uniqueIndicators.Add($normalizedRecord)
    }
    $script:CaseIndicators = $uniqueIndicators.ToArray()
    $script:NetworkIndicatorKeys = @{}
    $script:DomainIndicatorKeys = @{}
    $script:HashIndicatorKeys = @{}
    $script:FileNameIndicatorKeys = @{}
    $script:IndicatorMetadataByValue = @{}
    $script:IndicatorRecordsById = @{}
    foreach ($indicatorRecord in $script:CaseIndicators) {
        $type = ([string]$indicatorRecord.Type).ToLowerInvariant()
        $value = [string]$indicatorRecord.NormalizedValue
        $script:IndicatorRecordsById[[string]$indicatorRecord.IndicatorId] = $indicatorRecord
        $variantDescriptors = @(Get-IndicatorVariantDescriptors $indicatorRecord)
        foreach ($variantDescriptor in $variantDescriptors) {
            Add-IndicatorMetadataVariant -VariantValue ([string]$variantDescriptor.Value) -IndicatorRecord $indicatorRecord -NormalizationRule ([string]$variantDescriptor.Rule)
        }
        if ($type -eq 'ip_port') {
            $endpointMatch = [regex]::Match(
                $value,
                '^(?:(?<ipv4>\d{1,3}(?:\.\d{1,3}){3})|\[(?<ipv6>[a-f0-9:]+)\]):(?<port>\d{1,5})$'
            )
            if ($endpointMatch.Success) {
                $addressText = if ($endpointMatch.Groups['ipv4'].Success) {
                    $endpointMatch.Groups['ipv4'].Value
                }
                else {
                    $endpointMatch.Groups['ipv6'].Value
                }
                $parsedAddress = $null
                if ([Net.IPAddress]::TryParse($addressText, [ref]$parsedAddress)) {
                    $normalizedAddress = $parsedAddress.ToString().ToLowerInvariant()
                    $normalizedEndpoint = if ($normalizedAddress.Contains(':')) {
                        '[{0}]:{1}' -f $normalizedAddress, $endpointMatch.Groups['port'].Value
                    }
                    else {
                        '{0}:{1}' -f $normalizedAddress, $endpointMatch.Groups['port'].Value
                    }
                    $script:NetworkIndicatorKeys[$normalizedEndpoint] = $normalizedEndpoint
                }
            }
        }
        elseif ($type -eq 'ip') {
            $parsedAddress = $null
            if ([Net.IPAddress]::TryParse($value, [ref]$parsedAddress)) {
                $normalizedAddress = $parsedAddress.ToString().ToLowerInvariant()
                $script:NetworkIndicatorKeys[$normalizedAddress] = $normalizedAddress
            }
        }
        elseif ($type -eq 'domain') {
            foreach ($variantDescriptor in @($variantDescriptors | Where-Object { $_.Type -eq 'domain' })) {
                $domainKey = ([string]$variantDescriptor.Value).TrimEnd('.').ToLowerInvariant()
                $script:DomainIndicatorKeys[$domainKey] = $domainKey
            }
        }
        elseif ($type -eq 'url') {
            foreach ($variantDescriptor in @($variantDescriptors | Where-Object { $_.Type -eq 'domain' })) {
                $domainKey = ([string]$variantDescriptor.Value).TrimEnd('.').ToLowerInvariant()
                $script:DomainIndicatorKeys[$domainKey] = $domainKey
            }
        }
        elseif ($type -eq 'sha256') {
            $script:HashIndicatorKeys[$value] = $value
        }
        elseif ($type -eq 'file_name') {
            $fileNameKey = [IO.Path]::GetFileName($value)
            if (-not [string]::IsNullOrWhiteSpace($fileNameKey)) {
                $script:FileNameIndicatorKeys[$fileNameKey.ToLowerInvariant()] = $fileNameKey.ToLowerInvariant()
            }
        }
    }
}

function Get-NetworkIndicatorMatch {
    param(
        [string]$Address,
        [int]$Port
    )

    $parsedAddress = $null
    $normalizedAddress = ([string]$Address).Trim().ToLowerInvariant()
    if ([Net.IPAddress]::TryParse($normalizedAddress, [ref]$parsedAddress)) {
        $normalizedAddress = $parsedAddress.ToString().ToLowerInvariant()
    }
    $endpointKey = if ($normalizedAddress.Contains(':')) {
        ('[{0}]:{1}' -f $normalizedAddress, $Port).ToLowerInvariant()
    }
    else {
        ('{0}:{1}' -f $normalizedAddress, $Port).ToLowerInvariant()
    }
    if ($script:NetworkIndicatorKeys.ContainsKey($endpointKey)) {
        return [string]$script:NetworkIndicatorKeys[$endpointKey]
    }
    if ($script:NetworkIndicatorKeys.ContainsKey($normalizedAddress)) {
        return [string]$script:NetworkIndicatorKeys[$normalizedAddress]
    }
    return ''
}

function Get-DomainIndicatorMatch {
    param([string]$Name)

    $domainKey = ConvertTo-NormalizedIndicatorValue 'domain' ([string]$Name)
    $domainKey = $domainKey.Trim().TrimEnd('.').ToLowerInvariant()
    if ($script:DomainIndicatorKeys.ContainsKey($domainKey)) {
        return [string]$script:DomainIndicatorKeys[$domainKey]
    }
    if ($domainKey.StartsWith('www.') -and
        $script:DomainIndicatorKeys.ContainsKey($domainKey.Substring(4))) {
        return [string]$script:DomainIndicatorKeys[$domainKey.Substring(4)]
    }
    return ''
}

function Get-FileIndicatorMatch {
    param(
        [string]$Path,
        [string]$Sha256 = ''
    )

    if (-not [string]::IsNullOrWhiteSpace($Sha256)) {
        $hashKey = $Sha256.Trim().ToLowerInvariant()
        if ($script:HashIndicatorKeys.ContainsKey($hashKey)) {
            return [string]$script:HashIndicatorKeys[$hashKey]
        }
    }
    $fileNameKey = [IO.Path]::GetFileName([string]$Path).ToLowerInvariant()
    if ($script:FileNameIndicatorKeys.ContainsKey($fileNameKey)) {
        return [string]$script:FileNameIndicatorKeys[$fileNameKey]
    }
    return ''
}

function Get-FileTrustAssessment {
    param([string]$Path)

    $result = [PSCustomObject]@{
        Status = 'Unavailable'
        SignerSubject = ''
        IsSigned = $false
        IsMicrosoftSigned = $false
    }
    try {
        if ((-not (Test-LocalEvidencePath $Path)) -or
            (-not (Test-Path -LiteralPath $Path -PathType Leaf))) {
            return $result
        }
        $item = Get-Item -LiteralPath $Path -Force
        $cacheKey = ('{0}|{1}|{2}' -f
            $item.FullName.ToLowerInvariant(),
            $item.Length,
            $item.LastWriteTimeUtc.Ticks)
        if ($script:FileTrustAssessmentCache.ContainsKey($cacheKey)) {
            return $script:FileTrustAssessmentCache[$cacheKey]
        }
        $signature = Get-AuthenticodeSignature -LiteralPath $item.FullName -ErrorAction Stop
        $signerSubject = ''
        if ($null -ne $signature.SignerCertificate) {
            $signerSubject = [string]$signature.SignerCertificate.Subject
        }
        $result = [PSCustomObject]@{
            Status = [string]$signature.Status
            SignerSubject = $signerSubject
            IsSigned = ($null -ne $signature.SignerCertificate)
            IsMicrosoftSigned = (
                ([string]$signature.Status -eq 'Valid') -and
                ($signerSubject -match '(?i)O=Microsoft Corporation|CN=Microsoft Windows')
            )
        }
        $script:FileTrustAssessmentCache[$cacheKey] = $result
    }
    catch {
        $result = [PSCustomObject]@{
            Status = 'AssessmentError'
            SignerSubject = ''
            IsSigned = $false
            IsMicrosoftSigned = $false
        }
    }
    return $result
}

function Get-FileCandidateSignalWeight {
    param([string]$Signal)

    return Get-WinIRCandidateSignalWeight -Policy $script:CandidatePolicy -SignalId $Signal
}

function Add-UniqueCandidateValue {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [Collections.Generic.List[string]]$List,
        [string]$Value,
        [int]$MaximumCount = 100
    )

    if ([string]::IsNullOrWhiteSpace($Value)) {
        return $false
    }
    foreach ($existingValue in $List) {
        if ($existingValue.Equals($Value, [StringComparison]::OrdinalIgnoreCase)) {
            return $false
        }
    }
    if ($List.Count -ge $MaximumCount) {
        return $false
    }
    [void]$List.Add($Value)
    return $true
}

function Add-FileCandidateSignal {
    param(
        [Parameter(Mandatory = $true)]
        [object]$Candidate,
        [string]$Signal
    )

    if (Add-UniqueCandidateValue $Candidate.Signals $Signal 50) {
        $Candidate.Score = [int]$Candidate.Score + (Get-FileCandidateSignalWeight $Signal)
        return $true
    }
    return $false
}

function Get-FileCandidateTier {
    param(
        [int]$Score,
        [bool]$Required
    )

    return Get-WinIRCandidateTierFromPolicy -Policy $script:CandidatePolicy -Score $Score -Required $Required
}

function Add-FileCollectionCandidate {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [string]$Category,
        [Parameter(Mandatory = $true)]
        [string]$DestinationRelativeRoot,
        [Parameter(Mandatory = $true)]
        [string]$Source,
        [Parameter(Mandatory = $true)]
        [string]$Kind,
        [string[]]$Signals = @(),
        [switch]$Required,
        [long]$MaximumFileBytes = 64MB
    )

    if ((-not (Test-LocalEvidencePath $Path)) -or
        (-not (Test-Path -LiteralPath $Path -PathType Leaf))) {
        return $null
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        return $null
    }
    $candidateKey = $item.FullName.ToLowerInvariant()
    $candidate = $null
    if ($script:FileCandidates.ContainsKey($candidateKey)) {
        $candidate = $script:FileCandidates[$candidateKey]
    }
    else {
        $script:CandidateSequence++
        $trust = Get-FileTrustAssessment $item.FullName
        $candidate = [PSCustomObject]@{
            CandidateId = $script:CandidateSequence
            Path = $item.FullName
            Category = $Category
            DestinationRelativeRoot = $DestinationRelativeRoot
            Sources = New-Object 'System.Collections.Generic.List[string]'
            Kinds = New-Object 'System.Collections.Generic.List[string]'
            Signals = New-Object 'System.Collections.Generic.List[string]'
            PolicyId = $script:CandidatePolicy.PolicyId
            PolicySHA256 = $script:CandidatePolicy.SHA256
            PolicyProfile = $script:CandidatePolicy.ProfileName
            SignalExplanation = ''
            MatchedIndicators = New-Object 'System.Collections.Generic.List[string]'
            Score = 0
            Required = $false
            MaximumFileBytes = [int64]$MaximumFileBytes
            SizeBytes = [int64]$item.Length
            CreationTimeUtc = $item.CreationTimeUtc
            LastWriteTimeUtc = $item.LastWriteTimeUtc
            LastAccessTimeUtc = $item.LastAccessTimeUtc
            Attributes = [string]$item.Attributes
            SignatureStatus = [string]$trust.Status
            SignerSubject = [string]$trust.SignerSubject
            IsSigned = [bool]$trust.IsSigned
            IsMicrosoftSigned = [bool]$trust.IsMicrosoftSigned
            Sha256 = ''
            HashStatus = if ($script:HashIndicatorKeys.Count -gt 0) { 'Pending' } else { 'NotRequested' }
            Tier = ''
            Decision = 'Pending'
            DecisionReason = ''
            CollectedRelativePath = ''
        }
        $script:FileCandidates[$candidateKey] = $candidate

        if (Test-HighRiskWritablePath $item.FullName) {
            [void](Add-FileCandidateSignal $candidate 'HighRiskWritablePath')
        }
        elseif (Test-UserWritableOrUnusualPath $item.FullName) {
            [void](Add-FileCandidateSignal $candidate 'NonStandardPath')
        }
        if (Test-RandomLikeFileName $item.FullName) {
            [void](Add-FileCandidateSignal $candidate 'RandomLikeName')
        }
        if (Test-CommunicationRuntimePath $item.FullName) {
            [void](Add-FileCandidateSignal $candidate 'CommunicationRuntime')
        }
        if ($candidate.IsMicrosoftSigned) {
            [void](Add-FileCandidateSignal $candidate 'ValidMicrosoftSignature')
        }
        elseif (($candidate.SignatureStatus -eq 'Valid') -and $candidate.IsSigned) {
            [void](Add-FileCandidateSignal $candidate 'ValidThirdPartySignature')
        }
        else {
            [void](Add-FileCandidateSignal $candidate 'UnsignedOrUnknown')
        }
    }

    [void](Add-UniqueCandidateValue $candidate.Sources $Source 100)
    [void](Add-UniqueCandidateValue $candidate.Kinds $Kind 30)
    foreach ($signal in $Signals) {
        [void](Add-FileCandidateSignal $candidate $signal)
    }
    if ($Required) {
        $candidate.Required = $true
    }
    if ([int64]$MaximumFileBytes -gt [int64]$candidate.MaximumFileBytes) {
        $candidate.MaximumFileBytes = [int64]$MaximumFileBytes
    }
    if (($Category -eq 'PersistenceBinaries') -and
        ($candidate.Category -ne 'PersistenceBinaries')) {
        $candidate.Category = $Category
        $candidate.DestinationRelativeRoot = $DestinationRelativeRoot
    }

    $matchedIndicator = Get-FileIndicatorMatch $item.FullName
    if (-not [string]::IsNullOrWhiteSpace($matchedIndicator)) {
        $newMatch = Add-UniqueCandidateValue $candidate.MatchedIndicators $matchedIndicator 20
        if (Test-IndicatorShouldPrioritize $matchedIndicator) {
            [void](Add-FileCandidateSignal $candidate 'ExplicitFileNameIndicator')
            $candidate.Required = $true
        }
        $candidate.MaximumFileBytes = [Math]::Max([int64]$candidate.MaximumFileBytes, [int64]$script:MaxFileBytes)
        if ($newMatch) {
            Write-IndicatorMatch `
                -IndicatorValue $matchedIndicator `
                -Source 'FileCandidateName' `
                -Context ('CandidateId={0}; Path={1}; Source={2}; Kind={3}' -f $candidate.CandidateId, $candidate.Path, $Source, $Kind)
        }
    }
    $candidate.Tier = Get-FileCandidateTier ([int]$candidate.Score) ([bool]$candidate.Required)
    $candidate.SignalExplanation = Get-WinIRCandidateSignalExplanation -Policy $script:CandidatePolicy -SignalIds $candidate.Signals.ToArray()
    return $candidate
}

function Resolve-FileCandidateHashIndicators {
    if ($script:HashIndicatorKeys.Count -eq 0) {
        return
    }

    $maximumHashFiles = 2000
    $maximumHashBytes = [Math]::Min([int64]2GB, [Math]::Max([int64]256MB, [int64]($script:HardMaxTotalBytes / 4)))
    $maximumSingleHashBytes = [Math]::Min([int64]256MB, [int64]$script:MaxFileBytes)
    $hashedFiles = 0
    $hashedBytes = [int64]0
    $orderedCandidates = @(
        $script:FileCandidates.Values |
            Sort-Object @{ Expression = { [int]$_.Score }; Descending = $true },
                @{ Expression = { [int64]$_.SizeBytes } },
                @{ Expression = { [string]$_.Path } }
    )
    foreach ($candidate in $orderedCandidates) {
        if (Test-CollectionDeadline) {
            $candidate.HashStatus = 'DeadlineReached'
            continue
        }
        if ([int64]$candidate.SizeBytes -gt $maximumSingleHashBytes) {
            $candidate.HashStatus = 'TooLargeForBoundedHash'
            continue
        }
        if (($hashedFiles -ge $maximumHashFiles) -or
            (($hashedBytes + [int64]$candidate.SizeBytes) -gt $maximumHashBytes)) {
            $candidate.HashStatus = 'HashBudgetReached'
            continue
        }
        $stream = $null
        $sha256 = $null
        try {
            $stream = New-Object IO.FileStream(
                $candidate.Path,
                [IO.FileMode]::Open,
                [IO.FileAccess]::Read,
                ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
            )
            $sha256 = [Security.Cryptography.SHA256]::Create()
            $hashBytes = $sha256.ComputeHash($stream)
            $hashText = (($hashBytes | ForEach-Object { $_.ToString('x2') }) -join '').ToUpperInvariant()
            $candidate.Sha256 = $hashText
            $candidate.HashStatus = 'HashedNoMatch'
            $hashedFiles++
            $hashedBytes += [int64]$candidate.SizeBytes
            $matchedIndicator = Get-FileIndicatorMatch $candidate.Path $hashText
            if (-not [string]::IsNullOrWhiteSpace($matchedIndicator)) {
                $newMatch = Add-UniqueCandidateValue $candidate.MatchedIndicators $matchedIndicator 20
                if (Test-IndicatorShouldPrioritize $matchedIndicator) {
                    [void](Add-FileCandidateSignal $candidate 'ExplicitHashIndicator')
                    $candidate.Required = $true
                }
                $candidate.MaximumFileBytes = [Math]::Max([int64]$candidate.MaximumFileBytes, [int64]$script:MaxFileBytes)
                $candidate.HashStatus = 'Matched'
                if ($newMatch) {
                    Write-IndicatorMatch `
                        -IndicatorValue $matchedIndicator `
                        -Source 'FileCandidateHash' `
                        -Context ('CandidateId={0}; Path={1}; SHA256={2}' -f $candidate.CandidateId, $candidate.Path, $hashText)
                }
            }
        }
        catch {
            $candidate.HashStatus = 'HashError'
            Write-CollectionError 'FileCandidateHash' $candidate.Path $_ -MarksPartial:$false
        }
        finally {
            if ($null -ne $sha256) {
                $sha256.Dispose()
            }
            if ($null -ne $stream) {
                $stream.Dispose()
            }
        }
        $candidate.Tier = Get-FileCandidateTier ([int]$candidate.Score) ([bool]$candidate.Required)
        $candidate.SignalExplanation = Get-WinIRCandidateSignalExplanation -Policy $script:CandidatePolicy -SignalIds $candidate.Signals.ToArray()
    }
}

function Invoke-OneFileCandidateCollection {
    param(
        [Parameter(Mandatory = $true)]
        [object]$Candidate,
        [string]$PoolName
    )

    if ([int64]$Candidate.SizeBytes -gt [int64]$Candidate.MaximumFileBytes) {
        $Candidate.Decision = 'OversizedMetadataOnly'
        $Candidate.DecisionReason = ('Candidate exceeds bounded per-file limit of {0} bytes' -f $Candidate.MaximumFileBytes)
        Write-SkippedArtifact `
            $Candidate.Category `
            $Candidate.Path `
            $Candidate.SizeBytes `
            $Candidate.DecisionReason `
            -MarksPartial:([bool]$Candidate.Required)
        $fileInfo = Get-Item -LiteralPath $Candidate.Path -Force
        Add-FileLead ('Candidate not copied: ' + ($Candidate.Sources -join ' | ')) $fileInfo ''
        return [int64]0
    }

    $sourceKey = $Candidate.Path.ToLowerInvariant()
    $alreadyCollected = $script:CopiedSources.ContainsKey($sourceKey)
    $destinationName = '{0:D6}_{1}' -f $Candidate.CandidateId, (Get-SafeFileName ([IO.Path]::GetFileName($Candidate.Path)))
    $operationBudgetKey = if ($Candidate.Category -eq 'PersistenceBinaries') {
        'CandidatePersistenceBinaries'
    }
    else {
        'CandidateProcessArtifacts'
    }
    $collectedRelativePath = Copy-ForensicFile `
        -SourcePath $Candidate.Path `
        -DestinationRelativePath (Join-Path $Candidate.DestinationRelativeRoot $destinationName) `
        -Category $Candidate.Category `
        -Notes ('Prioritized candidate; Tier={0}; Score={1}; Pool={2}; Policy={3}; Sources={4}; Signals={5}; Explanation={6}' -f
            $Candidate.Tier,
            $Candidate.Score,
            $PoolName,
            $Candidate.PolicyId,
            ($Candidate.Sources -join ' | '),
            ($Candidate.Signals -join ' | '),
            $Candidate.SignalExplanation) `
        -CategoryLimitBytes (320MB) `
        -BudgetKey $operationBudgetKey `
        -AffectsCompleteness ([bool]$Candidate.Required)
    if (-not [string]::IsNullOrWhiteSpace($collectedRelativePath)) {
        $Candidate.CollectedRelativePath = $collectedRelativePath
        $Candidate.Decision = if ($alreadyCollected) { 'AlreadyCollected' } else { 'Collected' }
        $Candidate.DecisionReason = ('Selected from {0} pool' -f $PoolName)
        $fileInfo = Get-Item -LiteralPath $Candidate.Path -Force
        Add-FileLead ('Prioritized candidate: ' + ($Candidate.Sources -join ' | ')) $fileInfo $collectedRelativePath
        if ($alreadyCollected) {
            return [int64]0
        }
        return [int64]$Candidate.SizeBytes
    }

    $Candidate.Decision = 'CopyRejected'
    $Candidate.DecisionReason = 'Copy failed or an enforced category/total budget rejected the file; see skipped_artifacts.tsv and collection_errors.tsv'
    return [int64]0
}

function Invoke-PrioritizedFileCandidateCollection {
    if ($script:CandidateCollectionCompleted) {
        return
    }
    $script:CandidateCollectionCompleted = $true
    Resolve-FileCandidateHashIndicators

    $allCandidates = @(
        $script:FileCandidates.Values |
            ForEach-Object {
                $_.Tier = Get-FileCandidateTier ([int]$_.Score) ([bool]$_.Required)
                $_.SignalExplanation = Get-WinIRCandidateSignalExplanation -Policy $script:CandidatePolicy -SignalIds $_.Signals.ToArray()
                $_
            } |
            Sort-Object @{ Expression = { if ($_.Required) { 0 } else { 1 } } },
                @{ Expression = { [int]$_.Score }; Descending = $true },
                @{ Expression = { [int64]$_.SizeBytes } },
                @{ Expression = { [string]$_.Path } }
    )
    $script:CandidateTotalCount = $allCandidates.Count
    $candidateBudgetPlan = Get-WinIRCandidateBudgetPlan `
        -Policy $script:CandidatePolicy `
        -HardMaximumBytes $script:HardMaxTotalBytes
    $candidateBudget = [int64]$candidateBudgetPlan.CandidateBudgetBytes
    $uncertaintyReserve = [int64]$candidateBudgetPlan.UncertaintyReserveBytes
    $highConfidenceLimit = [int64]$candidateBudgetPlan.HighConfidenceBytes
    $selectedBytes = [int64]0
    $uncertaintySelectedBytes = [int64]0
    $deferredHigh = New-Object 'System.Collections.Generic.List[object]'
    $deferredUncertain = New-Object 'System.Collections.Generic.List[object]'

    $requiredCandidates = @($allCandidates | Where-Object { $_.Required })
    foreach ($candidate in $requiredCandidates) {
        $selectedBytes += Invoke-OneFileCandidateCollection $candidate 'Required'
    }

    $highCandidates = @(
        $allCandidates |
            Where-Object { (-not $_.Required) -and ($_.Tier -in @('Critical', 'High')) }
    )
    foreach ($candidate in $highCandidates) {
        if (($selectedBytes + [int64]$candidate.SizeBytes) -le $highConfidenceLimit) {
            $selectedBytes += Invoke-OneFileCandidateCollection $candidate 'HighConfidence'
        }
        else {
            [void]$deferredHigh.Add($candidate)
        }
    }

    $uncertainCandidates = @($allCandidates | Where-Object { $_.Tier -eq 'Uncertain' })
    foreach ($candidate in $uncertainCandidates) {
        if (($uncertaintySelectedBytes + [int64]$candidate.SizeBytes) -le $uncertaintyReserve) {
            $copiedBytes = Invoke-OneFileCandidateCollection $candidate 'UncertaintyReserve'
            $selectedBytes += $copiedBytes
            $uncertaintySelectedBytes += $copiedBytes
        }
        else {
            [void]$deferredUncertain.Add($candidate)
        }
    }

    foreach ($candidate in $deferredHigh) {
        if (($selectedBytes + [int64]$candidate.SizeBytes) -le $candidateBudget) {
            $selectedBytes += Invoke-OneFileCandidateCollection $candidate 'HighConfidenceRemainder'
        }
        else {
            $candidate.Decision = 'BudgetDeferred'
            $candidate.DecisionReason = 'Candidate copy budget retained higher-ranked evidence or the uncertainty reserve'
        }
    }
    foreach ($candidate in $deferredUncertain) {
        if (($selectedBytes + [int64]$candidate.SizeBytes) -le $candidateBudget) {
            $copiedBytes = Invoke-OneFileCandidateCollection $candidate 'UncertaintyRemainder'
            $selectedBytes += $copiedBytes
            $uncertaintySelectedBytes += $copiedBytes
        }
        else {
            $candidate.Decision = 'BudgetDeferred'
            $candidate.DecisionReason = 'Candidate copy budget exhausted after higher-ranked and uncertainty-reserve selections'
        }
    }

    foreach ($candidate in ($allCandidates | Where-Object { $_.Tier -eq 'MetadataOnly' })) {
        $candidate.Decision = 'MetadataOnly'
        $candidate.DecisionReason = 'Multi-signal score remained below the bounded-copy threshold'
    }

    $decisionRows = foreach ($candidate in ($allCandidates | Sort-Object CandidateId)) {
        if ($candidate.Decision -in @('Collected', 'AlreadyCollected')) {
            $script:CandidateCollectedCount++
            if ($candidate.Tier -eq 'Uncertain') {
                $script:CandidateUncertaintyCollectedCount++
            }
        }
        elseif ($candidate.Decision -in @('MetadataOnly', 'OversizedMetadataOnly')) {
            $script:CandidateMetadataOnlyCount++
        }
        else {
            $script:CandidateBudgetSkippedCount++
            if (($null -eq $script:CandidateHighestSkippedScore) -or
                ([int]$candidate.Score -gt [int]$script:CandidateHighestSkippedScore)) {
                $script:CandidateHighestSkippedScore = [int]$candidate.Score
            }
        }
        [PSCustomObject]@{
            CandidateId = $candidate.CandidateId
            Path = $candidate.Path
            SizeBytes = $candidate.SizeBytes
            CreationTimeUtc = $candidate.CreationTimeUtc
            LastWriteTimeUtc = $candidate.LastWriteTimeUtc
            SignatureStatus = $candidate.SignatureStatus
            SignerSubject = $candidate.SignerSubject
            IsMicrosoftSigned = $candidate.IsMicrosoftSigned
            Sha256 = $candidate.Sha256
            HashStatus = $candidate.HashStatus
            Sources = ($candidate.Sources -join ' | ')
            Kinds = ($candidate.Kinds -join ' | ')
            Signals = ($candidate.Signals -join ' | ')
            SignalExplanation = $candidate.SignalExplanation
            PolicyId = $candidate.PolicyId
            PolicySHA256 = $candidate.PolicySHA256
            PolicyProfile = $candidate.PolicyProfile
            MatchedIndicators = ($candidate.MatchedIndicators -join ' | ')
            Score = $candidate.Score
            Tier = $candidate.Tier
            Required = $candidate.Required
            Decision = $candidate.Decision
            DecisionReason = $candidate.DecisionReason
            CollectedRelativePath = $candidate.CollectedRelativePath
        }
    }
    Export-CsvArtifact '00_Metadata\file_candidate_decisions.csv' @($decisionRows) 'Metadata' 'Auditable multi-signal candidate ranking and bounded-copy decisions'
}

function Test-UserWritableOrUnusualPath {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return $false
    }
    $expanded = [Environment]::ExpandEnvironmentVariables($Path)
    $patterns = @(
        '\\Users\\',
        '\\ProgramData\\',
        '\\Windows\\Temp\\',
        '\\Temp\\',
        '\\AppData\\',
        '\\Public\\',
        '\\Recycle\.Bin\\'
    )
    foreach ($pattern in $patterns) {
        if ($expanded -match $pattern) {
            return $true
        }
    }
    try {
        if (-not [IO.Path]::IsPathRooted($expanded)) {
            return $false
        }
        $fullPath = [IO.Path]::GetFullPath($expanded)
        $standardRoots = @(
            $env:SystemRoot,
            $env:ProgramFiles,
            ${env:ProgramFiles(x86)}
        )
        foreach ($standardRoot in $standardRoots) {
            if ([string]::IsNullOrWhiteSpace($standardRoot)) {
                continue
            }
            $standardPrefix = [IO.Path]::GetFullPath($standardRoot).TrimEnd('\') + '\'
            if ($fullPath.StartsWith($standardPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                return $false
            }
        }
        return $true
    }
    catch {
        return $false
    }
}

function Test-HighRiskWritablePath {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return $false
    }
    $expanded = [Environment]::ExpandEnvironmentVariables($Path).Replace('/', '\')
    return ($expanded -match '(?i)\\(?:Users|ProgramData|Windows\\Temp|Temp|Public|\$Recycle\.Bin)\\')
}

function Test-CommunicationRuntimePath {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return $false
    }
    $expanded = [Environment]::ExpandEnvironmentVariables($Path).Replace('/', '\')
    return ($expanded -match '(?i)\\(?:xplugin\\plugins|node_modules|resources|runtime|extracted)(?:\\|$)')
}

function Test-EventLogQueryHasEvents {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Channel,

        [Parameter(Mandatory = $true)]
        [string]$XPath
    )

    $reader = $null
    $record = $null
    try {
        $query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery(
            $Channel,
            [System.Diagnostics.Eventing.Reader.PathType]::LogName,
            $XPath
        )
        $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
        $record = $reader.ReadEvent()
        return ($null -ne $record)
    }
    catch {
        $failureKey = ('{0}|{1}' -f $Channel, $XPath).ToLowerInvariant()
        if (-not $script:EventQueryFailureKeys.ContainsKey($failureKey)) {
            $script:EventQueryFailureKeys[$failureKey] = $true
            Write-CollectionError 'EventLogQueryProbe' $Channel $_ -MarksPartial:$false
        }
        return $null
    }
    finally {
        if ($null -ne $record) {
            $record.Dispose()
        }
        if ($null -ne $reader) {
            $reader.Dispose()
        }
    }
}

function Register-EventQueryCoverage {
    param(
        [string]$QueryId,
        [string]$Channel,
        [string]$OutputName,
        [string]$XPath = '',
        [bool]$Required = $false,
        [Parameter(Mandatory = $true)]
        [ValidateSet('Collected', 'Empty', 'Unavailable', 'Bounded', 'Failed', 'NotApplicable', 'NotRequested')]
        [string]$State,
        [string]$Status = '',
        [Nullable[int]]$ExitCode = $null,
        [long]$Bytes = 0,
        [string]$Message = ''
    )

    if ([string]::IsNullOrWhiteSpace($QueryId)) {
        $QueryId = 'derived.' + (Get-WinIRStableId 'query' ("$Channel|$OutputName|$XPath") 24).Substring(6)
    }
    $script:EventQuerySequence++
    $xpathHash = if ([string]::IsNullOrWhiteSpace($XPath)) { '' } else { Get-WinIRCheckpointSha256 $XPath }
    $row = [PSCustomObject]@{
        SchemaVersion = '1.0.0'
        Sequence = $script:EventQuerySequence
        ProfileId = $script:EventProfile.ProfileId
        ProfileName = $script:EventProfile.ProfileName
        ProfileSHA256 = $script:EventProfile.SHA256
        QueryId = $QueryId
        Channel = $Channel
        OutputName = $OutputName
        XPathSHA256 = $xpathHash
        Required = $Required
        State = $State
        Status = $Status
        ExitCode = $ExitCode
        Bytes = $Bytes
        Message = $Message
        ObservedUtc = [DateTime]::UtcNow.ToString('o')
    }
    $script:EventQueryRows.Add($row)
    [void](Register-SourceCoverage -SourceId (Get-WinIRStableId 'source' ("event-query|$QueryId|$OutputName") 24) -CollectorId 'eventlogs.highvalue' -State $State -Target ("$Channel::$QueryId") -Required:$Required -Discovered $(if ($State -in @('Collected', 'Empty', 'Bounded', 'Failed')) { 1 } else { 0 }) -Attempted $(if ($State -in @('Collected', 'Empty', 'Bounded', 'Failed')) { 1 } else { 0 }) -Collected $(if ($State -eq 'Collected') { 1 } else { 0 }) -Bytes $Bytes -ConsistencyMode 'EventQueryProfile/1.0.0' -Message $Message)
    return $row
}

function Export-EventLogChannel {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Channel,

        [Parameter(Mandatory = $true)]
        [string]$OutputName,

        [string]$XPath,

        [int]$TimeoutSeconds = 240,

        [string]$QueryId = '',

        [bool]$Required = $false
    )

    if (-not [string]::IsNullOrWhiteSpace($XPath)) {
        $queryHasEvents = Test-EventLogQueryHasEvents $Channel $XPath
        if ($null -eq $queryHasEvents) {
            $queryErrorResult = [PSCustomObject]@{
                Success = $false
                Status = 'QueryError'
                ExitCode = 15001
                StdErr = 'Event-log query preflight failed; native export was not attempted'
            }
            [void](Register-EventQueryCoverage $QueryId $Channel $OutputName $XPath $Required 'Failed' $queryErrorResult.Status $queryErrorResult.ExitCode 0 $queryErrorResult.StdErr)
            return $queryErrorResult
        }
        if (($null -ne $queryHasEvents) -and (-not $queryHasEvents)) {
            $emptyResult = [PSCustomObject]@{
                Success = $false
                Status = 'EmptyOrMissing'
                ExitCode = 0
                StdErr = ''
            }
            [void](Register-EventQueryCoverage $QueryId $Channel $OutputName $XPath $Required 'Empty' $emptyResult.Status $emptyResult.ExitCode 0 'The query was valid and returned no events.')
            return $emptyResult
        }
    }

    $destination = Get-StagingDestination (Join-Path '06_EventLogs' $OutputName)
    $arguments = @('epl', $Channel, $destination, '/ow:true')
    if (-not [string]::IsNullOrWhiteSpace($XPath)) {
        $arguments += "/q:$XPath"
    }
    $result = Invoke-NativeFileExport $script:WevtutilExe $arguments $destination 'EventLogs' $TimeoutSeconds ("Channel=$Channel") (500MB)
    $bytes = if (Test-Path -LiteralPath $destination -PathType Leaf) { [int64](Get-Item -LiteralPath $destination -Force).Length } else { [int64]0 }
    $state = if ($result.Success) {
        'Collected'
    }
    elseif ($result.Status -eq 'EmptyOrMissing') {
        'Empty'
    }
    elseif ($result.Status -in @('Budget', 'Timeout', 'Deadline', 'Oversize', 'CaptureLimit')) {
        'Bounded'
    }
    else {
        'Failed'
    }
    [void](Register-EventQueryCoverage $QueryId $Channel $OutputName $XPath $Required $state ([string]$result.Status) $result.ExitCode $bytes ([string]$result.StdErr))
    return $result
}

function Split-EventIdGroups {
    param(
        [Parameter(Mandatory = $true)]
        [int[]]$EventIds,

        [ValidateRange(1, 18)]
        [int]$MaximumGroupSize = 15
    )

    $uniqueIds = @($EventIds | Sort-Object -Unique)
    $groups = New-Object 'System.Collections.Generic.List[object]'
    for ($offset = 0; $offset -lt $uniqueIds.Count; $offset += $MaximumGroupSize) {
        $groupEnd = [Math]::Min($uniqueIds.Count - 1, ($offset + $MaximumGroupSize - 1))
        $groups.Add([PSCustomObject]@{
            EventIds = @($uniqueIds[$offset..$groupEnd])
        })
    }
    return $groups.ToArray()
}

function ConvertTo-EventIdCondition {
    param(
        [Parameter(Mandatory = $true)]
        [int[]]$EventIds
    )

    $uniqueIds = @($EventIds | Sort-Object -Unique)
    if ($uniqueIds.Count -eq 0) {
        return ''
    }
    return '(' + (($uniqueIds | ForEach-Object { "EventID=$_" }) -join ' or ') + ')'
}

function Test-EventLogChannelExists {
    param([string]$Channel)

    try {
        $logMetadata = Get-WinEvent -ListLog $Channel -ErrorAction Stop
        return ($null -ne $logMetadata)
    }
    catch [System.Exception] {
        $exceptionType = $_.Exception.GetType().FullName
        $fullyQualifiedErrorId = [string]$_.FullyQualifiedErrorId
        if (
            ($exceptionType -eq 'System.Diagnostics.Eventing.Reader.EventLogNotFoundException') -or
            ($fullyQualifiedErrorId -match '(?i)NoMatchingLogs|EventLogNotFound')
        ) {
            return $false
        }
        Write-CollectionError 'EventLogChannelMetadata' $Channel $_
        return $null
    }
}

function Export-EventLogInterval {
    param(
        [string]$Channel,
        [string]$OutputPrefix,
        [DateTime]$StartUtc,
        [DateTime]$EndUtc,
        [string]$EventCondition = '',
        [hashtable]$AttemptState,
        [int]$MaxAttempts = 200,
        [int]$MinimumWindowMinutes = 60,
        [string]$QueryId = '',
        [bool]$Required = $false
    )

    if (Test-CollectionDeadline) {
        Write-SkippedArtifact 'EventLogs' $Channel 0 ("Deadline reached before interval {0:o} to {1:o}" -f $StartUtc, $EndUtc) -MarksPartial
        return 'Timeout'
    }
    $AttemptState['Attempts'] = [int]$AttemptState['Attempts'] + 1
    if ($AttemptState['Attempts'] -gt $MaxAttempts) {
        Write-SkippedArtifact 'EventLogs' $Channel 0 ("Event export attempt limit reached; missing interval {0:o} to {1:o}" -f $StartUtc, $EndUtc) -MarksPartial
        return 'Limit'
    }

    $startBoundary = $StartUtc.ToUniversalTime()
    $endBoundary = $EndUtc.ToUniversalTime()
    $startText = $startBoundary.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
    $endText = $endBoundary.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
    if ([string]::IsNullOrWhiteSpace($EventCondition)) {
        $query = "*[System[TimeCreated[@SystemTime>='$startText' and @SystemTime<'$endText']]]"
    }
    else {
        $query = "*[System[(($EventCondition) and TimeCreated[@SystemTime>='$startText' and @SystemTime<'$endText'])]]"
    }

    $script:EventExportSequence++
    $outputName = '{0}_{1:D4}_{2}_{3}.evtx' -f `
        $OutputPrefix,
        $script:EventExportSequence,
        $startBoundary.ToString('yyyyMMddTHHmmssZ'),
        $endBoundary.ToString('yyyyMMddTHHmmssZ')
    $intervalQueryId = if ([string]::IsNullOrWhiteSpace($QueryId)) { '' } else { '{0}.window.{1:D4}' -f $QueryId, $script:EventExportSequence }
    $exportResult = Export-EventLogChannel $Channel $outputName $query 300 $intervalQueryId $Required
    if ($exportResult.Success) {
        return 'Collected'
    }
    if ($exportResult.Status -eq 'Budget') {
        Write-SkippedArtifact 'EventLogs' $Channel 0 ("Event-log budget reached before interval {0:o} to {1:o}" -f $startBoundary, $endBoundary) -MarksPartial
        return 'Budget'
    }
    if ($exportResult.Status -in @('Oversize', 'Timeout')) {
        $durationMinutes = ($endBoundary - $startBoundary).TotalMinutes
        if ($durationMinutes -le $MinimumWindowMinutes) {
            Write-SkippedArtifact 'EventLogs' $Channel 0 ("Interval remained unavailable at minimum window; missing {0:o} to {1:o}; Status={2}" -f $startBoundary, $endBoundary, $exportResult.Status) -MarksPartial
            if ($exportResult.Status -eq 'Timeout') {
                return 'Timeout'
            }
            return 'OversizeAtMinimum'
        }
        $midpoint = $startBoundary.AddTicks([int64](($endBoundary.Ticks - $startBoundary.Ticks) / 2))
        # Preserve the evidence closest to the alert first. If collection stops in the newer half, explicitly account for the older unattempted half.
        $rightStatus = Export-EventLogInterval $Channel $OutputPrefix $midpoint $endBoundary $EventCondition $AttemptState $MaxAttempts $MinimumWindowMinutes $QueryId $Required
        if ($rightStatus -in @('Budget', 'Timeout', 'Limit')) {
            Write-SkippedArtifact 'EventLogs' $Channel 0 ("Collection stopped before older sibling; missing {0:o} to {1:o}; StopStatus={2}" -f $startBoundary, $midpoint, $rightStatus) -MarksPartial
            return $rightStatus
        }
        return (Export-EventLogInterval $Channel $OutputPrefix $startBoundary $midpoint $EventCondition $AttemptState $MaxAttempts $MinimumWindowMinutes $QueryId $Required)
    }
    if ($exportResult.Status -eq 'EmptyOrMissing') {
        return 'Empty'
    }
    if ($exportResult.Status -eq 'QueryError') {
        Write-SkippedArtifact 'EventLogs' $Channel 0 ("Query validation failed for interval {0:o} to {1:o}; no retries were attempted" -f $startBoundary, $endBoundary) -MarksPartial
        return 'QueryError'
    }
    Write-SkippedArtifact 'EventLogs' $Channel 0 ("Export failed for exact interval {0:o} to {1:o}; Status={2}" -f $startBoundary, $endBoundary, $exportResult.Status) -MarksPartial
    $script:PartialCollection = $true
    return $exportResult.Status
}

function Export-EventLogWindows {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Channel,

        [Parameter(Mandatory = $true)]
        [string]$OutputPrefix,

        [Parameter(Mandatory = $true)]
        [DateTime]$StartUtc,

        [Parameter(Mandatory = $true)]
        [DateTime]$EndUtc,

        [ValidateRange(1, 30)]
        [int]$WindowDays = 7,

        [string]$EventCondition = '',

        [int]$MaxWindows = 200,

        [string]$QueryId = '',

        [bool]$Required = $false
    )

    $channelExists = Test-EventLogChannelExists $Channel
    if ($null -eq $channelExists) {
        return
    }
    if (-not $channelExists) {
        Write-SkippedArtifact 'EventLogs' $Channel 0 'Expected event channel could not be reopened for bounded interval export' -MarksPartial
        return
    }

    $startBoundary = $StartUtc.ToUniversalTime()
    $cursor = $EndUtc.ToUniversalTime()
    if (Test-CollectionDeadline) {
        Write-SkippedArtifact 'EventLogs' $Channel 0 ("Deadline reached before channel; missing {0:o} to {1:o}" -f $startBoundary, $cursor) -MarksPartial
        return
    }
    $attemptState = @{ Attempts = 0 }
    if (-not [string]::IsNullOrWhiteSpace($EventCondition)) {
        $preflightEnd = $cursor
        $preflightStart = $preflightEnd.AddMinutes(-1)
        if ($preflightStart -lt $startBoundary) {
            $preflightStart = $startBoundary
        }
        $preflightStartText = $preflightStart.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
        $preflightEndText = $preflightEnd.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
        $preflightQuery = "*[System[(($EventCondition) and TimeCreated[@SystemTime>='$preflightStartText' and @SystemTime<'$preflightEndText'])]]"
        if ($null -eq (Test-EventLogQueryHasEvents $Channel $preflightQuery)) {
            Write-SkippedArtifact 'EventLogs' $Channel 0 'Event condition failed preflight validation; bounded retries were suppressed' -MarksPartial
            return 'QueryError'
        }
    }
    while ($cursor -gt $startBoundary) {
        $windowStart = $cursor.AddDays(-$WindowDays)
        if ($windowStart -lt $startBoundary) {
            $windowStart = $startBoundary
        }
        $status = Export-EventLogInterval $Channel $OutputPrefix $windowStart $cursor $EventCondition $attemptState $MaxWindows 60 $QueryId $Required
        if ($status -in @('Budget', 'Timeout', 'Limit', 'QueryError')) {
            if ($windowStart -gt $startBoundary) {
                Write-SkippedArtifact 'EventLogs' $Channel 0 ("Collection stopped; missing older remainder {0:o} to {1:o}; StopStatus={2}" -f $startBoundary, $windowStart, $status) -MarksPartial
            }
            break
        }
        $cursor = $windowStart
    }
    return 'Completed'
}

function Export-EventLogIdGroups {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Channel,

        [Parameter(Mandatory = $true)]
        [string]$OutputPrefix,

        [Parameter(Mandatory = $true)]
        [int[]]$EventIds,

        [Parameter(Mandatory = $true)]
        [int64]$LookbackMilliseconds,

        [Parameter(Mandatory = $true)]
        [DateTime]$StartUtc,

        [Parameter(Mandatory = $true)]
        [DateTime]$EndUtc,

        [ValidateRange(1, 30)]
        [int]$WindowDays = 7,

        [string]$QueryId = '',

        [bool]$Required = $false
    )

    $groupIndex = 0
    $results = New-Object 'System.Collections.Generic.List[object]'
    foreach ($eventIdGroupRecord in @(Split-EventIdGroups $EventIds 15)) {
        $groupIndex++
        $eventIdGroup = @($eventIdGroupRecord.EventIds)
        $condition = ConvertTo-EventIdCondition @($eventIdGroup)
        $query = "*[System[($condition and TimeCreated[timediff(@SystemTime) <= $LookbackMilliseconds])]]"
        $outputName = '{0}_{1:D2}.evtx' -f $OutputPrefix, $groupIndex
        $groupQueryId = if ([string]::IsNullOrWhiteSpace($QueryId)) { '' } else { '{0}.group.{1:D2}' -f $QueryId, $groupIndex }
        $result = Export-EventLogChannel $Channel $outputName $query 300 $groupQueryId $Required
        $results.Add([PSCustomObject]@{
            Group = $groupIndex
            EventIds = (@($eventIdGroup) -join ',')
            Status = $result.Status
            Success = [bool]$result.Success
        })
        if ((-not $result.Success) -and ($result.Status -in @('Oversize', 'Timeout'))) {
            $windowPrefix = '{0}_{1:D2}_window' -f $OutputPrefix, $groupIndex
            [void](Export-EventLogWindows $Channel $windowPrefix $StartUtc $EndUtc $WindowDays $condition 200 $groupQueryId $Required)
        }
        elseif ((-not $result.Success) -and ($result.Status -eq 'QueryError')) {
            Write-SkippedArtifact 'EventLogs' $Channel 0 ("Event-ID group query failed validation; Group={0}; EventIds={1}" -f $groupIndex, (@($eventIdGroup) -join ',')) -MarksPartial
        }
    }
    return $results.ToArray()
}

function Save-RegistryHive {
    param(
        [string]$Hive,
        [string]$OutputName,
        [string]$Notes = '',
        [string]$SourceFilePath = '',
        [bool]$SourceFileRequired = $true,
        [bool]$AffectsCompleteness = $true
    )

    if (-not [string]::IsNullOrWhiteSpace($SourceFilePath)) {
        if ((-not (Test-LocalEvidencePath $SourceFilePath)) -or
            (-not (Test-Path -LiteralPath $SourceFilePath -PathType Leaf))) {
            Write-SkippedArtifact 'Registry' $Hive 0 "Registry hive source file is unavailable or unsafe: $SourceFilePath" -MarksPartial:($AffectsCompleteness -and $SourceFileRequired)
            if ($SourceFileRequired) {
                return $false
            }
        }
        else {
            $sourceHiveItem = Get-Item -LiteralPath $SourceFilePath -Force
            if ($sourceHiveItem.Length -gt $script:MaxFileBytes) {
                Write-SkippedArtifact 'Registry' $Hive $sourceHiveItem.Length 'Raw hive exceeds MaxFileMB; full reg save omitted and targeted key exports are used instead' -MarksPartial:$AffectsCompleteness
                return $false
            }
        }
    }
    $destination = Get-StagingDestination (Join-Path '07_Registry' $OutputName)
    $arguments = @('save', $Hive, $destination, '/y')
    $result = Invoke-NativeFileExport $script:RegExe $arguments $destination 'Registry' 180 $Notes 0 $AffectsCompleteness
    if ((-not $result.Success) -and $AffectsCompleteness) {
        $script:PartialCollection = $true
    }
    return [bool]$result.Success
}

function Close-CollectorWriters {
    foreach ($writer in $script:Writers) {
        try {
            $writer.Flush()
            $writer.Dispose()
        }
        catch {
            $script:PartialCollection = $true
            Write-Host ("WARNING: a collector log/manifest writer failed to flush or close: {0}" -f $_.Exception.Message)
        }
    }
}

function Invoke-CollectionStage {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [scriptblock]$ScriptBlock,

        [bool]$AffectsCompleteness = $true
    )

    $stageStartUtc = [DateTime]::UtcNow
    if (-not $script:CollectorContractsByStage.ContainsKey($Name)) {
        throw "Collection stage lacks a versioned collector contract: $Name"
    }
    $collectorContract = $script:CollectorContractsByStage[$Name]
    $collectorPlan = if ($script:CollectorPlansByStage.ContainsKey($Name)) {
        $script:CollectorPlansByStage[$Name]
    }
    else {
        [PSCustomObject]@{ PlanState = 'Bootstrap'; Requested = $true }
    }
    $stageSourceId = Get-WinIRStableId 'source' ('stage|{0}' -f $Name) 24
    if ($script:CompletedStageNames.ContainsKey($Name)) {
        Write-Log "Resume checkpoint: stage already committed and will not be rerun: $Name"
        return
    }
    if (($null -ne $collectorPlan.PSObject.Properties['Requested']) -and (-not [bool]$collectorPlan.Requested)) {
        Write-Log "Skipping stage '$Name' because its versioned collector plan is NotRequested."
        $script:StageResults.Add([PSCustomObject]@{
            Stage = $Name
            CollectorId = $collectorContract.CollectorId
            ContractVersion = $collectorContract.SchemaVersion
            PlanState = $collectorPlan.PlanState
            Status = 'NotRequested'
            AffectsCompleteness = $AffectsCompleteness
            StartUtc = $stageStartUtc.ToString('o')
            EndUtc = [DateTime]::UtcNow.ToString('o')
            Message = "RequestKey=$($collectorContract.RequestKey) was not selected by profile or operator input."
        })
        [void](Register-SourceCoverage -SourceId $stageSourceId -CollectorId ([string]$collectorContract.CollectorId) -State 'NotRequested' -Target $Name -Required:$false -Attempted 0 -ConsistencyMode 'CollectorContract/1.0.0' -Message "RequestKey=$($collectorContract.RequestKey) was not selected.")
        $script:CompletedStageNames[$Name] = $true
        Save-CollectionCheckpoint -Status 'InProgress'
        return
    }
    if (Test-CollectionDeadline) {
        Write-Log "Skipping stage '$Name' because the overall runtime budget was reached." 'WARN'
        Write-SkippedArtifact $Name '[stage]' 0 'Overall runtime budget reached' -MarksPartial:$AffectsCompleteness
        [void](Register-SourceCoverage -SourceId $stageSourceId -CollectorId ([string]$collectorContract.CollectorId) -State 'Bounded' -Target $Name -Required:$AffectsCompleteness -Attempted 0 -ConsistencyMode 'CollectorContract/1.0.0' -Message 'Overall runtime budget reached before stage execution')
        $script:StageResults.Add([PSCustomObject]@{
            Stage = $Name
            CollectorId = $collectorContract.CollectorId
            ContractVersion = $collectorContract.SchemaVersion
            PlanState = $collectorPlan.PlanState
            Status = 'Deadline'
            AffectsCompleteness = $AffectsCompleteness
            StartUtc = $stageStartUtc.ToString('o')
            EndUtc = [DateTime]::UtcNow.ToString('o')
            Message = 'Overall runtime budget reached'
        })
        return
    }
    Save-CollectionCheckpoint -Status 'InProgress' -CurrentStage $Name
    Write-Log "Stage started: $Name"
    $previousStageCompleteness = $script:CurrentStageAffectsCompleteness
    $script:CurrentStageAffectsCompleteness = $AffectsCompleteness
    $stageStatus = 'Success'
    $stageMessage = ''
    try {
        & $ScriptBlock
        Write-Log "Stage completed: $Name"
    }
    catch {
        $stageStatus = 'Failed'
        $stageMessage = $_.Exception.Message
        $script:StageFailureCount++
        if ($AffectsCompleteness) {
            $script:CriticalStageFailureCount++
            $script:PartialCollection = $true
        }
        else {
            $script:NonCriticalStageFailureCount++
        }
        Write-CollectionError 'Stage' $Name $_ -MarksPartial:$AffectsCompleteness
        Write-Log "Stage failed but collection will continue: $Name - $($_.Exception.Message)" 'ERROR'
    }
    finally {
        $script:StageResults.Add([PSCustomObject]@{
            Stage = $Name
            CollectorId = $collectorContract.CollectorId
            ContractVersion = $collectorContract.SchemaVersion
            PlanState = $collectorPlan.PlanState
            Status = $stageStatus
            AffectsCompleteness = $AffectsCompleteness
            StartUtc = $stageStartUtc.ToString('o')
            EndUtc = [DateTime]::UtcNow.ToString('o')
            Message = $stageMessage
        })
        $stageCoverageState = if ($stageStatus -eq 'Success') { 'Collected' } else { 'Failed' }
        $stageCoverageCollected = if ($stageStatus -eq 'Success') { 1 } else { 0 }
        [void](Register-SourceCoverage -SourceId $stageSourceId -CollectorId ([string]$collectorContract.CollectorId) -State $stageCoverageState -Target $Name -Required:$AffectsCompleteness -Discovered 1 -Attempted 1 -Collected $stageCoverageCollected -ConsistencyMode 'CollectorContract/1.0.0' -Message $stageMessage)
        $script:CurrentStageAffectsCompleteness = $previousStageCompleteness
        $script:CompletedStageNames[$Name] = $true
        Save-CollectionCheckpoint -Status 'InProgress'
    }
}

function Invoke-IsolatedCollectionOperation {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [string]$Target,

        [Parameter(Mandatory = $true)]
        [scriptblock]$ScriptBlock,

        [bool]$AffectsCompleteness = $false
    )

    $operationStartUtc = [DateTime]::UtcNow
    $operationSourceId = Get-WinIRStableId 'source' ('operation|{0}|{1}' -f $Name, $Target) 24
    if (Test-CollectionDeadline) {
        Write-SkippedArtifact $Name $Target 0 'Overall runtime budget reached before isolated operation' -MarksPartial:$AffectsCompleteness
        [void](Register-SourceCoverage -SourceId $operationSourceId -CollectorId $Name -State 'Bounded' -Target $Target -Required:$AffectsCompleteness -Attempted 0 -ConsistencyMode 'IsolatedOperation' -Message 'Overall runtime budget reached before isolated operation')
        $deadlineResult = [PSCustomObject]@{
            Success = $false
            Status = 'Deadline'
            Name = $Name
            Target = $Target
            FailureClass = 'Timeout'
            AffectsCompleteness = $AffectsCompleteness
            StartUtc = $operationStartUtc.ToString('o')
            EndUtc = [DateTime]::UtcNow.ToString('o')
            Message = 'Overall runtime budget reached'
        }
        $script:OperationResults.Add($deadlineResult)
        return $deadlineResult
    }
    try {
        & $ScriptBlock
        $successResult = [PSCustomObject]@{
            Success = $true
            Status = 'Success'
            Name = $Name
            Target = $Target
            FailureClass = ''
            AffectsCompleteness = $AffectsCompleteness
            StartUtc = $operationStartUtc.ToString('o')
            EndUtc = [DateTime]::UtcNow.ToString('o')
            Message = ''
        }
        $script:OperationResults.Add($successResult)
        [void](Register-SourceCoverage -SourceId $operationSourceId -CollectorId $Name -State 'Collected' -Target $Target -Required:$AffectsCompleteness -Discovered 1 -Attempted 1 -Collected 1 -ConsistencyMode 'IsolatedOperation')
        return $successResult
    }
    catch {
        $failureClass = Get-CollectionFailureClass $_
        Write-CollectionError 'Operation' ("$Name::$Target") $_ -MarksPartial:$AffectsCompleteness
        Write-Log "Isolated operation failed; remaining targets will continue: $Name::$Target - $($_.Exception.Message)" 'ERROR'
        $failureResult = [PSCustomObject]@{
            Success = $false
            Status = 'Failed'
            Name = $Name
            Target = $Target
            FailureClass = $failureClass
            AffectsCompleteness = $AffectsCompleteness
            StartUtc = $operationStartUtc.ToString('o')
            EndUtc = [DateTime]::UtcNow.ToString('o')
            Message = $_.Exception.Message
        }
        $script:OperationResults.Add($failureResult)
        [void](Register-SourceCoverage -SourceId $operationSourceId -CollectorId $Name -State 'Failed' -Target $Target -Required:$AffectsCompleteness -Discovered 1 -Attempted 1 -Collected 0 -ConsistencyMode 'IsolatedOperation' -ErrorIds ([string]$_.FullyQualifiedErrorId) -Message $_.Exception.Message)
        return $failureResult
    }
}

function Invoke-SafeArrayQuery {
    param(
        [string]$Stage,
        [string]$Target,
        [scriptblock]$ScriptBlock
    )

    try {
        return @(& $ScriptBlock)
    }
    catch {
        Write-CollectionError $Stage $Target $_
        $script:PartialCollection = $true
        return @()
    }
}

function Get-LocalGroupMemberSidOnly {
    param(
        [Parameter(Mandatory = $true)]
        [string]$GroupName
    )

    # NetLocalGroupGetMembers with a null server name is constrained to the local SAM. Level 0 returns SID pointers only; no SID-to-name translation or remote identity lookup is requested.
    if ($null -eq ('WinIRCollector.Native.LocalGroupMembers' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace WinIRCollector.Native {
    public static class LocalGroupMembers {
        private const int NERR_Success = 0;
        private const int ERROR_MORE_DATA = 234;

        [DllImport("Netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int NetLocalGroupGetMembers(
            string servername,
            string localgroupname,
            int level,
            out IntPtr bufptr,
            int prefmaxlen,
            out int entriesread,
            out int totalentries,
            ref IntPtr resume_handle);

        [DllImport("Netapi32.dll")]
        private static extern int NetApiBufferFree(IntPtr buffer);

        public static string[] GetMemberSids(string groupName) {
            if (String.IsNullOrWhiteSpace(groupName))
                throw new ArgumentException("groupName");

            List<string> result = new List<string>();
            IntPtr resume = IntPtr.Zero;
            int status;

            do {
                IntPtr buffer = IntPtr.Zero;
                int entriesRead = 0;
                int totalEntries = 0;

                status = NetLocalGroupGetMembers(
                    null, groupName, 0, out buffer, 65536,
                    out entriesRead, out totalEntries, ref resume);

                try {
                    if (status != NERR_Success && status != ERROR_MORE_DATA)
                        throw new Win32Exception(
                            status, "NetLocalGroupGetMembers failed");

                    for (int i = 0; i < entriesRead; i++) {
                        IntPtr sidPointer = Marshal.ReadIntPtr(
                            IntPtr.Add(buffer, checked(i * IntPtr.Size)));

                        if (sidPointer != IntPtr.Zero)
                            result.Add(
                                new SecurityIdentifier(sidPointer).Value);
                    }

                    if (status == ERROR_MORE_DATA && entriesRead == 0)
                        throw new InvalidOperationException(
                            "NetLocalGroupGetMembers made no progress");
                }
                finally {
                    if (buffer != IntPtr.Zero)
                        NetApiBufferFree(buffer);
                }
            } while (status == ERROR_MORE_DATA);

            return result.ToArray();
        }
    }
}
'@ -Language CSharp -ErrorAction Stop
    }

    return @(
        [WinIRCollector.Native.LocalGroupMembers]::GetMemberSids($GroupName)
    )
}

function Get-ObjectPropertyValue {
    param(
        [AllowNull()]$InputObject,
        [string]$PropertyName
    )

    if ($null -eq $InputObject) {
        return $null
    }
    $property = $InputObject.PSObject.Properties[$PropertyName]
    if ($null -eq $property) {
        return $null
    }
    return $property.Value
}

function Get-RegistryInstalledPrograms {
    $records = New-Object 'System.Collections.Generic.List[object]'
    $locations = @(
        'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($location in $locations) {
        try {
            foreach ($item in (Get-ItemProperty -Path $location -ErrorAction Stop)) {
                $displayName = Get-ObjectPropertyValue $item 'DisplayName'
                if (-not [string]::IsNullOrWhiteSpace([string]$displayName)) {
                    $records.Add([PSCustomObject]@{
                        Scope = 'Machine'
                        RegistryPath = Get-ObjectPropertyValue $item 'PSPath'
                        DisplayName = $displayName
                        DisplayVersion = Get-ObjectPropertyValue $item 'DisplayVersion'
                        Publisher = Get-ObjectPropertyValue $item 'Publisher'
                        InstallDate = Get-ObjectPropertyValue $item 'InstallDate'
                        InstallLocation = Get-ObjectPropertyValue $item 'InstallLocation'
                        UninstallString = Get-ObjectPropertyValue $item 'UninstallString'
                        QuietUninstallString = Get-ObjectPropertyValue $item 'QuietUninstallString'
                    })
                }
            }
        }
        catch {
            if (($_.Exception -is [Management.Automation.ItemNotFoundException]) -or
                ($_.FullyQualifiedErrorId -match '(?i)PathNotFound|ItemNotFound')) {
                continue
            }
            Write-CollectionError 'InstalledPrograms' $location $_
        }
    }

    try {
        foreach ($userHive in (Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction Stop)) {
            if ($userHive.PSChildName -notmatch '^S-1-5-21-' -or $userHive.PSChildName.EndsWith('_Classes')) {
                continue
            }
            $location = 'Registry::HKEY_USERS\{0}\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -f $userHive.PSChildName
            try {
                foreach ($item in (Get-ItemProperty -Path $location -ErrorAction Stop)) {
                    $displayName = Get-ObjectPropertyValue $item 'DisplayName'
                    if (-not [string]::IsNullOrWhiteSpace([string]$displayName)) {
                        $records.Add([PSCustomObject]@{
                            Scope = $userHive.PSChildName
                            RegistryPath = Get-ObjectPropertyValue $item 'PSPath'
                            DisplayName = $displayName
                            DisplayVersion = Get-ObjectPropertyValue $item 'DisplayVersion'
                            Publisher = Get-ObjectPropertyValue $item 'Publisher'
                            InstallDate = Get-ObjectPropertyValue $item 'InstallDate'
                            InstallLocation = Get-ObjectPropertyValue $item 'InstallLocation'
                            UninstallString = Get-ObjectPropertyValue $item 'UninstallString'
                            QuietUninstallString = Get-ObjectPropertyValue $item 'QuietUninstallString'
                        })
                    }
                }
            }
            catch {
                if (($_.Exception -is [Management.Automation.ItemNotFoundException]) -or
                    ($_.FullyQualifiedErrorId -match '(?i)PathNotFound|ItemNotFound')) {
                    continue
                }
                Write-CollectionError 'InstalledPrograms.User' $location $_
            }
        }
    }
    catch {
        Write-CollectionError 'InstalledPrograms.HKU' 'Registry::HKEY_USERS' $_
    }
    return $records
}

function Invoke-RecentDeliveryEvidenceCollection {
    $cutoffUtc = [DateTime]::UtcNow.AddDays(-1 * $LookbackDays)
    $candidateExtensions = @(
        '.exe', '.dll', '.sys', '.scr', '.com', '.pif', '.cpl',
        '.msi', '.msp', '.msix', '.bat', '.cmd', '.ps1', '.vbs',
        '.vbe', '.js', '.jse', '.wsf', '.hta', '.lnk', '.url',
        '.zip', '.rar', '.7z', '.iso', '.img', '.pdf', '.doc',
        '.docx', '.docm', '.xls', '.xlsx', '.xlsm', '.xlam',
        '.ppt', '.pptx', '.pptm', '.html', '.htm', '.ahk',
        '.py', '.pyc', '.jar', '.chm', '.rtf', '.one', '.onepkg',
        '.svg', '.xps', '.appref-ms', '.settingcontent-ms'
    )
    $userProfiles = @(Get-UserProfiles)
    foreach ($userProfile in $userProfiles) {
        if ($userProfile.Special) {
            continue
        }
        $profileLabel = if (-not [string]::IsNullOrWhiteSpace($userProfile.SID)) {
            Get-SafeFileName $userProfile.SID
        }
        else {
            Get-SafeFileName (Split-Path -Leaf $userProfile.LocalPath)
        }
        $roots = @(
            [PSCustomObject]@{ Name = 'Downloads'; Path = (Join-Path $userProfile.LocalPath 'Downloads'); Depth = 6; Max = 1500 },
            [PSCustomObject]@{ Name = 'Desktop'; Path = (Join-Path $userProfile.LocalPath 'Desktop'); Depth = 5; Max = 1000 },
            [PSCustomObject]@{ Name = 'Documents'; Path = (Join-Path $userProfile.LocalPath 'Documents'); Depth = 3; Max = 1500 },
            [PSCustomObject]@{ Name = 'UserTemp'; Path = (Join-Path $userProfile.LocalPath 'AppData\Local\Temp'); Depth = 7; Max = 1500 }
        )
        foreach ($root in $roots) {
            $rootAffectsCompleteness = ($root.Name -in @('Downloads', 'UserTemp'))
            [void](Invoke-IsolatedCollectionOperation 'RecentFiles' ("$profileLabel\$($root.Name)") {
                Write-DirectoryInventory $root.Path ("11_RecentFiles\Users\{0}\{1}_inventory_recent.tsv" -f $profileLabel, $root.Name) $root.Depth 25000 $cutoffUtc 'RecentFiles'
                Copy-SelectedFilesFromTree $root.Path ("11_RecentFiles\Users\{0}\{1}" -f $profileLabel, $root.Name) 'RecentFiles' $candidateExtensions @() ("Recent candidate from $($root.Name)") $root.Depth $root.Max $cutoffUtc (450MB) -UseBalancedRiskSelection
            } $rootAffectsCompleteness)
        }
    }

    $systemRecentRoots = @(
        [PSCustomObject]@{ Name = 'UsersPublic'; Path = (Join-Path $env:SystemDrive 'Users\Public'); Depth = 6; Max = 2000 },
        [PSCustomObject]@{ Name = 'WindowsTemp'; Path = (Join-Path $env:SystemRoot 'Temp'); Depth = 6; Max = 1500 }
    )
    foreach ($root in $systemRecentRoots) {
        [void](Invoke-IsolatedCollectionOperation 'RecentFiles' $root.Name {
            Write-DirectoryInventory $root.Path ("11_RecentFiles\System\{0}_inventory_recent.tsv" -f $root.Name) $root.Depth 30000 $cutoffUtc 'RecentFiles'
            Copy-SelectedFilesFromTree $root.Path ("11_RecentFiles\System\{0}" -f $root.Name) 'RecentFiles' $candidateExtensions @() ("Recent candidate from $($root.Name)") $root.Depth $root.Max $cutoffUtc (450MB) -UseBalancedRiskSelection
        })
    }

    foreach ($logicalDisk in @(Invoke-SafeArrayQuery 'RecentFiles' 'Fixed logical disks for root inventory' {
        Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3'
    })) {
        if ((-not $outputOnSystemVolume) -and
            (([string]$logicalDisk.DeviceID).TrimEnd(':') -ieq $outputPathRoot.TrimEnd('\').TrimEnd(':'))) {
            continue
        }
        $driveRoot = [string]$logicalDisk.DeviceID + '\'
        $driveLabel = ([string]$logicalDisk.DeviceID).TrimEnd(':')
        [void](Invoke-IsolatedCollectionOperation 'RecentFiles' ("DriveRoot::$driveLabel") {
            Write-DirectoryInventory $driveRoot ("11_RecentFiles\DriveRoots\{0}_root_inventory_recent.tsv" -f $driveLabel) 0 10000 $cutoffUtc 'RecentFiles'
            Copy-SelectedFilesFromTree $driveRoot ("11_RecentFiles\DriveRoots\{0}" -f $driveLabel) 'RecentFiles' $candidateExtensions @() 'Recent candidate in fixed-drive root' 0 500 $cutoffUtc (100MB) -UseBalancedRiskSelection
        })
    }
}

function Test-IsDefenderUnavailableError {
    param([Management.Automation.ErrorRecord]$ErrorRecord)

    if ($null -eq $ErrorRecord) {
        return $false
    }
    $message = [string]$ErrorRecord
    if ($null -ne $ErrorRecord.Exception) {
        $message += '|' + $ErrorRecord.Exception.Message
        $baseException = $ErrorRecord.Exception.GetBaseException()
        if ($null -ne $baseException) {
            $message += '|' + $baseException.Message
        }
    }
    return ($message -match '(?i)0x800106ba|defender.+not running|service.+not running')
}

function Invoke-DefenderCmdletCapture {
    param(
        [Parameter(Mandatory = $true)]
        [string]$CommandName,

        [Parameter(Mandatory = $true)]
        [string]$RelativePath,

        [Parameter(Mandatory = $true)]
        [string]$Notes,

        [Parameter(Mandatory = $true)]
        [scriptblock]$ScriptBlock,

        [switch]$ForceArray
    )

    $status = 'Unavailable'
    $failureClass = ''
    $message = ''
    if (-not (Get-Command -Name $CommandName -ErrorAction SilentlyContinue)) {
        $message = 'Cmdlet is not available on this host'
        Write-SkippedArtifact 'Defender' $CommandName 0 $message
    }
    else {
        try {
            $result = if ($ForceArray) { @(& $ScriptBlock) } else { & $ScriptBlock }
            Export-ClixmlArtifact $RelativePath $result 'Defender' $Notes
            $status = 'Collected'
        }
        catch {
            if (Test-IsDefenderUnavailableError $_) {
                $failureClass = 'DefenderUnavailable'
                $message = $_.Exception.Message
                Write-SkippedArtifact 'Defender' $CommandName 0 ("Microsoft Defender service is not running; cmdlet evidence unavailable: {0}" -f $message)
            }
            else {
                $status = 'Failed'
                $failureClass = Get-CollectionFailureClass $_
                $message = $_.Exception.Message
                $script:DefenderUnexpectedFailureCount++
                Write-CollectionError 'DefenderCmdlet' $CommandName $_ -MarksPartial:$false
            }
        }
    }
    $script:DefenderCmdletCoverageRows.Add([PSCustomObject]@{
        Command = $CommandName
        Status = $status
        FailureClass = $failureClass
        Message = $message
        Output = $RelativePath
    })
}

function Invoke-DefenderEvidenceCollection {
    Invoke-DefenderCmdletCapture 'Get-MpComputerStatus' '12_Defender\computer_status.xml' 'Windows Defender operational status' { Get-MpComputerStatus }
    Invoke-DefenderCmdletCapture 'Get-MpPreference' '12_Defender\preferences_and_exclusions.xml' 'Windows Defender preferences and exclusions; no setting is changed' { Get-MpPreference }
    Invoke-DefenderCmdletCapture 'Get-MpThreat' '12_Defender\threats.xml' 'Windows Defender known threat records' { Get-MpThreat } -ForceArray
    Invoke-DefenderCmdletCapture 'Get-MpThreatDetection' '12_Defender\threat_detections.xml' 'Windows Defender detection history' { Get-MpThreatDetection } -ForceArray
    Export-CsvArtifact '12_Defender\defender_cmdlet_coverage.csv' $script:DefenderCmdletCoverageRows.ToArray() 'Defender' 'Per-cmdlet Defender evidence coverage, including expected service-unavailable states'

    $securityCenterApplicable = Test-WinIRSecurityCenterApplicable -CapabilityRecords $script:CapabilityRecords -PlatformClass ([string]$script:WindowsSupportDecision.PlatformClass)
    if (-not $securityCenterApplicable) {
        Write-Log 'Skipping SecurityCenter2 AntiVirusProduct because the provider is unavailable and not applicable on this Windows Server host.'
    }
    else {
        [void](Invoke-IsolatedCollectionOperation 'Defender' 'SecurityCenter2 AntiVirusProduct' {
            $securityProducts = @(
                Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName 'AntiVirusProduct' |
                    Select-Object displayName, instanceGuid, pathToSignedProductExe,
                        pathToSignedReportingExe, productState, timestamp
            )
            $script:SecurityProductCount = $securityProducts.Count
            Export-CsvArtifact '12_Defender\security_center_antivirus_products.csv' $securityProducts 'Defender' 'Registered endpoint antivirus products'
        })
    }

    $defenderRoot = Join-Path $env:ProgramData 'Microsoft\Windows Defender'
    $defenderSupport = Join-Path $defenderRoot 'Support'
    [void](Invoke-IsolatedCollectionOperation 'Defender' $defenderSupport {
        Copy-SelectedFilesFromTree $defenderSupport '12_Defender\SupportLogs' 'Defender' @('.log', '.txt', '.xml', '.etl') @() 'Windows Defender support log' 3 500 $null (150MB)
    } $true)

    $detectionHistory = Join-Path $defenderRoot 'Scans\History\Service\DetectionHistory'
    [void](Invoke-IsolatedCollectionOperation 'Defender' $detectionHistory {
        Write-DirectoryInventory $detectionHistory '12_Defender\DetectionHistory\inventory.tsv' 5 10000 $null 'Defender'
        Copy-SelectedFilesFromTree $detectionHistory '12_Defender\DetectionHistory\Files' 'Defender' @() @() 'Windows Defender detection-history file' 5 2000 $null (150MB)
    } $true)

    $quarantineRoot = Join-Path $defenderRoot 'Quarantine'
    [void](Invoke-IsolatedCollectionOperation 'Defender' $quarantineRoot {
        Write-DirectoryInventory $quarantineRoot '12_Defender\Quarantine_inventory_only.tsv' 5 10000 $null 'Defender'
        Write-SkippedArtifact 'Defender' $quarantineRoot 0 'Quarantine payload content intentionally not copied; inventory only'
    })
}

function Get-StagingArtifactCount {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RelativeRoot,

        [string]$Filter = '*',

        [switch]$Recurse
    )

    try {
        $root = Join-Path $script:StagingRoot $RelativeRoot
        if (-not (Test-Path -LiteralPath $root -PathType Container)) {
            return 0
        }
        $arguments = @{
            LiteralPath = $root
            File = $true
            Force = $true
            ErrorAction = 'SilentlyContinue'
        }
        if ($Recurse) {
            $arguments['Recurse'] = $true
        }
        return @(
            Get-ChildItem @arguments |
                Where-Object { $_.Name -like $Filter } |
                Select-Object -First 10001
        ).Count
    }
    catch {
        return 0
    }
}

function Get-CompositeCoverageState {
    param([object[]]$Rows = @())

    $sourceRows = @($Rows)
    if ($sourceRows.Count -eq 0) {
        return 'Failed'
    }
    $states = @($sourceRows | ForEach-Object { [string]$_.State })
    if ($states -contains 'Bounded') {
        return 'Bounded'
    }
    if (($states -contains 'Failed') -or ($states -contains 'Unavailable')) {
        return 'Failed'
    }
    if (@($states | Where-Object { $_ -eq 'NotApplicable' }).Count -eq $states.Count) {
        return 'NotApplicable'
    }
    if ($states -contains 'Collected') {
        return 'Collected'
    }
    if ($states -contains 'Empty') {
        return 'Empty'
    }
    if (@($states | Where-Object { $_ -eq 'NotRequested' }).Count -eq $states.Count) {
        return 'NotRequested'
    }
    return 'Failed'
}

function Get-CoverageMetricTotal {
    param(
        [AllowEmptyCollection()][object[]]$Rows = @(),
        [Parameter(Mandatory = $true)][string]$PropertyName
    )

    $total = [int64]0
    foreach ($row in @($Rows)) {
        if ($null -ne $row.PSObject.Properties[$PropertyName]) {
            $total += [int64]$row.PSObject.Properties[$PropertyName].Value
        }
    }
    return $total
}

function Update-CoreObjectiveSourceCoverage {
    [void](Set-ArtifactSetCoverage 'volatile.initial.processes' 'VolatileCore' @(
        '01_Volatile\initial_processes.csv'
    ) 'All' $true 'Initial live process identity and parentage may be unavailable')
    [void](Set-ArtifactSetCoverage 'volatile.initial.network' 'VolatileCore' @(
        '01_Volatile\initial_tcp_connections.csv',
        '01_Volatile\netstat_ano.txt'
    ) 'Any' $true 'Initial network endpoints may be unavailable')
    [void](Set-ArtifactSetCoverage 'volatile.initial.sessions' 'VolatileCore' @(
        '01_Volatile\logon_sessions_cim.csv',
        '01_Volatile\logged_on_user_associations_cim.csv',
        '01_Volatile\session_process_associations_cim.csv'
    ) 'All' $true 'Current account, logon-session, and process associations may be unavailable')

    [void](Set-ArtifactSetCoverage 'persistence.services' 'Persistence' @(
        '05_Persistence\services.csv'
    ) 'All' $true 'Service and driver persistence may be unavailable')
    [void](Set-ArtifactSetCoverage 'persistence.tasks' 'Persistence' @(
        '05_Persistence\scheduled_tasks.csv',
        '05_Persistence\scheduled_tasks_verbose.csv.txt'
    ) 'Any' $true 'Scheduled-task persistence may be unavailable')
    [void](Set-ArtifactSetCoverage 'persistence.wmi' 'Persistence' @(
        '05_Persistence\wmi_event_filters.xml',
        '05_Persistence\wmi_command_consumers.xml',
        '05_Persistence\wmi_script_consumers.xml',
        '05_Persistence\wmi_bindings.xml'
    ) 'All' $true 'Permanent WMI persistence relationships may be unavailable')
    [void](Set-ArtifactSetCoverage 'persistence.startup' 'Persistence' @(
        '05_Persistence\startup_commands.csv'
    ) 'All' $true 'Startup-command persistence may be unavailable')

    $securityRows = @($script:SecurityCoreExportResults)
    $securityCoveredCount = @(
        $securityRows |
            Where-Object { $_.Success -or ($_.Status -eq 'EmptyOrMissing') }
    ).Count
    $securityBoundedCount = @(
        $securityRows |
            Where-Object { $_.Status -in @('Budget', 'Timeout', 'Deadline', 'Oversize', 'CaptureLimit') }
    ).Count
    $securityState = if ($securityRows.Count -eq 0) {
        'Failed'
    }
    elseif ($securityBoundedCount -gt 0) {
        'Bounded'
    }
    elseif ($securityCoveredCount -eq $securityRows.Count) {
        'Collected'
    }
    else {
        'Failed'
    }
    [void](Register-SourceCoverage -SourceId 'events.security.core' -CollectorId 'EventLogs' -State $securityState -Target 'Security_core_recent groups' -Required:$true -Discovered $securityRows.Count -Attempted $securityRows.Count -Collected $securityCoveredCount -ConsistencyMode 'ExportedEventLogIntervals' -AnalyticalImpact 'Core execution, persistence, and account-change events may be unavailable')

    [void](Set-ArtifactSetCoverage 'registry.system' 'Registry' @(
        '07_Registry\SYSTEM.hiv'
    ) 'All' $true 'Offline services, drivers, and system execution history may be unavailable')
    [void](Set-ArtifactSetCoverage 'registry.software' 'Registry' @(
        '07_Registry\SOFTWARE.hiv'
    ) 'All' $true 'Offline software, policy, task, and persistence validation may be unavailable')

    $browserRows = @(
        foreach ($sourceId in $script:BrowserHistorySourceIds) {
            if ($script:SourceCoverageById.ContainsKey($sourceId)) {
                $script:SourceCoverageById[$sourceId]
            }
        }
    )
    $browserState = if ($browserRows.Count -eq 0) {
        'NotApplicable'
    }
    else {
        Get-CompositeCoverageState $browserRows
    }
    [void](Register-SourceCoverage -SourceId 'browser.delivery' -CollectorId 'Browsers' -State $browserState -Target 'Installed browser history databases' -Required:$true -Discovered $browserRows.Count -Attempted $browserRows.Count -Collected (@($browserRows | Where-Object { $_.State -in @('Collected', 'Empty') }).Count) -ConsistencyMode 'LiveBestEffortDatabaseSets' -AnalyticalImpact 'Download URL, referrer, timing, and browser-driven execution context may be unavailable')

    $recentRows = @(
        Get-SourceCoverageRows |
            Where-Object { $_.CollectorId -eq 'RecentFiles' }
    )
    $recentState = Get-CompositeCoverageState $recentRows
    [void](Register-SourceCoverage -SourceId 'recent.delivery' -CollectorId 'RecentFiles' -State $recentState -Target 'Requested recent-delivery roots' -Required:$true -Discovered (Get-CoverageMetricTotal $recentRows 'Discovered') -Attempted (Get-CoverageMetricTotal $recentRows 'Attempted') -Collected (Get-CoverageMetricTotal $recentRows 'Collected') -ConsistencyMode 'BoundedLiveEnumeration' -AnalyticalImpact 'Original delivery files and nearby content may be unavailable')

    $defenderRows = @($script:DefenderCmdletCoverageRows.ToArray())
    $defenderCollectedCount = @($defenderRows | Where-Object { $_.Status -eq 'Collected' }).Count
    $defenderFailedCount = @($defenderRows | Where-Object { $_.Status -eq 'Failed' }).Count
    $defenderUnavailableCount = @($defenderRows | Where-Object { $_.Status -eq 'Unavailable' }).Count
    $defenderCmdletState = if ($defenderRows.Count -eq 0) {
        'Failed'
    }
    elseif ($defenderFailedCount -gt 0) {
        'Failed'
    }
    elseif ($defenderUnavailableCount -eq $defenderRows.Count) {
        'NotApplicable'
    }
    else {
        'Collected'
    }
    [void](Register-SourceCoverage -SourceId 'defender.cmdlets' -CollectorId 'Defender' -State $defenderCmdletState -Target 'Defender PowerShell cmdlets' -Required:$true -Discovered $defenderRows.Count -Attempted $defenderRows.Count -Collected $defenderCollectedCount -ConsistencyMode 'LiveApiSnapshot' -AnalyticalImpact 'Defender status, exclusions, and detection state may be unavailable')

    $securityCenterCapability = @(
        $script:CapabilityRecords |
            Where-Object { ([string]$_.CapabilityId) -eq 'cim.securitycenter' } |
            Select-Object -Last 1
    )
    $securityCenterApplicable = Test-WinIRSecurityCenterApplicable -CapabilityRecords $script:CapabilityRecords -PlatformClass ([string]$script:WindowsSupportDecision.PlatformClass)
    $securityCenterCapabilityEvidence = if ($securityCenterCapability.Count -gt 0) { [string]$securityCenterCapability[0].Evidence } else { '' }
    $securityProductOperation = @(
        $script:OperationResults |
            Where-Object {
                ($_.Name -eq 'Defender') -and
                ($_.Target -eq 'SecurityCenter2 AntiVirusProduct')
            } |
            Select-Object -Last 1
    )
    $securityProductOperationSucceeded = (($securityProductOperation.Count -gt 0) -and $securityProductOperation[0].Success)
    $securityProductState = if (-not $securityCenterApplicable) {
        'NotApplicable'
    }
    elseif ($securityProductOperationSucceeded) {
        if ($script:SecurityProductCount -gt 0) { 'Collected' } else { 'Empty' }
    }
    else {
        'Failed'
    }
    $securityProductCollected = if ($securityProductOperationSucceeded) { $script:SecurityProductCount } else { 0 }
    $securityProductAttempted = if (-not $securityCenterApplicable) { 0 } else { 1 }
    $securityProductMessage = if (-not $securityCenterApplicable) { "Capability cim.securitycenter is unavailable and not applicable on this Windows Server host; provider query was not attempted. $securityCenterCapabilityEvidence".Trim() } else { '' }
    [void](Register-SourceCoverage -SourceId 'endpoint.security-products' -CollectorId 'Defender' -State $securityProductState -Target 'SecurityCenter2 AntiVirusProduct' -Required:$true -Discovered $securityProductCollected -Attempted $securityProductAttempted -Collected $securityProductCollected -ConsistencyMode 'CapabilityGatedLiveCimSnapshot' -Message $securityProductMessage -AnalyticalImpact 'Installed endpoint protection products may be unknown')

    [void](Set-ArtifactSetCoverage 'volatile.final.processes' 'VolatileCore' @(
        '01_Volatile\final_processes.csv'
    ) 'All' $true 'Final process comparison may be unavailable')
    [void](Set-ArtifactSetCoverage 'volatile.final.network' 'VolatileCore' @(
        '01_Volatile\final_tcp_connections.csv',
        '01_Volatile\final_netstat_ano.txt'
    ) 'Any' $true 'Final network comparison may be unavailable')

    foreach ($communicationCategory in @('Communications', 'CommunicationsSensitive')) {
        $communicationRows = @(
            Get-SourceCoverageRows |
                Where-Object { $_.CollectorId -eq $communicationCategory }
        )
        $requested = if ($communicationCategory -eq 'CommunicationsSensitive') {
            [bool]$IncludeSensitiveMessagingData
        }
        else {
            [bool]$script:CollectMessagingArtifacts
        }
        $state = if (-not $requested) {
            'NotRequested'
        }
        elseif ($communicationRows.Count -eq 0) {
            'Failed'
        }
        else {
            Get-CompositeCoverageState $communicationRows
        }
        $sourceId = if ($communicationCategory -eq 'CommunicationsSensitive') {
            'communications.sensitive'
        }
        else {
            'communications.metadata'
        }
        [void](Register-SourceCoverage -SourceId $sourceId -CollectorId $communicationCategory -State $state -Target 'Requested messaging application roots' -Requested:$requested -Required:$false -Discovered (Get-CoverageMetricTotal $communicationRows 'Discovered') -Attempted (Get-CoverageMetricTotal $communicationRows 'Attempted') -Collected (Get-CoverageMetricTotal $communicationRows 'Collected') -ConsistencyMode 'LiveBestEffortDatabaseSets' -AnalyticalImpact 'The explicitly requested messaging evidence layer may be incomplete')
    }
}

function Get-CollectionObjectiveRows {
    Update-CoreObjectiveSourceCoverage
    $coverageRows = @(Get-SourceCoverageRows)
    $browserCoverage = @($coverageRows | Where-Object { $_.SourceId -eq 'browser.delivery' } | Select-Object -Last 1)
    $browserStatus = if (($browserCoverage.Count -gt 0) -and ($browserCoverage[0].State -eq 'NotApplicable')) {
        'NotApplicable'
    }
    else {
        Get-WinIRObjectiveStatus $coverageRows @('browser.delivery')
    }
    $communicationsCoverage = @($coverageRows | Where-Object { $_.SourceId -eq 'communications.metadata' } | Select-Object -Last 1)
    $communicationsStatus = if (-not $script:CollectMessagingArtifacts) {
        'NotRequested'
    }
    elseif (($communicationsCoverage.Count -gt 0) -and ($communicationsCoverage[0].State -eq 'NotApplicable')) {
        'NotApplicable'
    }
    else {
        Get-WinIRObjectiveStatus $coverageRows @('communications.metadata')
    }
    $sensitiveCoverage = @($coverageRows | Where-Object { $_.SourceId -eq 'communications.sensitive' } | Select-Object -Last 1)
    $sensitiveStatus = if (-not $IncludeSensitiveMessagingData) {
        'NotRequested'
    }
    elseif (($sensitiveCoverage.Count -gt 0) -and ($sensitiveCoverage[0].State -eq 'NotApplicable')) {
        'NotApplicable'
    }
    else {
        Get-WinIRObjectiveStatus $coverageRows @('communications.sensitive')
    }

    return @(
        [PSCustomObject]@{
            Objective = 'Initial process state'
            Priority = 'P0'
            Status = Get-WinIRObjectiveStatus $coverageRows @('volatile.initial.processes')
            Evidence = 'coverage: volatile.initial.processes'
            AnalyticalImpactIfMissing = 'Cannot reliably identify live processes, parents, sessions, or executable paths at acquisition start'
        },
        [PSCustomObject]@{
            Objective = 'Initial network state'
            Priority = 'P0'
            Status = Get-WinIRObjectiveStatus $coverageRows @('volatile.initial.network')
            Evidence = 'coverage: volatile.initial.network'
            AnalyticalImpactIfMissing = 'Cannot attribute acquisition-time network endpoints to processes'
        },
        [PSCustomObject]@{
            Objective = 'Interactive and logon sessions'
            Priority = 'P0'
            Status = Get-WinIRObjectiveStatus $coverageRows @('volatile.initial.sessions')
            Evidence = 'coverage: volatile.initial.sessions; requires all three CIM association artifacts'
            AnalyticalImpactIfMissing = 'Cannot reconstruct current logon sessions independently of native session tools'
        },
        [PSCustomObject]@{
            Objective = 'Persistence configuration'
            Priority = 'P0'
            Status = Get-WinIRObjectiveStatus $coverageRows @(
                'persistence.services',
                'persistence.tasks',
                'persistence.wmi',
                'persistence.startup'
            )
            Evidence = 'coverage: persistence.services, persistence.tasks, persistence.wmi, persistence.startup'
            AnalyticalImpactIfMissing = 'Service, task, startup, driver, and WMI persistence may be missed'
        },
        [PSCustomObject]@{
            Objective = 'Security core events'
            Priority = 'P0'
            Status = Get-WinIRObjectiveStatus $coverageRows @('events.security.core')
            Evidence = 'coverage: events.security.core'
            AnalyticalImpactIfMissing = 'Process creation, service installation, account change, task creation, and audit changes may be unavailable'
        },
        [PSCustomObject]@{
            Objective = 'Registry mechanism evidence'
            Priority = 'P1'
            Status = Get-WinIRObjectiveStatus $coverageRows @('registry.system', 'registry.software')
            Evidence = 'coverage: registry.system, registry.software'
            AnalyticalImpactIfMissing = 'Offline validation of services, tasks, policies, execution history, and user persistence is reduced'
        },
        [PSCustomObject]@{
            Objective = 'Browser delivery evidence'
            Priority = 'P1'
            Status = $browserStatus
            Evidence = 'coverage: browser.delivery and per-profile browser history sources'
            AnalyticalImpactIfMissing = 'Initial download URL, referrer, timing, and user-driven execution chain may be unavailable'
        },
        [PSCustomObject]@{
            Objective = 'Recent delivery content'
            Priority = 'P1'
            Status = Get-WinIRObjectiveStatus $coverageRows @('recent.delivery')
            Evidence = 'coverage: recent.delivery and per-root bounded selection sources'
            AnalyticalImpactIfMissing = 'Original installers, archives, scripts, shortcuts, and nearby delivery files may not be preserved'
        },
        [PSCustomObject]@{
            Objective = 'Endpoint protection evidence'
            Priority = 'P1'
            Status = Get-WinIRObjectiveStatus $coverageRows @('defender.cmdlets', 'endpoint.security-products')
            Evidence = "coverage: defender.cmdlets, endpoint.security-products; RegisteredProducts=$($script:SecurityProductCount)"
            AnalyticalImpactIfMissing = 'Exclusions, detections, remediation state, and process-taint provenance may be unavailable'
        },
        [PSCustomObject]@{
            Objective = 'Final volatile comparison'
            Priority = 'P1'
            Status = Get-WinIRObjectiveStatus $coverageRows @('volatile.final.processes', 'volatile.final.network')
            Evidence = 'coverage: volatile.final.processes, volatile.final.network'
            AnalyticalImpactIfMissing = 'Cannot distinguish acquisition-time process or connection changes from stable state'
        },
        [PSCustomObject]@{
            Objective = 'Messaging metadata and delivery evidence'
            Priority = 'Optional'
            Status = $communicationsStatus
            Evidence = 'coverage: communications.metadata'
            AnalyticalImpactIfMissing = 'The explicitly requested messaging metadata and delivery layer is incomplete'
        },
        [PSCustomObject]@{
            Objective = 'Sensitive messaging data'
            Priority = 'Optional'
            Status = $sensitiveStatus
            Evidence = 'coverage: communications.sensitive'
            AnalyticalImpactIfMissing = 'Only the explicitly requested messaging-data layer is incomplete; generic delivery, browser, execution, persistence, and volatile evidence remain independently assessed'
        },
        [PSCustomObject]@{
            Objective = 'Physical memory'
            Priority = 'External'
            Status = 'OutOfScope'
            Evidence = 'Requires a separately validated memory acquisition tool'
            AnalyticalImpactIfMissing = 'Injection method, anonymous executable memory, decrypted configuration, and memory-only payloads cannot be confirmed'
        },
        [PSCustomObject]@{
            Objective = 'Full MFT and USN journal'
            Priority = 'External'
            Status = 'OutOfScope'
            Evidence = 'USN metadata only; use deep disk acquisition when required'
            AnalyticalImpactIfMissing = 'Deleted or renamed files and complete filesystem chronology cannot be reconstructed'
        }
    )
}

function Publish-WinIRFinalReceipt {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ReceiptDocument,

        [Parameter(Mandatory = $true)]
        [string]$ReceiptPath,

        [Parameter(Mandatory = $true)]
        [string]$ReceiptHashPath,

        [Parameter(Mandatory = $true)]
        [string]$ReceiptSignaturePath,

        [AllowNull()]
        [Security.Cryptography.X509Certificates.X509Certificate2]$SigningCertificate
    )

    $partialReceiptPath = $ReceiptPath + '.partial'
    $partialHashPath = $ReceiptHashPath + '.partial'
    $partialSignaturePath = $ReceiptSignaturePath + '.partial'
    foreach ($publishPath in @(
        $ReceiptPath,
        $ReceiptHashPath,
        $partialReceiptPath,
        $partialHashPath,
        $partialSignaturePath
    )) {
        if (Test-Path -LiteralPath $publishPath) {
            throw "Refusing to overwrite an existing receipt publication path: $publishPath"
        }
    }
    if (($null -ne $SigningCertificate) -and (Test-Path -LiteralPath $ReceiptSignaturePath)) {
        throw "Refusing to overwrite an existing receipt signature: $ReceiptSignaturePath"
    }

    $publishedSignature = $false
    $publishedHash = $false
    try {
        $receiptBytes = $utf8NoBom.GetBytes($ReceiptDocument)
        $receiptStream = New-Object IO.FileStream(
            $partialReceiptPath,
            [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write,
            [IO.FileShare]::None
        )
        try {
            $receiptStream.Write($receiptBytes, 0, $receiptBytes.Length)
            $receiptStream.Flush()
        }
        finally {
            $receiptStream.Dispose()
        }

        $signatureResult = $null
        if ($null -ne $SigningCertificate) {
            $signatureResult = New-WinIRDetachedCmsSignature -ContentPath $partialReceiptPath -SignaturePath $partialSignaturePath -Certificate $SigningCertificate
        }

        $receiptSha256 = (Get-FileHash -LiteralPath $partialReceiptPath -Algorithm SHA256).Hash
        $receiptHashSidecar = ("{0} *{1}" -f $receiptSha256, (Split-Path -Leaf $ReceiptPath)) + [Environment]::NewLine
        $hashBytes = (New-Object Text.ASCIIEncoding).GetBytes($receiptHashSidecar)
        $hashStream = New-Object IO.FileStream(
            $partialHashPath,
            [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write,
            [IO.FileShare]::None
        )
        try {
            $hashStream.Write($hashBytes, 0, $hashBytes.Length)
            $hashStream.Flush()
        }
        finally {
            $hashStream.Dispose()
        }

        if ($null -ne $SigningCertificate) {
            [IO.File]::Move($partialSignaturePath, $ReceiptSignaturePath)
            $publishedSignature = $true
        }
        [IO.File]::Move($partialHashPath, $ReceiptHashPath)
        $publishedHash = $true
        [IO.File]::Move($partialReceiptPath, $ReceiptPath)

        return [PSCustomObject]@{
            ReceiptPath = $ReceiptPath
            ReceiptSHA256 = $receiptSha256
            ReceiptHashPath = $ReceiptHashPath
            ReceiptSignaturePath = if ($null -ne $SigningCertificate) { $ReceiptSignaturePath } else { '' }
            Signature = $signatureResult
        }
    }
    catch {
        $publicationError = $_
        foreach ($partialPath in @($partialReceiptPath, $partialHashPath, $partialSignaturePath)) {
            if (Test-Path -LiteralPath $partialPath -PathType Leaf) {
                Remove-Item -LiteralPath $partialPath -Force -ErrorAction SilentlyContinue
            }
        }
        if (-not (Test-Path -LiteralPath $ReceiptPath -PathType Leaf)) {
            if ($publishedHash -and (Test-Path -LiteralPath $ReceiptHashPath -PathType Leaf)) {
                Remove-Item -LiteralPath $ReceiptHashPath -Force -ErrorAction SilentlyContinue
            }
            if ($publishedSignature -and (Test-Path -LiteralPath $ReceiptSignaturePath -PathType Leaf)) {
                Remove-Item -LiteralPath $ReceiptSignaturePath -Force -ErrorAction SilentlyContinue
            }
        }
        throw $publicationError
    }
}

Write-Log "Starting WinIR Collector v$CollectorVersion."
Write-Log "Staging root: $stagingRoot"
Write-Log "Output directory: $outputFullPath"
Write-Log "Limits: per-file=$MaxFileMB MB; total=$MaxTotalMB MB; lookback=$LookbackDays days; runtime=$effectiveMaxRuntimeMinutes minutes."
if ($fat32BoundedMode) {
    Write-Log "FAT32 bounded-output mode enabled with MaxTotalMB=$MaxTotalMB." 'WARN'
}
if ($systemVolumeLowImpactMode) {
    Write-Log "Reduced-impact system-volume mode enabled; configured MaxTotalMB=$configuredMaxTotalMB, effective MaxTotalMB=$MaxTotalMB." 'WARN'
}
if ($stagingNameCompacted) {
    Write-Log "Staging directory name was compacted to preserve the Windows PowerShell 5.1 path budget: $stagingName" 'WARN'
}
if ($script:IsResume) {
    Write-Log ("Resuming committed checkpoint sequence {0}; attempt {1}; verified files={2}; rolled-back files={3}; truncated writers={4}." -f
        $script:ResumeCheckpoint.sequence,
        $script:ResumeAttempt,
        $script:ResumeBoundaryResult.VerifiedRegisteredFiles,
        @($script:ResumeBoundaryResult.RemovedUncommittedPaths).Count,
        @($script:ResumeBoundaryResult.TruncatedWriterPaths).Count) 'WARN'
}
Save-CollectionCheckpoint -Status 'InProgress'

$collectionFatalError = $null
$archiveCreated = $false
$finalZipPath = $null
$finalHashPath = $null
$finalReceiptPath = $null
$finalReceiptSignaturePath = $null
$finalReceiptHashPath = $null
$packageFailureError = $null

try {
    Invoke-CollectionStage 'Volatile evidence capsule' {
        $capsuleObservedUtc = [DateTime]::UtcNow
        $capsuleProcesses = New-Object 'System.Collections.Generic.List[object]'
        foreach ($processRecord in @(Get-Process -ErrorAction SilentlyContinue | Sort-Object Id)) {
            $processPath = ''
            $processStartUtc = ''
            try { $processPath = [string]$processRecord.Path } catch { $processPath = '' }
            try { $processStartUtc = $processRecord.StartTime.ToUniversalTime().ToString('o') } catch { $processStartUtc = '' }
            $capsuleProcesses.Add([PSCustomObject]@{
                ObservedUtc = $capsuleObservedUtc.ToString('o')
                ProcessId = [int]$processRecord.Id
                ProcessName = [string]$processRecord.ProcessName
                StartTimeUtc = $processStartUtc
                ExecutablePath = $processPath
                SessionId = [int]$processRecord.SessionId
                HandleCount = [int]$processRecord.HandleCount
                WorkingSetBytes = [int64]$processRecord.WorkingSet64
            })
        }
        Export-CsvArtifact '01_Volatile\capsule_processes.csv' $capsuleProcesses.ToArray() 'VolatileCore' 'Earliest bounded process snapshot committed before slower collectors'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'netstat.exe') @('-ano') '01_Volatile\capsule_netstat_ano.txt' 'VolatileCore' 30 'Earliest bounded network endpoint snapshot'
        $capsuleDocument = [ordered]@{
            schemaVersion = '1.0.0'
            runId = $script:RunId
            observedUtc = $capsuleObservedUtc.ToString('o')
            resumeAttempt = $script:ResumeAttempt
            processCount = $capsuleProcesses.Count
            artifacts = @(
                '01_Volatile/capsule_processes.csv',
                '01_Volatile/capsule_netstat_ano.txt'
            )
            purpose = 'Minimum volatile evidence committed before slower acquisition stages'
        }
        $capsulePath = Get-StagingDestination '00_Metadata\volatile_capsule.json'
        [void](Write-WinIRAtomicJson -Path $capsulePath -InputObject $capsuleDocument -Depth 8)
        [void](Register-GeneratedFile $capsulePath 'VolatileCore' 'Atomic descriptor for the minimum volatile evidence capsule')
    }

    Invoke-CollectionStage 'Metadata and time anchors' {
        try {
            Initialize-CaseIndicators -Values $Indicator -Path $IndicatorFile
        }
        catch {
            Write-CollectionError 'IndicatorInitialization' $IndicatorFile $_
            Initialize-CaseIndicators
        }

        $script:CapabilityRecords = @(Get-WinIRHostCapabilityMatrix -System32Path $script:System32Path)
        $operatingSystemRecord = @(Invoke-SafeArrayQuery 'CapabilityMatrix' 'Win32_OperatingSystem support identity' {
            Get-CimInstance -ClassName Win32_OperatingSystem |
                Select-Object -First 1 Caption, BuildNumber, ProductType
        }) | Select-Object -First 1
        $supportBuildNumber = if ($null -ne $operatingSystemRecord) { [int]$operatingSystemRecord.BuildNumber } else { 0 }
        $supportProductType = if ($null -ne $operatingSystemRecord) { [int]$operatingSystemRecord.ProductType } else { 0 }
        $supportCaption = if ($null -ne $operatingSystemRecord) { [string]$operatingSystemRecord.Caption } else { '' }
        $script:WindowsSupportDecision = Get-WinIRWindowsSupportDecision `
            -BuildNumber $supportBuildNumber `
            -PowerShellVersion $PSVersionTable.PSVersion `
            -Is64BitOperatingSystem ([Environment]::Is64BitOperatingSystem) `
            -Is64BitProcess ([Environment]::Is64BitProcess) `
            -ProductType $supportProductType `
            -Caption $supportCaption
        if ($script:WindowsSupportDecision.State -ne 'Supported') {
            $script:PartialCollection = $true
        }

        $collectorRequests = @{
            Communications = [bool]$script:CollectMessagingArtifacts
            Indicators = (@($script:CaseIndicators).Count -gt 0)
            StandardOrDeep = ($CollectionProfile -in @('Standard', 'Deep'))
            Deep = ($CollectionProfile -eq 'Deep')
        }
        $script:CollectorPlanRows = New-Object 'System.Collections.Generic.List[object]'
        $script:CollectorPlansByStage = @{}
        foreach ($contract in $script:CollectorContracts) {
            $plan = New-WinIRCollectorPlan -Contract $contract -CapabilityRecords $script:CapabilityRecords -Requests $collectorRequests
            $script:CollectorPlanRows.Add($plan)
            $script:CollectorPlansByStage[[string]$contract.StageName] = $plan
        }
        Export-CsvArtifact '00_Metadata\capability_matrix.csv' $script:CapabilityRecords 'Metadata' 'Host feature probes used by versioned collector planning'
        Export-CsvArtifact '00_Metadata\collector_plans.csv' $script:CollectorPlanRows.ToArray() 'Metadata' 'Plan state and missing required/optional capabilities for every built-in collector contract'
        $capabilityDocument = [ordered]@{
            schemaVersion = '1.0.0'
            runId = $script:RunId
            generatedUtc = [DateTime]::UtcNow.ToString('o')
            supportPolicy = $script:WindowsSupportDecision
            capabilities = $script:CapabilityRecords
        }
        $capabilityJsonPath = Get-StagingDestination '00_Metadata\capability_matrix.json'
        [void](Write-WinIRAtomicJson -Path $capabilityJsonPath -InputObject $capabilityDocument -Depth 12)
        [void](Register-GeneratedFile $capabilityJsonPath 'Metadata' 'Machine-readable host capability and Windows support matrix v1')
        $contractsDocument = [ordered]@{
            schemaVersion = '1.0.0'
            runId = $script:RunId
            generatedUtc = [DateTime]::UtcNow.ToString('o')
            contracts = $script:CollectorContracts
            plans = $script:CollectorPlanRows.ToArray()
        }
        $contractsJsonPath = Get-StagingDestination '00_Metadata\collector_contracts.json'
        [void](Write-WinIRAtomicJson -Path $contractsJsonPath -InputObject $contractsDocument -Depth 12)
        [void](Register-GeneratedFile $contractsJsonPath 'Metadata' 'Versioned Plan/Collect/Result/Coverage contracts and acquisition plans')
        foreach ($capabilityRecord in $script:CapabilityRecords) {
            $capabilityState = if ([string]$capabilityRecord.State -eq 'Available') { 'Collected' } else { 'Unavailable' }
            [void](Register-SourceCoverage -SourceId (Get-WinIRStableId 'source' ('capability|{0}' -f $capabilityRecord.CapabilityId) 24) -CollectorId 'capability.matrix' -State $capabilityState -Target ([string]$capabilityRecord.CapabilityId) -Required:$false -Discovered 1 -Attempted 1 -Collected $(if ($capabilityState -eq 'Collected') { 1 } else { 0 }) -ConsistencyMode 'CapabilityProbe' -Message ([string]$capabilityRecord.Evidence))
        }

        $scriptPath = $script:CollectorScriptPath
        $scriptHash = ''
        if (-not [string]::IsNullOrWhiteSpace($scriptPath) -and (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
            $scriptHash = (Get-FileHash -LiteralPath $scriptPath -Algorithm SHA256).Hash
            [void](Copy-ForensicFile $scriptPath '00_Metadata\collector_script.ps1.txt' 'Metadata' 'Exact collector source used for this acquisition')
        }

        $collectorProcess = $null
        try {
            $collectorProcess = Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId={0}" -f $PID)
        }
        catch {
            Write-CollectionError 'Metadata' 'Collector process' $_
        }

        $metadata = [ordered]@{
            CollectorName = 'Invoke-WinIRCollector.ps1'
            CollectorVersion = $CollectorVersion
            CollectorSHA256 = $scriptHash
            CaseId = $CaseId
            ComputerName = $env:COMPUTERNAME
            CollectionStartLocal = $CollectionStartLocal.ToString('o')
            CollectionStartUtc = $CollectionStartUtc.ToString('o')
            TimeZone = [TimeZoneInfo]::Local.Id
            UtcOffset = ([TimeZoneInfo]::Local.GetUtcOffset($CollectionStartLocal)).ToString()
            CollectorPID = $PID
            CollectorParentPID = if ($null -ne $collectorProcess) { $collectorProcess.ParentProcessId } else { $null }
            CollectorCommandLine = if ($null -ne $collectorProcess) { $collectorProcess.CommandLine } else { '' }
            RunningUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name
            IsAdministrator = $true
            Is64BitOperatingSystem = [Environment]::Is64BitOperatingSystem
            Is64BitProcess = [Environment]::Is64BitProcess
            PowerShellVersion = $PSVersionTable.PSVersion.ToString()
            PowerShellEdition = $PSVersionTable.PSEdition
            OutputDirectory = $outputFullPath
            StagingDirectory = $stagingRoot
            StagingNameCompacted = [bool]$stagingNameCompacted
            EvidenceDriveRoot = $outputPathRoot
            EvidenceDriveType = $outputDriveInfo.DriveType.ToString()
            EvidenceDriveFormat = $outputDriveInfo.DriveFormat
            Fat32BoundedMode = [bool]$fat32BoundedMode
            OutputOnSystemVolume = $outputOnSystemVolume
            SystemVolumeLowImpactMode = [bool]$systemVolumeLowImpactMode
            HighImpactSystemVolumeOverride = [bool]$AllowHighImpactSystemVolumeCollection
            LookbackDays = $LookbackDays
            MaxFileMB = $MaxFileMB
            MaxTotalMB = $MaxTotalMB
            ConfiguredMaxTotalMB = $configuredMaxTotalMB
            MaxRuntimeMinutes = $effectiveMaxRuntimeMinutes
            IncludeSensitiveArtifacts = [bool]$IncludeSensitiveArtifacts
            IncludeSensitiveRegistryHives = [bool]$IncludeSensitiveRegistryHives
            IncludeMessagingArtifacts = [bool]$script:CollectMessagingArtifacts
            IncludeSensitiveMessagingData = [bool]$IncludeSensitiveMessagingData
            IndicatorValues = @($Indicator)
            IndicatorFile = $IndicatorFile
            IndicatorCount = @($script:CaseIndicators).Count
            VssFallbackEnabled = $script:VssFallbackEnabled
            NetworkRequestsByDesign = $false
            NetworkIsolationActions = $false
            CollectionMode = 'Live triage; no cleanup or remediation'
        }
        $metadataJson = $metadata | ConvertTo-Json -Depth 6
        $metadataPath = Get-StagingDestination '00_Metadata\case_metadata.json'
        [IO.File]::WriteAllText($metadataPath, $metadataJson, $utf8Bom)
        [void](Register-GeneratedFile $metadataPath 'Metadata' 'Collector metadata and time anchor')

        Export-CsvArtifact '00_Metadata\case_indicators.csv' $script:CaseIndicators 'Metadata' 'Operator-supplied indicators used only for local offline matching'
        if (-not [string]::IsNullOrWhiteSpace($IndicatorFile)) {
            try {
                $indicatorFileFullPath = [IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($IndicatorFile))
                if ((Test-LocalEvidencePath $indicatorFileFullPath) -and
                    (Test-Path -LiteralPath $indicatorFileFullPath -PathType Leaf)) {
                    $indicatorExtension = [IO.Path]::GetExtension($indicatorFileFullPath)
                    if ($indicatorExtension -notin @('.csv', '.txt')) {
                        $indicatorExtension = '.txt'
                    }
                    [void](Copy-ForensicFile $indicatorFileFullPath ("00_Metadata\operator_indicator_input$indicatorExtension") 'Metadata' 'Exact operator-supplied indicator file used for this acquisition')
                }
            }
            catch {
                Write-CollectionError 'IndicatorFilePreservation' $IndicatorFile $_
            }
        }

        $readme = @"
WINDOWS LIVE-TRIAGE EVIDENCE PACKAGE

This package was created by Invoke-WinIRCollector.ps1 (WinIR Collector) v$CollectorVersion.
Collection started (system local time): $($CollectionStartLocal.ToString('o'))
Collection started (UTC anchor): $($CollectionStartUtc.ToString('o'))
Host: $env:COMPUTERNAME
Case: $CaseId

IMPORTANT
---------
1. This is a live-response snapshot. Running it necessarily creates PowerShell,
   process-creation, Prefetch, file-access, and staging artifacts after the
   collection-start time recorded above.
2. The collector performs no network requests, indicator resolution, malware removal,
   antivirus scan, process termination, service/task changes, or sample execution.
3. Each evidence file is limited to $MaxFileMB MiB. Oversized and inaccessible
   artifacts are listed in 99_Logs\skipped_artifacts.tsv and collection_errors.tsv.
4. The uncompressed staging budget is $MaxTotalMB MiB. Reaching it does not mean
   other artifacts did not exist.
5. Full memory, full disk, full MFT/USN, pagefile, hiberfil, large mailboxes, and
   historical network traffic are outside this package's scope.
6. The package may contain malicious files and private user metadata. Do not
   double-click collected files. Analyze on an isolated workstation and restrict
   access. The ZIP is not encrypted.
7. Verify the external ZIP SHA-256 sidecar before analysis.
8. Active browser, messaging, SRUM, WebCache, and registry databases are
   copied by shared read, ESE copy, or an on-demand temporary VSS snapshot.
   Multi-file databases may still not be transactionally consistent.
9. CSV/TSV fields preserve attacker-controlled text. Inspect as plain text or
   disable spreadsheet formula/external-content execution before opening.
10. A compromised live host can tamper with collection. For high-impact cases,
    follow this triage with trusted memory acquisition and offline disk imaging.
11. VSS fallback enabled: $($script:VssFallbackEnabled). Collector-created shadow
    copies are listed in 99_Logs\vss_operations.tsv and removed before packaging.
12. Process-memory dumping is intentionally not embedded. Use an approved,
    separately controlled memory-acquisition tool when incident scope requires it.
13. File-copy prioritization is auditable in file_candidate_decisions.csv and
    selection_coverage.csv. Messaging artifact collection enabled:
    $($script:CollectMessagingArtifacts).
"@
        $readmePath = Get-StagingDestination '00_Metadata\README.txt'
        [IO.File]::WriteAllText($readmePath, $readme, $utf8Bom)
        [void](Register-GeneratedFile $readmePath 'Metadata' 'Package handling and limitations')

        Write-TextArtifact '00_Metadata\time_anchor.txt' {
            "Local time: $(Get-Date -Format o)"
            "UTC time: $([DateTime]::UtcNow.ToString('o'))"
            "Time zone ID: $([TimeZoneInfo]::Local.Id)"
            "UTC offset: $([TimeZoneInfo]::Local.GetUtcOffset((Get-Date)))"
            "Tick count (ms): $([Environment]::TickCount)"
        } 'Metadata' 'Local/UTC time anchor captured before other evidence'

        Invoke-NativeTextCapture (Join-Path $script:System32Path 'w32tm.exe') @('/query', '/status') '00_Metadata\w32tm_status.txt' 'Metadata' 30 'Windows time-service status'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'w32tm.exe') @('/query', '/configuration') '00_Metadata\w32tm_configuration.txt' 'Metadata' 30 'Windows time-service configuration'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'tzutil.exe') @('/g') '00_Metadata\timezone.txt' 'Metadata' 15 'Configured Windows time zone'
    }

    Invoke-CollectionStage 'Initial volatile state' {
        $script:InitialProcessRecords = @(Invoke-SafeArrayQuery 'InitialVolatile' 'Win32_Process' {
            Get-CimInstance -ClassName Win32_Process |
                Select-Object ProcessId, ParentProcessId, Name, ExecutablePath,
                    CommandLine, CreationDate, SessionId, HandleCount,
                    ThreadCount, WorkingSetSize, VirtualSize
        })
        Export-CsvArtifact '01_Volatile\initial_processes.csv' $script:InitialProcessRecords 'VolatileCore' 'Initial Win32_Process snapshot'

        $processById = @{}
        foreach ($processRecord in $script:InitialProcessRecords) {
            $processById[[int]$processRecord.ProcessId] = $processRecord
        }

        $processRuntimeRows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($runtimeProcess in @(Get-Process -ErrorAction SilentlyContinue)) {
            $runtimePath = ''
            $runtimeStartTime = $null
            try {
                $runtimePath = $runtimeProcess.Path
            }
            catch {
                Write-Verbose ("Runtime process path is unavailable for PID {0}: {1}" -f $runtimeProcess.Id, $_.Exception.Message)
            }
            try {
                $runtimeStartTime = $runtimeProcess.StartTime
            }
            catch {
                Write-Verbose ("Runtime process start time is unavailable for PID {0}: {1}" -f $runtimeProcess.Id, $_.Exception.Message)
            }
            try {
                $processRuntimeRows.Add([PSCustomObject]@{
                    Id = $runtimeProcess.Id
                    ProcessName = $runtimeProcess.ProcessName
                    Path = $runtimePath
                    StartTime = $runtimeStartTime
                    SessionId = $runtimeProcess.SessionId
                    Handles = $runtimeProcess.HandleCount
                    ThreadCount = $runtimeProcess.Threads.Count
                    WorkingSet64 = $runtimeProcess.WorkingSet64
                    PrivateMemorySize64 = $runtimeProcess.PrivateMemorySize64
                    VirtualMemorySize64 = $runtimeProcess.VirtualMemorySize64
                    CPU = $runtimeProcess.CPU
                })
            }
            catch {
                $processRuntimeRows.Add([PSCustomObject]@{
                    Id = $runtimeProcess.Id
                    ProcessName = $runtimeProcess.ProcessName
                    Path = $runtimePath
                    StartTime = $runtimeStartTime
                    SessionId = ''
                    Handles = ''
                    ThreadCount = ''
                    WorkingSet64 = ''
                    PrivateMemorySize64 = ''
                    VirtualMemorySize64 = ''
                    CPU = ''
                })
            }
        }
        $processRuntime = $processRuntimeRows.ToArray()
        Export-CsvArtifact '01_Volatile\initial_process_runtime.csv' $processRuntime 'VolatileCore' 'Get-Process runtime snapshot'

        $logonSessions = @(Invoke-SafeArrayQuery 'InitialVolatile' 'Win32_LogonSession' {
            Get-CimInstance -ClassName Win32_LogonSession |
                Select-Object LogonId, LogonType, StartTime, AuthenticationPackage,
                    LogonServer, DnsDomain, Caption, Description
        })
        Export-CsvArtifact '01_Volatile\logon_sessions_cim.csv' $logonSessions 'VolatileCore' 'CIM logon-session inventory independent of quser/qwinsta signature behavior'

        $loggedOnUsers = @(Invoke-SafeArrayQuery 'InitialVolatile' 'Win32_LoggedOnUser' {
            Get-CimInstance -ClassName Win32_LoggedOnUser |
                Select-Object @{
                    Name = 'Account'
                    Expression = { [string]$_.Antecedent }
                }, @{
                    Name = 'LogonSession'
                    Expression = { [string]$_.Dependent }
                }
        })
        Export-CsvArtifact '01_Volatile\logged_on_user_associations_cim.csv' $loggedOnUsers 'VolatileCore' 'CIM account-to-logon-session associations'

        $sessionProcesses = @(Invoke-SafeArrayQuery 'InitialVolatile' 'Win32_SessionProcess' {
            Get-CimInstance -ClassName Win32_SessionProcess |
                Select-Object @{
                    Name = 'LogonSession'
                    Expression = { [string]$_.Antecedent }
                }, @{
                    Name = 'Process'
                    Expression = { [string]$_.Dependent }
                }
        })
        Export-CsvArtifact '01_Volatile\session_process_associations_cim.csv' $sessionProcesses 'VolatileCore' 'CIM logon-session-to-process associations'

        $script:InitialTcp = @()
        if (Get-Command -Name Get-NetTCPConnection -ErrorAction SilentlyContinue) {
            $script:InitialTcp = @(Invoke-SafeArrayQuery 'InitialVolatile' 'Get-NetTCPConnection' {
                Get-NetTCPConnection |
                    ForEach-Object {
                        $owner = $null
                        if ($processById.ContainsKey([int]$_.OwningProcess)) {
                            $owner = $processById[[int]$_.OwningProcess]
                        }
                        [PSCustomObject]@{
                            State = $_.State
                            LocalAddress = $_.LocalAddress
                            LocalPort = $_.LocalPort
                            RemoteAddress = $_.RemoteAddress
                            RemotePort = $_.RemotePort
                            OwningProcess = $_.OwningProcess
                            ProcessName = if ($null -ne $owner) { $owner.Name } else { '' }
                            ExecutablePath = if ($null -ne $owner) { $owner.ExecutablePath } else { '' }
                            CommandLine = if ($null -ne $owner) { $owner.CommandLine } else { '' }
                            CreationTime = $_.CreationTime
                            AppliedSetting = $_.AppliedSetting
                        }
                    }
            })
            Export-CsvArtifact '01_Volatile\initial_tcp_connections.csv' $script:InitialTcp 'VolatileCore' 'Initial TCP endpoint snapshot with process mapping'
        }

        $script:InitialUdp = @()
        if (Get-Command -Name Get-NetUDPEndpoint -ErrorAction SilentlyContinue) {
            $script:InitialUdp = @(Invoke-SafeArrayQuery 'InitialVolatile' 'Get-NetUDPEndpoint' {
                Get-NetUDPEndpoint |
                    ForEach-Object {
                        $owner = $null
                        if ($processById.ContainsKey([int]$_.OwningProcess)) {
                            $owner = $processById[[int]$_.OwningProcess]
                        }
                        [PSCustomObject]@{
                            LocalAddress = $_.LocalAddress
                            LocalPort = $_.LocalPort
                            OwningProcess = $_.OwningProcess
                            ProcessName = if ($null -ne $owner) { $owner.Name } else { '' }
                            ExecutablePath = if ($null -ne $owner) { $owner.ExecutablePath } else { '' }
                            CommandLine = if ($null -ne $owner) { $owner.CommandLine } else { '' }
                            CreationTime = $_.CreationTime
                        }
                    }
            })
            Export-CsvArtifact '01_Volatile\initial_udp_endpoints.csv' $script:InitialUdp 'VolatileCore' 'Initial UDP endpoint snapshot with process mapping'
        }

        $script:InitialDnsCache = @()
        if (Get-Command -Name Get-DnsClientCache -ErrorAction SilentlyContinue) {
            $script:InitialDnsCache = @(Invoke-SafeArrayQuery 'InitialVolatile' 'Get-DnsClientCache' {
                Get-DnsClientCache |
                    Select-Object Entry, Name, Data, DataLength, Type, Status,
                        Section, TimeToLive, Caption, Description, ElementName,
                        InstanceID
            })
            Export-CsvArtifact '03_Network\dns_client_cache.csv' $script:InitialDnsCache 'Network' 'Local DNS cache; no new DNS query performed'
        }

        $indicatorConnectedPids = @{}
        foreach ($connection in $script:InitialTcp) {
            $matchedIndicator = Get-NetworkIndicatorMatch ([string]$connection.RemoteAddress) ([int]$connection.RemotePort)
            if (-not [string]::IsNullOrWhiteSpace($matchedIndicator)) {
                Write-IndicatorMatch `
                    -IndicatorValue $matchedIndicator `
                    -Source 'InitialTcpConnection' `
                    -Context ('Observed={0}:{1}; PID={2}; Process={3}; Path={4}; State={5}' -f $connection.RemoteAddress, $connection.RemotePort, $connection.OwningProcess, $connection.ProcessName, $connection.ExecutablePath, $connection.State)
                if ((Test-IndicatorShouldPrioritize $matchedIndicator) -and
                    ([int]$connection.OwningProcess -gt 0)) {
                    $indicatorConnectedPids[[int]$connection.OwningProcess] = $true
                }
            }
        }
        foreach ($dnsRecord in $script:InitialDnsCache) {
            $dnsName = ''
            if ($dnsRecord.PSObject.Properties.Name -contains 'Entry') {
                $dnsName = [string]$dnsRecord.Entry
            }
            elseif ($dnsRecord.PSObject.Properties.Name -contains 'Name') {
                $dnsName = [string]$dnsRecord.Name
            }
            $matchedIndicator = Get-DomainIndicatorMatch $dnsName
            if (-not [string]::IsNullOrWhiteSpace($matchedIndicator)) {
                Write-IndicatorMatch `
                    -IndicatorValue $matchedIndicator `
                    -Source 'DnsClientCache' `
                    -Context ($dnsRecord | Out-String -Width 4096)
            }
        }

        $moduleCandidatePids = @{}
        foreach ($connection in $script:InitialTcp) {
            if ([int]$connection.OwningProcess -gt 0) {
                $candidateReason = if ($indicatorConnectedPids.ContainsKey([int]$connection.OwningProcess)) {
                    'Owns an indicator-matched TCP endpoint'
                }
                else {
                    'Owns a TCP endpoint'
                }
                $moduleCandidatePids[[int]$connection.OwningProcess] = $candidateReason
            }
        }
        foreach ($processRecord in $script:InitialProcessRecords) {
            if ((Test-UserWritableOrUnusualPath ([string]$processRecord.ExecutablePath)) -and
                (-not $moduleCandidatePids.ContainsKey([int]$processRecord.ProcessId))) {
                $moduleCandidatePids[[int]$processRecord.ProcessId] = 'Process executable is in a user-writable/unusual path'
            }
            elseif ((Test-RandomLikeFileName ([string]$processRecord.Name)) -and
                (-not $moduleCandidatePids.ContainsKey([int]$processRecord.ProcessId))) {
                $moduleCandidatePids[[int]$processRecord.ProcessId] = 'Process name has a high-entropy mixed-case pattern'
            }
        }
        $moduleRows = New-Object 'System.Collections.Generic.List[object]'
        $orderedModuleCandidatePids = @(
            $moduleCandidatePids.Keys |
                Sort-Object @{ Expression = {
                    if ($moduleCandidatePids[$_] -match 'indicator-matched') { 0 }
                    elseif ($moduleCandidatePids[$_] -match 'user-writable|high-entropy') { 1 }
                    else { 2 }
                } }, @{ Expression = { [int]$_ } }
        )
        if ($orderedModuleCandidatePids.Count -gt 200) {
            Write-SkippedArtifact 'ProcessArtifacts' 'Process module enumeration' 0 ("Module collection bounded at 200 of {0} candidate processes" -f $orderedModuleCandidatePids.Count)
        }
        foreach ($candidatePid in ($orderedModuleCandidatePids | Select-Object -First 200)) {
            $process = $null
            try {
                $process = Get-Process -Id $candidatePid -ErrorAction Stop
            }
            catch {
                Write-SkippedArtifact 'ProcessArtifacts' ("PID=$candidatePid") 0 'Process exited before module enumeration'
                continue
            }
            try {
                $isIndicatorConnectedProcess = $indicatorConnectedPids.ContainsKey([int]$candidatePid)
                $processExecutablePath = ''
                try {
                    $processExecutablePath = [string]$process.Path
                }
                catch {
                    Write-Verbose ("Protected process executable path is unavailable for PID {0}: {1}" -f $candidatePid, $_.Exception.Message)
                }
                if ((-not [string]::IsNullOrWhiteSpace($processExecutablePath)) -and
                    (Test-LocalEvidencePath $processExecutablePath) -and
                    (Test-Path -LiteralPath $processExecutablePath -PathType Leaf)) {
                    $processSignals = @('ProcessExecutable')
                    if ($moduleCandidatePids[$candidatePid] -match 'TCP endpoint') {
                        $processSignals += 'NetworkActiveProcess'
                    }
                    if ($isIndicatorConnectedProcess) {
                        $processSignals += 'IndicatorConnectedProcessExecutable'
                    }
                    [void](Add-FileCollectionCandidate `
                        -Path $processExecutablePath `
                        -Category 'ProcessArtifacts' `
                        -DestinationRelativeRoot '01_Volatile\PrioritizedProcessFiles' `
                        -Source ("PID={0}; Process={1}; Reason={2}" -f $candidatePid, $process.ProcessName, $moduleCandidatePids[$candidatePid]) `
                        -Kind 'ProcessExecutable' `
                        -Signals $processSignals `
                        -MaximumFileBytes $(if ($isIndicatorConnectedProcess) { 256MB } else { 64MB }))
                }

                foreach ($module in @($process.Modules)) {
                    $moduleFileVersion = ''
                    $moduleCompanyName = ''
                    $moduleFileName = [string](Get-ObjectPropertyValue $module 'FileName')
                    $moduleName = [string](Get-ObjectPropertyValue $module 'ModuleName')
                    $modulePathIsLocal = ((-not [string]::IsNullOrWhiteSpace($moduleFileName)) -and
                        (Test-LocalEvidencePath $moduleFileName))
                    if ($modulePathIsLocal) {
                        try {
                            $moduleVersionInfo = Get-ObjectPropertyValue $module 'FileVersionInfo'
                            $moduleFileVersion = Get-ObjectPropertyValue $moduleVersionInfo 'FileVersion'
                            $moduleCompanyName = Get-ObjectPropertyValue $moduleVersionInfo 'CompanyName'
                        }
                        catch {
                            Write-Verbose ("Module version metadata is unavailable for {0}: {1}" -f $moduleFileName, $_.Exception.Message)
                        }
                    }
                    $moduleRows.Add([PSCustomObject]@{
                        ProcessId = $candidatePid
                        ProcessName = $process.ProcessName
                        Reason = $moduleCandidatePids[$candidatePid]
                        ModuleName = $moduleName
                        FileName = $moduleFileName
                        BaseAddress = Get-ObjectPropertyValue $module 'BaseAddress'
                        ModuleMemorySize = Get-ObjectPropertyValue $module 'ModuleMemorySize'
                        FileVersion = $moduleFileVersion
                        CompanyName = $moduleCompanyName
                        LocalPathAccepted = $modulePathIsLocal
                    })
                    $moduleIsRandomLike = Test-RandomLikeFileName $moduleFileName
                    $moduleIsHighRiskPath = Test-HighRiskWritablePath $moduleFileName
                    $moduleIndicator = Get-FileIndicatorMatch $moduleFileName
                    $moduleNeedsAssessment = (
                        $modulePathIsLocal -and
                        (Test-Path -LiteralPath $moduleFileName -PathType Leaf) -and
                        ($moduleIsRandomLike -or
                            $moduleIsHighRiskPath -or
                            $isIndicatorConnectedProcess -or
                            ((-not [string]::IsNullOrWhiteSpace($moduleIndicator)) -and
                                (Test-IndicatorShouldPrioritize $moduleIndicator)))
                    )
                    if ($moduleNeedsAssessment) {
                        $moduleSignals = @('LoadedModule')
                        if ($isIndicatorConnectedProcess) {
                            $moduleSignals += 'LoadedByIndicatorConnectedProcess'
                        }
                        [void](Add-FileCollectionCandidate `
                            -Path $moduleFileName `
                            -Category 'ProcessArtifacts' `
                            -DestinationRelativeRoot '01_Volatile\PrioritizedProcessFiles' `
                            -Source ("Module in PID={0}; Process={1}; Reason={2}" -f $candidatePid, $process.ProcessName, $moduleCandidatePids[$candidatePid]) `
                            -Kind 'LoadedModule' `
                            -Signals $moduleSignals `
                            -MaximumFileBytes $(if ($isIndicatorConnectedProcess) { 256MB } else { 64MB }))
                    }
                }
            }
            catch {
                Write-SkippedArtifact 'ProcessArtifacts' ("PID=$candidatePid") 0 ("Module enumeration unavailable or process exited: {0}" -f $_.Exception.Message)
            }
        }
        Export-CsvArtifact '01_Volatile\selected_process_modules.csv' $moduleRows.ToArray() 'VolatileCore' 'Modules for network-active and heuristically unusual processes'
        $memoryCandidateRows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($candidatePid in $orderedModuleCandidatePids) {
            $candidateProcess = $null
            if ($processById.ContainsKey([int]$candidatePid)) {
                $candidateProcess = $processById[[int]$candidatePid]
            }
            $candidateEndpoints = @(
                $script:InitialTcp |
                    Where-Object { [int]$_.OwningProcess -eq [int]$candidatePid } |
                    ForEach-Object { '{0}:{1}->{2}:{3}({4})' -f $_.LocalAddress, $_.LocalPort, $_.RemoteAddress, $_.RemotePort, $_.State }
            )
            $memoryCandidateRows.Add([PSCustomObject]@{
                ProcessId = $candidatePid
                ProcessName = if ($null -ne $candidateProcess) { $candidateProcess.Name } else { '' }
                ExecutablePath = if ($null -ne $candidateProcess) { $candidateProcess.ExecutablePath } else { '' }
                CommandLine = if ($null -ne $candidateProcess) { $candidateProcess.CommandLine } else { '' }
                SessionId = if ($null -ne $candidateProcess) { $candidateProcess.SessionId } else { '' }
                CreationDate = if ($null -ne $candidateProcess) { $candidateProcess.CreationDate } else { '' }
                Reason = $moduleCandidatePids[$candidatePid]
                TcpEndpoints = $candidateEndpoints -join ' | '
                Recommendation = 'Consider a validated process dump or full-memory acquisition before termination or reboot'
            })
        }
        Export-CsvArtifact '01_Volatile\memory_acquisition_candidates.csv' $memoryCandidateRows.ToArray() 'VolatileCore' 'Prioritized process list for a separate validated memory-acquisition workflow; not an automatic malicious verdict'

        Invoke-NativeTextCapture (Join-Path $script:System32Path 'tasklist.exe') @('/v', '/fo', 'csv') '01_Volatile\tasklist_verbose.csv.txt' 'VolatileCore' 60 'Native tasklist verbose snapshot'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'tasklist.exe') @('/svc', '/fo', 'csv') '01_Volatile\tasklist_services.csv.txt' 'VolatileCore' 60 'Native tasklist process-to-service mapping'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'netstat.exe') @('-ano') '01_Volatile\netstat_ano.txt' 'VolatileCore' 45 'Native network endpoint snapshot without name resolution'
        $sessionToolTrustRows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($sessionToolName in @('quser.exe', 'qwinsta.exe')) {
            $sessionToolPath = Join-Path $script:System32Path $sessionToolName
            $sessionToolTrust = Get-FileTrustAssessment $sessionToolPath
            $trustedForExecution = Test-TrustedSystemExecutable $sessionToolPath
            $sessionToolTrustRows.Add([PSCustomObject]@{
                Name = $sessionToolName
                Path = $sessionToolPath
                SignatureStatus = $sessionToolTrust.Status
                SignerSubject = $sessionToolTrust.SignerSubject
                TrustedForExecution = $trustedForExecution
                Fallback = 'CIM logon/session/process association inventory'
            })
            if ($trustedForExecution) {
                $sessionOutputName = if ($sessionToolName -ieq 'quser.exe') {
                    '01_Volatile\quser.txt'
                }
                else {
                    '01_Volatile\qwinsta.txt'
                }
                Invoke-NativeTextCapture $sessionToolPath @() $sessionOutputName 'VolatileCore' 30 'Native terminal-session view; CIM fallback is always collected'
            }
            else {
                Write-SkippedArtifact 'Volatile' $sessionToolPath 0 'Native session tool trust could not be established; CIM session inventory was collected instead'
            }
        }
        Export-CsvArtifact '01_Volatile\session_tool_trust.csv' $sessionToolTrustRows.ToArray() 'VolatileCore' 'Native session-tool trust decision and non-native fallback'
        Write-SkippedArtifact 'Volatile' 'Mapped network resources' 0 'Live mapped-drive enumeration omitted to preserve the no-network-acquisition guarantee'
        Invoke-NativeTextCapture $script:NetExe @('session') '13_LateralMovement\net_session.txt' 'LateralMovement' 30 'Inbound SMB sessions, if available'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'openfiles.exe') @('/query', '/fo', 'csv', '/v') '13_LateralMovement\openfiles.csv.txt' 'LateralMovement' 45 'Open remote files, if object tracking is enabled'

        if (Get-Command -Name Get-SmbConnection -ErrorAction SilentlyContinue) {
            Export-CsvArtifact '13_LateralMovement\smb_connections.csv' @(Invoke-SafeArrayQuery 'InitialVolatile' 'Get-SmbConnection' { Get-SmbConnection }) 'LateralMovement' 'Current outbound SMB connections'
        }
        if (Get-Command -Name Get-SmbSession -ErrorAction SilentlyContinue) {
            Export-CsvArtifact '13_LateralMovement\smb_sessions.csv' @(Invoke-SafeArrayQuery 'InitialVolatile' 'Get-SmbSession' { Get-SmbSession }) 'LateralMovement' 'Current inbound SMB sessions'
        }
        if (Get-Command -Name Get-SmbOpenFile -ErrorAction SilentlyContinue) {
            Export-CsvArtifact '13_LateralMovement\smb_open_files.csv' @(Invoke-SafeArrayQuery 'InitialVolatile' 'Get-SmbOpenFile' { Get-SmbOpenFile }) 'LateralMovement' 'Current SMB open files'
        }
    }

    Invoke-CollectionStage 'Expanded volatile execution context' {
        $securityContextRows = New-Object 'System.Collections.Generic.List[object]'
        $processSecurityState = 'Unavailable'
        $processSecurityMessage = ''
        try {
            $requestedProcessIds = @($script:InitialProcessRecords | ForEach-Object { [int]$_.ProcessId } | Sort-Object -Unique)
            $nativeSecurityRows = @(Get-WinIRProcessSecurityContext -ProcessId $requestedProcessIds -MaximumProcesses 8192)
            $processRecordById = @{}
            foreach ($processRecord in $script:InitialProcessRecords) { $processRecordById[[int]$processRecord.ProcessId] = $processRecord }
            foreach ($securityRow in $nativeSecurityRows) {
                $processRecord = if ($processRecordById.ContainsKey([int]$securityRow.ProcessId)) { $processRecordById[[int]$securityRow.ProcessId] } else { $null }
                $securityContextRows.Add([PSCustomObject]@{
                    SchemaVersion = '1.0.0'
                    ProcessId = $securityRow.ProcessId
                    ParentProcessId = if ($null -ne $processRecord) { $processRecord.ParentProcessId } else { '' }
                    ProcessName = if ($null -ne $processRecord) { $processRecord.Name } else { '' }
                    ExecutablePath = if ($null -ne $processRecord) { $processRecord.ExecutablePath } else { '' }
                    CreationDate = if ($null -ne $processRecord) { $processRecord.CreationDate } else { '' }
                    QueryStatus = $securityRow.QueryStatus
                    Win32Error = $securityRow.Win32Error
                    ErrorMessage = $securityRow.ErrorMessage
                    UserSid = $securityRow.UserSid
                    UserName = $securityRow.UserName
                    IntegritySid = $securityRow.IntegritySid
                    IntegrityRid = $securityRow.IntegrityRid
                    IntegrityLevel = $securityRow.IntegrityLevel
                    Elevated = $securityRow.Elevated
                    ElevationType = $securityRow.ElevationType
                    IsAppContainer = $securityRow.IsAppContainer
                    TokenSessionId = $securityRow.TokenSessionId
                    VirtualizationEnabled = $securityRow.VirtualizationEnabled
                    UiAccess = $securityRow.UiAccess
                    ProtectionLevel = $securityRow.ProtectionLevel
                    ProtectionName = $securityRow.ProtectionName
                    ProcessMachine = ('0x{0:X4}' -f [uint16]$securityRow.ProcessMachine)
                    NativeMachine = ('0x{0:X4}' -f [uint16]$securityRow.NativeMachine)
                })
            }
            $successfulSecurityRows = @($securityContextRows | Where-Object { $_.QueryStatus -eq 'Collected' }).Count
            $failedSecurityRows = $securityContextRows.Count - $successfulSecurityRows
            $processSecurityState = if ($requestedProcessIds.Count -gt 8192 -or ($failedSecurityRows -gt 0 -and $successfulSecurityRows -gt 0)) {
                'Bounded'
            }
            elseif ($successfulSecurityRows -gt 0) {
                'Collected'
            }
            elseif ($requestedProcessIds.Count -eq 0) {
                'Empty'
            }
            else {
                'Unavailable'
            }
            $processSecurityMessage = "Requested=$($requestedProcessIds.Count); Returned=$($securityContextRows.Count); Collected=$successfulSecurityRows; Failed=$failedSecurityRows"
        }
        catch {
            $processSecurityMessage = $_.Exception.Message
            Write-CollectionError 'ExpandedVolatile' 'Process security contexts' $_ -MarksPartial:$false
        }
        Export-CsvArtifact '01_Volatile\ExecutionContext\process_security_context.csv' $securityContextRows.ToArray() 'VolatileCore' 'Per-process token user, SID, integrity, elevation, app-container, architecture, and protection-level context'
        [void](Register-SourceCoverage -SourceId 'volatile.process-security-context' -CollectorId 'volatile.execution-context' -State $processSecurityState -Target 'Current process token and protection metadata' -Required:$false -Discovered $script:InitialProcessRecords.Count -Attempted $securityContextRows.Count -Collected (@($securityContextRows | Where-Object { $_.QueryStatus -eq 'Collected' }).Count) -ConsistencyMode 'PointInTimeNativeTokenQuery' -Message $processSecurityMessage)

        $namedPipeRows = @()
        $namedPipeState = 'Unavailable'
        $namedPipeMessage = ''
        try {
            $namedPipeRows = @(Get-WinIRNamedPipeSnapshot -MaximumPipes 10000)
            $namedPipeState = if ($namedPipeRows.Count -eq 0) { 'Empty' } elseif ($namedPipeRows.Count -ge 10000) { 'Bounded' } else { 'Collected' }
            $namedPipeMessage = if ($namedPipeRows.Count -ge 10000) { 'Named-pipe snapshot reached the 10,000-row bound.' } else { "Named pipes observed=$($namedPipeRows.Count)" }
        }
        catch {
            $namedPipeMessage = $_.Exception.Message
            Write-CollectionError 'ExpandedVolatile' 'Named-pipe namespace' $_ -MarksPartial:$false
        }
        Export-CsvArtifact '01_Volatile\ExecutionContext\named_pipes.csv' $namedPipeRows 'VolatileCore' 'Point-in-time named-pipe namespace snapshot; no pipe was opened or connected'
        [void](Register-SourceCoverage -SourceId 'volatile.named-pipes' -CollectorId 'volatile.execution-context' -State $namedPipeState -Target '\\.\pipe\' -Required:$false -Discovered $namedPipeRows.Count -Attempted $namedPipeRows.Count -Collected $namedPipeRows.Count -ConsistencyMode 'NamespaceEnumerationNoConnect' -Message $namedPipeMessage)

        if (Get-Command -Name Get-ProcessMitigation -ErrorAction SilentlyContinue) {
            $systemMitigations = @(Invoke-SafeArrayQuery 'ExpandedVolatile' 'Get-ProcessMitigation -System' { Get-ProcessMitigation -System })
            Export-ClixmlArtifact '02_System\ExecutionContext\system_process_mitigations.xml' $systemMitigations 'System' 'System-wide exploit-mitigation policy state'
            [void](Register-SourceCoverage -SourceId 'execution.system-mitigations' -CollectorId 'volatile.execution-context' -State $(if ($systemMitigations.Count -gt 0) { 'Collected' } else { 'Empty' }) -Target 'Get-ProcessMitigation -System' -Required:$false -Discovered $systemMitigations.Count -Attempted 1 -Collected $systemMitigations.Count -ConsistencyMode 'PowerShellCmdletSnapshot')
        }
        else {
            [void](Register-SourceCoverage -SourceId 'execution.system-mitigations' -CollectorId 'volatile.execution-context' -State 'Unavailable' -Target 'Get-ProcessMitigation -System' -Required:$false -ConsistencyMode 'CapabilityProbe' -Message 'Get-ProcessMitigation is unavailable.')
        }

        foreach ($executionRegistryQuery in @(
            [PSCustomObject]@{ Id = 'execution.amsi-providers'; Key = 'HKLM\SOFTWARE\Microsoft\AMSI\Providers'; Output = 'amsi_providers.txt' },
            [PSCustomObject]@{ Id = 'execution.powershell-policy'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell'; Output = 'powershell_policy.txt' },
            [PSCustomObject]@{ Id = 'execution.powershell-engine'; Key = 'HKLM\SOFTWARE\Microsoft\PowerShell\3\PowerShellEngine'; Output = 'powershell_engine.txt' },
            [PSCustomObject]@{ Id = 'execution.etw-autologgers'; Key = 'HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger'; Output = 'etw_autologgers.txt' }
        )) {
            Invoke-NativeTextCapture $script:RegExe @('query', $executionRegistryQuery.Key, '/s') (Join-Path '02_System\ExecutionContext' $executionRegistryQuery.Output) 'System' 60 ("Read-only execution security configuration: {0}" -f $executionRegistryQuery.Key)
        }
        $memoryPlan = [ordered]@{
            schemaVersion = '1.0.0'
            generatedUtc = [DateTime]::UtcNow.ToString('o')
            automaticMemoryAcquisition = $false
            rationale = 'WinIR does not load or execute an opaque memory-acquisition driver on the affected host.'
            candidateSource = '01_Volatile/memory_acquisition_candidates.csv'
            externalToolRequirements = @(
                'Explicit operator authorization and destination capacity check',
                'Pinned vendor hash and Authenticode identity',
                'Documented supported Windows build and driver behavior',
                'Independent output hash and external chain-of-custody receipt'
            )
        }
        $memoryPlanPath = Get-StagingDestination '01_Volatile\ExecutionContext\memory_acquisition_plan.json'
        [void](Write-WinIRAtomicJson -Path $memoryPlanPath -InputObject $memoryPlan -Depth 8)
        [void](Register-GeneratedFile $memoryPlanPath 'VolatileCore' 'Safe handoff plan for separately authorized memory acquisition')
    } $false

    Invoke-CollectionStage 'System, account, and network configuration' {
        Write-TextArtifact '02_System\computer_system.txt' {
            Get-CimInstance -ClassName Win32_ComputerSystem | Format-List *
            Get-CimInstance -ClassName Win32_OperatingSystem | Format-List *
            Get-CimInstance -ClassName Win32_BIOS | Format-List *
            Get-CimInstance -ClassName Win32_BaseBoard | Format-List *
        } 'System' 'Core system identity and OS information'

        Export-CsvArtifact '02_System\logical_disks.csv' @(Invoke-SafeArrayQuery 'SystemInventory' 'Win32_LogicalDisk local only' {
            Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=2 OR DriveType=3' |
                Select-Object DeviceID, DriveType, VolumeName, FileSystem,
                    Size, FreeSpace, ProviderName, VolumeSerialNumber
        }) 'System' 'Local fixed/removable volume inventory; mapped network disks are intentionally excluded'
        Export-CsvArtifact '02_System\physical_disks.csv' @(Invoke-SafeArrayQuery 'SystemInventory' 'Win32_DiskDrive' {
            Get-CimInstance -ClassName Win32_DiskDrive |
                Select-Object Index, Model, SerialNumber, InterfaceType,
                    MediaType, Size, Partitions, Status
        }) 'System' 'Physical disk inventory'
        Export-CsvArtifact '02_System\hotfixes.csv' @(Invoke-SafeArrayQuery 'SystemInventory' 'Win32_QuickFixEngineering' {
            Get-CimInstance -ClassName Win32_QuickFixEngineering |
                Select-Object HotFixID, Description, InstalledBy, InstalledOn, Caption
        }) 'System' 'Installed Windows updates'

        $localUsers = @(Invoke-SafeArrayQuery 'Accounts' 'Local users' {
            if (Get-Command -Name Get-LocalUser -ErrorAction SilentlyContinue) {
                Get-LocalUser | Select-Object *
            }
            else {
                Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True'
            }
        })
        $localGroups = @(Invoke-SafeArrayQuery 'Accounts' 'Local groups' {
            if (Get-Command -Name Get-LocalGroup -ErrorAction SilentlyContinue) {
                Get-LocalGroup | Select-Object *
            }
            else {
                Get-CimInstance -ClassName Win32_Group -Filter 'LocalAccount=True'
            }
        })
        Export-CsvArtifact '04_Accounts\local_users.csv' $localUsers 'Accounts' 'Local user accounts'
        Export-CsvArtifact '04_Accounts\local_groups.csv' $localGroups 'Accounts' 'Local groups'
        try {
            $administratorsGroup = Get-CimInstance `
                -ClassName Win32_Group `
                -Filter "LocalAccount=True AND SID='S-1-5-32-544'" `
                -OperationTimeoutSec 30 `
                -ErrorAction Stop |
                Select-Object -First 1
            if ($null -eq $administratorsGroup) {
                throw 'Built-in Administrators group was not found by SID.'
            }
            $administratorRows = @(
                foreach ($memberSid in @(
                    Get-LocalGroupMemberSidOnly -GroupName ([string]$administratorsGroup.Name)
                )) {
                    [PSCustomObject]@{
                        GroupName = [string]$administratorsGroup.Name
                        GroupSID = 'S-1-5-32-544'
                        MemberSID = [string]$memberSid
                        NameResolution = 'Not attempted; local SAM SID-only enumeration'
                    }
                }
            )
            Export-CsvArtifact `
                '04_Accounts\local_administrators_by_sid.csv' `
                $administratorRows `
                'Accounts' `
                'Built-in Administrators members from local SAM as raw SIDs; no identity resolution'
        }
        catch {
            Write-CollectionError 'Accounts' 'Builtin Administrators SID S-1-5-32-544 SID-only enumeration' $_
        }
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'whoami.exe') @('/all') '04_Accounts\collector_security_context.txt' 'Accounts' 30 'Collector token and group membership'

        $installedPrograms = @(Get-RegistryInstalledPrograms)
        Export-CsvArtifact '02_System\installed_programs_registry.csv' $installedPrograms 'System' 'Installed software from registry; Win32_Product intentionally not queried'

        try {
            if (Get-Command -Name Get-AppxPackage -ErrorAction SilentlyContinue) {
                Export-CsvArtifact '02_System\appx_packages.csv' @(
                    Get-AppxPackage -AllUsers |
                        Select-Object Name, PackageFullName, Version,
                            Publisher, InstallLocation, SignatureKind, Status
                ) 'System' 'Installed AppX packages'
            }
        }
        catch {
            Write-CollectionError 'SystemInventory' 'Get-AppxPackage' $_
        }

        Invoke-NativeTextCapture (Join-Path $script:System32Path 'systeminfo.exe') @('/fo', 'list') '02_System\systeminfo.txt' 'System' 60 'Native system information'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'driverquery.exe') @('/v', '/fo', 'csv') '02_System\driverquery_verbose.csv.txt' 'System' 90 'Native driver inventory'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'fltmc.exe') @('filters') '02_System\filesystem_filters.txt' 'System' 30 'Loaded file-system minifilters'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'pnputil.exe') @('/enum-drivers') '02_System\pnputil_drivers.txt' 'System' 90 'Third-party driver packages'

        Export-CsvArtifact '03_Network\network_adapters.csv' @(Invoke-SafeArrayQuery 'NetworkInventory' 'Win32_NetworkAdapter' {
            Get-CimInstance -ClassName Win32_NetworkAdapter |
                Select-Object Index, Name, NetConnectionID, AdapterType,
                    MACAddress, NetEnabled, PhysicalAdapter, Speed, PNPDeviceID
        }) 'Network' 'Network adapter inventory'
        Export-CsvArtifact '03_Network\network_adapter_configuration.csv' @(Invoke-SafeArrayQuery 'NetworkInventory' 'Win32_NetworkAdapterConfiguration' {
            Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration |
                Select-Object Index, Description, MACAddress, DHCPEnabled,
                    DHCPServer, IPAddress, IPSubnet, DefaultIPGateway,
                    DNSServerSearchOrder, DNSDomain, DNSHostName
        }) 'Network' 'IP, DNS, DHCP, and gateway configuration'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'ipconfig.exe') @('/all') '03_Network\ipconfig_all.txt' 'Network' 45 'Detailed local IP configuration'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'route.exe') @('print') '03_Network\route_print.txt' 'Network' 30 'IPv4 and IPv6 routing tables'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'arp.exe') @('-a') '03_Network\arp_cache.txt' 'Network' 30 'ARP cache'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'netsh.exe') @('interface', 'ipv6', 'show', 'neighbors') '03_Network\ipv6_neighbors.txt' 'Network' 30 'IPv6 neighbor cache'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'netsh.exe') @('wlan', 'show', 'interfaces') '03_Network\wlan_interfaces.txt' 'Network' 30 'Current WLAN interface and SSID/BSSID, no key material'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'netsh.exe') @('wlan', 'show', 'profiles') '03_Network\wlan_profiles.txt' 'Network' 30 'Configured WLAN profile names, no clear-text keys'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'netsh.exe') @('winhttp', 'show', 'proxy') '03_Network\winhttp_proxy.txt' 'Network' 30 'WinHTTP proxy configuration'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'netsh.exe') @('advfirewall', 'show', 'allprofiles') '03_Network\windows_firewall_profiles.txt' 'Network' 45 'Windows Firewall profile state'

        $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
        [void](Copy-ForensicFile $hostsPath '03_Network\hosts' 'Network' 'Local hosts file')

        Invoke-NativeTextCapture $script:FsutilExe @('usn', 'queryjournal', $env:SystemDrive) '08_ExecutionArtifacts\usn_journal_metadata.txt' 'ExecutionArtifacts' 30 'USN journal metadata only; full journal intentionally omitted'
        Invoke-NativeTextCapture $script:FsutilExe @('behavior', 'query', 'DisableLastAccess') '02_System\last_access_policy.txt' 'System' 30 'NTFS last-access update policy'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'vssadmin.exe') @('list', 'shadows') '02_System\existing_shadow_copies.txt' 'System' 60 'Inventory before any on-demand collector VSS fallback'
    }

    Invoke-CollectionStage 'Persistence and execution configuration' {
        $rawServiceRecords = @(Invoke-SafeArrayQuery 'Persistence' 'Win32_Service' {
            Get-CimInstance -ClassName Win32_Service |
                Select-Object Name, DisplayName, State, StartMode, StartName,
                    PathName, ProcessId, ServiceType, Status, ExitCode
        })
        $enrichedServiceRows = New-Object 'System.Collections.Generic.List[object]'
        $serviceRegistryRows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($serviceRecord in $rawServiceRecords) {
            $registryDetails = Get-ServiceRegistryDetails ([string]$serviceRecord.Name) ([string]$serviceRecord.PathName)
            $serviceRegistryRows.Add($registryDetails)
            $enrichedServiceRows.Add([PSCustomObject]@{
                Name = $serviceRecord.Name
                DisplayName = $serviceRecord.DisplayName
                State = $serviceRecord.State
                StartMode = $serviceRecord.StartMode
                StartName = $serviceRecord.StartName
                PathName = $serviceRecord.PathName
                RegistryImagePath = $registryDetails.RegistryImagePath
                ServiceDll = $registryDetails.ServiceDll
                ServiceMain = $registryDetails.ServiceMain
                ServiceDllUnloadOnStop = $registryDetails.ServiceDllUnloadOnStop
                SvchostGroup = $registryDetails.SvchostGroup
                SvchostGroupMembers = $registryDetails.SvchostGroupMembers
                RegistryObjectName = $registryDetails.RegistryObjectName
                RegistryStart = $registryDetails.RegistryStart
                RegistryType = $registryDetails.RegistryType
                Parameters = $registryDetails.Parameters
                ProcessId = $serviceRecord.ProcessId
                ServiceType = $serviceRecord.ServiceType
                Status = $serviceRecord.Status
                ExitCode = $serviceRecord.ExitCode
            })
        }
        $script:ServiceRecords = $enrichedServiceRows.ToArray()
        Export-CsvArtifact '05_Persistence\services.csv' $script:ServiceRecords 'Persistence' 'Windows services enriched with registry ImagePath, ServiceDll, and svchost group data'
        Export-CsvArtifact '05_Persistence\service_registry_details.csv' $serviceRegistryRows.ToArray() 'Persistence' 'Service registry parameters and svchost group membership'

        $script:DriverRecords = @(Invoke-SafeArrayQuery 'Persistence' 'Win32_SystemDriver' {
            Get-CimInstance -ClassName Win32_SystemDriver |
                Select-Object Name, DisplayName, State, StartMode, PathName,
                    ServiceType, Status, ErrorControl, TagId
        })
        Export-CsvArtifact '05_Persistence\system_drivers.csv' $script:DriverRecords 'Persistence' 'Kernel and file-system drivers'

        $script:StartupRecords = @(Invoke-SafeArrayQuery 'Persistence' 'Win32_StartupCommand' {
            Get-CimInstance -ClassName Win32_StartupCommand |
                Select-Object Name, Command, Location, User, UserSID
        })
        Export-CsvArtifact '05_Persistence\startup_commands.csv' $script:StartupRecords 'Persistence' 'Win32_StartupCommand inventory'

        Invoke-NativeTextCapture $script:SchtasksExe @('/query', '/fo', 'csv', '/v') '05_Persistence\scheduled_tasks_verbose.csv.txt' 'Persistence' 120 'Native scheduled-task inventory'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'sc.exe') @('query', 'type=', 'service', 'state=', 'all') '05_Persistence\sc_services_all.txt' 'Persistence' 60 'Native service inventory'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'sc.exe') @('query', 'type=', 'driver', 'state=', 'all') '05_Persistence\sc_drivers_all.txt' 'Persistence' 60 'Native driver inventory'

        $script:TaskRecords = @()
        $script:TaskActionReferences = @()
        if (Get-Command -Name Get-ScheduledTask -ErrorAction SilentlyContinue) {
            $tasks = @(Invoke-SafeArrayQuery 'Persistence' 'Get-ScheduledTask' {
                Get-ScheduledTask
            })
            $taskRows = New-Object 'System.Collections.Generic.List[object]'
            $taskActionRows = New-Object 'System.Collections.Generic.List[object]'
            $taskComHandlerRows = New-Object 'System.Collections.Generic.List[object]'
            $taskIndex = 0
            foreach ($task in $tasks) {
                $taskIndex++
                if ($taskIndex -gt 3000) {
                    Write-SkippedArtifact 'Persistence' 'Scheduled tasks' 0 'Task XML collection bounded at 3000 tasks' -MarksPartial
                    break
                }
                $actions = @()
                foreach ($action in @($task.Actions)) {
                    $actionClass = Get-ObjectPropertyValue $action 'CimClass'
                    $actionType = Get-ObjectPropertyValue $actionClass 'CimClassName'
                    $actionExecute = [string](Get-ObjectPropertyValue $action 'Execute')
                    $actionArguments = [string](Get-ObjectPropertyValue $action 'Arguments')
                    $actionWorkingDirectory = [string](Get-ObjectPropertyValue $action 'WorkingDirectory')
                    $actions += ('Type={0}; Execute={1}; Arguments={2}; WorkingDirectory={3}; ClassId={4}; Data={5}' -f
                        $actionType,
                        $actionExecute,
                        $actionArguments,
                        $actionWorkingDirectory,
                        (Get-ObjectPropertyValue $action 'ClassId'),
                        (Get-ObjectPropertyValue $action 'Data'))
                    $actionClassId = [string](Get-ObjectPropertyValue $action 'ClassId')
                    if (-not [string]::IsNullOrWhiteSpace($actionClassId)) {
                        $taskComHandlerRows.Add([PSCustomObject]@{
                            TaskPath = $task.TaskPath
                            TaskName = $task.TaskName
                            ActionType = $actionType
                            ClassId = $actionClassId
                            Data = [string](Get-ObjectPropertyValue $action 'Data')
                            Source = "Task $($task.TaskPath)$($task.TaskName)"
                        })
                    }
                    if (-not [string]::IsNullOrWhiteSpace($actionExecute)) {
                        $taskActionRows.Add([PSCustomObject]@{
                            Source = "Task $($task.TaskPath)$($task.TaskName)"
                            TaskPath = $task.TaskPath
                            TaskName = $task.TaskName
                            ActionType = $actionType
                            Execute = $actionExecute
                            Arguments = $actionArguments
                            WorkingDirectory = $actionWorkingDirectory
                            Command = ('{0} {1}' -f $actionExecute, $actionArguments).Trim()
                            Kind = 'ScheduledTask'
                        })
                    }
                }
                $triggers = @()
                foreach ($trigger in @($task.Triggers)) {
                    $triggers += ($trigger | Out-String -Width 4096).Trim()
                }
                $taskRows.Add([PSCustomObject]@{
                    TaskName = $task.TaskName
                    TaskPath = $task.TaskPath
                    State = $task.State
                    Author = $task.Author
                    Description = $task.Description
                    PrincipalUserId = $task.Principal.UserId
                    PrincipalLogonType = $task.Principal.LogonType
                    PrincipalRunLevel = $task.Principal.RunLevel
                    Actions = ($actions -join ' | ')
                    Triggers = ($triggers -join ' | ')
                    URI = $task.URI
                    Source = $task.Source
                })
                try {
                    if (Get-Command -Name Export-ScheduledTask -ErrorAction SilentlyContinue) {
                        $taskXml = Export-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath
                        $taskFileName = '{0:D5}_{1}.xml' -f $taskIndex, (Get-SafeFileName (($task.TaskPath + $task.TaskName).Trim('\').Replace('\', '_')))
                        $taskDestination = Get-StagingDestination (Join-Path '05_Persistence\TaskXml' $taskFileName)
                        $taskDestinationParent = Split-Path -Parent $taskDestination
                        if (-not (Test-Path -LiteralPath $taskDestinationParent -PathType Container)) {
                            New-Item -ItemType Directory -Path $taskDestinationParent -Force | Out-Null
                        }
                        if ($utf8Bom.GetByteCount([string]$taskXml) -gt $script:MaxNativeTextBytes) {
                            Write-SkippedArtifact 'Persistence' ($task.TaskPath + $task.TaskName) 0 'Scheduled-task XML exceeded bounded text limit' -MarksPartial
                            continue
                        }
                        [IO.File]::WriteAllText($taskDestination, [string]$taskXml, $utf8Bom)
                        [void](Register-GeneratedFile $taskDestination 'Persistence' ("Scheduled task XML: $($task.TaskPath)$($task.TaskName)") (100MB))
                    }
                }
                catch {
                    Write-CollectionError 'ScheduledTaskXml' ($task.TaskPath + $task.TaskName) $_
                }
            }
            $script:TaskRecords = $taskRows.ToArray()
            $script:TaskActionReferences = $taskActionRows.ToArray()
            Export-CsvArtifact '05_Persistence\scheduled_tasks.csv' $script:TaskRecords 'Persistence' 'Structured scheduled-task inventory'
            Export-CsvArtifact '05_Persistence\scheduled_task_actions.csv' $script:TaskActionReferences 'Persistence' 'Structured task actions retained without display-string reparsing'
            Export-CsvArtifact '05_Persistence\scheduled_task_com_handlers.csv' $taskComHandlerRows.ToArray() 'Persistence' 'Scheduled-task COM handler ClassId and bounded data retained without display-string reparsing'
        }

        Copy-SelectedFilesFromTree (Join-Path $env:SystemRoot 'System32\Tasks') '05_Persistence\TaskFiles' 'Persistence' @() @() 'Raw scheduled-task file' 8 3000 $null (100MB) -AffectsCompleteness:$false
        Copy-SelectedFilesFromTree (Join-Path $env:SystemRoot 'Tasks') '05_Persistence\LegacyTaskFiles' 'Persistence' @('.job') @() 'Legacy scheduled-task job file' 3 1000 $null (50MB)
        foreach ($groupPolicyRoot in @(
            (Join-Path $env:SystemRoot 'System32\GroupPolicy'),
            (Join-Path $env:SystemRoot 'System32\GroupPolicyUsers')
        )) {
            Write-DirectoryInventory $groupPolicyRoot (Join-Path '05_Persistence\GroupPolicy' ((Get-SafeFileName (Split-Path -Leaf $groupPolicyRoot)) + '_inventory.tsv')) 8 10000 $null 'Persistence'
            Copy-SelectedFilesFromTree $groupPolicyRoot (Join-Path '05_Persistence\GroupPolicy' (Get-SafeFileName (Split-Path -Leaf $groupPolicyRoot))) 'Persistence' @('.ini', '.xml', '.pol', '.bat', '.cmd', '.ps1', '.vbs', '.js') @() 'Local Group Policy and script persistence artifact' 8 1000 $null (120MB)
        }

        $wmiFilters = @()
        $wmiCommandConsumers = @()
        $wmiScriptConsumers = @()
        $wmiBindings = @()
        try {
            $wmiFilters = @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__EventFilter')
            $wmiCommandConsumers = @(Get-CimInstance -Namespace 'root\subscription' -ClassName 'CommandLineEventConsumer')
            $wmiScriptConsumers = @(Get-CimInstance -Namespace 'root\subscription' -ClassName 'ActiveScriptEventConsumer')
            $wmiBindings = @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__FilterToConsumerBinding')
        }
        catch {
            Write-CollectionError 'WMI-Persistence' 'root\subscription' $_
        }
        Export-ClixmlArtifact '05_Persistence\wmi_event_filters.xml' $wmiFilters 'Persistence' 'WMI permanent event filters'
        Export-ClixmlArtifact '05_Persistence\wmi_command_consumers.xml' $wmiCommandConsumers 'Persistence' 'WMI command-line event consumers'
        Export-ClixmlArtifact '05_Persistence\wmi_script_consumers.xml' $wmiScriptConsumers 'Persistence' 'WMI active-script event consumers'
        Export-ClixmlArtifact '05_Persistence\wmi_bindings.xml' $wmiBindings 'Persistence' 'WMI filter-to-consumer bindings'

        Write-SkippedArtifact 'Persistence' 'Live BITS job query' 0 'BITS service/API queries omitted because they can resume queued transfers; offline qmgr databases and BITS event logs are collected'

        $startupRoots = @(
            (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
        )
        foreach ($userProfile in (Get-UserProfiles)) {
            if ($userProfile.Special) {
                continue
            }
            $startupRoots += (Join-Path $userProfile.LocalPath 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')
        }
        $startupIndex = 0
        foreach ($startupRoot in $startupRoots) {
            $startupIndex++
            Copy-SelectedFilesFromTree $startupRoot ("05_Persistence\StartupFolders\{0:D3}" -f $startupIndex) 'Persistence' @() @() 'Startup-folder artifact' 3 1000 $null (100MB)
            Write-DirectoryInventory $startupRoot ("05_Persistence\StartupFolders\{0:D3}_inventory.tsv" -f $startupIndex) 3 5000 $null 'Persistence'
        }

        $referencedCommands = New-Object 'System.Collections.Generic.List[object]'
        foreach ($serviceRecord in $script:ServiceRecords) {
            $referencedCommands.Add([PSCustomObject]@{
                Source = "Service $($serviceRecord.Name)"
                Command = $serviceRecord.PathName
                Kind = 'ServiceImage'
                WorkingDirectory = ''
            })
            if (-not [string]::IsNullOrWhiteSpace([string]$serviceRecord.RegistryImagePath)) {
                $referencedCommands.Add([PSCustomObject]@{
                    Source = "Service registry ImagePath $($serviceRecord.Name)"
                    Command = $serviceRecord.RegistryImagePath
                    Kind = 'ServiceImage'
                    WorkingDirectory = ''
                })
            }
            if (-not [string]::IsNullOrWhiteSpace([string]$serviceRecord.ServiceDll)) {
                $referencedCommands.Add([PSCustomObject]@{
                    Source = "ServiceDll $($serviceRecord.Name)"
                    Command = $serviceRecord.ServiceDll
                    Kind = 'ServiceDll'
                    WorkingDirectory = ''
                })
            }
        }
        foreach ($driverRecord in $script:DriverRecords) {
            $referencedCommands.Add([PSCustomObject]@{
                Source = "Driver $($driverRecord.Name)"
                Command = $driverRecord.PathName
                Kind = 'DriverImage'
                WorkingDirectory = ''
            })
        }
        foreach ($startupRecord in $script:StartupRecords) {
            $referencedCommands.Add([PSCustomObject]@{
                Source = "Startup $($startupRecord.Name)"
                Command = $startupRecord.Command
                Kind = 'StartupCommand'
                WorkingDirectory = ''
            })
        }
        foreach ($wmiConsumer in $wmiCommandConsumers) {
            $wmiExecutablePath = [string](Get-ObjectPropertyValue $wmiConsumer 'ExecutablePath')
            $wmiCommandLine = [string](Get-ObjectPropertyValue $wmiConsumer 'CommandLineTemplate')
            $wmiWorkingDirectory = [string](Get-ObjectPropertyValue $wmiConsumer 'WorkingDirectory')
            $referencedCommands.Add([PSCustomObject]@{
                Source = "WMI CommandLineEventConsumer $([string](Get-ObjectPropertyValue $wmiConsumer 'Name'))"
                Command = ('{0} {1}' -f $wmiExecutablePath, $wmiCommandLine).Trim()
                Kind = 'WmiCommandConsumer'
                WorkingDirectory = $wmiWorkingDirectory
            })
        }
        foreach ($wmiConsumer in $wmiScriptConsumers) {
            $referencedCommands.Add([PSCustomObject]@{
                Source = "WMI ActiveScriptEventConsumer $([string](Get-ObjectPropertyValue $wmiConsumer 'Name'))"
                Command = [string](Get-ObjectPropertyValue $wmiConsumer 'ScriptText')
                Kind = 'WmiScriptConsumer'
                WorkingDirectory = ''
            })
        }
        foreach ($taskActionReference in $script:TaskActionReferences) {
            $referencedCommands.Add([PSCustomObject]@{
                Source = $taskActionReference.Source
                Command = $taskActionReference.Command
                Kind = $taskActionReference.Kind
                WorkingDirectory = $taskActionReference.WorkingDirectory
            })
        }

        $referenceCandidateRows = New-Object 'System.Collections.Generic.List[object]'
        $parsedPersistenceReferenceRows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($reference in $referencedCommands) {
            $structuredReferences = @(Get-WinIRPersistenceReferences `
                -CommandLine ([string]$reference.Command) `
                -WorkingDirectory ([string]$reference.WorkingDirectory) `
                -SourceKind ([string]$reference.Kind) `
                -Source ([string]$reference.Source) `
                -SystemRoot $env:SystemRoot)
            foreach ($structuredReference in $structuredReferences) {
                $parsedPersistenceReferenceRows.Add($structuredReference)
            }
            foreach ($structuredReference in @($structuredReferences | Where-Object {
                ([string]$_.ReferenceType -eq 'LocalFile') -and
                (-not [string]::IsNullOrWhiteSpace([string]$_.NormalizedPath))
            })) {
                $executablePath = [string]$structuredReference.NormalizedPath
                $exists = (
                    (Test-LocalEvidencePath $executablePath) -and
                    (Test-Path -LiteralPath $executablePath -PathType Leaf)
                )
                $fileName = [IO.Path]::GetFileName($executablePath)
                $isShellWrapperExecutable = $fileName -match '^(?i:cmd|powershell|pwsh|conhost)\.exe$'
                $isShellWrappedServicePayload = (
                    ([string]$reference.Kind -eq 'ServiceImage') -and
                    ([string]$reference.Command -match '(?i)(?:cmd(?:\.exe)?\s+/[ck]|powershell|pwsh|start\s+|&&|\|\|)') -and
                    (-not $isShellWrapperExecutable)
                )
                $referenceRow = [PSCustomObject]@{
                    Source = $reference.Source
                    Kind = $reference.Kind
                    ReferenceId = $structuredReference.ReferenceId
                    ReferenceType = $structuredReference.ReferenceType
                    ReferenceRole = $structuredReference.Role
                    Interpreter = $structuredReference.Interpreter
                    ExtractionRule = $structuredReference.ExtractionRule
                    ParseConfidence = $structuredReference.Confidence
                    Command = $reference.Command
                    WorkingDirectory = $reference.WorkingDirectory
                    ReferencedPath = $executablePath
                    Exists = $exists
                    UserWritableOrUnusual = Test-UserWritableOrUnusualPath $executablePath
                    RandomLikeName = Test-RandomLikeFileName $executablePath
                    ShellWrappedServicePayload = $isShellWrappedServicePayload
                    CandidateId = ''
                    CandidateKey = ''
                    SignatureStatus = ''
                    SignerSubject = ''
                    Score = ''
                    Tier = ''
                    Decision = if ($exists) { 'Pending' } else { 'MissingOrUnsafePath' }
                    CollectedRelativePath = ''
                }
                [void]$referenceCandidateRows.Add($referenceRow)
                if (-not $exists) {
                    continue
                }
                $candidateSignals = @('PersistenceReference')
                if ($isShellWrappedServicePayload) {
                    $candidateSignals += 'ShellWrappedServicePayload'
                }
                if (([string]$reference.Kind -in @('StartupCommand', 'ScheduledTask')) -and
                    (Test-HighRiskWritablePath $executablePath)) {
                    $candidateSignals += 'StartupOrTaskHighRiskPath'
                }
                $candidate = Add-FileCollectionCandidate `
                    -Path $executablePath `
                    -Category 'PersistenceBinaries' `
                    -DestinationRelativeRoot '05_Persistence\PrioritizedReferencedFiles' `
                    -Source ([string]$reference.Source) `
                    -Kind ([string]$reference.Kind) `
                    -Signals $candidateSignals `
                    -MaximumFileBytes (256MB)
                if ($null -eq $candidate) {
                    $referenceRow.Decision = 'CandidateAssessmentRejected'
                    continue
                }
                if (([string]$reference.Kind -eq 'ServiceDll') -and
                    ($candidate.SignatureStatus -ne 'Valid')) {
                    [void](Add-FileCandidateSignal $candidate 'UnsignedServiceDll')
                }
                if (([string]$reference.Kind -in @('WmiCommandConsumer', 'WmiScriptConsumer')) -and
                    (-not $candidate.IsMicrosoftSigned)) {
                    [void](Add-FileCandidateSignal $candidate 'WmiPersistence')
                }
                $candidate.Tier = Get-FileCandidateTier ([int]$candidate.Score) ([bool]$candidate.Required)
                $candidate.SignalExplanation = Get-WinIRCandidateSignalExplanation -Policy $script:CandidatePolicy -SignalIds $candidate.Signals.ToArray()
                $referenceRow.CandidateId = $candidate.CandidateId
                $referenceRow.CandidateKey = $candidate.Path.ToLowerInvariant()
                $referenceRow.SignatureStatus = $candidate.SignatureStatus
                $referenceRow.SignerSubject = $candidate.SignerSubject
            }
        }
        Export-CsvArtifact '05_Persistence\parsed_persistence_references.csv' $parsedPersistenceReferenceRows.ToArray() 'Persistence' 'Typed local-file, remote, inline, encoded, wrapper, and ambiguity references from services, tasks, startup, and WMI sources'

        Invoke-PrioritizedFileCandidateCollection
        foreach ($referenceRow in $referenceCandidateRows) {
            if ([string]::IsNullOrWhiteSpace([string]$referenceRow.CandidateId)) {
                continue
            }
            $candidateKey = [string]$referenceRow.CandidateKey
            if (-not $script:FileCandidates.ContainsKey($candidateKey)) {
                continue
            }
            $candidate = $script:FileCandidates[$candidateKey]
            $referenceRow.Score = $candidate.Score
            $referenceRow.Tier = $candidate.Tier
            $referenceRow.Decision = $candidate.Decision
            $referenceRow.CollectedRelativePath = $candidate.CollectedRelativePath
        }
        Export-CsvArtifact '05_Persistence\referenced_binary_candidates.csv' $referenceCandidateRows.ToArray() 'Persistence' 'All parsed local file references with candidate identifiers and final bounded-copy decisions'
    }

    Invoke-CollectionStage 'High-value event logs' {
        Invoke-NativeTextCapture $script:WevtutilExe @('el') '06_EventLogs\available_channels.txt' 'EventLogs' 60 'List of locally available event-log channels'
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'auditpol.exe') @('/get', '/category:*', '/r') '06_EventLogs\audit_policy.csv.txt' 'EventLogs' 60 'Effective local audit policy; used to distinguish absence from non-auditing'

        $lookbackMilliseconds = [int64]$LookbackDays * 24 * 60 * 60 * 1000
        $eventProfile = $script:EventProfile.SelectedProfile
        $recentLogonDays = [Math]::Min($LookbackDays, [int]$eventProfile.securityLogons.maximumLookbackDays)
        $recentLogonMilliseconds = [int64]$recentLogonDays * 24 * 60 * 60 * 1000
        $allRecentQuery = "*[System[TimeCreated[timediff(@SystemTime) <= $lookbackMilliseconds]]]"
        $eventStartUtc = [DateTime]::UtcNow.AddDays(-1 * $LookbackDays)
        $eventEndUtc = [DateTime]::UtcNow

        # Security is collected before lower-priority channels so that the event category budget cannot be consumed first by verbose operational logs.
        $securityCoreIds = @($eventProfile.securityCore.eventIds | ForEach-Object { [int]$_ })
        $script:SecurityCoreExportResults = @(
            Export-EventLogIdGroups `
                'Security' `
                'Security_core_recent' `
                $securityCoreIds `
                $lookbackMilliseconds `
                $eventStartUtc `
                $eventEndUtc `
                ([int]$eventProfile.securityCore.windowDays) `
                ([string]$eventProfile.securityCore.queryId) `
                ([bool]$eventProfile.securityCore.required)
        )
        Export-CsvArtifact '06_EventLogs\Security_core_export_groups.csv' $script:SecurityCoreExportResults 'EventLogs' 'Security event-ID groups and export outcomes'

        $securityLogonCondition = ConvertTo-WinIREventIdCondition @($eventProfile.securityLogons.eventIds | ForEach-Object { [int]$_ })
        $securityLogonQuery = "*[System[(($securityLogonCondition) and TimeCreated[timediff(@SystemTime) <= $recentLogonMilliseconds])]]"
        $securityLogonResult = Export-EventLogChannel ([string]$eventProfile.securityLogons.channel) ([string]$eventProfile.securityLogons.outputName) $securityLogonQuery 300 ([string]$eventProfile.securityLogons.queryId) ([bool]$eventProfile.securityLogons.required)
        if ((-not $securityLogonResult.Success) -and ($securityLogonResult.Status -notin @('EmptyOrMissing', 'Budget', 'QueryError'))) {
            $logonStartUtc = [DateTime]::UtcNow.AddDays(-1 * $recentLogonDays)
            Export-EventLogWindows ([string]$eventProfile.securityLogons.channel) 'Security_logons_window' $logonStartUtc $eventEndUtc ([int]$eventProfile.securityLogons.windowDays) $securityLogonCondition 200 ([string]$eventProfile.securityLogons.queryId) ([bool]$eventProfile.securityLogons.required)
        }

        $channels = @($eventProfile.channels)
        $channelConfigurationRows = New-Object 'System.Collections.Generic.List[object]'
        try {
            $securityLogInfo = Get-WinEvent -ListLog 'Security' -ErrorAction Stop
            $channelConfigurationRows.Add([PSCustomObject]@{
                QueryId = 'security.core;security.logons'
                ProfileName = $script:EventProfile.ProfileName
                Required = $true
                LogName = $securityLogInfo.LogName
                IsEnabled = $securityLogInfo.IsEnabled
                RecordCount = $securityLogInfo.RecordCount
                FileSize = $securityLogInfo.FileSize
                MaximumSizeInBytes = $securityLogInfo.MaximumSizeInBytes
                LogMode = $securityLogInfo.LogMode
                IsLogFull = $securityLogInfo.IsLogFull
                LastWriteTime = $securityLogInfo.LastWriteTime
                LogFilePath = $securityLogInfo.LogFilePath
                OwningProviderName = $securityLogInfo.OwningProviderName
            })
        }
        catch {
            Write-CollectionError 'EventLog.ChannelMetadata' 'Security' $_
        }
        foreach ($channel in $channels) {
            $channelName = [string]$channel.channel
            $channelOutputName = [string]$channel.outputName
            $channelQueryId = [string]$channel.queryId
            $channelIsRequired = [bool]$channel.required
            if (Test-CollectionDeadline) {
                $deadlineMessage = "Deadline reached before channel; missing {0:o} to {1:o}" -f $eventStartUtc, $eventEndUtc
                Write-SkippedArtifact 'EventLogs' $channelName 0 $deadlineMessage -MarksPartial:$channelIsRequired
                [void](Register-EventQueryCoverage $channelQueryId $channelName $channelOutputName '' $channelIsRequired 'Bounded' 'Deadline' 1460 0 $deadlineMessage)
                continue
            }
            try {
                $logInfo = Get-WinEvent -ListLog $channelName -ErrorAction Stop
                $channelConfigurationRows.Add([PSCustomObject]@{
                    QueryId = $channelQueryId
                    ProfileName = $script:EventProfile.ProfileName
                    Required = $channelIsRequired
                    LogName = $logInfo.LogName
                    IsEnabled = $logInfo.IsEnabled
                    RecordCount = $logInfo.RecordCount
                    FileSize = $logInfo.FileSize
                    MaximumSizeInBytes = $logInfo.MaximumSizeInBytes
                    LogMode = $logInfo.LogMode
                    IsLogFull = $logInfo.IsLogFull
                    LastWriteTime = $logInfo.LastWriteTime
                    LogFilePath = $logInfo.LogFilePath
                    OwningProviderName = $logInfo.OwningProviderName
                })
                if (-not $logInfo.IsEnabled) {
                    Write-SkippedArtifact 'EventLogs' $channelName 0 'Event channel exists but is disabled' -MarksPartial:$channelIsRequired
                    [void](Register-EventQueryCoverage $channelQueryId $channelName $channelOutputName '' $channelIsRequired 'Unavailable' 'Disabled' 0 0 'Event channel exists but is disabled.')
                    continue
                }
                if ([int64]$logInfo.FileSize -gt $script:MaxFileBytes) {
                    $windowDays = [int]$channel.windowDays
                    $prefix = [IO.Path]::GetFileNameWithoutExtension($channelOutputName)
                    $windowStatus = Export-EventLogWindows $channelName $prefix $eventStartUtc $eventEndUtc $windowDays '' 200 $channelQueryId $channelIsRequired
                    if ([string]::IsNullOrWhiteSpace([string]$windowStatus)) {
                        [void](Register-EventQueryCoverage $channelQueryId $channelName $channelOutputName '' $channelIsRequired 'Failed' 'WindowExportNoResult' 15002 0 'Bounded channel export returned no terminal result.')
                    }
                }
                else {
                    $channelExportResult = Export-EventLogChannel $channelName $channelOutputName $allRecentQuery 240 $channelQueryId $channelIsRequired
                    if ((-not $channelExportResult.Success) -and ($channelExportResult.Status -in @('Oversize', 'Timeout'))) {
                        $prefix = [IO.Path]::GetFileNameWithoutExtension($channelOutputName)
                        Export-EventLogWindows $channelName $prefix $eventStartUtc $eventEndUtc ([int]$channel.windowDays) '' 200 $channelQueryId $channelIsRequired
                    }
                }
            }
            catch {
                $unavailableMessage = "Event channel unavailable or inaccessible: {0}" -f $_.Exception.Message
                Write-SkippedArtifact 'EventLogs' $channelName 0 $unavailableMessage -MarksPartial:$channelIsRequired
                [void](Register-EventQueryCoverage $channelQueryId $channelName $channelOutputName '' $channelIsRequired 'Unavailable' 'Unavailable' 15003 0 $unavailableMessage)
            }
        }
        Export-CsvArtifact '06_EventLogs\key_channel_configuration.csv' $channelConfigurationRows.ToArray() 'Metadata' 'Enabled state, retention capacity, record count, and current size for key channels'

        foreach ($priorityQuery in @($eventProfile.priorityQueries)) {
            $priorityExpression = ConvertTo-WinIREventIdCondition @($priorityQuery.eventIds | ForEach-Object { [int]$_ })
            $priorityXPath = "*[System[(($priorityExpression) and TimeCreated[timediff(@SystemTime) <= $lookbackMilliseconds])]]"
            $priorityResult = Export-EventLogChannel ([string]$priorityQuery.channel) ([string]$priorityQuery.outputName) $priorityXPath 240 ([string]$priorityQuery.queryId) ([bool]$priorityQuery.required)
            if ((-not $priorityResult.Success) -and ($priorityResult.Status -in @('Oversize', 'Timeout'))) {
                $priorityPrefix = [IO.Path]::GetFileNameWithoutExtension([string]$priorityQuery.outputName) + '_window'
                Export-EventLogWindows ([string]$priorityQuery.channel) $priorityPrefix $eventStartUtc $eventEndUtc ([int]$priorityQuery.windowDays) $priorityExpression 200 ([string]$priorityQuery.queryId) ([bool]$priorityQuery.required)
            }
        }

        $firewallLog = Join-Path $env:SystemRoot 'System32\LogFiles\Firewall\pfirewall.log'
        [void](Copy-ForensicFile $firewallLog '06_EventLogs\pfirewall.log' 'EventLogs' 'Local Windows Firewall text log, if enabled' (50MB))
    }

    Invoke-CollectionStage 'Registry evidence' {
        $configRoot = Join-Path $env:SystemRoot 'System32\config'
        [void](Save-RegistryHive 'HKLM\SYSTEM' 'SYSTEM.hiv' 'SYSTEM hive: services, drivers, Shimcache, BAM/DAM, USB, network configuration' (Join-Path $configRoot 'SYSTEM'))
        [void](Save-RegistryHive 'HKLM\SOFTWARE' 'SOFTWARE.hiv' 'SOFTWARE hive: installed software, persistence, policies, TaskCache' (Join-Path $configRoot 'SOFTWARE'))
        [void](Save-RegistryHive 'HKU\.DEFAULT' 'DEFAULT.hiv' 'Default user registry hive' (Join-Path $configRoot 'DEFAULT'))
        $samScope = Register-SensitiveScopeRequest -DataClass 'CredentialRegistry' -UserSid 'SYSTEM' -Application 'WindowsRegistry' -Requested ([bool]$IncludeSensitiveRegistryHives) -DestinationPrefix '07_Registry/SAM_sensitive.hiv'
        $securityScope = Register-SensitiveScopeRequest -DataClass 'CredentialRegistry' -UserSid 'SYSTEM' -Application 'WindowsRegistry' -Requested ([bool]$IncludeSensitiveRegistryHives) -DestinationPrefix '07_Registry/SECURITY_sensitive.hiv'
        [void](Register-SensitiveScopeRequest -DataClass 'CredentialRegistry' -UserSid 'SYSTEM' -Application 'WindowsRegistry' -Requested ([bool]$IncludeSensitiveRegistryHives) -DestinationPrefix '07_Registry/RawHiveSets/SAM')
        [void](Register-SensitiveScopeRequest -DataClass 'CredentialRegistry' -UserSid 'SYSTEM' -Application 'WindowsRegistry' -Requested ([bool]$IncludeSensitiveRegistryHives) -DestinationPrefix '07_Registry/RawHiveSets/SECURITY')
        $collectCredentialHives = ([bool]$samScope.Allowed -and [bool]$securityScope.Allowed)
        if ($collectCredentialHives) {
            [void](Save-RegistryHive 'HKLM\SAM' 'SAM_sensitive.hiv' 'Sensitive optional hive; contains local account credential material' (Join-Path $configRoot 'SAM'))
            [void](Save-RegistryHive 'HKLM\SECURITY' 'SECURITY_sensitive.hiv' 'Sensitive optional hive; contains LSA security material' (Join-Path $configRoot 'SECURITY'))
        }
        else {
            Write-SkippedArtifact 'Registry' 'HKLM\SAM' 0 ("Sensitive hive not collected; policy decision={0}" -f $samScope.Decision)
            Write-SkippedArtifact 'Registry' 'HKLM\SECURITY' 0 ("Sensitive hive not collected; policy decision={0}" -f $securityScope.Decision)
        }

        $rawHiveNames = @('SYSTEM', 'SOFTWARE', 'DEFAULT')
        if ($collectCredentialHives) {
            $rawHiveNames += @('SAM', 'SECURITY')
        }
        foreach ($rawHiveName in $rawHiveNames) {
            $rawHiveMembers = @(
                $rawHiveName,
                "$rawHiveName.LOG1",
                "$rawHiveName.LOG2",
                "$rawHiveName.TM.blf",
                "$rawHiveName.TMContainer00000000000000000001.regtrans-ms",
                "$rawHiveName.TMContainer00000000000000000002.regtrans-ms"
            )
            [void](Copy-ForensicArtifactSet -SourceRoot $configRoot -DestinationRelativeRoot ("07_Registry\RawHiveSets\$rawHiveName") -Category 'Registry' -LogicalName ("Registry/$rawHiveName/raw-transactional-set") -MemberNames $rawHiveMembers -RequiredMemberNames @($rawHiveName) -Notes "$rawHiveName raw hive plus transaction-recovery files from one acquisition snapshot" -CategoryLimitBytes (750MB) -AffectsCompleteness $true -AnalyticalImpact "Offline replay of the $rawHiveName hive may be less complete without its transaction files")
        }

        $registryQueries = @(
            'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
            'HKLM\SOFTWARE\Microsoft\Command Processor',
            'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
            'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
            'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks',
            'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
            'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit',
            'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts',
            'HKLM\SOFTWARE\Policies\Microsoft\Windows\System\Scripts',
            'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager',
            'HKLM\SYSTEM\CurrentControlSet\Control\Lsa',
            'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache',
            'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions',
            'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender',
            'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell',
            'HKLM\SYSTEM\CurrentControlSet\Services\bam',
            'HKLM\SYSTEM\CurrentControlSet\Services\dam',
            'HKLM\SYSTEM\MountedDevices',
            'HKLM\SYSTEM\CurrentControlSet\Enum\USB',
            'HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR'
        )
        $registryQueryIndex = 0
        foreach ($registryQuery in $registryQueries) {
            $registryQueryIndex++
            $outputName = '{0:D3}_{1}.txt' -f $registryQueryIndex, (Get-SafeFileName $registryQuery.Replace('\', '_'))
            Invoke-NativeTextCapture $script:RegExe @('query', $registryQuery, '/s') (Join-Path '07_Registry\KeyExports' $outputName) 'Registry' 90 ("Registry query: $registryQuery")
        }

        $userProfiles = @(Get-UserProfiles)
        Export-CsvArtifact '04_Accounts\user_profiles.csv' $userProfiles 'Accounts' 'Local profile path, SID, and loaded state'
        foreach ($userProfile in $userProfiles) {
            $profileLabel = if (-not [string]::IsNullOrWhiteSpace($userProfile.SID)) { $userProfile.SID } else { Get-SafeFileName (Split-Path -Leaf $userProfile.LocalPath) }
            $profileLabel = Get-SafeFileName $profileLabel

            $ntUserPath = Join-Path $userProfile.LocalPath 'NTUSER.DAT'
            $usrClassPath = Join-Path $userProfile.LocalPath 'AppData\Local\Microsoft\Windows\UsrClass.dat'
            $ntUserSaved = $false
            $usrClassSaved = $false
            if (-not [string]::IsNullOrWhiteSpace($userProfile.SID) -and $userProfile.Loaded) {
                $profileHiveAffectsCompleteness = (-not [bool]$userProfile.Special)
                $ntUserSaved = Save-RegistryHive `
                    -Hive ("HKU\{0}" -f $userProfile.SID) `
                    -OutputName ("Users\{0}_NTUSER_loaded.hiv" -f $profileLabel) `
                    -Notes ("Loaded user hive for $($userProfile.SID)") `
                    -SourceFilePath $ntUserPath `
                    -SourceFileRequired $false `
                    -AffectsCompleteness $profileHiveAffectsCompleteness
                try {
                    if (Test-Path -LiteralPath ("Registry::HKEY_USERS\{0}_Classes" -f $userProfile.SID)) {
                        $usrClassSaved = Save-RegistryHive `
                            -Hive ("HKU\{0}_Classes" -f $userProfile.SID) `
                            -OutputName ("Users\{0}_UsrClass_loaded.hiv" -f $profileLabel) `
                            -Notes ("Loaded user Classes hive for $($userProfile.SID)") `
                            -SourceFilePath $usrClassPath `
                            -SourceFileRequired $false `
                            -AffectsCompleteness $profileHiveAffectsCompleteness
                    }
                }
                catch {
                    Write-CollectionError 'Registry.UserClasses' $userProfile.SID $_
                }
            }

            if (-not $ntUserSaved) {
                [void](Copy-ForensicFile $ntUserPath ("07_Registry\Users\{0}_NTUSER_file.DAT" -f $profileLabel) 'Registry' ("User hive file for $profileLabel") (250MB))
            }
            if (-not $usrClassSaved) {
                [void](Copy-ForensicFile $usrClassPath ("07_Registry\Users\{0}_UsrClass_file.dat" -f $profileLabel) 'Registry' ("User Classes hive file for $profileLabel") (250MB))
            }

            if (-not [string]::IsNullOrWhiteSpace($userProfile.SID) -and $userProfile.Loaded) {
                $userKeys = @(
                    "HKU\$($userProfile.SID)\Software\Microsoft\Windows\CurrentVersion\Run",
                    "HKU\$($userProfile.SID)\Software\Microsoft\Windows\CurrentVersion\RunOnce",
                    "HKU\$($userProfile.SID)\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                    "HKU\$($userProfile.SID)\Software\Microsoft\Command Processor",
                    "HKU\$($userProfile.SID)\Software\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks",
                    "HKU\$($userProfile.SID)\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved",
                    "HKU\$($userProfile.SID)\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist",
                    "HKU\$($userProfile.SID)\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
                    "HKU\$($userProfile.SID)\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32",
                    "HKU\$($userProfile.SID)\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2",
                    "HKU\$($userProfile.SID)\Software\Microsoft\Terminal Server Client",
                    "HKU\$($userProfile.SID)\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                    "HKU\$($userProfile.SID)\Environment",
                    "HKU\$($userProfile.SID)\Console",
                    "HKU\$($userProfile.SID)\Software\Console",
                    "HKU\$($userProfile.SID)\Software\Classes\mscfile\Shell\Open\Command",
                    "HKU\$($userProfile.SID)\Software\Classes\ms-settings\Shell\Open\Command",
                    "HKU\$($userProfile.SID)\Software\Classes\ms-settings\CurVer"
                )
                if ($script:CollectMessagingArtifacts) {
                    $userKeys += "HKU\$($userProfile.SID)\Software\Tencent\WeChat"
                }
                $userKeyIndex = 0
                foreach ($userKey in $userKeys) {
                    $userKeyIndex++
                    Invoke-NativeTextCapture $script:RegExe @('query', $userKey, '/s') ("07_Registry\Users\{0}_key_{1:D2}.txt" -f $profileLabel, $userKeyIndex) 'Registry' 60 ("User registry query: $userKey")
                }
            }
        }
    }

    Invoke-CollectionStage 'Execution-history artifacts' {
        $executionLimit = [int64]250MB
        Copy-SelectedFilesFromTree (Join-Path $env:SystemRoot 'Prefetch') '08_ExecutionArtifacts\Prefetch' 'ExecutionArtifacts' @('.pf') @() 'Windows Prefetch execution artifact' 2 5000 $null $executionLimit

        $amcacheRoot = Join-Path $env:SystemRoot 'AppCompat\Programs'
        [void](Copy-ForensicArtifactSet -SourceRoot $amcacheRoot -DestinationRelativeRoot '08_ExecutionArtifacts\Amcache' -Category 'ExecutionArtifacts' -LogicalName 'Amcache/registry-set' -MemberNames @('Amcache.hve', 'Amcache.hve.LOG1', 'Amcache.hve.LOG2', 'Amcache.hve.TM.blf', 'Amcache.hve.TMContainer00000000000000000001.regtrans-ms', 'Amcache.hve.TMContainer00000000000000000002.regtrans-ms') -RequiredMemberNames @('Amcache.hve') -Notes 'Amcache registry hive and transaction-recovery files' -CategoryLimitBytes (512MB) -AffectsCompleteness $true -AnalyticalImpact 'Program inventory and execution-reference evidence may be unavailable or unreplayable')

        $pcaRoot = Join-Path $env:SystemRoot 'AppCompat\pca'
        Write-DirectoryInventory $pcaRoot '08_ExecutionArtifacts\PCA\inventory.tsv' 4 10000 $null 'ExecutionArtifacts'
        Copy-SelectedFilesFromTree $pcaRoot '08_ExecutionArtifacts\PCA' 'ExecutionArtifacts' @('.txt', '.db', '.sqlite', '.log') @() 'Program Compatibility Assistant artifact' 4 1000 $null (256MB)

        $sruRoot = Join-Path $env:SystemRoot 'System32\sru'
        Write-DirectoryInventory $sruRoot '08_ExecutionArtifacts\SRUM\inventory.tsv' 3 2000 $null 'ExecutionArtifacts'
        $sruMembers = @('SRUDB.dat')
        if (Test-Path -LiteralPath $sruRoot -PathType Container) {
            $sruMembers += @(
                Get-ChildItem -LiteralPath $sruRoot -File -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.Name -ne 'SRUDB.dat' -and $_.Extension.ToLowerInvariant() -in @('.log', '.jrs', '.chk', '.jtx') } |
                    Sort-Object Name |
                    Select-Object -ExpandProperty Name
            )
        }
        [void](Copy-ForensicArtifactSet -SourceRoot $sruRoot -DestinationRelativeRoot '08_ExecutionArtifacts\SRUM' -Category 'ExecutionArtifacts' -LogicalName 'SRUM/database-set' -MemberNames @($sruMembers | Select-Object -Unique) -RequiredMemberNames @('SRUDB.dat') -Notes 'SRUM ESE database and recovery files' -CategoryLimitBytes (512MB) -AffectsCompleteness $true -AnalyticalImpact 'Per-application network and resource usage history may be unavailable or transactionally inconsistent')

        $bitsRoot = Join-Path $env:ProgramData 'Microsoft\Network\Downloader'
        Write-DirectoryInventory $bitsRoot '08_ExecutionArtifacts\BITS\inventory.tsv' 3 2000 $null 'ExecutionArtifacts'
        $bitsMembers = @()
        if (Test-Path -LiteralPath $bitsRoot -PathType Container) {
            $bitsMembers = @(
                Get-ChildItem -LiteralPath $bitsRoot -File -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.Extension.ToLowerInvariant() -in @('.dat', '.db', '.log', '.jrs', '.chk', '.jtx') } |
                    Sort-Object Name |
                    Select-Object -ExpandProperty Name
            )
        }
        $bitsRequiredMember = if ('qmgr.db' -in $bitsMembers) { 'qmgr.db' } elseif ('qmgr0.dat' -in $bitsMembers) { 'qmgr0.dat' } elseif ('qmgr1.dat' -in $bitsMembers) { 'qmgr1.dat' } else { 'qmgr.db' }
        [void](Copy-ForensicArtifactSet -SourceRoot $bitsRoot -DestinationRelativeRoot '08_ExecutionArtifacts\BITS' -Category 'ExecutionArtifacts' -LogicalName 'BITS/database-set' -MemberNames @(@($bitsMembers) + @($bitsRequiredMember) | Select-Object -Unique) -RequiredMemberNames @($bitsRequiredMember) -Notes 'BITS local database and recovery files' -CategoryLimitBytes (512MB) -AffectsCompleteness $true -AnalyticalImpact 'Background transfer jobs and delivery provenance may be unavailable or transactionally inconsistent')

        foreach ($setupApiFile in @(
            (Join-Path $env:SystemRoot 'INF\setupapi.dev.log'),
            (Join-Path $env:SystemRoot 'INF\setupapi.app.log'),
            (Join-Path $env:SystemRoot 'INF\setupapi.offline.log')
        )) {
            if (Test-Path -LiteralPath $setupApiFile -PathType Leaf) {
                [void](Copy-ForensicFile $setupApiFile (Join-Path '08_ExecutionArtifacts\SetupAPI' (Get-SafeFileName (Split-Path -Leaf $setupApiFile))) 'ExecutionArtifacts' 'Device/application installation history' (100MB))
            }
        }

        $userProfiles = @(Get-UserProfiles)
        $orderedUserProfiles = @(
            $userProfiles |
                Sort-Object @{ Expression = { if ($_.Loaded) { 0 } else { 1 } } },
                    @{ Expression = { [string]$_.LocalPath } }
        )
        foreach ($userProfile in $orderedUserProfiles) {
            if ($userProfile.Special) {
                continue
            }
            $profileLabel = if (-not [string]::IsNullOrWhiteSpace($userProfile.SID)) { Get-SafeFileName $userProfile.SID } else { Get-SafeFileName (Split-Path -Leaf $userProfile.LocalPath) }

            $recentRoot = Join-Path $userProfile.LocalPath 'AppData\Roaming\Microsoft\Windows\Recent'
            Copy-SelectedFilesFromTree $recentRoot ("08_ExecutionArtifacts\Users\{0}\Recent" -f $profileLabel) 'ExecutionArtifacts' @('.lnk') @() 'Recent shortcut artifact; copied but never resolved on the target' 2 3000 $null (150MB)
            Copy-SelectedFilesFromTree (Join-Path $recentRoot 'AutomaticDestinations') ("08_ExecutionArtifacts\Users\{0}\JumpLists\AutomaticDestinations" -f $profileLabel) 'ExecutionArtifacts' @('.automaticDestinations-ms') @() 'Automatic Jump List artifact' 2 3000 $null (150MB)
            Copy-SelectedFilesFromTree (Join-Path $recentRoot 'CustomDestinations') ("08_ExecutionArtifacts\Users\{0}\JumpLists\CustomDestinations" -f $profileLabel) 'ExecutionArtifacts' @('.customDestinations-ms') @() 'Custom Jump List artifact' 2 3000 $null (150MB)

            $psHistory = Join-Path $userProfile.LocalPath 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
            [void](Copy-ForensicFile $psHistory ("08_ExecutionArtifacts\Users\{0}\PowerShell\ConsoleHost_history.txt" -f $profileLabel) 'ExecutionArtifacts' 'PowerShell command history' (50MB))

            $activitiesRoot = Join-Path $userProfile.LocalPath 'AppData\Local\ConnectedDevicesPlatform'
            if (Test-Path -LiteralPath $activitiesRoot -PathType Container) {
                $activityDatabases = @(
                    Get-BoundedFileList $activitiesRoot 4 1000 1000 $null |
                        Where-Object { $_.Name -eq 'ActivitiesCache.db' } |
                        Sort-Object FullName
                )
                $activityIndex = 0
                foreach ($activityDatabase in $activityDatabases) {
                    $activityIndex++
                    [void](Copy-ForensicArtifactSet -SourceRoot $activityDatabase.DirectoryName -DestinationRelativeRoot ("08_ExecutionArtifacts\Users\{0}\ActivitiesCache\set_{1:D3}" -f $profileLabel, $activityIndex) -Category 'ExecutionArtifacts' -LogicalName ("ActivitiesCache/$profileLabel/$activityIndex") -MemberNames @('ActivitiesCache.db', 'ActivitiesCache.db-wal', 'ActivitiesCache.db-shm', 'ActivitiesCache.db-journal') -RequiredMemberNames @('ActivitiesCache.db') -Notes 'Windows Timeline / ActivitiesCache database and recovery sidecars' -CategoryLimitBytes (512MB) -AffectsCompleteness $false -AnalyticalImpact 'User activity timeline context may be unavailable or transactionally inconsistent')
                }
            }

            $notificationPrefix = "08_ExecutionArtifacts/Users/$profileLabel/Notifications"
            $notificationScope = Register-SensitiveScopeRequest `
                -DataClass 'NotificationContent' `
                -UserSid $(if ([string]::IsNullOrWhiteSpace([string]$userProfile.SID)) { 'UNKNOWN' } else { [string]$userProfile.SID }) `
                -Application 'WindowsNotifications' `
                -Requested ([bool]$IncludeSensitiveMessagingData) `
                -RequestedLookbackDays $LookbackDays `
                -DestinationPrefix $notificationPrefix
            if ($notificationScope.Allowed) {
                $wpnRoot = Join-Path $userProfile.LocalPath 'AppData\Local\Microsoft\Windows\Notifications'
                $notificationCutoffUtc = [DateTime]::UtcNow.AddDays(-1 * [int]$notificationScope.EffectiveLookbackDays)
                Copy-SelectedFilesFromTree $wpnRoot ("08_ExecutionArtifacts\Users\{0}\Notifications" -f $profileLabel) 'ExecutionArtifacts' @('.db', '.wal', '.shm') @('wpndatabase.db') 'Optional sensitive Windows notification database' 3 100 $notificationCutoffUtc (512MB)
            }
        }

        $recycleIndex = 0
        foreach ($logicalDisk in @(Invoke-SafeArrayQuery 'ExecutionArtifacts' 'Fixed logical disks for Recycle Bin' {
            Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3'
        })) {
            if ((-not $outputOnSystemVolume) -and
                (([string]$logicalDisk.DeviceID).TrimEnd(':') -ieq $outputPathRoot.TrimEnd('\').TrimEnd(':'))) {
                continue
            }
            $recycleRoot = Join-Path ([string]$logicalDisk.DeviceID + '\') '$Recycle.Bin'
            if (-not (Test-Path -LiteralPath $recycleRoot -PathType Container)) {
                continue
            }
            $recycleIndex++
            Write-DirectoryInventory $recycleRoot ("08_ExecutionArtifacts\RecycleBin\drive_{0:D2}_inventory.tsv" -f $recycleIndex) 4 20000 $null 'ExecutionArtifacts'
            $recycleFiles = Get-BoundedFileList $recycleRoot 4 20000 5000 $null
            $metadataCount = 0
            foreach ($recycleFile in $recycleFiles) {
                if (-not $recycleFile.Name.StartsWith('$I', [StringComparison]::OrdinalIgnoreCase)) {
                    continue
                }
                $metadataCount++
                if ($metadataCount -gt 5000) {
                    Write-SkippedArtifact 'ExecutionArtifacts' $recycleRoot 0 'Recycle Bin $I metadata collection bounded at 5000 files' -MarksPartial
                    break
                }
                $destinationName = 'drive_{0:D2}_{1:D5}_{2}' -f $recycleIndex, $metadataCount, (Get-SafeFileName $recycleFile.Name)
                [void](Copy-ForensicFile $recycleFile.FullName (Join-Path '08_ExecutionArtifacts\RecycleBin\Metadata' $destinationName) 'ExecutionArtifacts' 'Recycle Bin deletion metadata' (100MB))
            }
        }

    }

    Invoke-CollectionStage 'Browser download and navigation artifacts' {
        $userProfiles = @(Get-UserProfiles)
        $orderedUserProfiles = @(
            $userProfiles |
                Sort-Object @{ Expression = { if ($_.Loaded) { 0 } else { 1 } } },
                    @{ Expression = { [string]$_.LocalPath } }
        )
        foreach ($userProfile in $orderedUserProfiles) {
            if ($userProfile.Special) {
                continue
            }
            $profileLabel = if (-not [string]::IsNullOrWhiteSpace($userProfile.SID)) { Get-SafeFileName $userProfile.SID } else { Get-SafeFileName (Split-Path -Leaf $userProfile.LocalPath) }
            $localAppData = Join-Path $userProfile.LocalPath 'AppData\Local'
            $roamingAppData = Join-Path $userProfile.LocalPath 'AppData\Roaming'
            $browserUserSid = if ([string]::IsNullOrWhiteSpace([string]$userProfile.SID)) { 'UNKNOWN' } else { [string]$userProfile.SID }

            $chromiumRoots = @(
                [PSCustomObject]@{ Name = 'Chrome'; Path = (Join-Path $localAppData 'Google\Chrome\User Data') },
                [PSCustomObject]@{ Name = 'Edge'; Path = (Join-Path $localAppData 'Microsoft\Edge\User Data') },
                [PSCustomObject]@{ Name = 'Brave'; Path = (Join-Path $localAppData 'BraveSoftware\Brave-Browser\User Data') },
                [PSCustomObject]@{ Name = 'Chromium'; Path = (Join-Path $localAppData 'Chromium\User Data') },
                [PSCustomObject]@{ Name = '360Chrome'; Path = (Join-Path $localAppData '360Chrome\Chrome\User Data') },
                [PSCustomObject]@{ Name = '360ChromeX'; Path = (Join-Path $localAppData '360ChromeX\Chrome\User Data') },
                [PSCustomObject]@{ Name = 'QQBrowser'; Path = (Join-Path $localAppData 'Tencent\QQBrowser\User Data') }
            )
            foreach ($browser in $chromiumRoots) {
                $browserDestination = "09_Browsers\Users\$profileLabel\$($browser.Name)"
                $browserScope = Register-SensitiveScopeRequest -DataClass 'BrowserNavigation' -UserSid $browserUserSid -Application ([string]$browser.Name) -Requested $true -RequestedLookbackDays $LookbackDays -DestinationPrefix ($browserDestination.Replace('\', '/'))
                if (-not $browserScope.Allowed) {
                    continue
                }
                if ((-not (Test-LocalEvidencePath $browser.Path)) -or
                    (-not (Test-Path -LiteralPath $browser.Path -PathType Container))) {
                    continue
                }
                Write-DirectoryInventory $browser.Path (Join-Path $browserDestination 'root_inventory.tsv') 2 10000 $null 'Browsers'
                foreach ($rootArtifactName in @('Local State', 'Last Version', 'First Run')) {
                    [void](Copy-ForensicFile `
                        (Join-Path $browser.Path $rootArtifactName) `
                        (Join-Path $browserDestination ("Root\$rootArtifactName")) `
                        'Browsers' `
                        ("$($browser.Name) root-level profile metadata") `
                        (500MB))
                }

                $profileDirectories = @(
                    Get-ChildItem -LiteralPath $browser.Path -Directory -Force -ErrorAction SilentlyContinue |
                        Where-Object {
                            $_.Name -eq 'Default' -or
                            $_.Name -eq 'Guest Profile' -or
                            $_.Name -eq 'System Profile' -or
                            $_.Name -like 'Profile *'
                        }
                )
                foreach ($browserProfile in $profileDirectories) {
                    $browserProfileName = Get-SafeFileName $browserProfile.Name
                    $historyPrimaryPath = Join-Path $browserProfile.FullName 'History'
                    $browserCutoffUtc = [DateTime]::UtcNow.AddDays(-1 * [int]$browserScope.EffectiveLookbackDays)
                    if ((Test-Path -LiteralPath $historyPrimaryPath -PathType Leaf) -and
                        ((Get-Item -LiteralPath $historyPrimaryPath -Force).LastWriteTimeUtc -lt $browserCutoffUtc)) {
                        Write-SkippedArtifact 'Browsers' $historyPrimaryPath 0 ("History container last-write time is outside sensitive-data policy lookback of {0} days" -f $browserScope.EffectiveLookbackDays)
                        continue
                    }
                    $historyArtifactSet = Copy-ForensicArtifactSet -SourceRoot $browserProfile.FullName -DestinationRelativeRoot (Join-Path $browserDestination $browserProfileName) -Category 'Browsers' -LogicalName ("$($browser.Name)/$profileLabel/$browserProfileName/History") -MemberNames @('History', 'History-journal', 'History-wal', 'History-shm') -RequiredMemberNames @('History') -Notes ("$($browser.Name) History database and recovery sidecars") -CategoryLimitBytes (500MB) -AffectsCompleteness $true -AnalyticalImpact 'Download URL, referrer, and navigation history for this browser profile may be unavailable'
                    $historySourceId = Get-WinIRStableId 'source' ('browser-history|{0}' -f (Join-Path $browserProfile.FullName 'History')) 24
                    if (-not $script:BrowserHistorySourceIds.Contains($historySourceId)) {
                        $script:BrowserHistorySourceIds.Add($historySourceId)
                    }
                    [void](Register-SourceCoverage -SourceId $historySourceId -CollectorId 'Browsers' -State $historyArtifactSet.State -Target (Join-Path $browserProfile.FullName 'History') -Required:$true -Discovered $historyArtifactSet.Discovered -Attempted $historyArtifactSet.Attempted -Collected $historyArtifactSet.Collected -Bytes $historyArtifactSet.Bytes -SnapshotId $historyArtifactSet.SnapshotId -ConsistencyMode $historyArtifactSet.ConsistencyMode -Message ((@($historyArtifactSet.Errors) + @($historyArtifactSet.MissingMembers)) -join ';') -AnalyticalImpact 'Download URL, referrer, and navigation history for this browser profile may be unavailable')
                    $artifactNames = @(
                        'Archived History', 'Visited Links', 'Top Sites',
                        'Top Sites-journal', 'Favicons', 'Favicons-journal',
                        'Preferences', 'Secure Preferences', 'Bookmarks',
                        'Bookmarks.bak'
                    )
                    foreach ($artifactName in $artifactNames) {
                        $artifactPath = Join-Path $browserProfile.FullName $artifactName
                        [void](Copy-ForensicFile $artifactPath (Join-Path $browserDestination ("$browserProfileName\$artifactName")) 'Browsers' ("$($browser.Name) profile artifact") (250MB))
                    }
                    Copy-SelectedFilesFromTree (Join-Path $browserProfile.FullName 'Sessions') (Join-Path $browserDestination "$browserProfileName\Sessions") 'Browsers' @() @() "$($browser.Name) current/last session artifact" 2 200 $null (250MB)
                    Copy-SelectedFilesFromTree (Join-Path $browserProfile.FullName 'Extensions') (Join-Path $browserDestination "$browserProfileName\ExtensionManifests") 'Browsers' @() @('manifest.json') "$($browser.Name) browser extension manifest" 6 2000 $null (100MB)
                }
            }

            $firefoxRoot = Join-Path $roamingAppData 'Mozilla\Firefox\Profiles'
            $firefoxDestinationPrefix = "09_Browsers/Users/$profileLabel/Firefox"
            $firefoxScope = Register-SensitiveScopeRequest -DataClass 'BrowserNavigation' -UserSid $browserUserSid -Application 'Firefox' -Requested $true -RequestedLookbackDays $LookbackDays -DestinationPrefix $firefoxDestinationPrefix
            if ($firefoxScope.Allowed -and (Test-LocalEvidencePath $firefoxRoot) -and
                (Test-Path -LiteralPath $firefoxRoot -PathType Container)) {
                foreach ($firefoxProfile in (Get-ChildItem -LiteralPath $firefoxRoot -Directory -Force -ErrorAction SilentlyContinue)) {
                    $firefoxDestination = "09_Browsers\Users\$profileLabel\Firefox\$(Get-SafeFileName $firefoxProfile.Name)"
                    $placesPrimaryPath = Join-Path $firefoxProfile.FullName 'places.sqlite'
                    $firefoxCutoffUtc = [DateTime]::UtcNow.AddDays(-1 * [int]$firefoxScope.EffectiveLookbackDays)
                    if ((Test-Path -LiteralPath $placesPrimaryPath -PathType Leaf) -and
                        ((Get-Item -LiteralPath $placesPrimaryPath -Force).LastWriteTimeUtc -lt $firefoxCutoffUtc)) {
                        Write-SkippedArtifact 'Browsers' $placesPrimaryPath 0 ("Places container last-write time is outside sensitive-data policy lookback of {0} days" -f $firefoxScope.EffectiveLookbackDays)
                        continue
                    }
                    $placesArtifactSet = Copy-ForensicArtifactSet -SourceRoot $firefoxProfile.FullName -DestinationRelativeRoot $firefoxDestination -Category 'Browsers' -LogicalName ("Firefox/$profileLabel/$($firefoxProfile.Name)/places") -MemberNames @('places.sqlite', 'places.sqlite-wal', 'places.sqlite-shm', 'places.sqlite-journal') -RequiredMemberNames @('places.sqlite') -Notes 'Firefox places database and recovery sidecars' -CategoryLimitBytes (500MB) -AffectsCompleteness $true -AnalyticalImpact 'Firefox navigation and download history for this profile may be unavailable'
                    $historySourceId = Get-WinIRStableId 'source' ('browser-history|{0}' -f (Join-Path $firefoxProfile.FullName 'places.sqlite')) 24
                    if (-not $script:BrowserHistorySourceIds.Contains($historySourceId)) {
                        $script:BrowserHistorySourceIds.Add($historySourceId)
                    }
                    [void](Register-SourceCoverage -SourceId $historySourceId -CollectorId 'Browsers' -State $placesArtifactSet.State -Target (Join-Path $firefoxProfile.FullName 'places.sqlite') -Required:$true -Discovered $placesArtifactSet.Discovered -Attempted $placesArtifactSet.Attempted -Collected $placesArtifactSet.Collected -Bytes $placesArtifactSet.Bytes -SnapshotId $placesArtifactSet.SnapshotId -ConsistencyMode $placesArtifactSet.ConsistencyMode -Message ((@($placesArtifactSet.Errors) + @($placesArtifactSet.MissingMembers)) -join ';') -AnalyticalImpact 'Firefox navigation and download history for this profile may be unavailable')
                    foreach ($artifactName in @(
                        'sessionstore.jsonlz4', 'extensions.json', 'addons.json',
                        'prefs.js', 'handlers.json'
                    )) {
                        $artifactPath = Join-Path $firefoxProfile.FullName $artifactName
                        [void](Copy-ForensicFile $artifactPath (Join-Path $firefoxDestination $artifactName) 'Browsers' 'Firefox profile artifact' (250MB))
                    }
                    Copy-SelectedFilesFromTree (Join-Path $firefoxProfile.FullName 'sessionstore-backups') (Join-Path $firefoxDestination 'sessionstore-backups') 'Browsers' @('.jsonlz4') @() 'Firefox session recovery artifact' 2 100 $null (100MB)
                }
            }

            $webCacheRoot = Join-Path $localAppData 'Microsoft\Windows\WebCache'
            $webCacheDestination = "09_Browsers\Users\$profileLabel\IE_EdgeLegacy_WebCache"
            $webCacheScope = Register-SensitiveScopeRequest -DataClass 'BrowserNavigation' -UserSid $browserUserSid -Application 'WebCache' -Requested $true -RequestedLookbackDays $LookbackDays -DestinationPrefix ($webCacheDestination.Replace('\', '/'))
            if ($webCacheScope.Allowed) {
                $webCacheCutoffUtc = [DateTime]::UtcNow.AddDays(-1 * [int]$webCacheScope.EffectiveLookbackDays)
                Write-DirectoryInventory $webCacheRoot ("09_Browsers\Users\{0}\IE_EdgeLegacy_WebCache_inventory.tsv" -f $profileLabel) 2 500 $null 'Browsers'
                Copy-SelectedFilesFromTree $webCacheRoot $webCacheDestination 'Browsers' @('.dat', '.log', '.jrs', '.chk') @('WebCacheV01.dat') 'IE/legacy Edge WebCache artifact' 2 100 $webCacheCutoffUtc (512MB)
            }
        }
    }

    Invoke-CollectionStage 'Extended platform evidence' {
        $extendedRegistryQueries = @(
            [PSCustomObject]@{ Id = 'ifeo'; Key = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' },
            [PSCustomObject]@{ Id = 'silent-process-exit'; Key = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' },
            [PSCustomObject]@{ Id = 'appcertdlls'; Key = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' },
            [PSCustomObject]@{ Id = 'appinit'; Key = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' },
            [PSCustomObject]@{ Id = 'lsa'; Key = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' },
            [PSCustomObject]@{ Id = 'print-monitors'; Key = 'HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors' },
            [PSCustomObject]@{ Id = 'print-providers'; Key = 'HKLM\SYSTEM\CurrentControlSet\Control\Print\Providers' },
            [PSCustomObject]@{ Id = 'winsock-catalog'; Key = 'HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters' },
            [PSCustomObject]@{ Id = 'winrm'; Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN' },
            [PSCustomObject]@{ Id = 'rdp-server'; Key = 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server' }
        )
        foreach ($registryQuery in $extendedRegistryQueries) {
            Invoke-NativeTextCapture $script:RegExe @('query', $registryQuery.Key, '/s') ("05_Persistence\Extended\{0}.txt" -f $registryQuery.Id) 'Persistence' 90 ("Read-only extended persistence/remote-management surface: {0}" -f $registryQuery.Key)
        }
        foreach ($browserPolicyQuery in @(
            [PSCustomObject]@{ Id = 'chrome-policy'; Key = 'HKLM\SOFTWARE\Policies\Google\Chrome' },
            [PSCustomObject]@{ Id = 'edge-policy'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\Edge' },
            [PSCustomObject]@{ Id = 'firefox-policy'; Key = 'HKLM\SOFTWARE\Policies\Mozilla\Firefox' }
        )) {
            Invoke-NativeTextCapture $script:RegExe @('query', $browserPolicyQuery.Key, '/s') ("09_Browsers\ExtensionCode\Policies\{0}.txt" -f $browserPolicyQuery.Id) 'Browsers' 60 ("Machine browser extension/configuration policy: {0}" -f $browserPolicyQuery.Key)
        }
        $extendedPersistenceFiles = @(Get-ChildItem -LiteralPath (Get-StagingDestination '05_Persistence\Extended') -File -ErrorAction SilentlyContinue)
        [void](Register-SourceCoverage -SourceId 'persistence.extended-surfaces' -CollectorId 'platform.extended' -State $(if ($extendedPersistenceFiles.Count -gt 0) { 'Collected' } else { 'Unavailable' }) -Target 'IFEO/AppCert/LSA/Print/Winsock/WinRM/RDP registry surfaces' -Required:$false -Discovered $extendedRegistryQueries.Count -Attempted $extendedRegistryQueries.Count -Collected $extendedPersistenceFiles.Count -ConsistencyMode 'NativeRegistryQuery')

        $wslExe = Join-Path $script:System32Path 'wsl.exe'
        $wslState = 'NotApplicable'
        $wslMessage = 'WSL executable and current-user distribution registry were not detected.'
        $wslRegistryKey = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss'
        if ((Test-Path -LiteralPath $wslExe -PathType Leaf) -or (Test-Path -LiteralPath 'Registry::HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Lxss')) {
            $wslState = 'Collected'
            $wslMessage = 'Read-only WSL status/list and distribution registration were requested; no distribution was started and no virtual disk was copied.'
            if (Test-Path -LiteralPath $wslExe -PathType Leaf) {
                Invoke-NativeTextCapture $wslExe @('--status') '02_System\ExtendedPlatform\WSL\status.txt' 'System' 30 'Read-only WSL platform status; does not start a distribution'
                Invoke-NativeTextCapture $wslExe @('--list', '--verbose') '02_System\ExtendedPlatform\WSL\distributions.txt' 'System' 30 'Read-only WSL distribution registration; does not start a distribution'
            }
            Invoke-NativeTextCapture $script:RegExe @('query', $wslRegistryKey, '/s') '02_System\ExtendedPlatform\WSL\distribution_registry.txt' 'System' 60 'Current-user WSL distribution registration; no ext4.vhdx content copied'
        }
        [void](Register-SourceCoverage -SourceId 'platform.wsl' -CollectorId 'platform.extended' -State $wslState -Target 'WSL registration and platform status' -Required:$false -Discovered $(if ($wslState -eq 'Collected') { 1 } else { 0 }) -Attempted $(if ($wslState -eq 'Collected') { 1 } else { 0 }) -Collected $(if ($wslState -eq 'Collected') { 1 } else { 0 }) -ConsistencyMode 'ReadOnlyPlatformInventory' -Message $wslMessage)

        $containerRows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($containerServiceName in @('docker', 'containerd', 'hns', 'vmcompute')) {
            $containerService = Get-Service -Name $containerServiceName -ErrorAction SilentlyContinue
            if ($null -ne $containerService) {
                $containerRows.Add([PSCustomObject]@{
                    Kind = 'Service'
                    Name = $containerService.Name
                    State = $containerService.Status
                    StartType = $containerService.StartType
                    Path = ''
                })
            }
        }
        $containerRootIndex = 0
        foreach ($containerRoot in @(
            (Join-Path $env:ProgramData 'Docker'),
            (Join-Path $env:ProgramData 'containerd'),
            (Join-Path $env:ProgramData 'Microsoft\Windows\Containers')
        )) {
            if (-not (Test-LocalEvidencePath $containerRoot) -or (-not (Test-Path -LiteralPath $containerRoot -PathType Container))) { continue }
            $containerRootIndex++
            $containerRows.Add([PSCustomObject]@{ Kind = 'Root'; Name = Split-Path -Leaf $containerRoot; State = 'Present'; StartType = ''; Path = $containerRoot })
            Write-DirectoryInventory $containerRoot ("02_System\ExtendedPlatform\Containers\root_{0:D2}_inventory.tsv" -f $containerRootIndex) 4 10000 $null 'System'
        }
        Export-CsvArtifact '02_System\ExtendedPlatform\Containers\runtime_inventory.csv' $containerRows.ToArray() 'System' 'Container runtime services and bounded metadata-only storage-root inventory'
        $containerState = if ($containerRows.Count -gt 0) { 'Collected' } else { 'NotApplicable' }
        [void](Register-SourceCoverage -SourceId 'platform.containers' -CollectorId 'platform.extended' -State $containerState -Target 'Docker/containerd/Windows container registrations' -Required:$false -Discovered $containerRows.Count -Attempted $containerRows.Count -Collected $containerRows.Count -ConsistencyMode 'MetadataOnlyNoRuntimeExecution' -Message 'Container payload layers and third-party runtime commands were not executed or copied.')

        $extensionRootCount = 0
        $developerRootCount = 0
        foreach ($userProfile in @(Get-UserProfiles)) {
            if ($userProfile.Special) { continue }
            $profileLabel = if (-not [string]::IsNullOrWhiteSpace([string]$userProfile.SID)) { Get-SafeFileName $userProfile.SID } else { Get-SafeFileName (Split-Path -Leaf $userProfile.LocalPath) }
            $extensionUserSid = if ([string]::IsNullOrWhiteSpace([string]$userProfile.SID)) { 'UNKNOWN' } else { [string]$userProfile.SID }
            foreach ($browserRoot in @(
                [PSCustomObject]@{ Name = 'Chrome'; Path = Join-Path $userProfile.LocalPath 'AppData\Local\Google\Chrome\User Data' },
                [PSCustomObject]@{ Name = 'Edge'; Path = Join-Path $userProfile.LocalPath 'AppData\Local\Microsoft\Edge\User Data' },
                [PSCustomObject]@{ Name = 'Brave'; Path = Join-Path $userProfile.LocalPath 'AppData\Local\BraveSoftware\Brave-Browser\User Data' }
            )) {
                if (-not (Test-LocalEvidencePath $browserRoot.Path) -or (-not (Test-Path -LiteralPath $browserRoot.Path -PathType Container))) { continue }
                $extensionDestination = "09_Browsers/ExtensionCode/Users/$profileLabel/$($browserRoot.Name)"
                $extensionScope = Register-SensitiveScopeRequest -DataClass 'BrowserExtensionCode' -UserSid $extensionUserSid -Application ([string]$browserRoot.Name) -Requested $true -RequestedLookbackDays $LookbackDays -DestinationPrefix $extensionDestination
                if (-not $extensionScope.Allowed) { continue }
                $extensionCutoffUtc = [DateTime]::UtcNow.AddDays(-1 * [int]$extensionScope.EffectiveLookbackDays)
                foreach ($browserProfile in @(Get-ChildItem -LiteralPath $browserRoot.Path -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' })) {
                    $extensionRoot = Join-Path $browserProfile.FullName 'Extensions'
                    if (-not (Test-LocalEvidencePath $extensionRoot) -or (-not (Test-Path -LiteralPath $extensionRoot -PathType Container))) { continue }
                    $extensionRootCount++
                    Copy-SelectedFilesFromTree $extensionRoot ("09_Browsers\ExtensionCode\Users\$profileLabel\$($browserRoot.Name)\$(Get-SafeFileName $browserProfile.Name)") 'Browsers' @('.json', '.js', '.html', '.htm', '.css', '.wasm') @() 'Browser extension code/configuration; active content is renamed to .evidence' 7 5000 $extensionCutoffUtc (300MB) -AffectsCompleteness:$false
                }
            }
            $firefoxExtensions = Join-Path $userProfile.LocalPath 'AppData\Roaming\Mozilla\Firefox\Profiles'
            if ((Test-LocalEvidencePath $firefoxExtensions) -and (Test-Path -LiteralPath $firefoxExtensions -PathType Container)) {
                $firefoxScope = Register-SensitiveScopeRequest -DataClass 'BrowserExtensionCode' -UserSid $extensionUserSid -Application 'Firefox' -Requested $true -RequestedLookbackDays $LookbackDays -DestinationPrefix "09_Browsers/ExtensionCode/Users/$profileLabel/Firefox"
                if ($firefoxScope.Allowed) {
                    $extensionRootCount++
                    $firefoxExtensionCutoffUtc = [DateTime]::UtcNow.AddDays(-1 * [int]$firefoxScope.EffectiveLookbackDays)
                    Copy-SelectedFilesFromTree $firefoxExtensions ("09_Browsers\ExtensionCode\Users\$profileLabel\Firefox") 'Browsers' @('.xpi', '.json', '.js') @('extensions.json', 'addons.json') 'Firefox extension packages/code/configuration' 4 5000 $firefoxExtensionCutoffUtc (300MB) -AffectsCompleteness:$false
                }
            }
            $developerRootIndex = 0
            foreach ($developerRoot in @(
                (Join-Path $userProfile.LocalPath '.ssh'),
                (Join-Path $userProfile.LocalPath '.aws'),
                (Join-Path $userProfile.LocalPath '.azure'),
                (Join-Path $userProfile.LocalPath '.kube'),
                (Join-Path $userProfile.LocalPath '.docker'),
                (Join-Path $userProfile.LocalPath 'AppData\Roaming\Code\User'),
                (Join-Path $userProfile.LocalPath 'AppData\Local\Microsoft\OneDrive')
            )) {
                if (-not (Test-LocalEvidencePath $developerRoot) -or (-not (Test-Path -LiteralPath $developerRoot -PathType Container))) { continue }
                $developerRootIndex++
                $developerRootCount++
                Write-DirectoryInventory $developerRoot ("02_System\ExtendedPlatform\UserMetadata\{0}\root_{1:D2}_inventory.tsv" -f $profileLabel, $developerRootIndex) 3 5000 $null 'System'
            }
        }
        $browserExtensionState = if ($extensionRootCount -gt 0) { 'Collected' } else { 'NotApplicable' }
        [void](Register-SourceCoverage -SourceId 'browser.extension-code' -CollectorId 'platform.extended' -State $browserExtensionState -Target 'Chromium and Firefox extension code/configuration' -Required:$false -Discovered $extensionRootCount -Attempted $extensionRootCount -Collected $extensionRootCount -ConsistencyMode 'BoundedSelectedFiles/ActiveContentRenamed' -Message 'Extension files are raw evidence and are never previewed or executed by WinIR.')
        $developerMetadataState = if ($developerRootCount -gt 0) { 'Collected' } else { 'NotApplicable' }
        [void](Register-SourceCoverage -SourceId 'platform.cloud-developer-metadata' -CollectorId 'platform.extended' -State $developerMetadataState -Target 'SSH/cloud/Kubernetes/Docker/VS Code/OneDrive metadata roots' -Required:$false -Discovered $developerRootCount -Attempted $developerRootCount -Collected $developerRootCount -ConsistencyMode 'MetadataInventoryOnly' -Message 'Credential contents, private keys, cloud APIs, and synchronized user content were not accessed.')
    } $false

    Invoke-CollectionStage 'Windows Defender and security-product evidence' {
        Invoke-DefenderEvidenceCollection
    }

    Invoke-CollectionStage 'Recent suspicious delivery files' {
        Invoke-RecentDeliveryEvidenceCollection
    } $false

    $script:ProtectedReserveReleased = $true
    Write-Log 'Released the protected evidence reserve after browser, Defender, and recent-delivery collection.'

    Invoke-CollectionStage 'Optional messaging-client delivery artifacts' {
        if (-not $script:CollectMessagingArtifacts) {
            Write-SkippedArtifact 'Communications' 'Messaging-client roots' 0 'Optional messaging artifact collection was not requested'
            return
        }
        $communicationPlans = New-Object 'System.Collections.Generic.List[object]'
        $messageCandidateExtensions = @(
            '.exe', '.dll', '.sys', '.scr', '.com', '.cpl', '.msi', '.msp',
            '.msix', '.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse',
            '.wsf', '.hta', '.lnk', '.url', '.zip', '.rar', '.7z', '.iso',
            '.img', '.pdf', '.doc', '.docx', '.docm', '.xls', '.xlsx',
            '.xlsm', '.ppt', '.pptx', '.pptm', '.html', '.htm', '.ahk',
            '.py', '.pyc', '.chm', '.rtf', '.one', '.onepkg', '.svg',
            '.xps', '.appref-ms', '.settingcontent-ms'
        )
        $messageMetadataExtensions = @('.log', '.txt', '.json', '.xml', '.ini', '.conf', '.config')
        $communicationRuntimeExclusions = @(
            '(?i)(^|\\)xplugin\\plugins(\\|$)',
            '(?i)(^|\\)(?:node_modules|resources|runtime|extracted)(\\|$)',
            '(?i)(^|\\)(?:Cache|Code Cache|GPUCache|Service Worker)(\\|$)'
        )
        $sensitiveMessageExtensions = @(
            '.db', '.sqlite', '.sqlite3', '.wal', '.shm', '.ldb',
            '.db-wal', '.db-shm', '.sqlite-wal', '.sqlite-shm'
        )
        $sensitiveMessageNames = @('CURRENT', 'LOG')
        $feishuChineseName = ([string][char]0x98DE) + ([string][char]0x4E66)

        $userProfiles = @(Get-UserProfiles)
        foreach ($userProfile in $userProfiles) {
            if ($userProfile.Special) {
                continue
            }
            $profileLabel = if (-not [string]::IsNullOrWhiteSpace($userProfile.SID)) { Get-SafeFileName $userProfile.SID } else { Get-SafeFileName (Split-Path -Leaf $userProfile.LocalPath) }
            $localAppData = Join-Path $userProfile.LocalPath 'AppData\Local'
            $roamingAppData = Join-Path $userProfile.LocalPath 'AppData\Roaming'
            $documents = Join-Path $userProfile.LocalPath 'Documents'
            $communicationUserSid = if ([string]::IsNullOrWhiteSpace([string]$userProfile.SID)) { 'UNKNOWN' } else { [string]$userProfile.SID }
            $metadataScopeByApp = @{}
            $contentScopeByApp = @{}
            foreach ($communicationApplication in @(
                'Feishu_Lark', 'WeChat', 'WeChatFiles',
                'xwechat_files', 'WeChatCustomPath'
            )) {
                $scopeDestinationPrefix = "10_Communications/Users/$profileLabel/$communicationApplication"
                $metadataScopeByApp[$communicationApplication] = Register-SensitiveScopeRequest -DataClass 'CommunicationMetadata' -UserSid $communicationUserSid -Application $communicationApplication -Requested ([bool]$script:CollectMessagingArtifacts) -RequestedLookbackDays $LookbackDays -DestinationPrefix $scopeDestinationPrefix
                $contentScopeByApp[$communicationApplication] = Register-SensitiveScopeRequest -DataClass 'CommunicationContent' -UserSid $communicationUserSid -Application $communicationApplication -Requested ([bool]$IncludeSensitiveMessagingData) -RequestedLookbackDays $LookbackDays -DestinationPrefix $scopeDestinationPrefix
            }

            $communicationRoots = New-Object 'System.Collections.Generic.List[object]'
            foreach ($parentPath in @($roamingAppData, $localAppData)) {
                if ((-not (Test-LocalEvidencePath $parentPath)) -or
                    (-not (Test-Path -LiteralPath $parentPath -PathType Container))) {
                    continue
                }
                foreach ($directory in (Get-ChildItem -LiteralPath $parentPath -Directory -Force -ErrorAction SilentlyContinue)) {
                    if (($directory.Name -match '(?i)Lark|Feishu') -or
                        ($directory.Name.IndexOf($feishuChineseName, [StringComparison]::OrdinalIgnoreCase) -ge 0)) {
                        $communicationRoots.Add([PSCustomObject]@{ App = 'Feishu_Lark'; Path = $directory.FullName })
                    }
                    elseif ($directory.Name -match '(?i)^WeChat$|^Weixin$|^xwechat$') {
                        $communicationRoots.Add([PSCustomObject]@{ App = 'WeChat'; Path = $directory.FullName })
                    }
                }
            }
            foreach ($standardRoot in @(
                [PSCustomObject]@{ App = 'WeChat'; Path = (Join-Path $roamingAppData 'Tencent\WeChat') },
                [PSCustomObject]@{ App = 'WeChat'; Path = (Join-Path $roamingAppData 'Tencent\xwechat') },
                [PSCustomObject]@{ App = 'WeChatFiles'; Path = (Join-Path $documents 'WeChat Files') },
                [PSCustomObject]@{ App = 'xwechat_files'; Path = (Join-Path $documents 'xwechat_files') },
                [PSCustomObject]@{ App = 'xwechat_files'; Path = (Join-Path $userProfile.LocalPath 'xwechat_files') }
            )) {
                if ((Test-LocalEvidencePath $standardRoot.Path) -and
                    (Test-Path -LiteralPath $standardRoot.Path -PathType Container)) {
                    $communicationRoots.Add($standardRoot)
                }
            }
            if ((-not [string]::IsNullOrWhiteSpace($userProfile.SID)) -and $userProfile.Loaded) {
                try {
                    $wechatRegistryPath = "Registry::HKEY_USERS\$($userProfile.SID)\Software\Tencent\WeChat"
                    $wechatRegistry = Get-ItemProperty -LiteralPath $wechatRegistryPath -ErrorAction Stop
                    foreach ($propertyName in @('FileSavePath', 'FileSavePath_New')) {
                        if ($wechatRegistry.PSObject.Properties.Name -contains $propertyName) {
                            $customWechatPath = [Environment]::ExpandEnvironmentVariables([string]$wechatRegistry.$propertyName)
                            if ((Test-LocalEvidencePath $customWechatPath) -and
                                (Test-Path -LiteralPath $customWechatPath -PathType Container)) {
                                $communicationRoots.Add([PSCustomObject]@{ App = 'WeChatCustomPath'; Path = $customWechatPath })
                            }
                        }
                    }
                }
                catch {
                    Write-Verbose ("WeChat custom-path registry settings are absent or unreadable: {0}" -f $_.Exception.Message)
                }
            }
            elseif (-not [string]::IsNullOrWhiteSpace($userProfile.SID)) {
                Write-SkippedArtifact `
                    'Communications' `
                    ("{0}\NTUSER.DAT::Software\Tencent\WeChat\FileSavePath" -f $userProfile.LocalPath) `
                    0 `
                    'User hive was not loaded, so custom WeChat FileSavePath was not followed; NTUSER.DAT is collected for offline parsing'
            }

            $seenCommunicationRoots = @{}
            $communicationIndex = 0
            $orderedCommunicationRoots = @(
                $communicationRoots |
                    Sort-Object @{ Expression = { if ($_.App -eq 'Feishu_Lark') { 0 } elseif ($_.App -like 'WeChat*') { 1 } else { 2 } } },
                        @{ Expression = { [string]$_.Path } }
            )
            foreach ($communicationRoot in $orderedCommunicationRoots) {
                $rootKey = [IO.Path]::GetFullPath($communicationRoot.Path).ToLowerInvariant()
                if ($seenCommunicationRoots.ContainsKey($rootKey)) {
                    continue
                }
                $seenCommunicationRoots[$rootKey] = $true
                $communicationIndex++
                $destinationRoot = "10_Communications\Users\$profileLabel\$($communicationRoot.App)_$('{0:D2}' -f $communicationIndex)"
                $metadataScope = $metadataScopeByApp[[string]$communicationRoot.App]
                $contentScope = $contentScopeByApp[[string]$communicationRoot.App]
                if ((-not $metadataScope.Allowed) -and (-not $contentScope.Allowed)) {
                    continue
                }
                $sdkStorageRoots = New-Object 'System.Collections.Generic.List[string]'
                if ($communicationRoot.App -eq 'Feishu_Lark') {
                    $directSdkStorage = Join-Path $communicationRoot.Path 'sdk_storage'
                    if ((Test-LocalEvidencePath $directSdkStorage) -and
                        (Test-Path -LiteralPath $directSdkStorage -PathType Container)) {
                        $sdkStorageRoots.Add($directSdkStorage)
                    }
                    $firstLevelDirectories = @(
                        Get-ChildItem -LiteralPath $communicationRoot.Path -Directory -Force -ErrorAction SilentlyContinue |
                            Select-Object -First 101
                    )
                    if ($firstLevelDirectories.Count -gt 100) {
                        Write-SkippedArtifact 'Communications' $communicationRoot.Path 0 'Feishu/Lark first-level sdk_storage discovery bounded at 100 directories'
                    }
                    foreach ($firstLevel in ($firstLevelDirectories | Select-Object -First 100)) {
                        $nestedSdkStorage = Join-Path $firstLevel.FullName 'sdk_storage'
                        if ((Test-LocalEvidencePath $nestedSdkStorage) -and
                            (Test-Path -LiteralPath $nestedSdkStorage -PathType Container)) {
                            $sdkStorageRoots.Add($nestedSdkStorage)
                        }
                    }
                }
                $communicationPlans.Add([PSCustomObject]@{
                    App = [string]$communicationRoot.App
                    Path = [string]$communicationRoot.Path
                    DestinationRoot = $destinationRoot
                    SdkStorageRoots = @($sdkStorageRoots | Select-Object -Unique)
                    MetadataScope = $metadataScope
                    ContentScope = $contentScope
                })
            }
        }

        $metadataAllowedPlanCount = @(
            $communicationPlans |
                Where-Object { [bool]$_.MetadataScope.Allowed }
        ).Count
        $contentAllowedPlanCount = @(
            $communicationPlans |
                Where-Object { [bool]$_.ContentScope.Allowed }
        ).Count
        if ($metadataAllowedPlanCount -eq 0) {
            [void](Register-SourceCoverage -SourceId 'communications.discovery.metadata' -CollectorId 'Communications' -State 'NotApplicable' -Target 'Supported messaging application roots' -Requested:$true -Required:$false -Discovered 0 -Attempted 1 -Collected 0 -ConsistencyMode 'BoundedRootDiscovery' -Message 'No policy-allowed supported messaging application root was present for the discovered user profiles')
        }
        if ($IncludeSensitiveMessagingData -and ($contentAllowedPlanCount -eq 0)) {
            [void](Register-SourceCoverage -SourceId 'communications.discovery.sensitive' -CollectorId 'CommunicationsSensitive' -State 'NotApplicable' -Target 'Supported sensitive messaging database roots' -Requested:$true -Required:$false -Discovered 0 -Attempted 1 -Collected 0 -ConsistencyMode 'BoundedRootDiscovery' -Message 'No policy-allowed supported sensitive messaging database root was present for the discovered user profiles')
        }

        # Each requested communication layer owns a protected reserve. The sensitive layer is collected first without consuming the metadata reserve; the metadata layer can then consume its own reserve.
        if ($IncludeSensitiveMessagingData) {
            foreach ($communicationPlan in $communicationPlans) {
                if (-not $communicationPlan.ContentScope.Allowed) {
                    continue
                }
                $contentCutoffUtc = [DateTime]::UtcNow.AddDays(-1 * [int]$communicationPlan.ContentScope.EffectiveLookbackDays)
                [void](Invoke-IsolatedCollectionOperation 'CommunicationsSensitive' $communicationPlan.Path {
                    Copy-SelectedFilesFromTree $communicationPlan.Path (Join-Path $communicationPlan.DestinationRoot 'sensitive_databases') 'CommunicationsSensitive' $sensitiveMessageExtensions $sensitiveMessageNames "$($communicationPlan.App) optional sensitive message/database artifact" 8 2000 $contentCutoffUtc (512MB) @('MANIFEST-')
                })
                $sdkIndex = 0
                foreach ($sdkStorageRoot in @($communicationPlan.SdkStorageRoots)) {
                    $sdkIndex++
                    $sdkDestination = Join-Path $communicationPlan.DestinationRoot ("sdk_storage_{0:D2}" -f $sdkIndex)
                    [void](Invoke-IsolatedCollectionOperation 'CommunicationsSensitive' $sdkStorageRoot {
                        Copy-SelectedFilesFromTree $sdkStorageRoot (Join-Path $sdkDestination 'sensitive_storage') 'CommunicationsSensitive' $sensitiveMessageExtensions $sensitiveMessageNames 'Feishu/Lark sdk_storage optional sensitive databases and LevelDB state' 8 2000 $contentCutoffUtc (512MB) @('MANIFEST-')
                    })
                }
            }
        }
        $script:SensitiveCommunicationsCollectionCompleted = $true

        foreach ($communicationPlan in $communicationPlans) {
            if (-not $communicationPlan.MetadataScope.Allowed) {
                continue
            }
            $metadataCutoffUtc = [DateTime]::UtcNow.AddDays(-1 * [int]$communicationPlan.MetadataScope.EffectiveLookbackDays)
            [void](Invoke-IsolatedCollectionOperation 'Communications' $communicationPlan.Path {
                Write-DirectoryInventory $communicationPlan.Path (Join-Path $communicationPlan.DestinationRoot 'inventory_recent.tsv') 8 25000 $metadataCutoffUtc 'Communications'
                Copy-SelectedFilesFromTree $communicationPlan.Path (Join-Path $communicationPlan.DestinationRoot 'delivered_candidates') 'Communications' $messageCandidateExtensions @() "$($communicationPlan.App) recent delivered candidate" 8 1000 $metadataCutoffUtc (350MB) @() $communicationRuntimeExclusions -UseBalancedRiskSelection
                Copy-SelectedFilesFromTree $communicationPlan.Path (Join-Path $communicationPlan.DestinationRoot 'logs_and_metadata') 'Communications' $messageMetadataExtensions @() "$($communicationPlan.App) logs/configuration" 8 1000 $metadataCutoffUtc (200MB) @() $communicationRuntimeExclusions
            })

            $sdkIndex = 0
            foreach ($sdkStorageRoot in @($communicationPlan.SdkStorageRoots)) {
                $sdkIndex++
                $sdkDestination = Join-Path $communicationPlan.DestinationRoot ("sdk_storage_{0:D2}" -f $sdkIndex)
                [void](Invoke-IsolatedCollectionOperation 'Communications' $sdkStorageRoot {
                    Write-DirectoryInventory $sdkStorageRoot (Join-Path $sdkDestination 'inventory_recent.tsv') 8 15000 $metadataCutoffUtc 'Communications'
                    Copy-SelectedFilesFromTree $sdkStorageRoot (Join-Path $sdkDestination 'logs_and_delivery') 'Communications' ($messageMetadataExtensions + $messageCandidateExtensions) @() 'Feishu/Lark sdk_storage logs and delivery artifacts' 8 1000 $metadataCutoffUtc (250MB) @() $communicationRuntimeExclusions -UseBalancedRiskSelection
                })
            }
        }
    }

    $script:CommunicationsCollectionCompleted = $true
    $script:SensitiveCommunicationsCollectionCompleted = $true

    Invoke-CollectionStage 'Final volatile state' {
        $finalProcesses = @(Invoke-SafeArrayQuery 'FinalVolatile' 'Win32_Process' {
            Get-CimInstance -ClassName Win32_Process |
                Select-Object ProcessId, ParentProcessId, Name, ExecutablePath,
                    CommandLine, CreationDate, SessionId, HandleCount,
                    ThreadCount, WorkingSetSize, VirtualSize
        })
        Export-CsvArtifact '01_Volatile\final_processes.csv' $finalProcesses 'VolatileCore' 'Final Win32_Process snapshot after disk artifact collection'

        $finalProcessById = @{}
        foreach ($processRecord in $finalProcesses) {
            $finalProcessById[[int]$processRecord.ProcessId] = $processRecord
        }

        $finalTcp = @()
        if (Get-Command -Name Get-NetTCPConnection -ErrorAction SilentlyContinue) {
            $finalTcp = @(Invoke-SafeArrayQuery 'FinalVolatile' 'Get-NetTCPConnection' {
                Get-NetTCPConnection |
                    ForEach-Object {
                        $owner = $null
                        if ($finalProcessById.ContainsKey([int]$_.OwningProcess)) {
                            $owner = $finalProcessById[[int]$_.OwningProcess]
                        }
                        [PSCustomObject]@{
                            State = $_.State
                            LocalAddress = $_.LocalAddress
                            LocalPort = $_.LocalPort
                            RemoteAddress = $_.RemoteAddress
                            RemotePort = $_.RemotePort
                            OwningProcess = $_.OwningProcess
                            ProcessName = if ($null -ne $owner) { $owner.Name } else { '' }
                            ExecutablePath = if ($null -ne $owner) { $owner.ExecutablePath } else { '' }
                            CommandLine = if ($null -ne $owner) { $owner.CommandLine } else { '' }
                            CreationTime = $_.CreationTime
                        }
                    }
            })
            Export-CsvArtifact '01_Volatile\final_tcp_connections.csv' $finalTcp 'VolatileCore' 'Final TCP endpoint snapshot with process mapping'
        }
        if (Get-Command -Name Get-NetUDPEndpoint -ErrorAction SilentlyContinue) {
            $finalUdp = @(Invoke-SafeArrayQuery 'FinalVolatile' 'Get-NetUDPEndpoint' {
                Get-NetUDPEndpoint |
                    Select-Object LocalAddress, LocalPort, OwningProcess, CreationTime
            })
            Export-CsvArtifact '01_Volatile\final_udp_endpoints.csv' $finalUdp 'VolatileCore' 'Final UDP endpoint snapshot'
        }
        Invoke-NativeTextCapture (Join-Path $script:System32Path 'netstat.exe') @('-ano') '01_Volatile\final_netstat_ano.txt' 'VolatileCore' 45 'Final native network endpoint snapshot'

        foreach ($connection in $finalTcp) {
            $matchedIndicator = Get-NetworkIndicatorMatch ([string]$connection.RemoteAddress) ([int]$connection.RemotePort)
            if (-not [string]::IsNullOrWhiteSpace($matchedIndicator)) {
                Write-IndicatorMatch `
                    -IndicatorValue $matchedIndicator `
                    -Source 'FinalTcpConnection' `
                    -Context ('Observed={0}:{1}; PID={2}; Process={3}; Path={4}; State={5}' -f $connection.RemoteAddress, $connection.RemotePort, $connection.OwningProcess, $connection.ProcessName, $connection.ExecutablePath, $connection.State)
            }
        }
        $script:CriticalCollectionCompleted = $true
    }

    Invoke-CollectionStage 'Offline indicator matching within small text artifacts' {
        if ($script:CaseIndicators.Count -eq 0) {
            Write-SkippedArtifact 'IndicatorMatching' 'Offline text matching' 0 'No operator-supplied indicators; generic evidence collection remains complete'
            return
        }
        if ($script:HashIndicatorKeys.Count -gt 0) {
            foreach ($relativePathKey in $script:CollectedHashes.Keys) {
                $collectedHash = ([string]$script:CollectedHashes[$relativePathKey]).ToLowerInvariant()
                if ($script:HashIndicatorKeys.ContainsKey($collectedHash)) {
                    Write-IndicatorMatch `
                        -IndicatorValue ([string]$script:HashIndicatorKeys[$collectedHash]) `
                        -Source 'CollectedEvidenceHash' `
                        -Context ('RelativePath={0}; SHA256={1}' -f $relativePathKey, $collectedHash.ToUpperInvariant())
                }
            }
        }
        $indicatorPatternList = New-Object 'System.Collections.Generic.List[string]'
        foreach ($indicatorRecord in $script:CaseIndicators) {
            $value = ([string]$indicatorRecord.Value).Trim()
            if (-not [string]::IsNullOrWhiteSpace($value)) {
                $indicatorPatternList.Add($value)
            }
            if (([string]$indicatorRecord.Type -ieq 'ip_port') -and
                ($value -match '^(?<address>\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$')) {
                $indicatorPatternList.Add($Matches.address)
            }
            elseif (([string]$indicatorRecord.Type -ieq 'domain') -and $value.StartsWith('www.', [StringComparison]::OrdinalIgnoreCase)) {
                $indicatorPatternList.Add($value.Substring(4))
            }
        }
        $indicatorPatterns = @($indicatorPatternList | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
        $textExtensions = @('.txt', '.csv', '.tsv', '.json', '.xml', '.reg', '.log', '.ini', '.conf', '.config')
        $matchCount = 0
        $stagingFiles = Get-BoundedFileList $script:StagingRoot 12 50000 10000 $null 200000 $false
        foreach ($stagingFile in $stagingFiles) {
            if ($matchCount -ge 5000) {
                Write-SkippedArtifact 'IndicatorMatching' $script:StagingRoot 0 'Indicator text matches bounded at 5000'
                break
            }
            $relativePath = Get-RelativePathFromRoot $script:StagingRoot $stagingFile.FullName
            if ($relativePath -like '00_Metadata\*' -or $relativePath -like '99_Logs\*') {
                continue
            }
            if ($stagingFile.Length -gt 20MB -or ($textExtensions -notcontains $stagingFile.Extension.ToLowerInvariant())) {
                continue
            }
            try {
                $remainingMatches = 5000 - $matchCount
                $textMatches = @(
                    Select-String -LiteralPath $stagingFile.FullName -Pattern $indicatorPatterns -SimpleMatch -ErrorAction Stop |
                        Select-Object -First $remainingMatches
                )
                foreach ($match in $textMatches) {
                    $matchedIndicator = ''
                    foreach ($indicatorPattern in $indicatorPatterns) {
                        if ($match.Line.IndexOf($indicatorPattern, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                            $matchedIndicator = $indicatorPattern
                            break
                        }
                    }
                    Write-IndicatorMatch `
                        -IndicatorValue $matchedIndicator `
                        -Source $relativePath `
                        -Context ("Line={0}; Text={1}" -f $match.LineNumber, $match.Line)
                    $matchCount++
                    if ($matchCount -ge 5000) {
                        break
                    }
                }
            }
            catch {
                Write-CollectionError 'IndicatorMatching' $stagingFile.FullName $_ -MarksPartial:$false
            }
        }
    } $false

    Invoke-CollectionStage 'Collection summary' {
        Remove-CollectorShadowCopies
        $collectionEndPreviewLocal = Get-Date
        $collectionEndPreviewUtc = $collectionEndPreviewLocal.ToUniversalTime()
        $vssSnapshotCount = @(
            $script:ShadowCopies.Values |
                Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_.ShadowId) }
        ).Count
        $categorySummary = foreach ($categoryName in ($script:CategoryBytes.Keys | Sort-Object)) {
            [PSCustomObject]@{
                Category = $categoryName
                Bytes = [int64]$script:CategoryBytes[$categoryName]
                MiB = [Math]::Round(([int64]$script:CategoryBytes[$categoryName] / 1MB), 2)
            }
        }
        Export-CsvArtifact '00_Metadata\category_size_summary.csv' @($categorySummary) 'Metadata' 'Uncompressed collected bytes by category before packaging'
        Export-CsvArtifact '00_Metadata\selection_coverage.csv' $script:SelectionCoverageRows.ToArray() 'Metadata' 'Per-root enumeration, prioritization, uncertainty reserve, and bounded-copy coverage'
        Export-CsvArtifact '00_Metadata\stage_results.csv' $script:StageResults.ToArray() 'Metadata' 'Structured stage outcomes before the summary stage'
        Export-CsvArtifact '00_Metadata\operation_results.csv' $script:OperationResults.ToArray() 'Metadata' 'Structured isolated-operation outcomes and failure classes'
        $sensitiveScopeResults = @(Get-SensitiveScopeReconciliationRows)
        Export-CsvArtifact '00_Metadata\sensitive_scope_results.csv' $sensitiveScopeResults 'Metadata' 'Requested versus allowed versus collected reconciliation for every sensitive user/application/data-class scope'
        $sensitiveScopeDocument = [ordered]@{
            schemaVersion = '1.0.0'
            runId = $script:RunId
            generatedUtc = [DateTime]::UtcNow.ToString('o')
            policy = [ordered]@{
                policyId = $script:SensitiveDataPolicy.PolicyId
                sha256 = $script:SensitiveDataPolicy.SHA256
            }
            scopes = $sensitiveScopeResults
        }
        $sensitiveScopeJsonPath = Get-StagingDestination '00_Metadata\sensitive_scope_results.json'
        [void](Write-WinIRAtomicJson -Path $sensitiveScopeJsonPath -InputObject $sensitiveScopeDocument -Depth 12)
        [void](Register-GeneratedFile $sensitiveScopeJsonPath 'Metadata' 'Machine-readable sensitive-data request/result reconciliation v1')
        if (@($sensitiveScopeResults | Where-Object { $_.Outcome -eq 'POLICY_VIOLATION' }).Count -gt 0) {
            throw 'Sensitive-data policy reconciliation detected collected files outside an allowed scope.'
        }
        $configuredEventQueries = @(Get-WinIREventProfileQueries -EventProfile $script:EventProfile)
        $eventQueryAttempts = @($script:EventQueryRows.ToArray())
        $eventQueryCoverage = @(Resolve-WinIREventQueryCoverage -ConfiguredQueries $configuredEventQueries -Attempts $eventQueryAttempts)
        $script:EventQueryCoverage = $eventQueryCoverage
        foreach ($eventQueryResult in $eventQueryCoverage) {
            [void](Register-SourceCoverage `
                -SourceId (Get-WinIRStableId 'source' ("event-query|{0}|{1}" -f $eventQueryResult.QueryId, $eventQueryResult.OutputName) 24) `
                -CollectorId 'eventlogs.highvalue' `
                -State ([string]$eventQueryResult.State) `
                -Target ("{0}::{1}" -f $eventQueryResult.Channel, $eventQueryResult.QueryId) `
                -Required:([bool]$eventQueryResult.Required) `
                -Discovered $(if ($eventQueryResult.AttemptCount -gt 0) { 1 } else { 0 }) `
                -Attempted $(if ($eventQueryResult.AttemptCount -gt 0) { 1 } else { 0 }) `
                -Collected ([int]$eventQueryResult.CollectedAttemptCount) `
                -Bytes ([int64]$eventQueryResult.Bytes) `
                -ConsistencyMode 'EventQueryProfile/1.0.0' `
                -Message ([string]$eventQueryResult.Message))
            if ([bool]$eventQueryResult.Required -and
                ([string]$eventQueryResult.State -in @('Unavailable', 'Bounded', 'Failed', 'NotRequested'))) {
                $script:PartialCollection = $true
            }
            elseif ((-not [bool]$eventQueryResult.Required) -and ([string]$eventQueryResult.State -eq 'Bounded')) {
                $script:RequestedOptionalBounds = $true
            }
        }
        Export-CsvArtifact '06_EventLogs\event_query_attempts.csv' $eventQueryAttempts 'Metadata' 'Append-only event query attempts with stable profile query identities and XPath hashes'
        Export-CsvArtifact '06_EventLogs\event_query_coverage.csv' $eventQueryCoverage 'Metadata' 'One conservative terminal coverage result for every query configured by the selected event profile'
        $eventQueryCoverageDocument = [ordered]@{
            schemaVersion = '1.0.0'
            runId = $script:RunId
            generatedUtc = [DateTime]::UtcNow.ToString('o')
            profile = [ordered]@{
                profileId = $script:EventProfile.ProfileId
                profileName = $script:EventProfile.ProfileName
                sha256 = $script:EventProfile.SHA256
                configuredQueryCount = $configuredEventQueries.Count
            }
            queries = $eventQueryCoverage
            attempts = $eventQueryAttempts
        }
        $eventQueryCoverageJsonPath = Get-StagingDestination '00_Metadata\event_query_coverage.json'
        [void](Write-WinIRAtomicJson -Path $eventQueryCoverageJsonPath -InputObject $eventQueryCoverageDocument -Depth 12)
        [void](Register-GeneratedFile $eventQueryCoverageJsonPath 'Metadata' 'Machine-readable configured event-query coverage and attempt ledger v1')
        $collectionObjectiveRows = @(Get-CollectionObjectiveRows)
        $script:CollectionObjectiveRows = $collectionObjectiveRows
        if (@(
            $collectionObjectiveRows |
                Where-Object { ($_.Priority -eq 'P0') -and ($_.Status -in @('Partial', 'Missing')) }
        ).Count -gt 0) {
            $script:PartialCollection = $true
        }
        Export-CsvArtifact '00_Metadata\collection_objectives.csv' $collectionObjectiveRows 'Metadata' 'Evidence objectives, collection status, and analytical impact of missing evidence'
        $sourceCoverageRows = @(Get-SourceCoverageRows)
        $script:SourceCoverageSnapshot = $sourceCoverageRows
        Export-CsvArtifact '00_Metadata\source_coverage.csv' $sourceCoverageRows 'Metadata' 'Canonical final source-level coverage states; Success is derived from these rows'
        Export-CsvArtifact '00_Metadata\source_coverage_events.csv' $script:CoverageEventRows.ToArray() 'Metadata' 'Append-only source coverage transition history'
        $coverageDocument = [ordered]@{
            schemaVersion = '1.0.0'
            scope = 'AcquisitionPrePackage'
            runId = ('{0}_{1}_{2}_{3}' -f $safeCaseId, $safeComputerName, $runStamp, $runNonce)
            generatedUtc = [DateTime]::UtcNow.ToString('o')
            states = @('Collected', 'Empty', 'Unavailable', 'Bounded', 'Failed', 'NotApplicable', 'NotRequested')
            sources = $sourceCoverageRows
            objectives = $collectionObjectiveRows
        } | ConvertTo-Json -Depth 8
        $coverageJsonPath = Get-StagingDestination '00_Metadata\coverage.json'
        [IO.File]::WriteAllText($coverageJsonPath, $coverageDocument, $utf8Bom)
        [void](Register-GeneratedFile $coverageJsonPath 'Metadata' 'Machine-readable source coverage and objective aggregation protocol v1')
        $artifactSetDocument = [ordered]@{
            schemaVersion = '1.0.0'
            runId = $script:RunId
            generatedUtc = [DateTime]::UtcNow.ToString('o')
            sets = $script:ArtifactSetRows.ToArray()
        } | ConvertTo-Json -Depth 10
        $artifactSetJsonPath = Get-StagingDestination '00_Metadata\artifact_sets.json'
        [IO.File]::WriteAllText($artifactSetJsonPath, $artifactSetDocument, $utf8Bom)
        [void](Register-GeneratedFile $artifactSetJsonPath 'Metadata' 'Machine-readable logical artifact-set consistency ledger v1')
        $candidatePolicyPackageRelativePath = '00_Metadata\Policies\candidate-policy.json'
        if (-not [string]::IsNullOrWhiteSpace($script:CandidatePolicySourcePath)) {
            $collectedPolicyPath = Copy-ForensicFile -SourcePath $script:CandidatePolicySourcePath -DestinationRelativePath $candidatePolicyPackageRelativePath -Category 'Metadata' -Notes 'Exact candidate policy used for this acquisition' -AffectsCompleteness $true
            if ([string]::IsNullOrWhiteSpace([string]$collectedPolicyPath)) {
                throw 'The candidate policy could not be preserved in the evidence package.'
            }
        }
        else {
            $candidatePolicyPackagePath = Get-StagingDestination $candidatePolicyPackageRelativePath
            $candidatePolicyDirectory = Split-Path -Parent $candidatePolicyPackagePath
            if (-not (Test-Path -LiteralPath $candidatePolicyDirectory -PathType Container)) {
                New-Item -ItemType Directory -Path $candidatePolicyDirectory -Force | Out-Null
            }
            [IO.File]::WriteAllText($candidatePolicyPackagePath, $script:CandidatePolicy.CanonicalJson, $utf8NoBom)
            [void](Register-GeneratedFile $candidatePolicyPackagePath 'Metadata' 'Candidate policy embedded in the single-file collector build')
        }
        $packagedCandidatePolicyPath = Join-Path $script:StagingRoot $candidatePolicyPackageRelativePath
        $packagedCandidatePolicyHash = (Get-FileHash -LiteralPath $packagedCandidatePolicyPath -Algorithm SHA256).Hash
        if ($packagedCandidatePolicyHash -ne $script:CandidatePolicy.SHA256) {
            throw 'The packaged candidate policy hash differs from the policy used during collection.'
        }
        if (-not [string]::IsNullOrWhiteSpace($CandidatePolicySignaturePath)) {
            [void](Copy-ForensicFile -SourcePath $CandidatePolicySignaturePath -DestinationRelativePath '00_Metadata\Policies\candidate-policy.json.p7s' -Category 'Metadata' -Notes 'Detached CMS signature supplied for the custom candidate policy' -AffectsCompleteness $true)
        }
        $sensitivePolicyPackageRelativePath = '00_Metadata\Policies\sensitive-data-policy.json'
        if (-not [string]::IsNullOrWhiteSpace($script:SensitiveDataPolicySourcePath)) {
            $collectedSensitivePolicyPath = Copy-ForensicFile -SourcePath $script:SensitiveDataPolicySourcePath -DestinationRelativePath $sensitivePolicyPackageRelativePath -Category 'Metadata' -Notes 'Exact sensitive-data scope policy used for this acquisition' -AffectsCompleteness $true
            if ([string]::IsNullOrWhiteSpace([string]$collectedSensitivePolicyPath)) {
                throw 'The sensitive-data policy could not be preserved in the evidence package.'
            }
        }
        else {
            $sensitivePolicyPackagePath = Get-StagingDestination $sensitivePolicyPackageRelativePath
            $sensitivePolicyDirectory = Split-Path -Parent $sensitivePolicyPackagePath
            if (-not (Test-Path -LiteralPath $sensitivePolicyDirectory -PathType Container)) {
                New-Item -ItemType Directory -Path $sensitivePolicyDirectory -Force | Out-Null
            }
            [IO.File]::WriteAllText($sensitivePolicyPackagePath, $script:SensitiveDataPolicy.CanonicalJson, $utf8NoBom)
            [void](Register-GeneratedFile $sensitivePolicyPackagePath 'Metadata' 'Sensitive-data policy embedded in the single-file collector build')
        }
        $packagedSensitivePolicyPath = Join-Path $script:StagingRoot $sensitivePolicyPackageRelativePath
        $packagedSensitivePolicyHash = (Get-FileHash -LiteralPath $packagedSensitivePolicyPath -Algorithm SHA256).Hash
        if ($packagedSensitivePolicyHash -ne $script:SensitiveDataPolicy.SHA256) {
            throw 'The packaged sensitive-data policy hash differs from the policy used during collection.'
        }
        if (-not [string]::IsNullOrWhiteSpace($SensitiveDataPolicySignaturePath)) {
            [void](Copy-ForensicFile -SourcePath $SensitiveDataPolicySignaturePath -DestinationRelativePath '00_Metadata\Policies\sensitive-data-policy.json.p7s' -Category 'Metadata' -Notes 'Detached CMS signature supplied for the custom sensitive-data policy' -AffectsCompleteness $true)
        }
        $eventProfilePackageRelativePath = '00_Metadata\Policies\event-profile.json'
        if (-not [string]::IsNullOrWhiteSpace($script:EventProfileSourcePath)) {
            $collectedEventProfilePath = Copy-ForensicFile -SourcePath $script:EventProfileSourcePath -DestinationRelativePath $eventProfilePackageRelativePath -Category 'Metadata' -Notes 'Exact versioned event profile used for this acquisition' -AffectsCompleteness $true
            if ([string]::IsNullOrWhiteSpace([string]$collectedEventProfilePath)) {
                throw 'The event profile could not be preserved in the evidence package.'
            }
        }
        else {
            $eventProfilePackagePath = Get-StagingDestination $eventProfilePackageRelativePath
            $eventProfilePackageDirectory = Split-Path -Parent $eventProfilePackagePath
            if (-not (Test-Path -LiteralPath $eventProfilePackageDirectory -PathType Container)) {
                New-Item -ItemType Directory -Path $eventProfilePackageDirectory -Force | Out-Null
            }
            [IO.File]::WriteAllText($eventProfilePackagePath, $script:EventProfile.CanonicalJson, $utf8NoBom)
            [void](Register-GeneratedFile $eventProfilePackagePath 'Metadata' 'Versioned event profile embedded in the single-file collector build')
        }
        $packagedEventProfilePath = Join-Path $script:StagingRoot $eventProfilePackageRelativePath
        $packagedEventProfileHash = (Get-FileHash -LiteralPath $packagedEventProfilePath -Algorithm SHA256).Hash
        if ($packagedEventProfileHash -ne $script:EventProfile.SHA256) {
            throw 'The packaged event profile hash differs from the profile used during collection.'
        }
        if (-not [string]::IsNullOrWhiteSpace($EventProfileSignaturePath)) {
            [void](Copy-ForensicFile -SourcePath $EventProfileSignaturePath -DestinationRelativePath '00_Metadata\Policies\event-profile.json.p7s' -Category 'Metadata' -Notes 'Detached CMS signature supplied for the custom event profile' -AffectsCompleteness $true)
        }
        $packageDescriptor = [ordered]@{
            schemaVersion = '1.0.0'
            packageFormat = 'WinIR Evidence Package'
            runId = ('{0}_{1}_{2}_{3}' -f $safeCaseId, $safeComputerName, $runStamp, $runNonce)
            collector = [ordered]@{
                version = $CollectorVersion
                sourceCommit = $CollectorSourceCommit
            }
            statusScopes = [ordered]@{
                coverage = 'AcquisitionPrePackage'
                final = 'ExternalReceiptAfterPackageVerification'
            }
            paths = [ordered]@{
                checkpoint = '.winir_checkpoint.json'
                capabilityMatrix = '00_Metadata/capability_matrix.json'
                collectorContracts = '00_Metadata/collector_contracts.json'
                coverage = '00_Metadata/coverage.json'
                artifactSets = '00_Metadata/artifact_sets.json'
                candidatePolicy = '00_Metadata/Policies/candidate-policy.json'
                sensitiveDataPolicy = '00_Metadata/Policies/sensitive-data-policy.json'
                sensitiveScopeResults = '00_Metadata/sensitive_scope_results.json'
                eventProfile = '00_Metadata/Policies/event-profile.json'
                eventQueryCoverage = '00_Metadata/event_query_coverage.json'
                protocolCompatibility = '00_Metadata/Schemas/protocol-compatibility-v1.json'
                manifest = '99_Logs/evidence_manifest.tsv'
                hashCatalog = '00_Metadata/package_file_hashes.tsv'
            }
            policy = [ordered]@{
                policyId = $script:CandidatePolicy.PolicyId
                profile = $script:CandidatePolicy.ProfileName
                sha256 = $script:CandidatePolicy.SHA256
                signatureStatus = if ($null -ne $script:CandidatePolicySignatureVerification) { 'VALID_TRUSTED_CMS' } elseif ($AllowUnsignedCustomPolicy) { 'UNSIGNED_CUSTOM_EXCEPTION' } else { 'BUILT_IN_RELEASE_POLICY' }
                signerThumbprint = if ($null -ne $script:CandidatePolicySignatureVerification) { $script:CandidatePolicySignatureVerification.SignerThumbprint } else { '' }
            }
            sensitiveDataPolicy = [ordered]@{
                policyId = $script:SensitiveDataPolicy.PolicyId
                sha256 = $script:SensitiveDataPolicy.SHA256
                signatureStatus = if ($null -ne $script:SensitiveDataPolicySignatureVerification) { 'VALID_TRUSTED_CMS' } elseif ($AllowUnsignedSensitiveDataPolicy) { 'UNSIGNED_CUSTOM_EXCEPTION' } else { 'BUILT_IN_RELEASE_POLICY' }
                signerThumbprint = if ($null -ne $script:SensitiveDataPolicySignatureVerification) { $script:SensitiveDataPolicySignatureVerification.SignerThumbprint } else { '' }
            }
            eventProfile = [ordered]@{
                profileId = $script:EventProfile.ProfileId
                profile = $script:EventProfile.ProfileName
                sha256 = $script:EventProfile.SHA256
                signatureStatus = if ($null -ne $script:EventProfileSignatureVerification) { 'VALID_TRUSTED_CMS' } elseif ($AllowUnsignedEventProfile) { 'UNSIGNED_CUSTOM_EXCEPTION' } else { 'BUILT_IN_RELEASE_POLICY' }
                signerThumbprint = if ($null -ne $script:EventProfileSignatureVerification) { $script:EventProfileSignatureVerification.SignerThumbprint } else { '' }
            }
            integrity = [ordered]@{
                algorithm = 'SHA-256'
                archiveVerification = 'Every ZIP entry is reopened and verified by uncompressed size and SHA-256 before atomic publication'
            }
        } | ConvertTo-Json -Depth 8
        $packageDescriptorPath = Get-StagingDestination '00_Metadata\package.json'
        [IO.File]::WriteAllText($packageDescriptorPath, $packageDescriptor, $utf8Bom)
        [void](Register-GeneratedFile $packageDescriptorPath 'Metadata' 'WinIR Evidence Package protocol descriptor v1')
        foreach ($schemaName in @(
            'artifact-sets.schema.json',
            'capability-matrix.schema.json',
            'candidate-policy.schema.json',
            'checkpoint.schema.json',
            'collector-contracts.schema.json',
            'coverage.schema.json',
            'event-profile.schema.json',
            'event-query-coverage.schema.json',
            'final-receipt.schema.json',
            'package.schema.json',
            'protocol-compatibility.schema.json',
            'protocol-compatibility-v1.json',
            'sensitive-data-policy.schema.json'
        )) {
            $schemaSourcePath = Join-Path $PSScriptRoot (Join-Path 'schemas' $schemaName)
            if (Test-Path -LiteralPath $schemaSourcePath -PathType Leaf) {
                [void](Copy-ForensicFile -SourcePath $schemaSourcePath -DestinationRelativePath (Join-Path '00_Metadata\Schemas' $schemaName) -Category 'Metadata' -Notes 'Package protocol schema shipped with the collector' -AffectsCompleteness $true)
            }
            elseif ($script:EmbeddedSchemaDocuments.ContainsKey($schemaName)) {
                $embeddedSchemaPath = Get-StagingDestination (Join-Path '00_Metadata\Schemas' $schemaName)
                $embeddedSchemaDirectory = Split-Path -Parent $embeddedSchemaPath
                if (-not (Test-Path -LiteralPath $embeddedSchemaDirectory -PathType Container)) {
                    [void][IO.Directory]::CreateDirectory($embeddedSchemaDirectory)
                }
                $embeddedSchemaBytes = [Convert]::FromBase64String([string]$script:EmbeddedSchemaDocuments[$schemaName])
                [IO.File]::WriteAllBytes($embeddedSchemaPath, $embeddedSchemaBytes)
                [void](Register-GeneratedFile $embeddedSchemaPath 'Metadata' 'Package protocol schema embedded in the single-file collector build')
            }
            else {
                throw "Required package schema is unavailable: $schemaName"
            }
        }

        $candidateHashMatchedCount = @(
            $script:FileCandidates.Values |
                Where-Object { $_.HashStatus -eq 'Matched' }
        ).Count
        $candidateHashNotEvaluatedCount = @(
            $script:FileCandidates.Values |
                Where-Object { $_.HashStatus -in @('TooLargeForBoundedHash', 'HashBudgetReached', 'DeadlineReached', 'HashError') }
        ).Count
        $isolatedOperationFailureCount = @(
            $script:OperationResults |
                Where-Object { -not $_.Success }
        ).Count
        $prePackageStatus = Get-WinIRFinalStatus ([bool]($script:PartialCollection -or ($script:CriticalStageFailureCount -gt 0))) ([bool]$script:RequestedOptionalBounds) 'Pending'
        $collectionStatusText = '{0}; package validation is PENDING' -f $prePackageStatus.AcquisitionStatus
        $summary = @"
Acquisition status before final package validation: $collectionStatusText
Authoritative final status: external .receipt.json written only after ZIP validation
Case: $CaseId
Host: $env:COMPUTERNAME
Collector version: $CollectorVersion
Start local: $($CollectionStartLocal.ToString('o'))
End-preview local: $($collectionEndPreviewLocal.ToString('o'))
Start UTC: $($CollectionStartUtc.ToString('o'))
End-preview UTC: $($collectionEndPreviewUtc.ToString('o'))
Elapsed minutes: $([Math]::Round(($collectionEndPreviewUtc - $CollectionStartUtc).TotalMinutes, 2))
Lookback days: $LookbackDays
Per-file limit MiB: $MaxFileMB
Total staging budget MiB: $MaxTotalMB
Configured staging budget MiB: $configuredMaxTotalMB
Registered evidence files: $script:ManifestCount
Skipped artifact records: $script:SkippedCount
Collection error records: $script:ErrorCount
Critical error records: $script:CriticalErrorCount
Non-critical error records: $script:NonCriticalErrorCount
Stage failures: $script:StageFailureCount
Critical stage failures: $script:CriticalStageFailureCount
Non-critical stage failures: $script:NonCriticalStageFailureCount
Isolated operation failures: $isolatedOperationFailureCount
Requested optional bounds observed: $($script:RequestedOptionalBounds)
Candidate file leads: $script:FileLeadCount
File candidates assessed: $script:CandidateTotalCount
File candidates collected: $script:CandidateCollectedCount
Uncertainty-tier candidates collected: $script:CandidateUncertaintyCollectedCount
Metadata-only candidates: $script:CandidateMetadataOnlyCount
Candidates skipped or rejected after ranking: $script:CandidateBudgetSkippedCount
Highest skipped candidate score: $script:CandidateHighestSkippedScore
Candidate hash matches: $candidateHashMatchedCount
Candidates not hash-evaluated due to bounds/errors: $candidateHashNotEvaluatedCount
Indicator match records: $script:IndicatorMatchCount
TSV field truncations: $script:TsvFieldTruncationCount
TSV row truncations: $script:TsvRowTruncationCount
Registered evidence bytes: $script:CollectedBytes
Registered evidence MiB: $([Math]::Round($script:CollectedBytes / 1MB, 2))
Sensitive umbrella requested: $([bool]$IncludeSensitiveArtifacts)
Sensitive registry hives included: $([bool]$IncludeSensitiveRegistryHives)
Messaging artifacts included: $([bool]$script:CollectMessagingArtifacts)
Sensitive messaging databases included: $([bool]$IncludeSensitiveMessagingData)
FAT32 bounded-output mode: $([bool]$fat32BoundedMode)
System-volume low-impact mode: $([bool]$systemVolumeLowImpactMode)
High-impact system-volume override: $([bool]$AllowHighImpactSystemVolumeCollection)
Staging directory name compacted: $([bool]$stagingNameCompacted)
VSS fallback enabled: $($script:VssFallbackEnabled)
Collector VSS snapshots created: $vssSnapshotCount
VSS cleanup warning: $($script:CleanupWarning)

Interpretation cautions:
- An indicator hit in this package is an investigative lead, not automatic proof of compromise.
- Absence of an indicator hit does not prove absence of compromise; volatile state, persistence, execution history, and timeline evidence still require review.
- Memory-only, kernel-level, or overwritten activity can require professional
  memory acquisition or offline disk imaging even when no indicator matches.
- Files over $MaxFileMB MiB are intentionally not copied or hashed. Review the
  skipped and file-lead tables for their paths, sizes, and timestamps.
- Active databases use shared-read, ESE, then VSS fallback. Multi-file database
  sets may still not be transactionally consistent; review manifest copy notes.
- TSV/CSV values preserve attacker-controlled text. Open them with spreadsheet
  formula execution disabled, or inspect them first as plain text.
- Correlate this host timeline with firewall, AC, MSS, and network-access-control
  timestamps before identifying the initial access path or patient zero.
"@
        $summaryPath = Get-StagingDestination '00_Metadata\collection_summary.txt'
        [IO.File]::WriteAllText($summaryPath, $summary, $utf8Bom)
        [void](Register-GeneratedFile $summaryPath 'Metadata' 'Collection result and interpretation cautions')
    }
}
catch {
    $collectionFatalError = $_
    Write-CollectionError 'TopLevel' 'Unhandled collection exception' $_
    Write-Log "Unhandled collection exception; packaging partial evidence: $($_.Exception.Message)" 'ERROR'
}
finally {
    try {
        Remove-CollectorShadowCopies
    }
    catch {
        Write-Log "Final VSS cleanup failed: $($_.Exception.Message)" 'ERROR'
        $script:CleanupWarning = $true
        $script:PartialCollection = $true
    }
    try {
        Write-Log "Evidence acquisition phase ended at $((Get-Date).ToString('o')) system local time."
    }
    catch {
        Write-Verbose ("Final acquisition log message could not be written; finalization continues: {0}" -f $_.Exception.Message)
    }
    try {
        if (($null -eq $collectionFatalError) -and (-not (Test-CollectionDeadline))) {
            Save-CollectionCheckpoint -Status 'AcquisitionComplete'
        }
        else {
            $interruptionDocument = [ordered]@{
                schemaVersion = '1.0.0'
                runId = $script:RunId
                observedUtc = [DateTime]::UtcNow.ToString('o')
                lastCommittedCheckpointSequence = $script:CheckpointSequence
                reason = if ($null -ne $collectionFatalError) { $collectionFatalError.Exception.Message } else { 'Collection deadline reached' }
                resumeFrom = $script:StagingRoot
            }
            [void](Write-WinIRAtomicJson -Path (Join-Path $script:StagingRoot '.winir_interruption.json') -InputObject $interruptionDocument -Depth 8)
        }
    }
    catch {
        $script:PartialCollection = $true
        Write-Host ("WARNING: final checkpoint state could not be persisted: {0}" -f $_.Exception.Message)
    }
    Close-CollectorWriters
}

if ($script:NativeTerminationFailure) {
    throw "A collector-owned native child process could not be terminated. Packaging is refused because staging may still be changing. Staging retained at: $stagingRoot"
}

function Get-StreamSha256 {
    param(
        [Parameter(Mandatory = $true)]
        [IO.Stream]$Stream
    )

    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha256.ComputeHash($Stream)
        return (($hashBytes | ForEach-Object { $_.ToString('x2') }) -join '').ToUpperInvariant()
    }
    finally {
        $sha256.Dispose()
    }
}

function Get-StagingFiles {
    $files = New-Object 'System.Collections.Generic.List[IO.FileInfo]'
    $queue = New-Object 'System.Collections.Generic.Queue[string]'
    $queue.Enqueue($script:StagingRoot)
    $directoryCount = 0
    $examinedCount = 0
    while ($queue.Count -gt 0) {
        $directoryPath = $queue.Dequeue()
        $directoryCount++
        if ($directoryCount -gt 20000) {
            throw 'Final staging enumeration exceeded 20,000 directories.'
        }
        $directoryInfo = Get-Item -LiteralPath $directoryPath -Force
        if (($directoryInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Reparse-point directory appeared inside staging: $directoryPath"
        }
        foreach ($filePath in [IO.Directory]::EnumerateFiles($directoryPath)) {
            $examinedCount++
            if ($examinedCount -gt 100000) {
                throw 'Final staging enumeration exceeded 100,000 files.'
            }
            $fileInfo = New-Object IO.FileInfo($filePath)
            if (($fileInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Reparse-point file appeared inside staging: $filePath"
            }
            $files.Add($fileInfo)
        }
        foreach ($childPath in [IO.Directory]::EnumerateDirectories($directoryPath)) {
            $childInfo = New-Object IO.DirectoryInfo($childPath)
            if (($childInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Reparse-point directory appeared inside staging: $childPath"
            }
            $queue.Enqueue($childInfo.FullName)
        }
    }
    return $files
}

function Test-SafeStagingCleanupTarget {
    $resolvedStagingBase = [IO.Path]::GetFullPath($stagingBase).TrimEnd('\')
    $resolvedStagingRoot = [IO.Path]::GetFullPath($script:StagingRoot).TrimEnd('\')
    if ((-not (Test-LocalEvidencePath $resolvedStagingBase)) -or
        (-not (Test-LocalEvidencePath $resolvedStagingRoot))) {
        return $false
    }
    if (-not $resolvedStagingRoot.StartsWith(($resolvedStagingBase + '\'), [StringComparison]::OrdinalIgnoreCase)) {
        return $false
    }
    if ($resolvedStagingRoot -eq $resolvedStagingBase) {
        return $false
    }
    if (-not (Test-Path -LiteralPath $stagingMarkerPath -PathType Leaf)) {
        return $false
    }
    try {
        $markerContent = [IO.File]::ReadAllText($stagingMarkerPath)
        if ($markerContent -notmatch [Regex]::Escape("Nonce=$runNonce")) {
            return $false
        }
    }
    catch {
        return $false
    }
    return $true
}

$postEnforcementPath = Join-Path $stagingRoot '99_Logs\post_collection_enforcement.tsv'
$postEnforcementWriter = New-Object IO.StreamWriter($postEnforcementPath, $false, $utf8Bom)
$postEnforcementWriter.WriteLine("ObservedUtc`tPath`tSizeBytes`tAction`tReason")
$postEnforcementWriter.AutoFlush = $true

try {
    # Final validation is read-only. Nothing already manifested is silently removed here; an invariant failure keeps staging for examination.
    foreach ($registeredKey in $script:RegisteredDestinations.Keys) {
        $registeredRecord = $script:RegisteredDestinations[$registeredKey]
        if (-not (Test-Path -LiteralPath $registeredRecord.FullPath -PathType Leaf)) {
            Write-TsvLine $postEnforcementWriter @(
                [DateTime]::UtcNow.ToString('o'),
                (Get-RelativePathFromRoot $script:StagingRoot $registeredRecord.FullPath),
                $registeredRecord.SizeBytes,
                'MissingBeforePackaging',
                'A previously manifested file disappeared before packaging; possible AV action, concurrent change, or tampering'
            )
            $script:FinalMissingCount++
            $script:PartialCollection = $true
            continue
        }
        $currentRegisteredLength = [int64](Get-Item -LiteralPath $registeredRecord.FullPath -Force).Length
        if ($currentRegisteredLength -ne [int64]$registeredRecord.SizeBytes) {
            Write-TsvLine $postEnforcementWriter @(
                [DateTime]::UtcNow.ToString('o'),
                (Get-RelativePathFromRoot $script:StagingRoot $registeredRecord.FullPath),
                $currentRegisteredLength,
                'SizeChangedBeforePackaging',
                ("Manifested size was {0}; possible concurrent change or tampering" -f $registeredRecord.SizeBytes)
            )
            $script:FinalChangedCount++
            $script:PartialCollection = $true
        }
    }
    foreach ($stagingFile in @(Get-StagingFiles)) {
        if ($stagingFile.Length -gt $script:MaxFileBytes) {
            $relativePath = Get-RelativePathFromRoot $script:StagingRoot $stagingFile.FullName
            Write-TsvLine $postEnforcementWriter @(
                [DateTime]::UtcNow.ToString('o'),
                $relativePath,
                $stagingFile.Length,
                'PackagingRefused',
                'Exceeded hard per-file limit during final validation; staging retained'
            )
            throw "Final staging file exceeds MaxFileMB: $relativePath"
        }
    }

    $allStagingFiles = @(Get-StagingFiles)
    $actualTotalBytes = [int64](($allStagingFiles | Measure-Object -Property Length -Sum).Sum)
    if ($actualTotalBytes -gt $script:HardMaxTotalBytes) {
        Write-TsvLine $postEnforcementWriter @(
            [DateTime]::UtcNow.ToString('o'),
            '[staging]',
            $actualTotalBytes,
            'PackagingRefused',
            'Final total exceeds MaxTotalMB; staging retained without manifest-changing trimming'
        )
        throw "Final staging size exceeds MaxTotalMB; no evidence was trimmed."
    }
}
finally {
    $postEnforcementWriter.Dispose()
}

# Build a final hash catalog after all size enforcement. The catalog intentionally does not contain a hash of itself; it is independently hashed and verified as a ZIP entry below.
$packageHashCatalogPath = Join-Path $stagingRoot '00_Metadata\package_file_hashes.tsv'
$hashReconciliationPath = Join-Path $stagingRoot '00_Metadata\manifest_hash_reconciliation.tsv'
$finalizationStatusPath = Join-Path $stagingRoot '00_Metadata\finalization_status.txt'
$catalogWriter = New-Object IO.StreamWriter($packageHashCatalogPath, $false, $utf8Bom)
$catalogWriter.WriteLine("RelativePath`tSizeBytes`tSHA256")
$catalogWriter.AutoFlush = $true
$reconciliationWriter = New-Object IO.StreamWriter($hashReconciliationPath, $false, $utf8Bom)
$reconciliationWriter.WriteLine("RelativePath`tManifestSHA256`tFinalSHA256`tStatus")
$reconciliationWriter.AutoFlush = $true
$packageHashMap = @{}
try {
    foreach ($stagingFile in @(Get-StagingFiles | Sort-Object FullName)) {
        if (($stagingFile.FullName -eq $packageHashCatalogPath) -or
            ($stagingFile.FullName -eq $hashReconciliationPath) -or
            ($stagingFile.FullName -eq $finalizationStatusPath)) {
            continue
        }
        if ($stagingFile.Length -gt $script:MaxFileBytes) {
            throw "Oversized file survived final enforcement: $($stagingFile.FullName)"
        }
        $relativePath = Get-RelativePathFromRoot $script:StagingRoot $stagingFile.FullName
        $sha256 = (Get-FileHash -LiteralPath $stagingFile.FullName -Algorithm SHA256).Hash
        $packageHashMap[$relativePath.ToLowerInvariant()] = [PSCustomObject]@{
            RelativePath = $relativePath
            SizeBytes = $stagingFile.Length
            SHA256 = $sha256
        }
        $catalogWriter.WriteLine(("{0}`t{1}`t{2}" -f (ConvertTo-TsvValue $relativePath), $stagingFile.Length, $sha256))

        $registeredKey = $stagingFile.FullName.ToLowerInvariant()
        if ($script:RegisteredDestinations.ContainsKey($registeredKey)) {
            $expectedRecord = $script:RegisteredDestinations[$registeredKey]
            $hashStatus = if ([string]::IsNullOrWhiteSpace([string]$expectedRecord.SHA256)) {
                'NoManifestHash'
            }
            elseif ($expectedRecord.SHA256 -eq $sha256) {
                'Match'
            }
            else {
                $script:FinalHashMismatchCount++
                $script:PartialCollection = $true
                'HASH_MISMATCH'
            }
            Write-TsvLine $reconciliationWriter @(
                $relativePath,
                $expectedRecord.SHA256,
                $sha256,
                $hashStatus
            )
        }
        else {
            Write-TsvLine $reconciliationWriter @($relativePath, '', $sha256, 'NotPreviouslyManifested_FinalizationFile')
        }
    }

    $reconciliationWriter.Dispose()
    $reconciliationWriter = $null

    $finalValidationLocal = Get-Date
    $finalizationStatusText = @"
Final validation local: $($finalValidationLocal.ToString('o'))
Final validation UTC: $($finalValidationLocal.ToUniversalTime().ToString('o'))
Acquisition status: $((Get-WinIRFinalStatus ([bool]($script:PartialCollection -or ($null -ne $collectionFatalError) -or ($script:StageFailureCount -gt 0))) ([bool]$script:RequestedOptionalBounds) 'Pending').AcquisitionStatus)
Package validation status: PENDING
Authoritative final status location: external .receipt.json beside the verified ZIP
Partial collection: $($script:PartialCollection)
Requested optional bounds observed: $($script:RequestedOptionalBounds)
Collection errors: $($script:ErrorCount)
Stage failures: $($script:StageFailureCount)
Manifested files missing before packaging: $($script:FinalMissingCount)
Manifested files with changed size before packaging: $($script:FinalChangedCount)
Manifested files with changed SHA-256 before packaging: $($script:FinalHashMismatchCount)
TSV field truncations: $($script:TsvFieldTruncationCount)
TSV row truncations: $($script:TsvRowTruncationCount)
The package hash catalog covers every regular ZIP entry except the catalog file
itself. The catalog entry is hashed during ZIP creation and the ZIP sidecar hash
covers the complete archive, including the catalog.
"@
    [IO.File]::WriteAllText($finalizationStatusPath, $finalizationStatusText, $utf8Bom)

    foreach ($supplementalPath in @($hashReconciliationPath, $finalizationStatusPath)) {
        $supplementalItem = Get-Item -LiteralPath $supplementalPath -Force
        if ($supplementalItem.Length -gt $script:MaxFileBytes) {
            throw "Final reconciliation artifact exceeded MaxFileMB: $supplementalPath"
        }
        $supplementalRelative = Get-RelativePathFromRoot $script:StagingRoot $supplementalItem.FullName
        $supplementalSha256 = (Get-FileHash -LiteralPath $supplementalItem.FullName -Algorithm SHA256).Hash
        $packageHashMap[$supplementalRelative.ToLowerInvariant()] = [PSCustomObject]@{
            RelativePath = $supplementalRelative
            SizeBytes = $supplementalItem.Length
            SHA256 = $supplementalSha256
        }
        $catalogWriter.WriteLine(("{0}`t{1}`t{2}" -f (ConvertTo-TsvValue $supplementalRelative), $supplementalItem.Length, $supplementalSha256))
    }
}
finally {
    if ($null -ne $reconciliationWriter) {
        $reconciliationWriter.Dispose()
    }
    $catalogWriter.Dispose()
}

$catalogItem = Get-Item -LiteralPath $packageHashCatalogPath -Force
if ($catalogItem.Length -gt $script:MaxFileBytes) {
    throw 'Final package hash catalog exceeded the per-file size limit.'
}
$catalogRelativePath = Get-RelativePathFromRoot $script:StagingRoot $catalogItem.FullName
$catalogSha256 = (Get-FileHash -LiteralPath $catalogItem.FullName -Algorithm SHA256).Hash
$packageHashMap[$catalogRelativePath.ToLowerInvariant()] = [PSCustomObject]@{
    RelativePath = $catalogRelativePath
    SizeBytes = $catalogItem.Length
    SHA256 = $catalogSha256
}

$packageFiles = @(Get-StagingFiles | Sort-Object FullName)
$finalActualBytes = [int64](($packageFiles | Measure-Object -Property Length -Sum).Sum)
if ($finalActualBytes -gt $script:HardMaxTotalBytes) {
    throw "Final package size exceeds MaxTotalMB: $finalActualBytes bytes."
}

$zipBaseName = '{0}_{1}_{2}_{3}' -f $safeCaseId, $safeComputerName, $runStamp, $runNonce
$finalZipPath = Join-Path $outputFullPath ($zipBaseName + '.zip')
$partialZipPath = Join-Path $outputFullPath ($zipBaseName + '.zip.partial')
$finalHashPath = $finalZipPath + '.sha256.txt'
$finalReceiptPath = $finalZipPath + '.receipt.json'
$finalReceiptHashPath = $finalReceiptPath + '.sha256.txt'
$finalReceiptSignaturePath = $finalReceiptPath + '.p7s'
if ((Test-Path -LiteralPath $finalZipPath) -or
    (Test-Path -LiteralPath $partialZipPath) -or
    (Test-Path -LiteralPath $finalHashPath) -or
    (Test-Path -LiteralPath $finalReceiptPath) -or
    (Test-Path -LiteralPath $finalReceiptHashPath) -or
    (Test-Path -LiteralPath $finalReceiptSignaturePath)) {
    throw "Refusing to overwrite an existing output package: $finalZipPath"
}

try {
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem

    $zipFileStream = New-Object IO.FileStream(
        $partialZipPath,
        [IO.FileMode]::CreateNew,
        [IO.FileAccess]::ReadWrite,
        [IO.FileShare]::None
    )
    $zipArchive = $null
    try {
        $zipArchive = New-Object IO.Compression.ZipArchive(
            $zipFileStream,
            [IO.Compression.ZipArchiveMode]::Create,
            $false,
            $utf8NoBom
        )
        foreach ($packageFile in $packageFiles) {
            $relativePath = Get-RelativePathFromRoot $script:StagingRoot $packageFile.FullName
            if ([IO.Path]::IsPathRooted($relativePath) -or $relativePath -match '(^|\\)\.\.(\\|$)') {
                throw "Unsafe ZIP entry path: $relativePath"
            }
            $entryName = $relativePath.Replace('\', '/')
            $entry = $zipArchive.CreateEntry($entryName, [IO.Compression.CompressionLevel]::Fastest)
            $entryTimestamp = $packageFile.LastWriteTime
            if ($entryTimestamp.Year -lt 1980) {
                $entryTimestamp = Get-Date '1980-01-01T00:00:00'
            }
            elseif ($entryTimestamp.Year -gt 2107) {
                $entryTimestamp = Get-Date '2107-12-31T23:59:58'
            }
            $entry.LastWriteTime = [DateTimeOffset]$entryTimestamp

            $entryStream = $null
            $sourceStream = $null
            try {
                $entryStream = $entry.Open()
                $sourceStream = New-Object IO.FileStream(
                    $packageFile.FullName,
                    [IO.FileMode]::Open,
                    [IO.FileAccess]::Read,
                    [IO.FileShare]::Read
                )
                $sourceStream.CopyTo($entryStream, 1MB)
            }
            finally {
                if ($null -ne $sourceStream) {
                    $sourceStream.Dispose()
                }
                if ($null -ne $entryStream) {
                    $entryStream.Dispose()
                }
            }
        }
    }
    finally {
        if ($null -ne $zipArchive) {
            $zipArchive.Dispose()
        }
        $zipFileStream.Dispose()
    }

    # Reopen the archive and verify every entry by uncompressed size and SHA-256.
    $verificationStream = New-Object IO.FileStream(
        $partialZipPath,
        [IO.FileMode]::Open,
        [IO.FileAccess]::Read,
        [IO.FileShare]::Read
    )
    $verificationArchive = $null
    try {
        $verificationArchive = New-Object IO.Compression.ZipArchive(
            $verificationStream,
            [IO.Compression.ZipArchiveMode]::Read,
            $false,
            $utf8NoBom
        )
        if ($verificationArchive.Entries.Count -ne $packageFiles.Count) {
            throw "ZIP entry-count mismatch: expected $($packageFiles.Count), found $($verificationArchive.Entries.Count)."
        }
        foreach ($entry in $verificationArchive.Entries) {
            $entryRelativePath = $entry.FullName.Replace('/', '\')
            $entryKey = $entryRelativePath.ToLowerInvariant()
            if (-not $packageHashMap.ContainsKey($entryKey)) {
                throw "Unexpected ZIP entry: $($entry.FullName)"
            }
            $expected = $packageHashMap[$entryKey]
            if ([int64]$entry.Length -ne [int64]$expected.SizeBytes) {
                throw "ZIP size mismatch for $($entry.FullName)."
            }
            $entryStream = $null
            try {
                $entryStream = $entry.Open()
                $entrySha256 = Get-StreamSha256 $entryStream
            }
            finally {
                if ($null -ne $entryStream) {
                    $entryStream.Dispose()
                }
            }
            if ($entrySha256 -ne $expected.SHA256) {
                throw "ZIP SHA-256 mismatch for $($entry.FullName)."
            }
        }
    }
    finally {
        if ($null -ne $verificationArchive) {
            $verificationArchive.Dispose()
        }
        $verificationStream.Dispose()
    }

    [IO.File]::Move($partialZipPath, $finalZipPath)
    $zipSha256 = (Get-FileHash -LiteralPath $finalZipPath -Algorithm SHA256).Hash
    $hashSidecar = "{0} *{1}`r`n" -f $zipSha256, (Split-Path -Leaf $finalZipPath)
    [IO.File]::WriteAllText($finalHashPath, $hashSidecar, (New-Object Text.ASCIIEncoding))
    $archiveCreated = $true
}
catch {
    $packageFailureError = $_
    if (Test-Path -LiteralPath $partialZipPath -PathType Leaf) {
        Remove-Item -LiteralPath $partialZipPath -Force -ErrorAction SilentlyContinue
    }
    Write-Host ("Archive creation or validation failed. Staging was kept at: {0}" -f $stagingRoot)
}

if ($null -ne $packageFailureError) {
    $failedAuthenticityStatus = if ($null -ne $script:ReceiptSigningCertificate) { 'Verified' } else { 'Unsigned' }
    $failedStatus = Get-WinIRFinalStatus ([bool]($script:PartialCollection -or ($null -ne $collectionFatalError) -or ($script:StageFailureCount -gt 0))) ([bool]$script:RequestedOptionalBounds) 'Failed' $false $failedAuthenticityStatus
    $failedAuthenticity = if ($null -ne $script:ReceiptSigningCertificate) {
        [ordered]@{
            receiptSignatureStatus = 'CMS_DETACHED'
            signatureFile = (Split-Path -Leaf $finalReceiptSignaturePath)
            signatureFormat = 'CMS_DETACHED_DER'
            signerThumbprint = (ConvertTo-WinIRCertificateThumbprint $script:ReceiptSigningCertificate.Thumbprint)
            signerSubject = [string]$script:ReceiptSigningCertificate.Subject
            integritySidecar = (Split-Path -Leaf $finalReceiptHashPath)
        }
    }
    else {
        [ordered]@{
            receiptSignatureStatus = 'UNSIGNED_DEVELOPMENT_BUILD'
            integritySidecar = (Split-Path -Leaf $finalReceiptHashPath)
            caution = 'A SHA-256 sidecar detects accidental change but is not an authenticity signature.'
        }
    }
    $failedReceipt = [ordered]@{
        schemaVersion = '1.0.0'
        runId = ('{0}_{1}_{2}_{3}' -f $safeCaseId, $safeComputerName, $runStamp, $runNonce)
        caseId = $CaseId
        host = $env:COMPUTERNAME
        collectorVersion = $CollectorVersion
        sourceCommit = $CollectorSourceCommit
        generatedUtc = [DateTime]::UtcNow.ToString('o')
        finalStatus = $failedStatus
        package = [ordered]@{
            status = 'FAILED'
            intendedFileName = (Split-Path -Leaf $finalZipPath)
            errorType = $packageFailureError.Exception.GetType().FullName
            errorMessage = $packageFailureError.Exception.Message
        }
        stagingRetained = $true
        authenticity = $failedAuthenticity
    } | ConvertTo-Json -Depth 8
    try {
        [void](Publish-WinIRFinalReceipt -ReceiptDocument $failedReceipt -ReceiptPath $finalReceiptPath -ReceiptHashPath $finalReceiptHashPath -ReceiptSignaturePath $finalReceiptSignaturePath -SigningCertificate $script:ReceiptSigningCertificate)
        Write-Host "Failure receipt: $finalReceiptPath"
    }
    catch {
        Write-Host "WARNING: Unable to write the package failure receipt: $($_.Exception.Message)"
    }
    exit $failedStatus.ExitCode
}

if ($archiveCreated -and (-not $KeepStaging)) {
    if (Test-SafeStagingCleanupTarget) {
        try {
            Remove-Item -LiteralPath $stagingRoot -Recurse -Force -ErrorAction Stop
        }
        catch {
            $script:CleanupWarning = $true
            Write-Host "ZIP is valid, but staging cleanup failed and was left in place: $stagingRoot"
            Write-Host "Cleanup error: $($_.Exception.Message)"
        }
    }
    else {
        $script:CleanupWarning = $true
        Write-Host "Safety validation refused to remove staging directory: $stagingRoot"
    }
}

$acquisitionPartial = [bool](
    ($null -ne $collectionFatalError) -or
    $script:PartialCollection -or
    ($script:StageFailureCount -gt 0)
)
$finalAuthenticityStatus = if ($null -ne $script:ReceiptSigningCertificate) { 'Verified' } else { 'Unsigned' }
$finalStatus = Get-WinIRFinalStatus $acquisitionPartial ([bool]$script:RequestedOptionalBounds) 'Verified' ([bool]$script:CleanupWarning) $finalAuthenticityStatus
$toolComponents = New-Object 'System.Collections.Generic.List[object]'
foreach ($toolComponentPath in @(
    $PSCommandPath,
    $coreModulePath,
    $packagingModulePath,
    $evidenceModulePath,
    $runtimeModulePath,
    $collectorsModulePath,
    $capabilityModulePath,
    $executionModulePath,
    $persistenceParserModulePath,
    $eventingModulePath,
    $policyModulePath,
    $script:CandidatePolicySourcePath,
    $script:SensitiveDataPolicySourcePath,
    $script:EventProfileSourcePath
)) {
    if ([string]::IsNullOrWhiteSpace([string]$toolComponentPath) -or
        (-not (Test-Path -LiteralPath $toolComponentPath -PathType Leaf))) {
        continue
    }
    $componentSignature = Get-AuthenticodeSignature -LiteralPath $toolComponentPath -ErrorAction SilentlyContinue
    $toolComponents.Add([PSCustomObject]@{
        Path = Get-RelativePathFromRoot $PSScriptRoot $toolComponentPath
        SizeBytes = [int64](Get-Item -LiteralPath $toolComponentPath -Force).Length
        SHA256 = (Get-FileHash -LiteralPath $toolComponentPath -Algorithm SHA256).Hash
        AuthenticodeStatus = if ($null -ne $componentSignature) { [string]$componentSignature.Status } else { 'Unknown' }
        SignerSubject = if (($null -ne $componentSignature) -and ($null -ne $componentSignature.SignerCertificate)) { [string]$componentSignature.SignerCertificate.Subject } else { '' }
    })
}

$coverageStateSummary = @(
    $script:SourceCoverageSnapshot |
        Group-Object State |
        Sort-Object Name |
        ForEach-Object {
            [PSCustomObject]@{
                State = $_.Name
                Count = $_.Count
            }
        }
)
$coverageHashRecord = $null
if ($packageHashMap.ContainsKey('00_metadata\coverage.json')) {
    $coverageHashRecord = $packageHashMap['00_metadata\coverage.json']
}
$catalogHashRecord = $null
if ($packageHashMap.ContainsKey('00_metadata\package_file_hashes.tsv')) {
    $catalogHashRecord = $packageHashMap['00_metadata\package_file_hashes.tsv']
}
$receiptAuthenticity = if ($null -ne $script:ReceiptSigningCertificate) {
    [ordered]@{
        receiptSignatureStatus = 'CMS_DETACHED'
        signatureFile = (Split-Path -Leaf $finalReceiptSignaturePath)
        signatureFormat = 'CMS_DETACHED_DER'
        signerThumbprint = (ConvertTo-WinIRCertificateThumbprint $script:ReceiptSigningCertificate.Thumbprint)
        signerSubject = [string]$script:ReceiptSigningCertificate.Subject
        integritySidecar = (Split-Path -Leaf $finalReceiptHashPath)
    }
}
else {
    [ordered]@{
        receiptSignatureStatus = 'UNSIGNED_DEVELOPMENT_BUILD'
        integritySidecar = (Split-Path -Leaf $finalReceiptHashPath)
        caution = 'A SHA-256 sidecar detects accidental change but is not an authenticity signature.'
    }
}
$receiptDocument = [ordered]@{
    schemaVersion = '1.0.0'
    runId = ('{0}_{1}_{2}_{3}' -f $safeCaseId, $safeComputerName, $runStamp, $runNonce)
    caseId = $CaseId
    host = $env:COMPUTERNAME
    operator = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    collectorVersion = $CollectorVersion
    sourceCommit = $CollectorSourceCommit
    generatedUtc = [DateTime]::UtcNow.ToString('o')
    finalStatus = $finalStatus
    acquisition = [ordered]@{
        startUtc = $CollectionStartUtc.ToString('o')
        endUtc = [DateTime]::UtcNow.ToString('o')
        errorCount = $script:ErrorCount
        stageFailureCount = $script:StageFailureCount
        finalMissingCount = $script:FinalMissingCount
        finalChangedCount = $script:FinalChangedCount
        finalHashMismatchCount = $script:FinalHashMismatchCount
        coverageStateSummary = $coverageStateSummary
        objectiveResults = $script:CollectionObjectiveRows
    }
    package = [ordered]@{
        status = 'VERIFIED'
        fileName = (Split-Path -Leaf $finalZipPath)
        sizeBytes = [int64](Get-Item -LiteralPath $finalZipPath -Force).Length
        sha256 = $zipSha256
        entryCount = $packageFiles.Count
        verification = 'Every entry was reopened and matched against its expected uncompressed size and SHA-256'
        coverageJsonSHA256 = if ($null -ne $coverageHashRecord) { $coverageHashRecord.SHA256 } else { '' }
        hashCatalogSHA256 = if ($null -ne $catalogHashRecord) { $catalogHashRecord.SHA256 } else { '' }
    }
    toolComponents = $toolComponents.ToArray()
    staging = [ordered]@{
        retained = [bool](Test-Path -LiteralPath $stagingRoot -PathType Container)
        cleanupStatus = $finalStatus.CleanupStatus
    }
    authenticity = $receiptAuthenticity
} | ConvertTo-Json -Depth 12

try {
    [void](Publish-WinIRFinalReceipt -ReceiptDocument $receiptDocument -ReceiptPath $finalReceiptPath -ReceiptHashPath $finalReceiptHashPath -ReceiptSignaturePath $finalReceiptSignaturePath -SigningCertificate $script:ReceiptSigningCertificate)
}
catch {
    Write-Host "ERROR: The ZIP was verified, but the authoritative final receipt could not be written: $($_.Exception.Message)"
    exit 3
}

Write-Host ''
Write-Host ("WinIR Collector final status: {0}" -f $finalStatus.OverallStatus)
Write-Host "ZIP: $finalZipPath"
Write-Host "SHA-256 sidecar: $finalHashPath"
Write-Host "Final receipt: $finalReceiptPath"
Write-Host "Receipt SHA-256 sidecar: $finalReceiptHashPath"
if (Test-Path -LiteralPath $finalReceiptSignaturePath -PathType Leaf) {
    Write-Host "Detached CMS receipt signature: $finalReceiptSignaturePath"
}
if ($KeepStaging -or (Test-Path -LiteralPath $stagingRoot -PathType Container)) {
    Write-Host "Staging retained: $stagingRoot"
}
if ($finalStatus.OverallStatus -eq 'PARTIAL') {
    Write-Host 'WARNING: The ZIP contains partial or bounded evidence. Review 99_Logs\collection_errors.tsv and skipped_artifacts.tsv.'
}
elseif ($finalStatus.OverallStatus -eq 'COMPLETED_WITH_BOUNDS') {
    Write-Host 'NOTICE: Core evidence objectives completed; explicitly requested optional data reached a configured collection bound.'
}
exit $finalStatus.ExitCode
