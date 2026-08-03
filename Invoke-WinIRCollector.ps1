# Copyright 2026 TruthNian
# SPDX-License-Identifier: Apache-2.0
#requires -Version 5.1
<#
.SYNOPSIS
    WinIR Collector: Windows live-response and forensic triage collector.

.DESCRIPTION
    Collects volatile state, high-value Windows logs, execution and persistence
    artifacts, browser download history, optional messaging-client delivery
    traces, and recent suspicious files for offline analysis.

    Design constraints:
      * No intentional remote connection, network scan, or indicator resolution.
      * No malware removal, quarantine, persistence deletion, or EDR installation.
      * No execution of collected files.
      * Every copied/generated evidence file is limited to MaxFileMB.
      * The staging directory is limited to MaxTotalMB.
      * All copied files are hashed and recorded in a manifest.
      * Oversized, inaccessible, duplicate, and failed artifacts are recorded.

    This is a live-triage collector, not a substitute for a forensic disk image.
    It intentionally does not acquire physical memory, pagefile.sys, hiberfil.sys,
    full PST/OST mailboxes, $MFT, or the full USN journal because those artifacts
    commonly exceed the portable collection limits.

.PARAMETER OutputDirectory
    Required directory on a local or removable evidence drive. Both staging and
    the final ZIP are written there to avoid large writes to the examined system
    volume. UNC paths, mapped drives, and reparse-point directories are rejected.

.PARAMETER CaseId
    Short case identifier used in package names. Default: WinIR.

.PARAMETER LookbackDays
    Lookback window for event-log exports and recent-file collection.

.PARAMETER MaxFileMB
    Maximum size of any individual evidence file. Default: 512 MiB. This retains
    common SOFTWARE hives and large browser/WebCache databases while remaining
    practical for external-drive acquisition. Values above 512 are rejected;
    larger sources are recorded for a separate targeted acquisition.

.PARAMETER MaxTotalMB
    Maximum uncompressed staging size. Default: 6144 MiB. FAT/FAT32 output
    requires an explicitly reduced value between 2048 and 3072 MiB so that the
    final ZIP remains safely below the 4 GiB single-file limit.

.PARAMETER IncludeSensitiveRegistryHives
    Also save the SAM and SECURITY registry hives. These contain sensitive
    credential-related material and should only be used when required.

.PARAMETER IncludeMessagingArtifacts
    Also scan supported messaging-client roots for recent delivery candidates,
    logs, and bounded directory metadata. This application-specific layer is
    disabled by default to avoid unnecessary collection on unrelated incidents.

.PARAMETER IncludeSensitiveMessagingData
    Also collect selected supported messaging-client database files. These can
    contain private message content or tokens. This switch implicitly enables
    IncludeMessagingArtifacts.

.PARAMETER MaxRuntimeMinutes
    Best-effort acquisition runtime budget. Bounded enumerators and native child
    processes stop at the deadline. A blocked in-process Windows provider, file
    read, hashing, ZIP creation, or ZIP verification can extend wall-clock time.

.PARAMETER Indicator
    Optional operator-supplied indicator value or array. Supported values include
    IP addresses, IP:port endpoints, domains, URLs, SHA-256 values, and exact
    file names. Values are matched locally and are never resolved or contacted.

.PARAMETER IndicatorFile
    Optional local CSV or text file containing case indicators. CSV files may
    contain Type, Value, Role, Confidence, and Context columns. Role distinguishes
    malicious, honeypot, watch, allowlist, and benign observations. Text files
    contain one watch-role value per line and support comments beginning with #.

.PARAMETER DisableVssFallback
    Disable the on-demand Volume Shadow Copy fallback for locked local files.
    By default the collector creates a temporary shadow copy only after normal
    shared-read and ESE copy methods fail, then removes collector-created shadows.

.PARAMETER KeepStaging
    Keep the local staging directory after a successful ZIP creation.

.PARAMETER AllowSystemVolumeOutput
    Explicitly allow staging/output on the examined Windows system volume. This
    enables a reduced-impact mode capped at 2048 MiB and disables optional
    messaging collection unless AllowHighImpactSystemVolumeCollection is also set.

.PARAMETER AllowHighImpactSystemVolumeCollection
    Permit explicitly requested messaging collection and the configured total
    budget when output is on the examined Windows system volume. This creates
    substantially more forensic pollution and should be an emergency-only option.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WinIRCollector.ps1 -OutputDirectory E:\Evidence -CaseId IR-20260729-H01

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WinIRCollector.ps1 -OutputDirectory E:\Evidence -CaseId IR-20260729-H01 -Indicator 203.0.113.10 -KeepStaging

.NOTES
    Run from an elevated Administrator PowerShell prompt.
    Do not run antivirus scans, install EDR, reboot, or clean the host first.
    The resulting package contains sensitive host and user metadata. Encrypt and
    control access to it during transport and analysis.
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
    [switch]$AllowSystemVolumeOutput,

    [Parameter()]
    [switch]$AllowHighImpactSystemVolumeCollection
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$PSDefaultParameterValues['Get-CimInstance:OperationTimeoutSec'] = 30

$CollectorVersion = '0.1.2'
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
                # Once a path component is missing, all remaining components are
                # necessarily a not-yet-created tail. Existing ancestors have
                # already been checked for reparse points.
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
        # Drive type is already sufficient for the rejection decision.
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
try {
    if ($outputDriveInfo.DriveFormat -eq 'NTFS') {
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
[IO.File]::WriteAllText(
    $stagingMarkerPath,
    ("CaseId={0}`r`nNonce={1}`r`nCreatedUtc={2}" -f $safeCaseId, $runNonce, [DateTime]::UtcNow.ToString('o')),
    (New-Object Text.UTF8Encoding($true))
)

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
$script:WriterTruncated = @{}
$script:NativeSequence = 0
$script:EventExportSequence = 0
$script:EventQueryFailureKeys = @{}
$script:SecurityCoreExportResults = @()
$script:DefenderCmdletCoverageRows = New-Object 'System.Collections.Generic.List[object]'
$script:SecurityProductCount = 0
$script:DefenderUnexpectedFailureCount = 0
$script:FinalMissingCount = 0
$script:FinalChangedCount = 0
$script:FinalHashMismatchCount = 0
$script:NativeTerminationFailure = $false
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
$script:CommunicationsReserveBytes = [int64]0
$script:CommunicationsCollectionCompleted = (-not [bool]$script:CollectMessagingArtifacts)
$script:SensitiveCommunicationsReserveBytes = [int64]0
$script:SensitiveCommunicationsCollectionCompleted = (-not [bool]$IncludeSensitiveMessagingData)
$script:CollectorLogPath = Join-Path $stagingRoot '99_Logs\collector.log'
$script:ManifestPath = Join-Path $stagingRoot '99_Logs\evidence_manifest.tsv'
$script:SkippedPath = Join-Path $stagingRoot '99_Logs\skipped_artifacts.tsv'
$script:ErrorsPath = Join-Path $stagingRoot '99_Logs\collection_errors.tsv'
$script:FileLeadsPath = Join-Path $stagingRoot '99_Logs\file_leads.tsv'
$script:IndicatorMatchesPath = Join-Path $stagingRoot '99_Logs\indicator_matches.tsv'
$script:VssOperationsPath = Join-Path $stagingRoot '99_Logs\vss_operations.tsv'
$script:Writers = @()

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
    '99_Logs'
)
foreach ($categoryDirectory in $categoryDirectories) {
    New-Item -ItemType Directory -Path (Join-Path $stagingRoot $categoryDirectory) -Force | Out-Null
}

$utf8Bom = New-Object Text.UTF8Encoding($true)
$utf8NoBom = New-Object Text.UTF8Encoding($false)
$script:LogWriter = New-Object IO.StreamWriter($script:CollectorLogPath, $false, $utf8Bom)
$script:ManifestWriter = New-Object IO.StreamWriter($script:ManifestPath, $false, $utf8Bom)
$script:SkippedWriter = New-Object IO.StreamWriter($script:SkippedPath, $false, $utf8Bom)
$script:ErrorWriter = New-Object IO.StreamWriter($script:ErrorsPath, $false, $utf8Bom)
$script:FileLeadWriter = New-Object IO.StreamWriter($script:FileLeadsPath, $false, $utf8Bom)
$script:IndicatorMatchWriter = New-Object IO.StreamWriter($script:IndicatorMatchesPath, $false, $utf8Bom)
$script:VssOperationWriter = New-Object IO.StreamWriter($script:VssOperationsPath, $false, $utf8Bom)
$script:Writers = @(
    $script:LogWriter,
    $script:ManifestWriter,
    $script:SkippedWriter,
    $script:ErrorWriter,
    $script:FileLeadWriter,
    $script:IndicatorMatchWriter,
    $script:VssOperationWriter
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

Write-TsvLine $script:ManifestWriter @(
    'CollectedUtc', 'AcquisitionStartUtc', 'AcquisitionEndUtc', 'Category',
    'SourcePath', 'DestinationRelativePath', 'SizeBytes',
    'InitialSourceSizeBytes', 'FinalSourceSizeBytes', 'SourceChangedDuringCopy',
    'SourceCreationUtc', 'SourceLastWriteUtc', 'SourceLastAccessUtc',
    'SHA256', 'Status', 'Notes'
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
    'ObservedUtc', 'Indicator', 'Role', 'Confidence', 'Source', 'Context'
)
Write-TsvLine $script:VssOperationWriter @(
    'ObservedUtc', 'Action', 'VolumeRoot', 'ShadowId', 'DeviceObject',
    'SourcePath', 'Result', 'Details'
)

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
        # The console remains available if the log writer itself fails.
    }
    Write-Host $line
}

function Test-CollectionDeadline {
    return ([DateTime]::UtcNow -ge $script:CollectionDeadlineUtc)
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
        # Skipped-path metadata is best effort and must never trigger traversal.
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
        $IndicatorValue,
        $indicatorMetadata.Role,
        $indicatorMetadata.Confidence,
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
                # The final cleanup path will report any snapshot that was registered.
            }
        }
        Write-VssOperation 'Create' '' '' '' $SourcePath 'Failed' $_.Exception.Message
        Write-Log "VSS fallback unavailable for '$SourcePath': $($_.Exception.Message)" 'WARN'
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

    $effectiveTotalCeiling = $script:MaxTotalBytes
    if ((-not $script:CriticalCollectionCompleted) -and
        ($Category -ne 'VolatileCore')) {
        $effectiveTotalCeiling = [Math]::Max(
            [int64]0,
            ($effectiveTotalCeiling - $script:CriticalReserveBytes)
        )
    }
    if ((-not $script:ProtectedReserveReleased) -and
        (-not $script:ProtectedCategories.ContainsKey($Category))) {
        $effectiveTotalCeiling = [Math]::Min(
            $effectiveTotalCeiling,
            [Math]::Max([int64]0, ($script:MaxTotalBytes - $script:ProtectedReserveBytes))
        )
    }
    if ((-not $script:CommunicationsCollectionCompleted) -and
        ($Category -notin @('Communications', 'CommunicationsSensitive'))) {
        $effectiveTotalCeiling = [Math]::Min(
            $effectiveTotalCeiling,
            [Math]::Max([int64]0, ($script:MaxTotalBytes - $script:CommunicationsReserveBytes))
        )
    }
    if ((-not $script:SensitiveCommunicationsCollectionCompleted) -and
        ($Category -ne 'CommunicationsSensitive')) {
        $effectiveTotalCeiling = [Math]::Min(
            $effectiveTotalCeiling,
            [Math]::Max([int64]0, ($script:MaxTotalBytes - $script:SensitiveCommunicationsReserveBytes))
        )
    }
    return [int64]$effectiveTotalCeiling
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
    try {
        $shareMode = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
        $sourceStream = New-Object IO.FileStream(
            $SourcePath,
            [IO.FileMode]::Open,
            [IO.FileAccess]::Read,
            $shareMode
        )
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
            $totalWritten += $bytesRead
        }
        $destinationStream.Flush()
        return $totalWritten
    }
    finally {
        if ($null -ne $destinationStream) {
            $destinationStream.Dispose()
        }
        if ($null -ne $sourceStream) {
            $sourceStream.Dispose()
        }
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

        [Nullable[bool]]$AffectsCompleteness = $null
    )

    $destinationCreatedByThisCall = $false
    $destination = ''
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
        # Preserve the original name in the manifest, but make executable content
        # harder to launch accidentally on the analysis workstation.
        if (($DestinationRelativePath -notmatch '(?i)\.evidence$') -and
            ($DestinationRelativePath -match '(?i)\.(exe|dll|sys|scr|com|pif|cpl|msi|msp|msix|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|url|jar|zip|rar|7z|iso|img|pdf|doc|docx|docm|xls|xlsx|xlsm|xlam|ppt|pptx|pptm|html|htm|chm|rtf|one|onepkg|svg|xps|appref-ms|settingcontent-ms|ahk|py|pyc)$')) {
            $DestinationRelativePath += '.evidence'
        }

        if (-not (Test-LocalEvidencePath $SourcePath)) {
            Write-SkippedArtifact $Category $SourcePath 0 'Non-local, missing, or reparse-path source rejected'
            return $null
        }
        if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf)) {
            Write-SkippedArtifact $Category $SourcePath 0 'Not found or not a regular file'
            return $null
        }

        $sourceItem = Get-Item -LiteralPath $SourcePath -Force
        if (($sourceItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            Write-SkippedArtifact $Category $SourcePath $sourceItem.Length 'Reparse-point file skipped'
            return $null
        }
        if ($DestinationRelativePath -notmatch '(?i)\.evidence$') {
            $magicStream = $null
            try {
                $magicStream = New-Object IO.FileStream(
                    $sourceItem.FullName,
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
                # Failure to inspect two magic bytes does not prevent bounded copying.
            }
            finally {
                if ($null -ne $magicStream) {
                    $magicStream.Dispose()
                }
            }
        }

        $sourceKey = $sourceItem.FullName.ToLowerInvariant()
        if ((-not $AllowDuplicateSource) -and $script:CopiedSources.ContainsKey($sourceKey)) {
            Write-SkippedArtifact $Category $sourceItem.FullName $sourceItem.Length 'Duplicate source already collected'
            return $script:CopiedSources[$sourceKey]
        }

        if ($sourceItem.Length -gt $script:MaxFileBytes) {
            Write-SkippedArtifact $Category $sourceItem.FullName $sourceItem.Length ('Exceeds MaxFileMB={0}' -f $MaxFileMB) -MarksPartial:$marksPartial
            return $null
        }

        $maximumCopyBytes = Get-MaximumAdditionalBytes $Category $CategoryLimitBytes $BudgetKey
        if (($sourceItem.Length -gt $maximumCopyBytes) -or
            (-not (Test-CategoryBudget $Category $sourceItem.Length $CategoryLimitBytes $BudgetKey))) {
            Write-SkippedArtifact $Category $sourceItem.FullName $sourceItem.Length 'Total or category collection budget reached' -MarksPartial:$marksPartial
            return $null
        }

        $destination = Get-StagingDestination $DestinationRelativePath
        $destinationKey = $destination.ToLowerInvariant()
        if ($script:RegisteredDestinations.ContainsKey($destinationKey) -or
            (Test-Path -LiteralPath $destination)) {
            $hashAlgorithm = [Security.Cryptography.SHA256]::Create()
            try {
                $sourcePathHashBytes = $hashAlgorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($sourceItem.FullName))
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
                throw "Unable to create a unique evidence destination for source: $($sourceItem.FullName)"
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
                $copiedBytes = Copy-FileWithSharedRead $sourceItem.FullName $destination $maximumCopyBytes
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

        if ((-not $copySucceeded) -and
            ($null -ne $copyError) -and
            (Test-IsFileLockException $copyError.Exception)) {
            $esentutlExe = Join-Path $script:System32Path 'esentutl.exe'
            if (Test-Path -LiteralPath $esentutlExe -PathType Leaf) {
                $fallbackResult = Invoke-NativeProcess `
                    $esentutlExe `
                    @('/y', $sourceItem.FullName, '/d', $destination, '/o') `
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
                    $Notes = ($Notes + '; copied with esentutl /y after file-lock error').Trim([char[]]@(';', ' '))
                }
            }
        }

        if ((-not $copySucceeded) -and
            ($null -ne $copyError) -and
            (Test-IsFileLockException $copyError.Exception)) {
            if (Test-Path -LiteralPath $destination -PathType Leaf) {
                Remove-Item -LiteralPath $destination -Force -ErrorAction SilentlyContinue
            }
            $shadowSourcePath = Get-ShadowCopySourcePath $sourceItem.FullName
            if ((-not [string]::IsNullOrWhiteSpace($shadowSourcePath)) -and
                (Test-Path -LiteralPath $shadowSourcePath -PathType Leaf)) {
                $copiedBytes = Copy-FileWithSharedRead $shadowSourcePath $destination $maximumCopyBytes
                $copySucceeded = $true
                $Notes = ($Notes + '; copied from collector-created VSS snapshot after file-lock error').Trim([char[]]@(';', ' '))
                Write-VssOperation 'Copy' ([IO.Path]::GetPathRoot($sourceItem.FullName)) '' '' $sourceItem.FullName 'Success' $shadowSourcePath
            }
        }

        if (-not $copySucceeded) {
            if ($null -ne $copyError) {
                throw $copyError
            }
            throw "Unable to copy source file: $($sourceItem.FullName)"
        }
        $acquisitionEndUtc = [DateTime]::UtcNow
        $destinationItem = Get-Item -LiteralPath $destination -Force
        if ($copiedBytes -ne $destinationItem.Length) {
            throw "Copied byte count mismatch: expected $copiedBytes, found $($destinationItem.Length)."
        }
        if ($destinationItem.Length -gt $script:MaxFileBytes) {
            Remove-Item -LiteralPath $destination -Force
            Write-SkippedArtifact $Category $sourceItem.FullName $destinationItem.Length 'Copied output exceeded hard per-file limit and was removed' -MarksPartial:$marksPartial
            return $null
        }

        [IO.File]::SetCreationTimeUtc($destination, $sourceItem.CreationTimeUtc)
        [IO.File]::SetLastWriteTimeUtc($destination, $sourceItem.LastWriteTimeUtc)
        [IO.File]::SetLastAccessTimeUtc($destination, $sourceItem.LastAccessTimeUtc)

        $sha256 = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash
        $finalSourceLength = $initialSourceLength
        $sourceChangedDuringCopy = $false
        try {
            $finalSourceItem = Get-Item -LiteralPath $sourceItem.FullName -Force -ErrorAction Stop
            $finalSourceLength = [int64]$finalSourceItem.Length
            $sourceChangedDuringCopy = (($finalSourceLength -ne $initialSourceLength) -or
                ($finalSourceItem.LastWriteTimeUtc -ne $initialSourceLastWriteUtc))
        }
        catch {
            $sourceChangedDuringCopy = $true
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
            $sourceItem.FullName,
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
            $Notes
        )
        $script:ManifestCount++
        return $relativeDestination
    }
    catch {
        try {
            if ($destinationCreatedByThisCall -and
                (-not [string]::IsNullOrWhiteSpace($destination)) -and
                (Test-Path -LiteralPath $destination -PathType Leaf)) {
                Remove-Item -LiteralPath $destination -Force -ErrorAction SilentlyContinue
            }
        }
        catch {
            # The original error is the important one.
        }
        $failureClass = Get-CollectionFailureClass $_
        if ((-not $marksPartial) -and ($failureClass -in @('AccessDenied', 'Unavailable'))) {
            Write-SkippedArtifact $Category $SourcePath 0 ("Supplemental source could not be copied; FailureClass={0}; Message={1}" -f $failureClass, $_.Exception.Message)
        }
        else {
            Write-CollectionError 'Copy-ForensicFile' $SourcePath $_ -MarksPartial:$marksPartial
        }
        return $null
    }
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
            $Notes
        )
        $script:ManifestCount++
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
    param([string]$Argument)

    if ($null -eq $Argument) {
        return '""'
    }
    if ($Argument -notmatch '[\s"]') {
        return $Argument
    }
    return '"' + $Argument.Replace('"', '\"') + '"'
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

        $startInfo = New-Object Diagnostics.ProcessStartInfo
        $startInfo.FileName = $resolvedExecutable
        $startInfo.Arguments = $argumentText
        $startInfo.UseShellExecute = $false
        $startInfo.CreateNoWindow = $true
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
        $process = New-Object Diagnostics.Process
        $process.StartInfo = $startInfo
        if (-not $process.Start()) {
            throw "Native process failed to start: $resolvedExecutable"
        }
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
        $stdoutCopyTask = $process.StandardOutput.BaseStream.CopyToAsync($stdoutCopyStream)
        $stderrCopyTask = $process.StandardError.BaseStream.CopyToAsync($stderrCopyStream)

        $startedUtc = [DateTime]::UtcNow
        while (-not $process.HasExited) {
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
            $process.Refresh()
        }

        if (-not $process.HasExited) {
            try {
                $process.Kill()
            }
            catch {
                # Best effort only.
            }
            $killDeadline = [DateTime]::UtcNow.AddSeconds(5)
            while ((-not $process.HasExited) -and ([DateTime]::UtcNow -lt $killDeadline)) {
                Start-Sleep -Milliseconds 100
                $process.Refresh()
            }
            if (-not $process.HasExited) {
                $result.TerminationFailed = $true
                $script:NativeTerminationFailure = $true
            }
        }
        if ($process.HasExited) {
            $process.WaitForExit()
            $process.Refresh()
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
        ($results.Count -lt $MaxFiles) -and
        ($visitedDirectories -lt $MaxDirectories) -and
        ($examinedEntries -lt $MaxExaminedEntries)) {
        if (Test-CollectionDeadline) {
            Write-SkippedArtifact $BoundsCategory $RootPath 0 'Overall runtime budget reached during enumeration' -MarksPartial:$BoundsAffectCompleteness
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
                if (($results.Count -ge $MaxFiles) -or ($examinedEntries -ge $MaxExaminedEntries)) {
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
                    $results.Add($fileInfo)
                }
                catch {
                    Write-CollectionError 'Get-BoundedFileList.File' $filePath $_ -MarksPartial:$BoundsAffectCompleteness
                }
            }
            if ($enumerationBoundReached) {
                break
            }

            if ($entry.Depth -lt $MaxDepth) {
                foreach ($directoryPath in [IO.Directory]::EnumerateDirectories($entry.Path)) {
                    $examinedEntries++
                    if ($examinedEntries -ge $MaxExaminedEntries) {
                        $enumerationBoundReached = $true
                        break
                    }
                    try {
                        $childDirectory = New-Object IO.DirectoryInfo($directoryPath)
                        if (($childDirectory.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
                            $queue.Enqueue([PSCustomObject]@{
                                Path = $childDirectory.FullName
                                Depth = $entry.Depth + 1
                            })
                        }
                    }
                    catch {
                        Write-CollectionError 'Get-BoundedFileList.Directory' $directoryPath $_ -MarksPartial:$BoundsAffectCompleteness
                    }
                }
            }
        }
        catch {
            Write-CollectionError 'Get-BoundedFileList' $entry.Path $_ -MarksPartial:$BoundsAffectCompleteness
        }
    }

    if ($enumerationBoundReached -or ($queue.Count -gt 0)) {
        Write-SkippedArtifact $BoundsCategory $RootPath 0 ("Enumeration bounded at AcceptedFiles={0}, Directories={1}, ExaminedEntries={2}, Depth={3}" -f $results.Count, $visitedDirectories, $examinedEntries, $MaxDepth) -MarksPartial:$BoundsAffectCompleteness
    }
    if ($null -ne $CoverageState) {
        $CoverageState['EnumerationWasBounded'] = [bool]($enumerationBoundReached -or ($queue.Count -gt 0))
        $CoverageState['AcceptedFiles'] = $results.Count
        $CoverageState['VisitedDirectories'] = $visitedDirectories
        $CoverageState['ExaminedEntries'] = $examinedEntries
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
        # Absence of a Zone.Identifier stream is normal.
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
        # Unsigned files are expected.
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

    if ((-not (Test-LocalEvidencePath $RootPath)) -or
        (-not (Test-Path -LiteralPath $RootPath -PathType Container))) {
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

    $boundsAffectCompleteness = if ($PSBoundParameters.ContainsKey('AffectsCompleteness')) {
        [bool]$AffectsCompleteness
    }
    else {
        Test-CategoryOmissionMarksPartial $Category
    }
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
    $script:SelectionCoverageRows.Add([PSCustomObject]@{
        RootPath = $RootPath
        DestinationRelativeRoot = $DestinationRelativeRoot
        Category = $Category
        SelectionMode = if ($UseBalancedRiskSelection) { 'BalancedRiskWithUncertaintyReserve' } else { 'DeterministicPriority' }
        EnumeratedCandidates = $candidates.Count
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
    })
}

function Get-UserProfiles {
    $profiles = New-Object 'System.Collections.Generic.List[object]'
    $seenPaths = @{}
    try {
        $cimProfiles = Get-CimInstance -ClassName Win32_UserProfile -ErrorAction Stop |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_.LocalPath) }
        foreach ($profile in $cimProfiles) {
            $path = [Environment]::ExpandEnvironmentVariables([string]$profile.LocalPath)
            if ((Test-LocalEvidencePath $path) -and
                (-not $seenPaths.ContainsKey($path.ToLowerInvariant()))) {
                $profiles.Add([PSCustomObject]@{
                    SID = [string]$profile.SID
                    LocalPath = $path
                    Loaded = [bool]$profile.Loaded
                    Special = [bool]$profile.Special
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
    if ($candidate -match '^(?i:[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\.[a-z]{2,63})$') {
        return 'domain'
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

function Get-IndicatorMetadata {
    param([string]$IndicatorValue)

    $key = ([string]$IndicatorValue).Trim().ToLowerInvariant()
    if ($script:IndicatorMetadataByValue.ContainsKey($key)) {
        return $script:IndicatorMetadataByValue[$key]
    }
    return [PSCustomObject]@{
        Role = 'watch'
        Confidence = 'unknown'
    }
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
        $key = ('{0}|{1}' -f ([string]$indicatorRecord.Type).ToLowerInvariant(), ([string]$indicatorRecord.Value).ToLowerInvariant())
        if ($seen.ContainsKey($key)) {
            continue
        }
        $seen[$key] = $true
        $uniqueIndicators.Add($indicatorRecord)
    }
    $script:CaseIndicators = $uniqueIndicators.ToArray()
    $script:NetworkIndicatorKeys = @{}
    $script:DomainIndicatorKeys = @{}
    $script:HashIndicatorKeys = @{}
    $script:FileNameIndicatorKeys = @{}
    $script:IndicatorMetadataByValue = @{}
    foreach ($indicatorRecord in $script:CaseIndicators) {
        $type = ([string]$indicatorRecord.Type).ToLowerInvariant()
        $value = ([string]$indicatorRecord.Value).Trim().ToLowerInvariant()
        $script:IndicatorMetadataByValue[$value] = [PSCustomObject]@{
            Role = ConvertTo-NormalizedIndicatorRole ([string]$indicatorRecord.Role)
            Confidence = ConvertTo-NormalizedIndicatorConfidence ([string]$indicatorRecord.Confidence)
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
                    $script:NetworkIndicatorKeys[$normalizedEndpoint] = [string]$indicatorRecord.Value
                }
            }
        }
        elseif ($type -eq 'ip') {
            $parsedAddress = $null
            if ([Net.IPAddress]::TryParse($value, [ref]$parsedAddress)) {
                $script:NetworkIndicatorKeys[$parsedAddress.ToString().ToLowerInvariant()] = [string]$indicatorRecord.Value
            }
        }
        elseif ($type -eq 'domain') {
            $script:DomainIndicatorKeys[$value.TrimEnd('.')] = [string]$indicatorRecord.Value
            if ($value.StartsWith('www.')) {
                $script:DomainIndicatorKeys[$value.Substring(4).TrimEnd('.')] = [string]$indicatorRecord.Value
            }
        }
        elseif ($type -eq 'url') {
            try {
                $uri = [Uri]$value
                $script:DomainIndicatorKeys[$uri.DnsSafeHost.TrimEnd('.').ToLowerInvariant()] = [string]$indicatorRecord.Value
            }
            catch {
                # Invalid URLs remain available for bounded text matching.
            }
        }
        elseif ($type -eq 'sha256') {
            $script:HashIndicatorKeys[$value] = [string]$indicatorRecord.Value
        }
        elseif ($type -eq 'file_name') {
            $fileNameKey = [IO.Path]::GetFileName($value)
            if (-not [string]::IsNullOrWhiteSpace($fileNameKey)) {
                $script:FileNameIndicatorKeys[$fileNameKey.ToLowerInvariant()] = [string]$indicatorRecord.Value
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

    $domainKey = ([string]$Name).Trim().TrimEnd('.').ToLowerInvariant()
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

    switch ($Signal) {
        'ExplicitHashIndicator' { return 130 }
        'ExplicitFileNameIndicator' { return 120 }
        'IndicatorConnectedProcessExecutable' { return 110 }
        'WmiPersistence' { return 80 }
        'UnsignedServiceDll' { return 70 }
        'ShellWrappedServicePayload' { return 70 }
        'StartupOrTaskHighRiskPath' { return 55 }
        'HighRiskWritablePath' { return 45 }
        'LoadedByIndicatorConnectedProcess' { return 35 }
        'RandomLikeName' { return 35 }
        'UnsignedOrUnknown' { return 20 }
        'NonStandardPath' { return 20 }
        'NetworkActiveProcess' { return 10 }
        'PersistenceReference' { return 10 }
        'ProcessExecutable' { return 5 }
        'LoadedModule' { return 5 }
        'CommunicationRuntime' { return -25 }
        'ValidThirdPartySignature' { return -10 }
        'ValidMicrosoftSignature' { return -25 }
        default { return 0 }
    }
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

    if ($Required -or ($Score -ge 100)) {
        return 'Critical'
    }
    if ($Score -ge 65) {
        return 'High'
    }
    if ($Score -ge 25) {
        return 'Uncertain'
    }
    return 'MetadataOnly'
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
        -Notes ('Prioritized candidate; Tier={0}; Score={1}; Pool={2}; Sources={3}; Signals={4}' -f
            $Candidate.Tier,
            $Candidate.Score,
            $PoolName,
            ($Candidate.Sources -join ' | '),
            ($Candidate.Signals -join ' | ')) `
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
                $_
            } |
            Sort-Object @{ Expression = { if ($_.Required) { 0 } else { 1 } } },
                @{ Expression = { [int]$_.Score }; Descending = $true },
                @{ Expression = { [int64]$_.SizeBytes } },
                @{ Expression = { [string]$_.Path } }
    )
    $script:CandidateTotalCount = $allCandidates.Count
    $candidateBudget = [Math]::Min(
        [int64]640MB,
        [Math]::Max([int64]64MB, [int64]($script:HardMaxTotalBytes / 10))
    )
    $uncertaintyReserve = [int64]($candidateBudget / 5)
    $highConfidenceLimit = [int64]($candidateBudget - $uncertaintyReserve)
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

function Export-EventLogChannel {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Channel,

        [Parameter(Mandatory = $true)]
        [string]$OutputName,

        [string]$XPath,

        [int]$TimeoutSeconds = 240
    )

    if (-not [string]::IsNullOrWhiteSpace($XPath)) {
        $queryHasEvents = Test-EventLogQueryHasEvents $Channel $XPath
        if ($null -eq $queryHasEvents) {
            return [PSCustomObject]@{
                Success = $false
                Status = 'QueryError'
                ExitCode = 15001
                StdErr = 'Event-log query preflight failed; native export was not attempted'
            }
        }
        if (($null -ne $queryHasEvents) -and (-not $queryHasEvents)) {
            return [PSCustomObject]@{
                Success = $false
                Status = 'EmptyOrMissing'
                ExitCode = 0
                StdErr = ''
            }
        }
    }

    $destination = Get-StagingDestination (Join-Path '06_EventLogs' $OutputName)
    $arguments = @('epl', $Channel, $destination, '/ow:true')
    if (-not [string]::IsNullOrWhiteSpace($XPath)) {
        $arguments += "/q:$XPath"
    }
    return (Invoke-NativeFileExport $script:WevtutilExe $arguments $destination 'EventLogs' $TimeoutSeconds ("Channel=$Channel") (500MB))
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
        [int]$MinimumWindowMinutes = 60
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
    $exportResult = Export-EventLogChannel $Channel $outputName $query 300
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
        # Preserve the evidence closest to the alert first. If collection stops
        # in the newer half, explicitly account for the older unattempted half.
        $rightStatus = Export-EventLogInterval $Channel $OutputPrefix $midpoint $endBoundary $EventCondition $AttemptState $MaxAttempts $MinimumWindowMinutes
        if ($rightStatus -in @('Budget', 'Timeout', 'Limit')) {
            Write-SkippedArtifact 'EventLogs' $Channel 0 ("Collection stopped before older sibling; missing {0:o} to {1:o}; StopStatus={2}" -f $startBoundary, $midpoint, $rightStatus) -MarksPartial
            return $rightStatus
        }
        return (Export-EventLogInterval $Channel $OutputPrefix $startBoundary $midpoint $EventCondition $AttemptState $MaxAttempts $MinimumWindowMinutes)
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

        [int]$MaxWindows = 200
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
        $status = Export-EventLogInterval $Channel $OutputPrefix $windowStart $cursor $EventCondition $attemptState $MaxWindows 60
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
        [int]$WindowDays = 7
    )

    $groupIndex = 0
    $results = New-Object 'System.Collections.Generic.List[object]'
    foreach ($eventIdGroupRecord in @(Split-EventIdGroups $EventIds 15)) {
        $groupIndex++
        $eventIdGroup = @($eventIdGroupRecord.EventIds)
        $condition = ConvertTo-EventIdCondition @($eventIdGroup)
        $query = "*[System[($condition and TimeCreated[timediff(@SystemTime) <= $LookbackMilliseconds])]]"
        $outputName = '{0}_{1:D2}.evtx' -f $OutputPrefix, $groupIndex
        $result = Export-EventLogChannel $Channel $outputName $query 300
        $results.Add([PSCustomObject]@{
            Group = $groupIndex
            EventIds = (@($eventIdGroup) -join ',')
            Status = $result.Status
            Success = [bool]$result.Success
        })
        if ((-not $result.Success) -and ($result.Status -in @('Oversize', 'Timeout'))) {
            $windowPrefix = '{0}_{1:D2}_window' -f $OutputPrefix, $groupIndex
            [void](Export-EventLogWindows $Channel $windowPrefix $StartUtc $EndUtc $WindowDays $condition 200)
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
    if (Test-CollectionDeadline) {
        Write-Log "Skipping stage '$Name' because the overall runtime budget was reached." 'WARN'
        Write-SkippedArtifact $Name '[stage]' 0 'Overall runtime budget reached' -MarksPartial:$AffectsCompleteness
        $script:StageResults.Add([PSCustomObject]@{
            Stage = $Name
            Status = 'Deadline'
            AffectsCompleteness = $AffectsCompleteness
            StartUtc = $stageStartUtc.ToString('o')
            EndUtc = [DateTime]::UtcNow.ToString('o')
            Message = 'Overall runtime budget reached'
        })
        return
    }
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
            Status = $stageStatus
            AffectsCompleteness = $AffectsCompleteness
            StartUtc = $stageStartUtc.ToString('o')
            EndUtc = [DateTime]::UtcNow.ToString('o')
            Message = $stageMessage
        })
        $script:CurrentStageAffectsCompleteness = $previousStageCompleteness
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
    if (Test-CollectionDeadline) {
        Write-SkippedArtifact $Name $Target 0 'Overall runtime budget reached before isolated operation' -MarksPartial:$AffectsCompleteness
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

    # NetLocalGroupGetMembers with a null server name is constrained to the
    # local SAM. Level 0 returns SID pointers only; no SID-to-name translation
    # or remote identity lookup is requested.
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
    foreach ($profile in $userProfiles) {
        if ($profile.Special) {
            continue
        }
        $profileLabel = if (-not [string]::IsNullOrWhiteSpace($profile.SID)) {
            Get-SafeFileName $profile.SID
        }
        else {
            Get-SafeFileName (Split-Path -Leaf $profile.LocalPath)
        }
        $roots = @(
            [PSCustomObject]@{ Name = 'Downloads'; Path = (Join-Path $profile.LocalPath 'Downloads'); Depth = 6; Max = 1500 },
            [PSCustomObject]@{ Name = 'Desktop'; Path = (Join-Path $profile.LocalPath 'Desktop'); Depth = 5; Max = 1000 },
            [PSCustomObject]@{ Name = 'Documents'; Path = (Join-Path $profile.LocalPath 'Documents'); Depth = 3; Max = 1500 },
            [PSCustomObject]@{ Name = 'UserTemp'; Path = (Join-Path $profile.LocalPath 'AppData\Local\Temp'); Depth = 7; Max = 1500 }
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

    [void](Invoke-IsolatedCollectionOperation 'Defender' 'SecurityCenter2 AntiVirusProduct' {
        $securityProducts = @(
            Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName 'AntiVirusProduct' |
                Select-Object displayName, instanceGuid, pathToSignedProductExe,
                    pathToSignedReportingExe, productState, timestamp
        )
        $script:SecurityProductCount = $securityProducts.Count
        Export-CsvArtifact '12_Defender\security_center_antivirus_products.csv' $securityProducts 'Defender' 'Registered endpoint antivirus products'
    })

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

function Get-CollectionObjectiveRows {
    $securityCoreExpectedCount = @($script:SecurityCoreExportResults).Count
    $securityCoreCoveredCount = @(
        $script:SecurityCoreExportResults |
            Where-Object { $_.Success -or ($_.Status -eq 'EmptyOrMissing') }
    ).Count
    $browserHistoryCount = Get-StagingArtifactCount '09_Browsers' 'History*' -Recurse
    $recentCoverageCount = @(
        $script:SelectionCoverageRows |
            Where-Object { $_.Category -eq 'RecentFiles' }
    ).Count
    $defenderEvidenceCount = Get-StagingArtifactCount '12_Defender' '*' -Recurse
    $defenderCmdletCoverageCount = @($script:DefenderCmdletCoverageRows).Count
    $sensitiveMessagingRows = @(
        $script:SelectionCoverageRows |
            Where-Object { $_.Category -eq 'CommunicationsSensitive' }
    )
    $sensitiveMessagingBoundedCount = @(
        $sensitiveMessagingRows |
            Where-Object { $_.EnumerationWasBounded }
    ).Count

    return @(
        [PSCustomObject]@{
            Objective = 'Initial process state'
            Priority = 'P0'
            Status = if (Test-Path -LiteralPath (Join-Path $script:StagingRoot '01_Volatile\initial_processes.csv')) { 'Success' } else { 'Missing' }
            Evidence = '01_Volatile\initial_processes.csv'
            AnalyticalImpactIfMissing = 'Cannot reliably identify live processes, parents, sessions, or executable paths at acquisition start'
        },
        [PSCustomObject]@{
            Objective = 'Initial network state'
            Priority = 'P0'
            Status = if ((Test-Path -LiteralPath (Join-Path $script:StagingRoot '01_Volatile\initial_tcp_connections.csv')) -or (Test-Path -LiteralPath (Join-Path $script:StagingRoot '01_Volatile\netstat_ano.txt'))) { 'Success' } else { 'Missing' }
            Evidence = 'initial_tcp_connections.csv; netstat_ano.txt'
            AnalyticalImpactIfMissing = 'Cannot attribute acquisition-time network endpoints to processes'
        },
        [PSCustomObject]@{
            Objective = 'Interactive and logon sessions'
            Priority = 'P0'
            Status = if (Test-Path -LiteralPath (Join-Path $script:StagingRoot '01_Volatile\logon_sessions_cim.csv')) { 'Success' } else { 'Missing' }
            Evidence = 'logon_sessions_cim.csv; logged_on_user_associations_cim.csv; session_process_associations_cim.csv'
            AnalyticalImpactIfMissing = 'Cannot reconstruct current logon sessions independently of native session tools'
        },
        [PSCustomObject]@{
            Objective = 'Persistence configuration'
            Priority = 'P0'
            Status = if (Test-Path -LiteralPath (Join-Path $script:StagingRoot '05_Persistence\services.csv')) { 'Success' } else { 'Missing' }
            Evidence = 'services.csv; scheduled_tasks.csv; WMI subscription XML; startup and registry references'
            AnalyticalImpactIfMissing = 'Service, task, startup, driver, and WMI persistence may be missed'
        },
        [PSCustomObject]@{
            Objective = 'Security core events'
            Priority = 'P0'
            Status = if (($securityCoreExpectedCount -gt 0) -and ($securityCoreCoveredCount -eq $securityCoreExpectedCount)) { 'Success' } elseif ($securityCoreCoveredCount -gt 0) { 'Partial' } else { 'Missing' }
            Evidence = "Security_core_recent_*.evtx and Security_core_export_groups.csv; CoveredGroups=$securityCoreCoveredCount/$securityCoreExpectedCount"
            AnalyticalImpactIfMissing = 'Process creation, service installation, account change, task creation, and audit changes may be unavailable'
        },
        [PSCustomObject]@{
            Objective = 'Registry mechanism evidence'
            Priority = 'P1'
            Status = if ((Test-Path -LiteralPath (Join-Path $script:StagingRoot '07_Registry\SYSTEM.hiv')) -and (Test-Path -LiteralPath (Join-Path $script:StagingRoot '07_Registry\SOFTWARE.hiv'))) { 'Success' } else { 'Partial' }
            Evidence = '07_Registry\SYSTEM.hiv; SOFTWARE.hiv; user hives and targeted exports'
            AnalyticalImpactIfMissing = 'Offline validation of services, tasks, policies, execution history, and user persistence is reduced'
        },
        [PSCustomObject]@{
            Objective = 'Browser delivery evidence'
            Priority = 'P1'
            Status = if ($browserHistoryCount -gt 0) { 'Success' } else { 'Missing' }
            Evidence = "09_Browsers recursive History artifacts; Count=$browserHistoryCount"
            AnalyticalImpactIfMissing = 'Initial download URL, referrer, timing, and user-driven execution chain may be unavailable'
        },
        [PSCustomObject]@{
            Objective = 'Recent delivery content'
            Priority = 'P1'
            Status = if ($recentCoverageCount -gt 0) { 'Success' } else { 'Missing' }
            Evidence = "11_RecentFiles and selection_coverage.csv; CoveredRoots=$recentCoverageCount"
            AnalyticalImpactIfMissing = 'Original installers, archives, scripts, shortcuts, and nearby delivery files may not be preserved'
        },
        [PSCustomObject]@{
            Objective = 'Endpoint protection evidence'
            Priority = 'P1'
            Status = if ($script:DefenderUnexpectedFailureCount -gt 0) { 'Partial' } elseif (($defenderEvidenceCount -gt 0) -and ($script:SecurityProductCount -gt 0)) { 'Success' } else { 'Missing' }
            Evidence = "12_Defender; Files=$defenderEvidenceCount; RegisteredProducts=$($script:SecurityProductCount); DefenderCmdletsAccounted=$defenderCmdletCoverageCount"
            AnalyticalImpactIfMissing = 'Exclusions, detections, remediation state, and process-taint provenance may be unavailable'
        },
        [PSCustomObject]@{
            Objective = 'Final volatile comparison'
            Priority = 'P1'
            Status = if ((Test-Path -LiteralPath (Join-Path $script:StagingRoot '01_Volatile\final_processes.csv')) -and ((Test-Path -LiteralPath (Join-Path $script:StagingRoot '01_Volatile\final_tcp_connections.csv')) -or (Test-Path -LiteralPath (Join-Path $script:StagingRoot '01_Volatile\final_netstat_ano.txt')))) { 'Success' } else { 'Missing' }
            Evidence = 'final_processes.csv; final_tcp_connections.csv; final_netstat_ano.txt'
            AnalyticalImpactIfMissing = 'Cannot distinguish acquisition-time process or connection changes from stable state'
        },
        [PSCustomObject]@{
            Objective = 'Sensitive messaging data'
            Priority = 'Optional'
            Status = if (-not $IncludeSensitiveMessagingData) { 'NotRequested' } elseif ($sensitiveMessagingBoundedCount -gt 0) { 'Partial' } elseif ($sensitiveMessagingRows.Count -gt 0) { 'Success' } else { 'Missing' }
            Evidence = "10_Communications sensitive databases and selection_coverage.csv; CoveredRoots=$($sensitiveMessagingRows.Count); BoundedRoots=$sensitiveMessagingBoundedCount"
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

$collectionFatalError = $null
$archiveCreated = $false
$finalZipPath = $null
$finalHashPath = $null

try {
    Invoke-CollectionStage 'Metadata and time anchors' {
        try {
            Initialize-CaseIndicators -Values $Indicator -Path $IndicatorFile
        }
        catch {
            Write-CollectionError 'IndicatorInitialization' $IndicatorFile $_
            Initialize-CaseIndicators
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
            try { $runtimePath = $runtimeProcess.Path } catch { }
            try { $runtimeStartTime = $runtimeProcess.StartTime } catch { }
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
                Get-DnsClientCache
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
                    # Protected processes may not expose their executable path.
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
                            # Version metadata is optional.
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
        foreach ($profile in (Get-UserProfiles)) {
            if ($profile.Special) {
                continue
            }
            $startupRoots += (Join-Path $profile.LocalPath 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')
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
        foreach ($reference in $referencedCommands) {
            foreach ($executablePath in @(Get-LocalFilePathsFromCommandLine ([string]$reference.Command) ([string]$reference.WorkingDirectory))) {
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
                $referenceRow.CandidateId = $candidate.CandidateId
                $referenceRow.CandidateKey = $candidate.Path.ToLowerInvariant()
                $referenceRow.SignatureStatus = $candidate.SignatureStatus
                $referenceRow.SignerSubject = $candidate.SignerSubject
            }
        }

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
        $recentLogonDays = [Math]::Min($LookbackDays, 30)
        $recentLogonMilliseconds = [int64]$recentLogonDays * 24 * 60 * 60 * 1000
        $allRecentQuery = "*[System[TimeCreated[timediff(@SystemTime) <= $lookbackMilliseconds]]]"
        $eventStartUtc = [DateTime]::UtcNow.AddDays(-1 * $LookbackDays)
        $eventEndUtc = [DateTime]::UtcNow

        # Security is collected before lower-priority channels so that the event
        # category budget cannot be consumed first by verbose operational logs.
        $securityCoreIds = @(
            1102, 4616, 4648, 4672, 4688, 4697, 4698, 4699, 4700,
            4701, 4702, 4719, 4720, 4722, 4724, 4725, 4726, 4728,
            4732, 4735, 4738, 4756, 4776, 4798, 4799, 5140, 5145
        )
        $script:SecurityCoreExportResults = @(
            Export-EventLogIdGroups `
                'Security' `
                'Security_core_recent' `
                $securityCoreIds `
                $lookbackMilliseconds `
                $eventStartUtc `
                $eventEndUtc `
                7
        )
        Export-CsvArtifact '06_EventLogs\Security_core_export_groups.csv' $script:SecurityCoreExportResults 'EventLogs' 'Security event-ID groups and export outcomes'

        $securityLogonQuery = "*[System[((EventID=4624 or EventID=4625 or EventID=4634 or EventID=4647) and TimeCreated[timediff(@SystemTime) <= $recentLogonMilliseconds])]]"
        $securityLogonResult = Export-EventLogChannel 'Security' 'Security_logons_recent.evtx' $securityLogonQuery 300
        if ((-not $securityLogonResult.Success) -and ($securityLogonResult.Status -notin @('EmptyOrMissing', 'Budget', 'QueryError'))) {
            $logonStartUtc = [DateTime]::UtcNow.AddDays(-1 * $recentLogonDays)
            Export-EventLogWindows 'Security' 'Security_logons_window' $logonStartUtc $eventEndUtc 3 '(EventID=4624 or EventID=4625 or EventID=4634 or EventID=4647)' 200
        }

        $channels = @(
            [PSCustomObject]@{ Channel = 'System'; Name = 'System_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Application'; Name = 'Application_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Windows PowerShell'; Name = 'Windows_PowerShell_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-PowerShell/Operational'; Name = 'PowerShell_Operational_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-Windows Defender/Operational'; Name = 'Defender_Operational_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-TaskScheduler/Operational'; Name = 'TaskScheduler_Operational_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-WMI-Activity/Operational'; Name = 'WMI_Activity_Operational_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-Bits-Client/Operational'; Name = 'BITS_Client_Operational_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-DNS-Client/Operational'; Name = 'DNS_Client_Operational_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-NetworkProfile/Operational'; Name = 'NetworkProfile_Operational_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-WLAN-AutoConfig/Operational'; Name = 'WLAN_AutoConfig_Operational_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'; Name = 'Windows_Firewall_Operational_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Name = 'RDP_RemoteConnectionManager_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Name = 'RDP_LocalSessionManager_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-TerminalServices-RDPClient/Operational'; Name = 'RDP_Client_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational'; Name = 'RDP_CoreTS_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-WinRM/Operational'; Name = 'WinRM_Operational_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-SMBClient/Connectivity'; Name = 'SMBClient_Connectivity_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-SMBClient/Security'; Name = 'SMBClient_Security_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-SMBServer/Operational'; Name = 'SMBServer_Operational_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-CodeIntegrity/Operational'; Name = 'CodeIntegrity_Operational_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-AppLocker/EXE and DLL'; Name = 'AppLocker_EXE_DLL_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-AppLocker/MSI and Script'; Name = 'AppLocker_MSI_Script_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-DriverFrameworks-UserMode/Operational'; Name = 'DriverFrameworks_UserMode_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-Partition/Diagnostic'; Name = 'Partition_Diagnostic_recent.evtx' },
            [PSCustomObject]@{ Channel = 'Microsoft-Windows-Sysmon/Operational'; Name = 'Sysmon_Operational_recent.evtx' }
        )
        $channelConfigurationRows = New-Object 'System.Collections.Generic.List[object]'
        try {
            $securityLogInfo = Get-WinEvent -ListLog 'Security' -ErrorAction Stop
            $channelConfigurationRows.Add([PSCustomObject]@{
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
            $channelIsRequired = ($channel.Channel -in @('System', 'Application'))
            if (Test-CollectionDeadline) {
                Write-SkippedArtifact 'EventLogs' $channel.Channel 0 ("Deadline reached before channel; missing {0:o} to {1:o}" -f $eventStartUtc, $eventEndUtc) -MarksPartial
                continue
            }
            try {
                $logInfo = Get-WinEvent -ListLog $channel.Channel -ErrorAction Stop
                $channelConfigurationRows.Add([PSCustomObject]@{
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
                    Write-SkippedArtifact 'EventLogs' $channel.Channel 0 'Event channel exists but is disabled'
                    continue
                }
                if ([int64]$logInfo.FileSize -gt $script:MaxFileBytes) {
                    $windowDays = 7
                    if ($channel.Channel -eq 'Microsoft-Windows-Sysmon/Operational') {
                        $windowDays = 1
                    }
                    $prefix = [IO.Path]::GetFileNameWithoutExtension($channel.Name)
                    Export-EventLogWindows $channel.Channel $prefix $eventStartUtc $eventEndUtc $windowDays '' 200
                }
                else {
                    $channelExportResult = Export-EventLogChannel $channel.Channel $channel.Name $allRecentQuery 240
                    if ((-not $channelExportResult.Success) -and ($channelExportResult.Status -in @('Oversize', 'Timeout'))) {
                        $prefix = [IO.Path]::GetFileNameWithoutExtension($channel.Name)
                        Export-EventLogWindows $channel.Channel $prefix $eventStartUtc $eventEndUtc 7 '' 200
                    }
                }
            }
            catch {
                Write-SkippedArtifact 'EventLogs' $channel.Channel 0 ("Event channel unavailable or inaccessible: {0}" -f $_.Exception.Message) -MarksPartial:$channelIsRequired
            }
        }
        Export-CsvArtifact '06_EventLogs\key_channel_configuration.csv' $channelConfigurationRows.ToArray() 'Metadata' 'Enabled state, retention capacity, record count, and current size for key channels'

        $systemPriorityExpression = '(EventID=104 or EventID=6005 or EventID=6006 or EventID=6008 or EventID=1074 or EventID=7034 or EventID=7035 or EventID=7036 or EventID=7040 or EventID=7045)'
        $systemPriorityQuery = "*[System[(($systemPriorityExpression) and TimeCreated[timediff(@SystemTime) <= $lookbackMilliseconds])]]"
        $systemPriorityResult = Export-EventLogChannel 'System' 'System_priority_events.evtx' $systemPriorityQuery 240
        if ((-not $systemPriorityResult.Success) -and ($systemPriorityResult.Status -in @('Oversize', 'Timeout'))) {
            Export-EventLogWindows 'System' 'System_priority_window' $eventStartUtc $eventEndUtc 7 $systemPriorityExpression 200
        }

        $firewallLog = Join-Path $env:SystemRoot 'System32\LogFiles\Firewall\pfirewall.log'
        [void](Copy-ForensicFile $firewallLog '06_EventLogs\pfirewall.log' 'EventLogs' 'Local Windows Firewall text log, if enabled' (50MB))
    }

    Invoke-CollectionStage 'Registry evidence' {
        $configRoot = Join-Path $env:SystemRoot 'System32\config'
        [void](Save-RegistryHive 'HKLM\SYSTEM' 'SYSTEM.hiv' 'SYSTEM hive: services, drivers, Shimcache, BAM/DAM, USB, network configuration' (Join-Path $configRoot 'SYSTEM'))
        [void](Save-RegistryHive 'HKLM\SOFTWARE' 'SOFTWARE.hiv' 'SOFTWARE hive: installed software, persistence, policies, TaskCache' (Join-Path $configRoot 'SOFTWARE'))
        [void](Save-RegistryHive 'HKU\.DEFAULT' 'DEFAULT.hiv' 'Default user registry hive' (Join-Path $configRoot 'DEFAULT'))
        if ($IncludeSensitiveRegistryHives) {
            [void](Save-RegistryHive 'HKLM\SAM' 'SAM_sensitive.hiv' 'Sensitive optional hive; contains local account credential material' (Join-Path $configRoot 'SAM'))
            [void](Save-RegistryHive 'HKLM\SECURITY' 'SECURITY_sensitive.hiv' 'Sensitive optional hive; contains LSA security material' (Join-Path $configRoot 'SECURITY'))
        }
        else {
            Write-SkippedArtifact 'Registry' 'HKLM\SAM' 0 'Sensitive hive omitted by default; use -IncludeSensitiveRegistryHives if formally required'
            Write-SkippedArtifact 'Registry' 'HKLM\SECURITY' 0 'Sensitive hive omitted by default; use -IncludeSensitiveRegistryHives if formally required'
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
        foreach ($profile in $userProfiles) {
            $profileLabel = if (-not [string]::IsNullOrWhiteSpace($profile.SID)) { $profile.SID } else { Get-SafeFileName (Split-Path -Leaf $profile.LocalPath) }
            $profileLabel = Get-SafeFileName $profileLabel

            $ntUserPath = Join-Path $profile.LocalPath 'NTUSER.DAT'
            $usrClassPath = Join-Path $profile.LocalPath 'AppData\Local\Microsoft\Windows\UsrClass.dat'
            $ntUserSaved = $false
            $usrClassSaved = $false
            if (-not [string]::IsNullOrWhiteSpace($profile.SID) -and $profile.Loaded) {
                $profileHiveAffectsCompleteness = (-not [bool]$profile.Special)
                $ntUserSaved = Save-RegistryHive `
                    -Hive ("HKU\{0}" -f $profile.SID) `
                    -OutputName ("Users\{0}_NTUSER_loaded.hiv" -f $profileLabel) `
                    -Notes ("Loaded user hive for $($profile.SID)") `
                    -SourceFilePath $ntUserPath `
                    -SourceFileRequired $false `
                    -AffectsCompleteness $profileHiveAffectsCompleteness
                try {
                    if (Test-Path -LiteralPath ("Registry::HKEY_USERS\{0}_Classes" -f $profile.SID)) {
                        $usrClassSaved = Save-RegistryHive `
                            -Hive ("HKU\{0}_Classes" -f $profile.SID) `
                            -OutputName ("Users\{0}_UsrClass_loaded.hiv" -f $profileLabel) `
                            -Notes ("Loaded user Classes hive for $($profile.SID)") `
                            -SourceFilePath $usrClassPath `
                            -SourceFileRequired $false `
                            -AffectsCompleteness $profileHiveAffectsCompleteness
                    }
                }
                catch {
                    Write-CollectionError 'Registry.UserClasses' $profile.SID $_
                }
            }

            if (-not $ntUserSaved) {
                [void](Copy-ForensicFile $ntUserPath ("07_Registry\Users\{0}_NTUSER_file.DAT" -f $profileLabel) 'Registry' ("User hive file for $profileLabel") (250MB))
            }
            if (-not $usrClassSaved) {
                [void](Copy-ForensicFile $usrClassPath ("07_Registry\Users\{0}_UsrClass_file.dat" -f $profileLabel) 'Registry' ("User Classes hive file for $profileLabel") (250MB))
            }

            if (-not [string]::IsNullOrWhiteSpace($profile.SID) -and $profile.Loaded) {
                $userKeys = @(
                    "HKU\$($profile.SID)\Software\Microsoft\Windows\CurrentVersion\Run",
                    "HKU\$($profile.SID)\Software\Microsoft\Windows\CurrentVersion\RunOnce",
                    "HKU\$($profile.SID)\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                    "HKU\$($profile.SID)\Software\Microsoft\Command Processor",
                    "HKU\$($profile.SID)\Software\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks",
                    "HKU\$($profile.SID)\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved",
                    "HKU\$($profile.SID)\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist",
                    "HKU\$($profile.SID)\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
                    "HKU\$($profile.SID)\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32",
                    "HKU\$($profile.SID)\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2",
                    "HKU\$($profile.SID)\Software\Microsoft\Terminal Server Client",
                    "HKU\$($profile.SID)\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                    "HKU\$($profile.SID)\Environment",
                    "HKU\$($profile.SID)\Console",
                    "HKU\$($profile.SID)\Software\Console",
                    "HKU\$($profile.SID)\Software\Classes\mscfile\Shell\Open\Command",
                    "HKU\$($profile.SID)\Software\Classes\ms-settings\Shell\Open\Command",
                    "HKU\$($profile.SID)\Software\Classes\ms-settings\CurVer"
                )
                if ($script:CollectMessagingArtifacts) {
                    $userKeys += "HKU\$($profile.SID)\Software\Tencent\WeChat"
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
        Copy-SelectedFilesFromTree $amcacheRoot '08_ExecutionArtifacts\Amcache' 'ExecutionArtifacts' @('.hve', '.log') @('Amcache.hve') 'Amcache registry hive and transaction logs' 2 100 $null (512MB)

        $pcaRoot = Join-Path $env:SystemRoot 'AppCompat\pca'
        Write-DirectoryInventory $pcaRoot '08_ExecutionArtifacts\PCA\inventory.tsv' 4 10000 $null 'ExecutionArtifacts'
        Copy-SelectedFilesFromTree $pcaRoot '08_ExecutionArtifacts\PCA' 'ExecutionArtifacts' @('.txt', '.db', '.sqlite', '.log') @() 'Program Compatibility Assistant artifact' 4 1000 $null (256MB)

        $sruRoot = Join-Path $env:SystemRoot 'System32\sru'
        Write-DirectoryInventory $sruRoot '08_ExecutionArtifacts\SRUM\inventory.tsv' 3 2000 $null 'ExecutionArtifacts'
        Copy-SelectedFilesFromTree $sruRoot '08_ExecutionArtifacts\SRUM' 'ExecutionArtifacts' @('.dat', '.log', '.jrs', '.chk') @('SRUDB.dat') 'SRUM database and recovery files' 3 100 $null (512MB)

        $bitsRoot = Join-Path $env:ProgramData 'Microsoft\Network\Downloader'
        Write-DirectoryInventory $bitsRoot '08_ExecutionArtifacts\BITS\inventory.tsv' 3 2000 $null 'ExecutionArtifacts'
        Copy-SelectedFilesFromTree $bitsRoot '08_ExecutionArtifacts\BITS' 'ExecutionArtifacts' @('.dat', '.db', '.log') @() 'BITS local database artifact' 3 100 $null (512MB)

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
        foreach ($profile in $orderedUserProfiles) {
            if ($profile.Special) {
                continue
            }
            $profileLabel = if (-not [string]::IsNullOrWhiteSpace($profile.SID)) { Get-SafeFileName $profile.SID } else { Get-SafeFileName (Split-Path -Leaf $profile.LocalPath) }

            $recentRoot = Join-Path $profile.LocalPath 'AppData\Roaming\Microsoft\Windows\Recent'
            Copy-SelectedFilesFromTree $recentRoot ("08_ExecutionArtifacts\Users\{0}\Recent" -f $profileLabel) 'ExecutionArtifacts' @('.lnk') @() 'Recent shortcut artifact; copied but never resolved on the target' 2 3000 $null (150MB)
            Copy-SelectedFilesFromTree (Join-Path $recentRoot 'AutomaticDestinations') ("08_ExecutionArtifacts\Users\{0}\JumpLists\AutomaticDestinations" -f $profileLabel) 'ExecutionArtifacts' @('.automaticDestinations-ms') @() 'Automatic Jump List artifact' 2 3000 $null (150MB)
            Copy-SelectedFilesFromTree (Join-Path $recentRoot 'CustomDestinations') ("08_ExecutionArtifacts\Users\{0}\JumpLists\CustomDestinations" -f $profileLabel) 'ExecutionArtifacts' @('.customDestinations-ms') @() 'Custom Jump List artifact' 2 3000 $null (150MB)

            $psHistory = Join-Path $profile.LocalPath 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
            [void](Copy-ForensicFile $psHistory ("08_ExecutionArtifacts\Users\{0}\PowerShell\ConsoleHost_history.txt" -f $profileLabel) 'ExecutionArtifacts' 'PowerShell command history' (50MB))

            $activitiesRoot = Join-Path $profile.LocalPath 'AppData\Local\ConnectedDevicesPlatform'
            Copy-SelectedFilesFromTree $activitiesRoot ("08_ExecutionArtifacts\Users\{0}\ActivitiesCache" -f $profileLabel) 'ExecutionArtifacts' @('.db', '.wal', '.shm') @('ActivitiesCache.db') 'Windows Timeline / ActivitiesCache artifact' 4 200 $null (512MB)

            if ($IncludeSensitiveMessagingData) {
                $wpnRoot = Join-Path $profile.LocalPath 'AppData\Local\Microsoft\Windows\Notifications'
                Copy-SelectedFilesFromTree $wpnRoot ("08_ExecutionArtifacts\Users\{0}\Notifications" -f $profileLabel) 'ExecutionArtifacts' @('.db', '.wal', '.shm') @('wpndatabase.db') 'Optional sensitive Windows notification database' 3 100 $null (512MB)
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
        foreach ($profile in $orderedUserProfiles) {
            if ($profile.Special) {
                continue
            }
            $profileLabel = if (-not [string]::IsNullOrWhiteSpace($profile.SID)) { Get-SafeFileName $profile.SID } else { Get-SafeFileName (Split-Path -Leaf $profile.LocalPath) }
            $localAppData = Join-Path $profile.LocalPath 'AppData\Local'
            $roamingAppData = Join-Path $profile.LocalPath 'AppData\Roaming'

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
                if ((-not (Test-LocalEvidencePath $browser.Path)) -or
                    (-not (Test-Path -LiteralPath $browser.Path -PathType Container))) {
                    continue
                }
                $browserDestination = "09_Browsers\Users\$profileLabel\$($browser.Name)"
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
                    $artifactNames = @(
                        'History', 'History-journal', 'History-wal', 'History-shm',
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
            if ((Test-LocalEvidencePath $firefoxRoot) -and
                (Test-Path -LiteralPath $firefoxRoot -PathType Container)) {
                foreach ($firefoxProfile in (Get-ChildItem -LiteralPath $firefoxRoot -Directory -Force -ErrorAction SilentlyContinue)) {
                    $firefoxDestination = "09_Browsers\Users\$profileLabel\Firefox\$(Get-SafeFileName $firefoxProfile.Name)"
                    foreach ($artifactName in @(
                        'places.sqlite', 'places.sqlite-wal', 'places.sqlite-shm',
                        'sessionstore.jsonlz4', 'extensions.json', 'addons.json',
                        'prefs.js', 'handlers.json'
                    )) {
                        [void](Copy-ForensicFile (Join-Path $firefoxProfile.FullName $artifactName) (Join-Path $firefoxDestination $artifactName) 'Browsers' 'Firefox profile artifact' (250MB))
                    }
                    Copy-SelectedFilesFromTree (Join-Path $firefoxProfile.FullName 'sessionstore-backups') (Join-Path $firefoxDestination 'sessionstore-backups') 'Browsers' @('.jsonlz4') @() 'Firefox session recovery artifact' 2 100 $null (100MB)
                }
            }

            $webCacheRoot = Join-Path $localAppData 'Microsoft\Windows\WebCache'
            Write-DirectoryInventory $webCacheRoot ("09_Browsers\Users\{0}\IE_EdgeLegacy_WebCache_inventory.tsv" -f $profileLabel) 2 500 $null 'Browsers'
            Copy-SelectedFilesFromTree $webCacheRoot ("09_Browsers\Users\{0}\IE_EdgeLegacy_WebCache" -f $profileLabel) 'Browsers' @('.dat', '.log', '.jrs', '.chk') @('WebCacheV01.dat') 'IE/legacy Edge WebCache artifact' 2 100 $null (512MB)
        }
    }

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
        $cutoffUtc = [DateTime]::UtcNow.AddDays(-1 * $LookbackDays)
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
        foreach ($profile in $userProfiles) {
            if ($profile.Special) {
                continue
            }
            $profileLabel = if (-not [string]::IsNullOrWhiteSpace($profile.SID)) { Get-SafeFileName $profile.SID } else { Get-SafeFileName (Split-Path -Leaf $profile.LocalPath) }
            $localAppData = Join-Path $profile.LocalPath 'AppData\Local'
            $roamingAppData = Join-Path $profile.LocalPath 'AppData\Roaming'
            $documents = Join-Path $profile.LocalPath 'Documents'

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
                [PSCustomObject]@{ App = 'xwechat_files'; Path = (Join-Path $profile.LocalPath 'xwechat_files') }
            )) {
                if ((Test-LocalEvidencePath $standardRoot.Path) -and
                    (Test-Path -LiteralPath $standardRoot.Path -PathType Container)) {
                    $communicationRoots.Add($standardRoot)
                }
            }
            if ((-not [string]::IsNullOrWhiteSpace($profile.SID)) -and $profile.Loaded) {
                try {
                    $wechatRegistryPath = "Registry::HKEY_USERS\$($profile.SID)\Software\Tencent\WeChat"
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
                    # Missing WeChat settings are normal; targeted registry exports record the key state.
                }
            }
            elseif (-not [string]::IsNullOrWhiteSpace($profile.SID)) {
                Write-SkippedArtifact `
                    'Communications' `
                    ("{0}\NTUSER.DAT::Software\Tencent\WeChat\FileSavePath" -f $profile.LocalPath) `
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
                })
            }
        }

        # Messaging data uses only the budget remaining after the generic
        # mechanism and delivery evidence stages have completed.
        if ($IncludeSensitiveMessagingData) {
            foreach ($communicationPlan in $communicationPlans) {
                [void](Invoke-IsolatedCollectionOperation 'CommunicationsSensitive' $communicationPlan.Path {
                    Copy-SelectedFilesFromTree $communicationPlan.Path (Join-Path $communicationPlan.DestinationRoot 'sensitive_databases') 'CommunicationsSensitive' $sensitiveMessageExtensions $sensitiveMessageNames "$($communicationPlan.App) optional sensitive message/database artifact" 8 2000 $null (512MB) @('MANIFEST-')
                })
                $sdkIndex = 0
                foreach ($sdkStorageRoot in @($communicationPlan.SdkStorageRoots)) {
                    $sdkIndex++
                    $sdkDestination = Join-Path $communicationPlan.DestinationRoot ("sdk_storage_{0:D2}" -f $sdkIndex)
                    [void](Invoke-IsolatedCollectionOperation 'CommunicationsSensitive' $sdkStorageRoot {
                        Copy-SelectedFilesFromTree $sdkStorageRoot (Join-Path $sdkDestination 'sensitive_storage') 'CommunicationsSensitive' $sensitiveMessageExtensions $sensitiveMessageNames 'Feishu/Lark sdk_storage optional sensitive databases and LevelDB state' 8 2000 $null (512MB) @('MANIFEST-')
                    })
                }
            }
        }
        $script:SensitiveCommunicationsCollectionCompleted = $true

        foreach ($communicationPlan in $communicationPlans) {
            [void](Invoke-IsolatedCollectionOperation 'Communications' $communicationPlan.Path {
                Write-DirectoryInventory $communicationPlan.Path (Join-Path $communicationPlan.DestinationRoot 'inventory_recent.tsv') 8 25000 $cutoffUtc 'Communications'
                Copy-SelectedFilesFromTree $communicationPlan.Path (Join-Path $communicationPlan.DestinationRoot 'delivered_candidates') 'Communications' $messageCandidateExtensions @() "$($communicationPlan.App) recent delivered candidate" 8 1000 $cutoffUtc (350MB) @() $communicationRuntimeExclusions -UseBalancedRiskSelection
                Copy-SelectedFilesFromTree $communicationPlan.Path (Join-Path $communicationPlan.DestinationRoot 'logs_and_metadata') 'Communications' $messageMetadataExtensions @() "$($communicationPlan.App) logs/configuration" 8 1000 $cutoffUtc (200MB) @() $communicationRuntimeExclusions
            })

            $sdkIndex = 0
            foreach ($sdkStorageRoot in @($communicationPlan.SdkStorageRoots)) {
                $sdkIndex++
                $sdkDestination = Join-Path $communicationPlan.DestinationRoot ("sdk_storage_{0:D2}" -f $sdkIndex)
                [void](Invoke-IsolatedCollectionOperation 'Communications' $sdkStorageRoot {
                    Write-DirectoryInventory $sdkStorageRoot (Join-Path $sdkDestination 'inventory_recent.tsv') 8 15000 $cutoffUtc 'Communications'
                    Copy-SelectedFilesFromTree $sdkStorageRoot (Join-Path $sdkDestination 'logs_and_delivery') 'Communications' ($messageMetadataExtensions + $messageCandidateExtensions) @() 'Feishu/Lark sdk_storage logs and delivery artifacts' 8 1000 $cutoffUtc (250MB) @() $communicationRuntimeExclusions -UseBalancedRiskSelection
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
                $matches = @(
                    Select-String -LiteralPath $stagingFile.FullName -Pattern $indicatorPatterns -SimpleMatch -ErrorAction Stop |
                        Select-Object -First $remainingMatches
                )
                foreach ($match in $matches) {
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
        $collectionObjectiveRows = @(Get-CollectionObjectiveRows)
        if (@(
            $collectionObjectiveRows |
                Where-Object { ($_.Priority -eq 'P0') -and ($_.Status -in @('Partial', 'Missing')) }
        ).Count -gt 0) {
            $script:PartialCollection = $true
        }
        Export-CsvArtifact '00_Metadata\collection_objectives.csv' $collectionObjectiveRows 'Metadata' 'Evidence objectives, collection status, and analytical impact of missing evidence'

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
        $collectionStatusText = if ($script:PartialCollection -or ($script:CriticalStageFailureCount -gt 0)) {
            'PARTIAL - review collection_errors.tsv, skipped_artifacts.tsv, and exact missing intervals'
        }
        elseif ($script:RequestedOptionalBounds) {
            'COMPLETED_WITH_BOUNDS - core objectives completed; explicitly requested optional data reached a configured bound'
        }
        else {
            'Completed within configured live-triage limits'
        }
        $summary = @"
Collection status: $collectionStatusText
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
        # Continue finalization.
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
    # Final validation is read-only. Nothing already manifested is silently
    # removed here; an invariant failure keeps staging for examination.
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

# Build a final hash catalog after all size enforcement. The catalog intentionally
# does not contain a hash of itself; it is independently hashed and verified as a
# ZIP entry below.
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
if ((Test-Path -LiteralPath $finalZipPath) -or (Test-Path -LiteralPath $partialZipPath)) {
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
    if (Test-Path -LiteralPath $partialZipPath -PathType Leaf) {
        Remove-Item -LiteralPath $partialZipPath -Force -ErrorAction SilentlyContinue
    }
    Write-Host ("Archive creation or validation failed. Staging was kept at: {0}" -f $stagingRoot)
    throw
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

Write-Host ''
Write-Host 'WinIR Collector collection completed.'
Write-Host "ZIP: $finalZipPath"
Write-Host "SHA-256 sidecar: $finalHashPath"
if ($KeepStaging -or (Test-Path -LiteralPath $stagingRoot -PathType Container)) {
    Write-Host "Staging retained: $stagingRoot"
}
if (($null -ne $collectionFatalError) -or $script:PartialCollection -or ($script:StageFailureCount -gt 0)) {
    Write-Host 'WARNING: The ZIP contains partial or bounded evidence. Review 99_Logs\collection_errors.tsv and skipped_artifacts.tsv.'
    exit 2
}
if ($script:RequestedOptionalBounds) {
    Write-Host 'NOTICE: Core evidence objectives completed; explicitly requested optional data reached a configured collection bound.'
}
exit 0
