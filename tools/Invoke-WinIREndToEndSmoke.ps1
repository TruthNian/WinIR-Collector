#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputPath,

    [string]$WorkingRoot = '',

    [ValidateSet('Quick', 'Standard', 'Deep')]
    [string]$CollectionProfile = 'Quick',

    [ValidateRange(15, 60)]
    [int]$MaxRuntimeMinutes = 15,

    [switch]$RequireAdministrator,

    [switch]$AllowDirtySource,

    [switch]$DisableAnalyzer,

    [switch]$KeepSensitiveEvidence
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Import-Module (Join-Path $repositoryRoot 'src\Core\WinIR.Core.psm1') -Force
Import-Module (Join-Path $repositoryRoot 'src\Runtime\WinIR.Runtime.psm1') -Force
Import-Module (Join-Path $repositoryRoot 'src\Packaging\WinIR.Package.psm1') -Force

$isAdministrator = (New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($RequireAdministrator -and (-not $isAdministrator)) {
    throw 'The end-to-end smoke test requires an elevated Administrator token.'
}

$resolvedOutputPath = [IO.Path]::GetFullPath($OutputPath)
if (Test-Path -LiteralPath $resolvedOutputPath) {
    throw "Refusing to overwrite an existing E2E result: $resolvedOutputPath"
}
if ([string]::IsNullOrWhiteSpace($WorkingRoot)) {
    $systemVolumeRoot = [IO.Path]::GetPathRoot([Environment]::GetFolderPath('Windows'))
    $WorkingRoot = Join-Path $systemVolumeRoot 'WinIRLab'
}
$resolvedWorkingBase = [IO.Path]::GetFullPath($WorkingRoot).TrimEnd('\')
$systemVolumeRoot = [IO.Path]::GetPathRoot([Environment]::GetFolderPath('Windows'))
$workingRootOnSystemVolume = (
    [IO.Path]::GetPathRoot($resolvedWorkingBase).TrimEnd('\') -ieq
    $systemVolumeRoot.TrimEnd('\')
)
if (-not (Test-Path -LiteralPath $resolvedWorkingBase -PathType Container)) {
    [void][IO.Directory]::CreateDirectory($resolvedWorkingBase)
}
$runNonce = [Guid]::NewGuid().ToString('N')
$runRoot = [IO.Path]::GetFullPath((Join-Path $resolvedWorkingBase ('WinIR-E2E-' + $runNonce)))
if (-not $runRoot.StartsWith(($resolvedWorkingBase + '\'), [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The E2E run root escaped its requested working base.'
}
if ((-not $KeepSensitiveEvidence) -and
    (($resolvedOutputPath -eq $runRoot) -or
     $resolvedOutputPath.StartsWith(($runRoot + '\'), [StringComparison]::OrdinalIgnoreCase))) {
    throw 'OutputPath must be outside the sensitive working root when automatic cleanup is enabled.'
}
if (Test-Path -LiteralPath $runRoot) {
    throw "Refusing to reuse an existing E2E run root: $runRoot"
}
$cleanupRegistrationPath = if ($KeepSensitiveEvidence) { '' } else { $resolvedOutputPath + '.cleanup.json' }
if (-not [string]::IsNullOrWhiteSpace($cleanupRegistrationPath)) {
    if (Test-Path -LiteralPath $cleanupRegistrationPath) {
        throw "Refusing to overwrite an existing E2E cleanup registration: $cleanupRegistrationPath"
    }
    $registrationParent = Split-Path -Parent $cleanupRegistrationPath
    if (-not (Test-Path -LiteralPath $registrationParent -PathType Container)) {
        [void][IO.Directory]::CreateDirectory($registrationParent)
    }
}
try {
    [void][IO.Directory]::CreateDirectory($runRoot)
    $markerPath = Join-Path $runRoot '.winir_e2e_smoke'
    [IO.File]::WriteAllText($markerPath, ('Nonce=' + $runNonce), (New-Object Text.ASCIIEncoding))
    if (-not [string]::IsNullOrWhiteSpace($cleanupRegistrationPath)) {
        $cleanupRegistration = [ordered]@{
            schemaVersion = '1.0.0'
            nonce = $runNonce
            workingRoot = $resolvedWorkingBase
            runRoot = $runRoot
        }
        [IO.File]::WriteAllText(
            $cleanupRegistrationPath,
            (($cleanupRegistration | ConvertTo-Json -Depth 4) + "`n"),
            (New-Object Text.UTF8Encoding($false))
        )
    }
}
catch {
    if ((Test-Path -LiteralPath $runRoot -PathType Container) -and
        [IO.Path]::GetFileName($runRoot) -ceq ('WinIR-E2E-' + $runNonce) -and
        [IO.Path]::GetFullPath((Split-Path -Parent $runRoot)).TrimEnd('\') -ceq $resolvedWorkingBase) {
        Remove-Item -LiteralPath $runRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ((-not [string]::IsNullOrWhiteSpace($cleanupRegistrationPath)) -and
        (Test-Path -LiteralPath $cleanupRegistrationPath -PathType Leaf)) {
        Remove-Item -LiteralPath $cleanupRegistrationPath -Force -ErrorAction SilentlyContinue
    }
    throw
}

function Invoke-WinIRLabProcess {
    param(
        [Parameter(Mandatory = $true)][string]$ApplicationPath,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$ArgumentList,
        [Parameter(Mandatory = $true)][string]$WorkingDirectory,
        [Parameter(Mandatory = $true)][ValidateRange(1, 90)][int]$TimeoutMinutes
    )

    $commandLine = @(
        @($ApplicationPath) + @($ArgumentList) |
            ForEach-Object { ConvertTo-WinIRProcessArgument ([string]$_) }
    ) -join ' '
    $jobProcess = Start-WinIRJobProcess `
        -ApplicationPath $ApplicationPath `
        -CommandLine $commandLine `
        -WorkingDirectory $WorkingDirectory
    $stdoutReader = New-Object IO.StreamReader($jobProcess.StandardOutput, (New-Object Text.UTF8Encoding($false, $false)), $true, 65536, $true)
    $stderrReader = New-Object IO.StreamReader($jobProcess.StandardError, (New-Object Text.UTF8Encoding($false, $false)), $true, 65536, $true)
    $stdoutTask = $stdoutReader.ReadToEndAsync()
    $stderrTask = $stderrReader.ReadToEndAsync()
    try {
        $deadline = [DateTime]::UtcNow.AddMinutes($TimeoutMinutes)
        while (-not $jobProcess.ParentHasExited) {
            if ([DateTime]::UtcNow -ge $deadline) {
                $termination = Stop-WinIRJobProcess -JobProcess $jobProcess -WaitMilliseconds 10000
                if (-not $termination.Success) {
                    throw 'The timed-out E2E child process tree could not be terminated completely.'
                }
                $stdout = $stdoutTask.GetAwaiter().GetResult()
                $stderr = $stderrTask.GetAwaiter().GetResult()
                $diagnosticLines = @(
                    (($stdout + "`n" + $stderr) -split '\r?\n') |
                        Where-Object {
                            $_ -match '(?i)Stage (started|completed|failed)|overall runtime budget|WinIR Collector final status'
                        } |
                        Select-Object -Last 8
                )
                if ($diagnosticLines.Count -eq 0) {
                    $diagnosticLines = @(
                        (($stderr + "`n" + $stdout) -split '\r?\n') |
                            Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                            Select-Object -Last 4
                    )
                }
                $diagnosticSummary = [regex]::Replace(($diagnosticLines -join ' | '), '[\x00-\x1F\x7F]+', ' ').Trim()
                if ($diagnosticSummary.Length -gt 768) {
                    $diagnosticSummary = $diagnosticSummary.Substring($diagnosticSummary.Length - 768)
                }
                throw "E2E child process exceeded the $TimeoutMinutes-minute watchdog. LastCollectorState=$diagnosticSummary"
            }
            Start-Sleep -Milliseconds 250
        }
        $exitCode = $jobProcess.ExitCode
        $drainDeadline = [DateTime]::UtcNow.AddSeconds(30)
        while (($jobProcess.ActiveProcessCount -gt 0) -and ([DateTime]::UtcNow -lt $drainDeadline)) {
            Start-Sleep -Milliseconds 100
        }
        if ($jobProcess.ActiveProcessCount -gt 0) {
            $termination = Stop-WinIRJobProcess -JobProcess $jobProcess -WaitMilliseconds 10000
            throw "E2E child descendants outlived their parent; forced termination success=$($termination.Success)."
        }
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        if (($stdout.Length -gt 8MB) -or ($stderr.Length -gt 8MB)) {
            throw 'E2E child diagnostic output exceeded the 8 MiB boundary.'
        }
        return [PSCustomObject]@{
            ExitCode = $exitCode
            StdOut = $stdout
            StdErr = $stderr
            ResidualProcessCount = [int]$jobProcess.ActiveProcessCount
        }
    }
    finally {
        $stdoutReader.Dispose()
        $stderrReader.Dispose()
        $jobProcess.Dispose()
    }
}

function Read-WinIRLabZipEntryText {
    param(
        [Parameter(Mandatory = $true)]$Archive,
        [Parameter(Mandatory = $true)][string]$Name,
        [ValidateRange(1, 67108864)][long]$MaximumBytes = 16MB
    )

    $entries = @($Archive.Entries | Where-Object { $_.FullName -ceq $Name })
    if ($entries.Count -ne 1) { throw "Verified package lacks exactly one E2E entry: $Name" }
    if ([int64]$entries[0].Length -gt $MaximumBytes) { throw "E2E entry exceeds its read boundary: $Name" }
    $reader = New-Object IO.StreamReader($entries[0].Open(), (New-Object Text.UTF8Encoding($true, $true)), $true, 65536)
    try { return $reader.ReadToEnd() }
    finally { $reader.Dispose() }
}

$failure = $null
$result = [ordered]@{
    schemaVersion = '1.0.0'
    observedUtc = [DateTime]::UtcNow.ToString('o')
    profile = $CollectionProfile
    isAdministrator = $isAdministrator
    passed = $false
    packageVerified = $false
    analyzerVerified = $false
    collectorExitCode = -1
    overallStatus = ''
    entryCount = 0
    uncompressedBytes = 0
    executedStageCount = 0
    successfulStageCount = 0
    notRequestedStageCount = 0
    failedOrBoundedStageCount = 0
    operationFailureCount = 0
    collectionErrorCount = 0
    collectionErrorDiagnostics = @()
    parameterContractErrorCount = 0
    collectorSnapshotCount = 0
    residualCollectorSnapshotCount = 0
    residualChildProcessCount = 0
    analysisOutputFileCount = 0
    cleanupPerformed = $false
    sensitiveEvidenceRetained = [bool]$KeepSensitiveEvidence
    sensitiveEvidenceRoot = if ($KeepSensitiveEvidence) { $runRoot } else { '' }
    failureType = ''
    failureMessage = ''
}

try {
    $bundleDirectory = Join-Path $runRoot 'bundle'
    $buildParameters = @{ OutputDirectory = $bundleDirectory }
    if ($AllowDirtySource) { $buildParameters['AllowDirty'] = $true }
    $buildOutput = @(
        & (Join-Path $repositoryRoot 'build\Build-WinIRCollector.ps1') @buildParameters |
            Where-Object { $null -ne $_.PSObject.Properties['OutputPath'] }
    )
    if ($buildOutput.Count -ne 1) { throw 'The E2E bundle build did not return exactly one collector.' }

    $evidenceDirectory = Join-Path $runRoot 'evidence'
    [void][IO.Directory]::CreateDirectory($evidenceDirectory)
    $windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $collectorArguments = @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass',
        '-File', [string]$buildOutput[0].OutputPath,
        '-OutputDirectory', $evidenceDirectory,
        '-CaseId', 'WINIR-LAB-E2E',
        '-LookbackDays', '1',
        '-MaxFileMB', '64',
        '-MaxTotalMB', '2048',
        '-MaxRuntimeMinutes', [string]$MaxRuntimeMinutes,
        '-CollectionProfile', $CollectionProfile
    )
    if ($workingRootOnSystemVolume) {
        $collectorArguments += '-AllowSystemVolumeOutput'
    }
    $collectorWatchdogMinutes = [Math]::Min(90, ($MaxRuntimeMinutes + 30))
    $collectorProcess = Invoke-WinIRLabProcess `
        -ApplicationPath $windowsPowerShell `
        -ArgumentList $collectorArguments `
        -WorkingDirectory $repositoryRoot `
        -TimeoutMinutes $collectorWatchdogMinutes
    $result.collectorExitCode = $collectorProcess.ExitCode
    $result.residualChildProcessCount = $collectorProcess.ResidualProcessCount
    if ($collectorProcess.ExitCode -notin @(0, 2)) {
        throw "Collector returned release-blocking exit code $($collectorProcess.ExitCode)."
    }

    $zipFiles = @(Get-ChildItem -LiteralPath $evidenceDirectory -File -Filter '*.zip')
    if ($zipFiles.Count -ne 1) { throw 'The E2E collector did not publish exactly one ZIP.' }
    $verification = Test-WinIREvidencePackage -ZipPath $zipFiles[0].FullName
    $result.packageVerified = [bool]$verification.Verified
    $result.overallStatus = [string]$verification.OverallStatus
    $result.entryCount = [int]$verification.EntryCount
    $result.uncompressedBytes = [int64]$verification.UncompressedBytes

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($zipFiles[0].FullName)
    try {
        $stageRows = @((Read-WinIRLabZipEntryText $archive '00_Metadata/stage_results.csv') | ConvertFrom-Csv)
        $operationRows = @((Read-WinIRLabZipEntryText $archive '00_Metadata/operation_results.csv') | ConvertFrom-Csv)
        $errorRows = @((Read-WinIRLabZipEntryText $archive '99_Logs/collection_errors.tsv') | ConvertFrom-Csv -Delimiter "`t")
        $vssRows = @((Read-WinIRLabZipEntryText $archive '99_Logs/vss_operations.tsv') | ConvertFrom-Csv -Delimiter "`t")
        $result.executedStageCount = @($stageRows | Where-Object { $_.Status -ne 'NotRequested' }).Count
        $result.successfulStageCount = @($stageRows | Where-Object { $_.Status -eq 'Success' }).Count
        $result.notRequestedStageCount = @($stageRows | Where-Object { $_.Status -eq 'NotRequested' }).Count
        $result.failedOrBoundedStageCount = @($stageRows | Where-Object { $_.Status -notin @('Success', 'NotRequested') }).Count
        $result.operationFailureCount = @($operationRows | Where-Object { $_.Success -ne 'True' }).Count
        $result.collectionErrorCount = $errorRows.Count
        $result.collectionErrorDiagnostics = @(
            $errorRows |
                Select-Object -First 16 |
                ForEach-Object {
                    [PSCustomObject]@{
                        Stage = [string]$_.Stage
                        FailureClass = [string]$_.FailureClass
                        ExceptionType = [string]$_.ExceptionType
                        AffectsCompleteness = ([string]$_.AffectsCompleteness -eq 'True')
                    }
                }
        )
        $result.parameterContractErrorCount = @(
            $errorRows |
                Where-Object {
                    ([string]$_.ExceptionType -match 'ArgumentException|ParameterBinding') -or
                    ([string]$_.Message -match 'Argument types do not match|Cannot bind argument')
                }
        ).Count
        $createdSnapshotIds = @(
            $vssRows |
                Where-Object { ($_.Action -eq 'Create') -and ($_.Result -eq 'Success') } |
                ForEach-Object { [string]$_.ShadowId } |
                Where-Object { $_ -match '^\{[A-Fa-f0-9-]{36}\}$' } |
                Sort-Object -Unique
        )
        $result.collectorSnapshotCount = $createdSnapshotIds.Count
        if ($createdSnapshotIds.Count -gt 0) {
            $result.residualCollectorSnapshotCount = @(
                Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue |
                    Where-Object { [string]$_.ID -in $createdSnapshotIds }
            ).Count
        }
    }
    finally { $archive.Dispose() }

    if (-not $DisableAnalyzer) {
        $analysisDirectory = Join-Path $runRoot 'analysis'
        $analyzerArguments = @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass',
            '-File', (Join-Path $repositoryRoot 'tools\Analyze-WinIRPackage.ps1'),
            '-ZipPath', $zipFiles[0].FullName,
            '-OutputDirectory', $analysisDirectory,
            '-MaximumPreviewRows', '500'
        )
        $analyzerProcess = Invoke-WinIRLabProcess `
            -ApplicationPath $windowsPowerShell `
            -ArgumentList $analyzerArguments `
            -WorkingDirectory $repositoryRoot `
            -TimeoutMinutes 30
        if ($analyzerProcess.ExitCode -ne 0) { throw "Offline analyzer returned exit code $($analyzerProcess.ExitCode)." }
        $analysisReportPath = Join-Path $analysisDirectory 'analysis.json'
        if (-not (Test-Path -LiteralPath $analysisReportPath -PathType Leaf)) { throw 'Offline analyzer did not publish analysis.json.' }
        $analysisText = [IO.File]::ReadAllText($analysisReportPath, (New-Object Text.UTF8Encoding($false, $true)))
        $analysisReport = ConvertFrom-WinIRBoundedJson -Text $analysisText -MaximumCharacters 16777216
        $result.analyzerVerified = ([string]$analysisReport.verification.integrity -eq 'VERIFIED')
        $result.analysisOutputFileCount = @(Get-ChildItem -LiteralPath $analysisDirectory -File -Recurse).Count
    }
    else {
        $result.analyzerVerified = $true
    }

    $result.passed = (
        $result.packageVerified -and
        $result.analyzerVerified -and
        ($result.executedStageCount -gt 0) -and
        ($result.executedStageCount -eq $result.successfulStageCount) -and
        ($result.failedOrBoundedStageCount -eq 0) -and
        ($result.operationFailureCount -eq 0) -and
        ($result.collectionErrorCount -eq 0) -and
        ($result.parameterContractErrorCount -eq 0) -and
        ($result.residualCollectorSnapshotCount -eq 0) -and
        ($result.residualChildProcessCount -eq 0)
    )
    if (-not $result.passed) { throw 'The E2E smoke invariants did not all pass.' }
}
catch {
    $failure = $_
    $result.failureType = $_.Exception.GetType().FullName
    $sanitizedMessage = [regex]::Replace([string]$_.Exception.Message, '[\x00-\x1F\x7F]+', ' ')
    if ($sanitizedMessage.Length -gt 1024) { $sanitizedMessage = $sanitizedMessage.Substring(0, 1024) + '...[truncated]' }
    $result.failureMessage = $sanitizedMessage
}
finally {
    if (-not $KeepSensitiveEvidence) {
        $resolvedRunRoot = [IO.Path]::GetFullPath($runRoot)
        $expectedPrefix = $resolvedWorkingBase + '\'
        $markerValid = (Test-Path -LiteralPath $markerPath -PathType Leaf) -and
            ([IO.File]::ReadAllText($markerPath) -ceq ('Nonce=' + $runNonce))
        if ((-not $resolvedRunRoot.StartsWith($expectedPrefix, [StringComparison]::OrdinalIgnoreCase)) -or
            ([IO.Path]::GetFileName($resolvedRunRoot) -cne ('WinIR-E2E-' + $runNonce)) -or
            (-not $markerValid)) {
            $cleanupError = 'Refusing unsafe E2E sensitive-evidence cleanup.'
            if ($null -eq $failure) { $failure = New-Object InvalidOperationException($cleanupError) }
            $result.failureMessage = $cleanupError
            $result.passed = $false
        }
        else {
            try {
                $ledgerFiles = @(
                    Get-ChildItem -LiteralPath $resolvedRunRoot -Recurse -File -Filter 'vss_operations.tsv' -Force -ErrorAction Stop
                )
                if ($ledgerFiles.Count -gt 16) {
                    throw 'E2E cleanup found too many VSS ledgers.'
                }
                foreach ($ledgerFile in $ledgerFiles) {
                    $snapshotResults = @(Remove-WinIROrphanedShadowsFromLedger -LedgerPath $ledgerFile.FullName)
                    if (@($snapshotResults | Where-Object { $_.Status -eq 'Failed' }).Count -gt 0) {
                        throw 'One or more collector-created VSS snapshots could not be removed during E2E cleanup.'
                    }
                }
                Remove-Item -LiteralPath $resolvedRunRoot -Recurse -Force -ErrorAction Stop
                $result.cleanupPerformed = -not (Test-Path -LiteralPath $resolvedRunRoot)
            }
            catch {
                if ($null -eq $failure) { $failure = $_ }
                $result.failureType = $_.Exception.GetType().FullName
                $result.failureMessage = 'Sensitive-evidence cleanup failed: ' + $_.Exception.Message
                $result.passed = $false
            }
        }
        if ($result.cleanupPerformed -and
            (-not [string]::IsNullOrWhiteSpace($cleanupRegistrationPath)) -and
            (Test-Path -LiteralPath $cleanupRegistrationPath -PathType Leaf)) {
            try { Remove-Item -LiteralPath $cleanupRegistrationPath -Force -ErrorAction Stop }
            catch {
                if ($null -eq $failure) { $failure = $_ }
                $result.failureType = $_.Exception.GetType().FullName
                $result.failureMessage = 'E2E cleanup-registration removal failed: ' + $_.Exception.Message
                $result.passed = $false
            }
        }
    }
}

$result.observedUtc = [DateTime]::UtcNow.ToString('o')
$outputParent = Split-Path -Parent $resolvedOutputPath
if (-not (Test-Path -LiteralPath $outputParent -PathType Container)) {
    [void][IO.Directory]::CreateDirectory($outputParent)
}
[IO.File]::WriteAllText(
    $resolvedOutputPath,
    (($result | ConvertTo-Json -Depth 8) + "`n"),
    (New-Object Text.UTF8Encoding($false))
)

if ($null -ne $failure) { throw $failure }
[PSCustomObject]$result
