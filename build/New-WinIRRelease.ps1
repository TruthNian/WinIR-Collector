#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutputDirectory = '',

    [string]$Version = '',

    [string]$SourceCommit = '',

    [string]$RepositoryUri = '',

    [string]$SshSigningKeyPath = '',

    [string]$SshSigningIdentity = '',

    [switch]$AllowDirty
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Import-Module (Join-Path $repositoryRoot 'src\Release\WinIR.Release.psm1') -Force
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory = Join-Path $repositoryRoot 'dist' }
$resolvedOutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)

$dirtyLines = @(& git -C $repositoryRoot status --porcelain --untracked-files=all)
if ($LASTEXITCODE -ne 0) { throw 'Unable to determine the Git worktree state.' }
if (($dirtyLines.Count -gt 0) -and (-not $AllowDirty)) { throw 'Refusing to build a release from a dirty worktree.' }
$headCommit = ([string](& git -C $repositoryRoot rev-parse HEAD)).Trim()
if ($LASTEXITCODE -ne 0 -or $headCommit -notmatch '^[A-Fa-f0-9]{40}$') { throw 'Unable to resolve HEAD.' }
if ([string]::IsNullOrWhiteSpace($SourceCommit)) { $SourceCommit = $headCommit }
$SourceCommit = $SourceCommit.Trim().ToLowerInvariant()
if ($SourceCommit -notmatch '^[a-f0-9]{40}$') { throw 'SourceCommit must be a full 40-character Git commit.' }
if ($SourceCommit -cne $headCommit.ToLowerInvariant()) { throw 'Release SourceCommit must be the checked-out HEAD.' }
$sourceTree = ([string](& git -C $repositoryRoot rev-parse ($SourceCommit + '^{tree}'))).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $sourceTree -notmatch '^[a-f0-9]{40}$') { throw 'Unable to resolve the source tree identity.' }
$sourceDateRaw = ([string](& git -C $repositoryRoot show -s --format=%cI $SourceCommit)).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Unable to resolve the source commit time.' }
$sourceDateUtc = ([DateTimeOffset]::Parse($sourceDateRaw, [Globalization.CultureInfo]::InvariantCulture)).ToUniversalTime().ToString('o')

$collectorPath = Join-Path $repositoryRoot 'Invoke-WinIRCollector.ps1'
$collectorText = [IO.File]::ReadAllText($collectorPath)
$versionMatch = [regex]::Match($collectorText, '(?m)^\$CollectorVersion = ''([^'']+)''\s*$')
if (-not $versionMatch.Success) { throw 'Unable to read CollectorVersion from the entry point.' }
$sourceVersion = $versionMatch.Groups[1].Value
if ([string]::IsNullOrWhiteSpace($Version)) { $Version = $sourceVersion }
if ($Version -notmatch '^0\.[0-9]+\.[0-9]+$') { throw "Release version is invalid: $Version" }
if ($Version -cne $sourceVersion) { throw "Requested release version $Version differs from collector version $sourceVersion." }
if ([string]::IsNullOrWhiteSpace($RepositoryUri)) {
    $RepositoryUri = ([string](& git -C $repositoryRoot config --get remote.origin.url)).Trim()
}
if ([string]::IsNullOrWhiteSpace($RepositoryUri)) {
    throw 'RepositoryUri is required when the checked-out repository has no origin URL.'
}
if ((-not [string]::IsNullOrWhiteSpace($SshSigningKeyPath)) -and
    [string]::IsNullOrWhiteSpace($SshSigningIdentity)) {
    $configuredIdentity = @(& git -C $repositoryRoot config --get user.email)
    if (($LASTEXITCODE -eq 0) -and ($configuredIdentity.Count -gt 0)) {
        $SshSigningIdentity = ([string]$configuredIdentity[0]).Trim()
    }
}

$releaseName = "WinIR-Collector-v$Version"
$zipPath = Join-Path $resolvedOutputDirectory ($releaseName + '.zip')
$standaloneCollectorPath = Join-Path $resolvedOutputDirectory ($releaseName + '.ps1')
$externalProvenancePath = Join-Path $resolvedOutputDirectory ($releaseName + '.provenance.json')
$hashManifestPath = Join-Path $resolvedOutputDirectory 'SHA256SUMS'
$signaturePath = $hashManifestPath + '.sig'
foreach ($path in @($zipPath, $standaloneCollectorPath, $externalProvenancePath, $hashManifestPath, $signaturePath)) {
    if (Test-Path -LiteralPath $path) { throw "Refusing to overwrite an existing release artifact: $path" }
}

$temporaryBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$temporaryRoot = Join-Path $temporaryBase ('WinIR-Release-' + [Guid]::NewGuid().ToString('N'))
$resolvedTemporaryRoot = [IO.Path]::GetFullPath($temporaryRoot)
if (-not $resolvedTemporaryRoot.StartsWith(($temporaryBase + '\'), [StringComparison]::OrdinalIgnoreCase)) { throw 'Temporary release path escaped the system temporary directory.' }
[void][IO.Directory]::CreateDirectory($temporaryRoot)
try {
    $bundleOutputDirectory = Join-Path $temporaryRoot 'bundle'
    $buildParameters = @{
        OutputDirectory = $bundleOutputDirectory
        SourceCommit = $SourceCommit
    }
    if ($AllowDirty) { $buildParameters['AllowDirty'] = $true }
    $bundleResult = @(& (Join-Path $repositoryRoot 'build\Build-WinIRCollector.ps1') @buildParameters | Where-Object { $null -ne $_.PSObject.Properties['OutputPath'] })
    if ($bundleResult.Count -ne 1) { throw 'Single-file collector build did not return exactly one artifact.' }

    $payloadContainer = Join-Path $temporaryRoot 'payload'
    $releaseRoot = Join-Path $payloadContainer $releaseName
    [void][IO.Directory]::CreateDirectory($releaseRoot)

    function Copy-ReleaseFile {
        param([Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)][string]$RelativeDestination)
        $destination = Join-Path $releaseRoot $RelativeDestination
        $parent = Split-Path -Parent $destination
        if (-not (Test-Path -LiteralPath $parent -PathType Container)) { [void][IO.Directory]::CreateDirectory($parent) }
        [IO.File]::Copy([IO.Path]::GetFullPath($Source), $destination, $false)
    }

    Copy-ReleaseFile $bundleResult[0].OutputPath 'Invoke-WinIRCollector.ps1'
    foreach ($relativePath in @(
        'tools\Verify-WinIRPackage.ps1',
        'tools\Analyze-WinIRPackage.ps1',
        'tools\Verify-WinIRRelease.ps1',
        'tools\Test-WinIRPlatform.ps1',
        'tools\Invoke-WinIREndToEndSmoke.ps1',
        'tools\Complete-WinIREndToEndCleanup.ps1',
        'build\Build-WinIRCollector.ps1',
        'build\New-WinIRRelease.ps1',
        'src\Packaging\WinIR.Package.psm1',
        'src\Analysis\WinIR.Analysis.psm1',
        'src\Release\WinIR.Release.psm1',
        'policies\analysis-rules-v1.json',
        'README.md',
        'README.zh-CN.md',
        'CHANGELOG.md',
        'CONTRIBUTING.md',
        'CODE_OF_CONDUCT.md',
        'SECURITY.md',
        'LICENSE',
        'docs\V0.1.3_REQUIREMENTS.md',
        'docs\V0.1.3_ARCHITECTURE.md',
        'docs\V0.1.3_VALIDATION.md',
        'docs\V0.1.3_PUBLICATION_AUDIT.md',
        'docs\V0.1.3_RELEASE_NOTES.md',
        'docs\V0.1.4_VALIDATION.md',
        'docs\V0.1.4_RELEASE_NOTES.md',
        'docs\OPEN_SOURCE_RELEASE_CHECKLIST.md',
        'docs\RELEASE_VERIFICATION.md',
        'schemas\README.md',
        'schemas\COMPATIBILITY.md'
    )) {
        $sourcePath = Join-Path $repositoryRoot $relativePath
        if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) { throw "Required release payload is missing: $relativePath" }
        Copy-ReleaseFile $sourcePath $relativePath
    }
    foreach ($schemaFile in @(Get-ChildItem -LiteralPath (Join-Path $repositoryRoot 'schemas') -File -Filter '*.json' | Sort-Object Name)) {
        Copy-ReleaseFile $schemaFile.FullName (Join-Path 'schemas' $schemaFile.Name)
    }

    $payloadRows = New-Object 'System.Collections.Generic.List[object]'
    $releaseRootPrefix = [IO.Path]::GetFullPath($releaseRoot).TrimEnd('\') + '\'
    foreach ($file in @(Get-ChildItem -LiteralPath $releaseRoot -File -Recurse -Force | Sort-Object FullName)) {
        $relativePath = $file.FullName.Substring($releaseRootPrefix.Length).Replace('\', '/')
        $payloadRows.Add([ordered]@{
            path = $relativePath
            sizeBytes = [int64]$file.Length
            sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        })
    }
    $provenance = [ordered]@{
        schemaVersion = '1.0.0'
        version = $Version
        tag = 'v' + $Version
        repository = $RepositoryUri
        sourceCommit = $SourceCommit
        sourceTree = $sourceTree
        sourceDateUtc = $sourceDateUtc
        dirtyBuild = [bool]($dirtyLines.Count -gt 0)
        collectorEmbeddedSourceIdentity = [string]$bundleResult[0].SourceCommit
        builder = [ordered]@{
            path = 'build/New-WinIRRelease.ps1'
            sha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
            powershellVersion = [string]$PSVersionTable.PSVersion
            operatingSystem = [Environment]::OSVersion.VersionString
        }
        reproducibleArchive = [ordered]@{
            sortedEntries = $true
            fixedEntryTimestampUtc = '1980-01-01T00:00:00.0000000+00:00'
            sourceDateFromCommit = $true
        }
        payloadFiles = $payloadRows.ToArray()
    }
    $provenancePath = Join-Path $releaseRoot 'release-provenance.json'
    [IO.File]::WriteAllText($provenancePath, ($provenance | ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding($false)))

    [void][IO.Directory]::CreateDirectory($resolvedOutputDirectory)
    $zipResult = New-WinIRDeterministicZip -SourceRoot $payloadContainer -ZipPath $zipPath
    [IO.File]::Copy($bundleResult[0].OutputPath, $standaloneCollectorPath, $false)
    [IO.File]::Copy($provenancePath, $externalProvenancePath, $false)
    $hashRows = @(
        foreach ($artifactPath in @($zipPath, $standaloneCollectorPath, $externalProvenancePath) | Sort-Object { Split-Path -Leaf $_ }) {
            '{0} *{1}' -f (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash, (Split-Path -Leaf $artifactPath)
        }
    )
    [IO.File]::WriteAllText($hashManifestPath, (($hashRows -join "`n") + "`n"), (New-Object Text.ASCIIEncoding))

    $signatureResult = $null
    if (-not [string]::IsNullOrWhiteSpace($SshSigningKeyPath)) {
        if ([string]::IsNullOrWhiteSpace($SshSigningIdentity)) { throw 'SshSigningIdentity is required when signing a release.' }
        $signatureResult = New-WinIRSshFileSignature -Path $hashManifestPath -PrivateKeyPath $SshSigningKeyPath
    }
    [PSCustomObject]@{
        Version = $Version
        Tag = 'v' + $Version
        SourceCommit = $SourceCommit
        SourceTree = $sourceTree
        DirtyBuild = [bool]($dirtyLines.Count -gt 0)
        ZipPath = $zipResult.Path
        ZipSHA256 = $zipResult.SHA256
        EntryCount = $zipResult.EntryCount
        StandaloneCollectorPath = $standaloneCollectorPath
        ProvenancePath = $externalProvenancePath
        HashManifestPath = $hashManifestPath
        SignaturePath = if ($null -ne $signatureResult) { $signatureResult.Path } else { '' }
        Signed = ($null -ne $signatureResult)
    }
}
finally {
    if (Test-Path -LiteralPath $resolvedTemporaryRoot -PathType Container) {
        if (-not $resolvedTemporaryRoot.StartsWith(($temporaryBase + '\'), [StringComparison]::OrdinalIgnoreCase)) { throw 'Refusing unsafe temporary release cleanup.' }
        Remove-Item -LiteralPath $resolvedTemporaryRoot -Recurse -Force -ErrorAction Stop
    }
}
