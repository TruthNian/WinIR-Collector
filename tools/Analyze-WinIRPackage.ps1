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
    [switch]$RequireReleaseIdentity,

    [string]$OutputDirectory = '',
    [switch]$DisableSafePreviews,
    [ValidateRange(1, 50000)][int]$MaximumPreviewRows = 5000,

    [string]$AnalysisRulePath = '',
    [string]$AnalysisRuleSignaturePath = '',
    [switch]$AllowUnsignedAnalysisRule,
    [string[]]$TrustedRuleSignerThumbprint = @(),
    [string[]]$TrustedRuleSignerCertificatePath = @()
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$packageModulePath = Join-Path $repositoryRoot 'src\Packaging\WinIR.Package.psm1'
$analysisModulePath = Join-Path $repositoryRoot 'src\Analysis\WinIR.Analysis.psm1'
foreach ($requiredModule in @($packageModulePath, $analysisModulePath)) {
    if (-not (Test-Path -LiteralPath $requiredModule -PathType Leaf)) {
        throw "Required offline-analysis module is missing: $requiredModule"
    }
    Import-Module $requiredModule -Force -ErrorAction Stop
}

$AnalyzerVersion = '0.1.4'
$resolvedZipPath = [IO.Path]::GetFullPath($ZipPath)
if (-not (Test-Path -LiteralPath $resolvedZipPath -PathType Leaf)) {
    throw "Evidence ZIP is missing: $resolvedZipPath"
}
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $zipDirectory = Split-Path -Parent $resolvedZipPath
    $zipBaseName = [IO.Path]::GetFileNameWithoutExtension($resolvedZipPath)
    $OutputDirectory = Join-Path $zipDirectory ($zipBaseName + '.analysis')
}
$resolvedOutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $resolvedOutputDirectory) {
    throw "Refusing to overwrite an existing analysis output: $resolvedOutputDirectory"
}
$outputParent = Split-Path -Parent $resolvedOutputDirectory
if (-not (Test-Path -LiteralPath $outputParent -PathType Container)) {
    [void](New-Item -ItemType Directory -Path $outputParent -Force)
}
$partialOutputDirectory = $resolvedOutputDirectory + '.partial.' + [Guid]::NewGuid().ToString('N')
[void](New-Item -ItemType Directory -Path $partialOutputDirectory)

function Write-AnalysisUtf8Text {
    param([Parameter(Mandatory = $true)][string]$RelativePath, [AllowEmptyString()][string]$Text)
    $fullPath = [IO.Path]::GetFullPath((Join-Path $partialOutputDirectory $RelativePath))
    $prefix = $partialOutputDirectory.TrimEnd('\') + '\'
    if (-not $fullPath.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Analysis output escaped its root: $RelativePath"
    }
    $parent = Split-Path -Parent $fullPath
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        [void](New-Item -ItemType Directory -Path $parent -Force)
    }
    [IO.File]::WriteAllText($fullPath, $Text, (New-Object Text.UTF8Encoding($false)))
    return $fullPath
}

function Write-AnalysisJson {
    param([string]$RelativePath, $InputObject, [int]$Depth = 12)
    return Write-AnalysisUtf8Text $RelativePath (($InputObject | ConvertTo-Json -Depth $Depth) + "`n")
}

function Write-AnalysisJsonLines {
    param([string]$RelativePath, [AllowEmptyCollection()][object[]]$Records = @())
    $lines = @($Records | ForEach-Object { $_ | ConvertTo-Json -Depth 10 -Compress })
    $text = if ($lines.Count -eq 0) { '' } else { ($lines -join "`n") + "`n" }
    return Write-AnalysisUtf8Text $RelativePath $text
}

function Write-AnalysisSafeCsv {
    param([string]$RelativePath, [AllowEmptyCollection()][object[]]$Records = @())
    $safeRecords = @($Records | ConvertTo-WinIRSafePreviewRecord -MaximumFieldCharacters 4096)
    $lines = @()
    if ($safeRecords.Count -gt 0) { $lines = @($safeRecords | ConvertTo-Csv -NoTypeInformation) }
    $text = if ($lines.Count -eq 0) { '' } else { ($lines -join "`r`n") + "`r`n" }
    return Write-AnalysisUtf8Text $RelativePath $text
}

$verificationParameters = @{
    ZipPath = $resolvedZipPath
    TrustedSignerThumbprint = $TrustedSignerThumbprint
    TrustedSignerCertificatePath = $TrustedSignerCertificatePath
    RequireSignedReceipt = $RequireSignedReceipt
    RequirePinnedSigner = $RequirePinnedSigner
    RequireReleaseIdentity = $RequireReleaseIdentity
}
if (-not [string]::IsNullOrWhiteSpace($ReceiptPath)) { $verificationParameters['ReceiptPath'] = $ReceiptPath }
if (-not [string]::IsNullOrWhiteSpace($ZipHashPath)) { $verificationParameters['ZipHashPath'] = $ZipHashPath }
if (-not [string]::IsNullOrWhiteSpace($ReceiptHashPath)) { $verificationParameters['ReceiptHashPath'] = $ReceiptHashPath }
if (-not [string]::IsNullOrWhiteSpace($ReceiptSignaturePath)) { $verificationParameters['ReceiptSignaturePath'] = $ReceiptSignaturePath }
$verification = Test-WinIREvidencePackage @verificationParameters
if (-not $verification.Verified) {
    throw 'The package did not pass independent verification; analysis was not started.'
}
$resolvedReceiptPath = [IO.Path]::GetFullPath([string]$verification.ReceiptPath)
$receiptDocument = ConvertFrom-WinIRBoundedJson -Text ([IO.File]::ReadAllText($resolvedReceiptPath)) -MaximumCharacters 10485760

$ruleSignatureStatus = 'BUILT_IN_RELEASE_RULES'
$ruleSignerThumbprint = ''
if (-not [string]::IsNullOrWhiteSpace($AnalysisRulePath)) {
    $resolvedRulePath = [IO.Path]::GetFullPath($AnalysisRulePath)
    if ($resolvedRulePath.StartsWith('\')) { throw 'Custom analysis rules must be a local file.' }
    if (-not (Test-Path -LiteralPath $resolvedRulePath -PathType Leaf)) { throw "Custom analysis rule pack is missing: $resolvedRulePath" }
    if (-not [string]::IsNullOrWhiteSpace($AnalysisRuleSignaturePath)) {
        $ruleSignature = Test-WinIRDetachedCmsSignature -ContentPath $resolvedRulePath -SignaturePath $AnalysisRuleSignaturePath -TrustedSignerThumbprint $TrustedRuleSignerThumbprint -TrustedSignerCertificatePath $TrustedRuleSignerCertificatePath
        if (-not $ruleSignature.Trusted) { throw 'The custom analysis rule signature is valid but its signer is not trusted or pinned.' }
        $ruleSignatureStatus = 'VALID_TRUSTED_CMS'
        $ruleSignerThumbprint = $ruleSignature.SignerThumbprint
    }
    elseif (-not $AllowUnsignedAnalysisRule) {
        throw 'A custom analysis rule pack requires a trusted detached CMS signature. Use -AllowUnsignedAnalysisRule only for an explicit emergency exception.'
    }
    else {
        $ruleSignatureStatus = 'UNSIGNED_CUSTOM_EXCEPTION'
    }
    $analysisRulePack = Import-WinIRAnalysisRulePack -Path $resolvedRulePath
}
else {
    $builtInRulePath = Join-Path $repositoryRoot 'policies\analysis-rules-v1.json'
    $analysisRulePack = Import-WinIRAnalysisRulePack -Path $builtInRulePath
}

Add-Type -AssemblyName System.IO.Compression
$zipStream = $null
$archive = $null
$analysisLimitRows = New-Object 'System.Collections.Generic.List[object]'
try {
    $zipStream = New-Object IO.FileStream($resolvedZipPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $archive = New-Object IO.Compression.ZipArchive($zipStream, [IO.Compression.ZipArchiveMode]::Read, $false, (New-Object Text.UTF8Encoding($false, $true)))
    $entryMap = @{}
    foreach ($entry in $archive.Entries) { $entryMap[$entry.FullName.ToLowerInvariant()] = $entry }

    function Read-AnalysisEntryText {
        param([string]$EntryName, [long]$MaximumBytes = 32MB)
        $key = $EntryName.Replace('\', '/').ToLowerInvariant()
        if (-not $entryMap.ContainsKey($key)) { return $null }
        $entry = $entryMap[$key]
        if ([int64]$entry.Length -gt $MaximumBytes) {
            $analysisLimitRows.Add([PSCustomObject]@{
                SchemaVersion = '1.0.0'
                GapId = Get-WinIRAnalysisStableId 'gap' ("analysis-limit|$EntryName|size") 32
                Scope = 'AnalysisParser'
                SourceId = ''
                CollectorId = ''
                ObjectiveId = ''
                Target = $EntryName
                State = 'Bounded'
                Priority = 'Analysis'
                Assertion = 'Unknown'
                Recommendation = "Entry was verified but not parsed because it exceeds the $MaximumBytes-byte offline parser limit. Use an isolated specialist parser."
            })
            return $null
        }
        $stream = $null
        $reader = $null
        try {
            $stream = $entry.Open()
            $reader = New-Object IO.StreamReader($stream, (New-Object Text.UTF8Encoding($false, $true)), $true, 65536, $true)
            return $reader.ReadToEnd()
        }
        finally {
            if ($null -ne $reader) { $reader.Dispose() }
            if ($null -ne $stream) { $stream.Dispose() }
        }
    }

    function Read-AnalysisDelimitedData {
        param([string]$EntryName, [char]$Delimiter = ',', [long]$MaximumBytes = 32MB, [int]$MaximumRows = 200000)
        $text = Read-AnalysisEntryText $EntryName $MaximumBytes
        if ([string]::IsNullOrWhiteSpace([string]$text)) { return @() }
        try {
            $rows = @($text | ConvertFrom-Csv -Delimiter $Delimiter)
        }
        catch {
            $analysisLimitRows.Add([PSCustomObject]@{
                SchemaVersion = '1.0.0'
                GapId = Get-WinIRAnalysisStableId 'gap' ("analysis-parse|$EntryName") 32
                Scope = 'AnalysisParser'
                SourceId = ''
                CollectorId = ''
                ObjectiveId = ''
                Target = $EntryName
                State = 'Failed'
                Priority = 'Analysis'
                Assertion = 'Unknown'
                Recommendation = 'The verified structured entry could not be parsed by the bounded offline parser; inspect it in an isolated specialist environment.'
            })
            return @()
        }
        if ($rows.Count -gt $MaximumRows) {
            $analysisLimitRows.Add([PSCustomObject]@{
                SchemaVersion = '1.0.0'
                GapId = Get-WinIRAnalysisStableId 'gap' ("analysis-limit|$EntryName|rows") 32
                Scope = 'AnalysisParser'
                SourceId = ''
                CollectorId = ''
                ObjectiveId = ''
                Target = $EntryName
                State = 'Bounded'
                Priority = 'Analysis'
                Assertion = 'Unknown'
                Recommendation = "Only the first $MaximumRows rows were analyzed; use a streaming specialist workflow for the remainder."
            })
            return @($rows | Select-Object -First $MaximumRows)
        }
        return $rows
    }

    $dataSets = @{
        Manifest = @(Read-AnalysisDelimitedData '99_Logs/evidence_manifest.tsv' ([char]9) 64MB 300000)
        Processes = @(Read-AnalysisDelimitedData '01_Volatile/initial_processes.csv')
        Tcp = @(Read-AnalysisDelimitedData '01_Volatile/initial_tcp_connections.csv')
        Persistence = @(Read-AnalysisDelimitedData '05_Persistence/parsed_persistence_references.csv')
        CandidateDecisions = @(Read-AnalysisDelimitedData '00_Metadata/file_candidate_decisions.csv')
        Indicators = @(Read-AnalysisDelimitedData '00_Metadata/case_indicators.csv')
        IndicatorMatches = @(Read-AnalysisDelimitedData '99_Logs/indicator_matches.tsv' ([char]9))
        Stages = @(Read-AnalysisDelimitedData '00_Metadata/stage_results.csv')
        EventAttempts = @(Read-AnalysisDelimitedData '06_EventLogs/event_query_attempts.csv')
    }
    $coverageText = Read-AnalysisEntryText '00_Metadata/coverage.json' 64MB
    if (-not [string]::IsNullOrWhiteSpace([string]$coverageText)) {
        $coverageDocument = ConvertFrom-WinIRBoundedJson -Text $coverageText
        $dataSets['CoverageSources'] = @($coverageDocument.sources)
        $dataSets['CoverageObjectives'] = @($coverageDocument.objectives)
    }
    else {
        $dataSets['CoverageSources'] = @()
        $dataSets['CoverageObjectives'] = @()
    }

    $timeline = @(Get-WinIRTimelineRecords -DataSets $dataSets)
    $graph = Get-WinIRRelationshipGraph -DataSets $dataSets
    $gaps = @(Get-WinIRCoverageGapAssessment -Sources $dataSets.CoverageSources -Objectives $dataSets.CoverageObjectives)
    $gaps += @($analysisLimitRows.ToArray())
    $gaps = @($gaps | Sort-Object GapId -Unique)
    $findings = @(Invoke-WinIRAnalysisRulePack -RulePack $analysisRulePack -DataSets $dataSets)

    $previewRelativePaths = New-Object 'System.Collections.Generic.List[string]'
    if (-not $DisableSafePreviews) {
        $previewNotice = @'
# WinIR analyst-safe previews

These files are derived outside the immutable evidence package. Spreadsheet formulas, links, control characters, bidirectional formatting, and long fields are neutralized or made visible. A preview is not raw evidence. Binary, executable, database, registry, event-log, policy, schema, and `.evidence` entries are never auto-previewed. Use an isolated read-only analysis VM for specialist parsing.
'@
        [void](Write-AnalysisUtf8Text 'previews\README.md' $previewNotice)
        $previewRelativePaths.Add('previews/README.md')
        foreach ($entry in @($archive.Entries | Sort-Object FullName)) {
            if (-not (Test-WinIRSafePreviewEntryName $entry.FullName)) { continue }
            $extension = [IO.Path]::GetExtension($entry.FullName).ToLowerInvariant()
            $previewSourceText = Read-AnalysisEntryText $entry.FullName 16MB
            if ($null -eq $previewSourceText) { continue }
            $sourceRelative = $entry.FullName.Replace('/', '\')
            if ($extension -in @('.csv', '.tsv')) {
                $delimiter = if ($extension -eq '.tsv') { [char]9 } else { [char]',' }
                $previewRows = @()
                try { $previewRows = @($previewSourceText | ConvertFrom-Csv -Delimiter $delimiter | Select-Object -First $MaximumPreviewRows) }
                catch { continue }
                $previewPath = [IO.Path]::ChangeExtension((Join-Path 'previews' $sourceRelative), '.preview.csv')
                [void](Write-AnalysisSafeCsv $previewPath $previewRows)
            }
            else {
                $safeLines = New-Object 'System.Collections.Generic.List[string]'
                foreach ($line in @($previewSourceText -split '\r?\n' | Select-Object -First $MaximumPreviewRows)) {
                    $safeLines.Add((ConvertTo-WinIRSafePreviewValue $line 4096))
                }
                $previewPath = (Join-Path 'previews' $sourceRelative) + '.preview.txt'
                [void](Write-AnalysisUtf8Text $previewPath (($safeLines.ToArray() -join "`n") + "`n"))
            }
            $previewRelativePaths.Add($previewPath.Replace('\', '/'))
        }
    }

    [void](Write-AnalysisJsonLines 'timeline\timeline.jsonl' $timeline)
    [void](Write-AnalysisSafeCsv 'timeline\timeline.csv' $timeline)
    [void](Write-AnalysisJsonLines 'relationships\entities.jsonl' @($graph.Nodes))
    [void](Write-AnalysisJsonLines 'relationships\relationships.jsonl' @($graph.Edges))
    [void](Write-AnalysisSafeCsv 'relationships\relationships.csv' @($graph.Edges))
    [void](Write-AnalysisJsonLines 'findings\findings.jsonl' $findings)
    [void](Write-AnalysisSafeCsv 'coverage\gaps.csv' $gaps)
    [void](Write-AnalysisJsonLines 'exports\indicators.jsonl' @($dataSets.Indicators))
    $stixCreatedUtc = [DateTime]::Parse([string]$receiptDocument.generatedUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
    $stixBundle = ConvertTo-WinIRSTIXBundle -Indicators @($dataSets.Indicators) -CreatedUtc $stixCreatedUtc
    [void](Write-AnalysisJson 'exports\indicators.stix2.json' $stixBundle 12)
    [void](Write-AnalysisJson 'analysis-rule-pack.json' ([ordered]@{
        schemaVersion = '1.0.0'
        rulePackId = $analysisRulePack.RulePackId
        version = $analysisRulePack.Version
        sha256 = $analysisRulePack.SHA256
        signatureStatus = $ruleSignatureStatus
        signerThumbprint = $ruleSignerThumbprint
    }) 6)

    $facts = @(
        [ordered]@{ FactId = Get-WinIRAnalysisStableId 'fact' ("package|$($verification.SHA256)") 32; Assertion = 'Fact'; Statement = 'The package, sidecars, catalog, required protocol entries, and receipt binding passed independent verification.'; Evidence = $resolvedZipPath },
        [ordered]@{ FactId = Get-WinIRAnalysisStableId 'fact' ("timeline|$($timeline.Count)") 32; Assertion = 'Fact'; Statement = "The bounded normalizer produced $($timeline.Count) timeline records."; Evidence = 'timeline/timeline.jsonl' },
        [ordered]@{ FactId = Get-WinIRAnalysisStableId 'fact' ("graph|$(@($graph.Nodes).Count)|$(@($graph.Edges).Count)") 32; Assertion = 'Fact'; Statement = "The relationship builder produced $(@($graph.Nodes).Count) entities and $(@($graph.Edges).Count) observed edges."; Evidence = 'relationships/' }
    )
    $recommendations = @(
        @($findings | Select-Object -ExpandProperty Recommendation),
        @($gaps | Select-Object -ExpandProperty Recommendation)
    ) | ForEach-Object { $_ } | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique
    $analysisReport = [ordered]@{
        schemaVersion = '1.0.0'
        analyzer = [ordered]@{
            name = 'WinIR Offline Analyzer'
            version = $AnalyzerVersion
            generatedUtc = [DateTime]::UtcNow.ToString('o')
            networkAccess = 'NotUsed'
            rawEvidenceMutation = 'None; source ZIP opened read-only and no archive entry was extracted in raw form'
        }
        sourcePackage = [ordered]@{
            path = $resolvedZipPath
            sha256 = $verification.SHA256
            receiptPath = $resolvedReceiptPath
            receiptSHA256 = (Get-FileHash -LiteralPath $resolvedReceiptPath -Algorithm SHA256).Hash
            runId = $verification.RunId
            caseId = $verification.CaseId
            host = $verification.HostName
        }
        verification = [ordered]@{
            integrity = 'VERIFIED'
            signatureStatus = $verification.SignatureStatus
            overallStatus = $verification.OverallStatus
            warnings = @($verification.Warnings)
        }
        facts = $facts
        inferences = $findings
        unknowns = $gaps
        recommendations = @($recommendations)
        exports = [ordered]@{
            timelineJsonl = 'timeline/timeline.jsonl'
            timelineCsv = 'timeline/timeline.csv'
            entitiesJsonl = 'relationships/entities.jsonl'
            relationshipsJsonl = 'relationships/relationships.jsonl'
            relationshipsCsv = 'relationships/relationships.csv'
            findingsJsonl = 'findings/findings.jsonl'
            gapsCsv = 'coverage/gaps.csv'
            stixBundle = 'exports/indicators.stix2.json'
            safePreviews = $previewRelativePaths.ToArray()
            analysisManifest = 'analysis_manifest.tsv'
        }
    }
    [void](Write-AnalysisJson 'analysis.json' $analysisReport 15)

    $manifestRows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($file in @(Get-ChildItem -LiteralPath $partialOutputDirectory -File -Recurse | Sort-Object FullName)) {
        $relativePath = $file.FullName.Substring($partialOutputDirectory.TrimEnd('\').Length + 1).Replace('\', '/')
        if ($relativePath -eq 'analysis_manifest.tsv') { continue }
        $manifestRows.Add([PSCustomObject]@{
            RelativePath = $relativePath
            SizeBytes = [int64]$file.Length
            SHA256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        })
    }
    $manifestLines = @('RelativePath' + [char]9 + 'SizeBytes' + [char]9 + 'SHA256')
    $manifestLines += @($manifestRows | ForEach-Object { '{1}{0}{2}{0}{3}' -f [char]9, $_.RelativePath, $_.SizeBytes, $_.SHA256 })
    [void](Write-AnalysisUtf8Text 'analysis_manifest.tsv' (($manifestLines -join "`n") + "`n"))
}
finally {
    if ($null -ne $archive) { $archive.Dispose() }
    if ($null -ne $zipStream) { $zipStream.Dispose() }
}

[IO.Directory]::Move($partialOutputDirectory, $resolvedOutputDirectory)
[PSCustomObject]@{
    Verified = $true
    OutputDirectory = $resolvedOutputDirectory
    AnalysisReport = Join-Path $resolvedOutputDirectory 'analysis.json'
    AnalysisManifest = Join-Path $resolvedOutputDirectory 'analysis_manifest.tsv'
    TimelineRecords = $timeline.Count
    EntityCount = @($graph.Nodes).Count
    RelationshipCount = @($graph.Edges).Count
    FindingCount = $findings.Count
    GapCount = $gaps.Count
    SignatureStatus = $verification.SignatureStatus
}
