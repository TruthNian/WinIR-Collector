#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutputDirectory = '',

    [string]$SourceCommit = '',

    [switch]$AllowDirty
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $repositoryRoot 'dist'
}
$resolvedOutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)

$dirtyLines = @(& git -C $repositoryRoot status --porcelain)
if (($LASTEXITCODE -ne 0)) {
    throw 'Unable to determine the Git worktree state.'
}
if (($dirtyLines.Count -gt 0) -and (-not $AllowDirty)) {
    throw 'Refusing to create a release-style build from a dirty worktree. Use -AllowDirty only for local validation.'
}
if ([string]::IsNullOrWhiteSpace($SourceCommit)) {
    $SourceCommit = [string](& git -C $repositoryRoot rev-parse HEAD)
    if ($LASTEXITCODE -ne 0) {
        throw 'Unable to resolve the source Git commit.'
    }
    $SourceCommit = $SourceCommit.Trim()
}
if ($SourceCommit -notmatch '^[A-Fa-f0-9]{40}$') {
    throw "SourceCommit must be a full 40-character Git commit: $SourceCommit"
}
if (($dirtyLines.Count -gt 0) -and $AllowDirty) {
    $SourceCommit += '-dirty'
}

function Get-FunctionSourceFromModule {
    param([Parameter(Mandatory = $true)][string]$Path)

    $tokens = $null
    $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile(
        $Path,
        [ref]$tokens,
        [ref]$parseErrors
    )
    if ($parseErrors.Count -gt 0) {
        throw ($parseErrors | Out-String)
    }
    $functions = @(
        $ast.FindAll(
            {
                param($candidateAst)
                $candidateAst -is [Management.Automation.Language.FunctionDefinitionAst]
            },
            $true
        ) |
            Sort-Object { $_.Extent.StartOffset }
    )
    if ($functions.Count -eq 0) {
        throw "No functions were found in module: $Path"
    }
    return ($functions | ForEach-Object { $_.Extent.Text }) -join ([Environment]::NewLine + [Environment]::NewLine)
}

$entryPointPath = Join-Path $repositoryRoot 'Invoke-WinIRCollector.ps1'
$coreModulePath = Join-Path $repositoryRoot 'src\Core\WinIR.Core.psm1'
$packagingModulePath = Join-Path $repositoryRoot 'src\Packaging\WinIR.Package.psm1'
$evidenceModulePath = Join-Path $repositoryRoot 'src\Evidence\WinIR.Evidence.psm1'
$runtimeModulePath = Join-Path $repositoryRoot 'src\Runtime\WinIR.Runtime.psm1'
$collectorsModulePath = Join-Path $repositoryRoot 'src\Collectors\WinIR.Collectors.psm1'
$capabilityModulePath = Join-Path $repositoryRoot 'src\Capability\WinIR.Capability.psm1'
$executionModulePath = Join-Path $repositoryRoot 'src\Execution\WinIR.Execution.psm1'
$persistenceParserModulePath = Join-Path $repositoryRoot 'src\Parsing\WinIR.Persistence.psm1'
$eventingModulePath = Join-Path $repositoryRoot 'src\Eventing\WinIR.Eventing.psm1'
$policyModulePath = Join-Path $repositoryRoot 'src\Policy\WinIR.Policy.psm1'
$entryPointSource = [IO.File]::ReadAllText($entryPointPath)
$coreFunctionSource = Get-FunctionSourceFromModule $coreModulePath
$packagingFunctionSource = Get-FunctionSourceFromModule $packagingModulePath
$evidenceFunctionSource = Get-FunctionSourceFromModule $evidenceModulePath
$runtimeFunctionSource = Get-FunctionSourceFromModule $runtimeModulePath
$collectorsFunctionSource = Get-FunctionSourceFromModule $collectorsModulePath
$capabilityFunctionSource = Get-FunctionSourceFromModule $capabilityModulePath
$executionFunctionSource = Get-FunctionSourceFromModule $executionModulePath
$persistenceParserFunctionSource = Get-FunctionSourceFromModule $persistenceParserModulePath
$eventingFunctionSource = Get-FunctionSourceFromModule $eventingModulePath
$policyFunctionSource = Get-FunctionSourceFromModule $policyModulePath

$corePattern = '(?s)# WINIR-BUNDLE:CORE-START.*?# WINIR-BUNDLE:CORE-END'
if ([regex]::Matches($entryPointSource, $corePattern).Count -ne 1) {
    throw 'The entry point must contain exactly one core bundle marker block.'
}
$coreReplacement = @(
    '# WINIR-BUNDLE:CORE-START',
    '# Core functions embedded by build/Build-WinIRCollector.ps1.',
    '$coreModulePath = ''''',
    $coreFunctionSource,
    '# WINIR-BUNDLE:CORE-END'
) -join [Environment]::NewLine
$bundleSource = [regex]::Replace($entryPointSource, $corePattern, [Text.RegularExpressions.MatchEvaluator]{ param($match) $coreReplacement })

$packagingPattern = '(?s)# WINIR-BUNDLE:PACKAGING-START.*?# WINIR-BUNDLE:PACKAGING-END'
if ([regex]::Matches($bundleSource, $packagingPattern).Count -ne 1) {
    throw 'The entry point must contain exactly one packaging bundle marker block.'
}
$packagingReplacement = @(
    '# WINIR-BUNDLE:PACKAGING-START',
    '# Packaging and CMS functions embedded by build/Build-WinIRCollector.ps1.',
    '$packagingModulePath = ''''',
    $packagingFunctionSource,
    '# WINIR-BUNDLE:PACKAGING-END'
) -join [Environment]::NewLine
$bundleSource = [regex]::Replace($bundleSource, $packagingPattern, [Text.RegularExpressions.MatchEvaluator]{ param($match) $packagingReplacement })

$evidencePattern = '(?s)# WINIR-BUNDLE:EVIDENCE-START.*?# WINIR-BUNDLE:EVIDENCE-END'
if ([regex]::Matches($bundleSource, $evidencePattern).Count -ne 1) {
    throw 'The entry point must contain exactly one evidence bundle marker block.'
}
$evidenceReplacement = @(
    '# WINIR-BUNDLE:EVIDENCE-START',
    '# Evidence provenance functions embedded by build/Build-WinIRCollector.ps1.',
    '$evidenceModulePath = ''''',
    $evidenceFunctionSource,
    '# WINIR-BUNDLE:EVIDENCE-END'
) -join [Environment]::NewLine
$bundleSource = [regex]::Replace($bundleSource, $evidencePattern, [Text.RegularExpressions.MatchEvaluator]{ param($match) $evidenceReplacement })

$runtimePattern = '(?s)# WINIR-BUNDLE:RUNTIME-START.*?# WINIR-BUNDLE:RUNTIME-END'
if ([regex]::Matches($bundleSource, $runtimePattern).Count -ne 1) {
    throw 'The entry point must contain exactly one runtime bundle marker block.'
}
$runtimeReplacement = @(
    '# WINIR-BUNDLE:RUNTIME-START',
    '# Job Object process-control functions embedded by build/Build-WinIRCollector.ps1.',
    '$runtimeModulePath = ''''',
    $runtimeFunctionSource,
    '# WINIR-BUNDLE:RUNTIME-END'
) -join [Environment]::NewLine
$bundleSource = [regex]::Replace($bundleSource, $runtimePattern, [Text.RegularExpressions.MatchEvaluator]{ param($match) $runtimeReplacement })

$collectorsPattern = '(?s)# WINIR-BUNDLE:COLLECTORS-START.*?# WINIR-BUNDLE:COLLECTORS-END'
if ([regex]::Matches($bundleSource, $collectorsPattern).Count -ne 1) {
    throw 'The entry point must contain exactly one collector contract bundle marker block.'
}
$collectorsReplacement = @(
    '# WINIR-BUNDLE:COLLECTORS-START',
    '# Collector contracts embedded by build/Build-WinIRCollector.ps1.',
    '$collectorsModulePath = ''''',
    $collectorsFunctionSource,
    '# WINIR-BUNDLE:COLLECTORS-END'
) -join [Environment]::NewLine
$bundleSource = [regex]::Replace($bundleSource, $collectorsPattern, [Text.RegularExpressions.MatchEvaluator]{ param($match) $collectorsReplacement })

$capabilityPattern = '(?s)# WINIR-BUNDLE:CAPABILITY-START.*?# WINIR-BUNDLE:CAPABILITY-END'
if ([regex]::Matches($bundleSource, $capabilityPattern).Count -ne 1) {
    throw 'The entry point must contain exactly one capability bundle marker block.'
}
$capabilityReplacement = @(
    '# WINIR-BUNDLE:CAPABILITY-START',
    '# Host capability and support-policy functions embedded by build/Build-WinIRCollector.ps1.',
    '$capabilityModulePath = ''''',
    $capabilityFunctionSource,
    '# WINIR-BUNDLE:CAPABILITY-END'
) -join [Environment]::NewLine
$bundleSource = [regex]::Replace($bundleSource, $capabilityPattern, [Text.RegularExpressions.MatchEvaluator]{ param($match) $capabilityReplacement })

$executionPattern = '(?s)# WINIR-BUNDLE:EXECUTION-CONTEXT-START.*?# WINIR-BUNDLE:EXECUTION-CONTEXT-END'
if ([regex]::Matches($bundleSource, $executionPattern).Count -ne 1) {
    throw 'The entry point must contain exactly one execution-context bundle marker block.'
}
$executionReplacement = @(
    '# WINIR-BUNDLE:EXECUTION-CONTEXT-START',
    '# Process-token and named-pipe functions embedded by build/Build-WinIRCollector.ps1.',
    '$executionModulePath = ''''',
    $executionFunctionSource,
    '# WINIR-BUNDLE:EXECUTION-CONTEXT-END'
) -join [Environment]::NewLine
$bundleSource = [regex]::Replace($bundleSource, $executionPattern, [Text.RegularExpressions.MatchEvaluator]{ param($match) $executionReplacement })

$persistenceParserPattern = '(?s)# WINIR-BUNDLE:PERSISTENCE-PARSER-START.*?# WINIR-BUNDLE:PERSISTENCE-PARSER-END'
if ([regex]::Matches($bundleSource, $persistenceParserPattern).Count -ne 1) {
    throw 'The entry point must contain exactly one persistence parser bundle marker block.'
}
$persistenceParserReplacement = @(
    '# WINIR-BUNDLE:PERSISTENCE-PARSER-START',
    '# Structured persistence-reference parser embedded by build/Build-WinIRCollector.ps1.',
    '$persistenceParserModulePath = ''''',
    $persistenceParserFunctionSource,
    '# WINIR-BUNDLE:PERSISTENCE-PARSER-END'
) -join [Environment]::NewLine
$bundleSource = [regex]::Replace($bundleSource, $persistenceParserPattern, [Text.RegularExpressions.MatchEvaluator]{ param($match) $persistenceParserReplacement })

$eventingPattern = '(?s)# WINIR-BUNDLE:EVENTING-START.*?# WINIR-BUNDLE:EVENTING-END'
if ([regex]::Matches($bundleSource, $eventingPattern).Count -ne 1) {
    throw 'The entry point must contain exactly one event-profile bundle marker block.'
}
$eventingReplacement = @(
    '# WINIR-BUNDLE:EVENTING-START',
    '# Versioned event-profile functions embedded by build/Build-WinIRCollector.ps1.',
    '$eventingModulePath = ''''',
    $eventingFunctionSource,
    '# WINIR-BUNDLE:EVENTING-END'
) -join [Environment]::NewLine
$bundleSource = [regex]::Replace($bundleSource, $eventingPattern, [Text.RegularExpressions.MatchEvaluator]{ param($match) $eventingReplacement })

$policyModulePattern = '(?s)# WINIR-BUNDLE:POLICY-MODULE-START.*?# WINIR-BUNDLE:POLICY-MODULE-END'
if ([regex]::Matches($bundleSource, $policyModulePattern).Count -ne 1) {
    throw 'The entry point must contain exactly one policy module bundle marker block.'
}
$policyModuleReplacement = @(
    '# WINIR-BUNDLE:POLICY-MODULE-START',
    '# Candidate policy functions embedded by build/Build-WinIRCollector.ps1.',
    '$policyModulePath = ''''',
    $policyFunctionSource,
    '# WINIR-BUNDLE:POLICY-MODULE-END'
) -join [Environment]::NewLine
$bundleSource = [regex]::Replace($bundleSource, $policyModulePattern, [Text.RegularExpressions.MatchEvaluator]{ param($match) $policyModuleReplacement })

$schemaLines = New-Object 'System.Collections.Generic.List[string]'
$schemaLines.Add('# WINIR-BUNDLE:SCHEMAS-START')
$schemaLines.Add('$script:EmbeddedSchemaDocuments = @{')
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
    $schemaPath = Join-Path $repositoryRoot (Join-Path 'schemas' $schemaName)
    if (-not (Test-Path -LiteralPath $schemaPath -PathType Leaf)) {
        throw "Required schema is missing: $schemaPath"
    }
    $schemaBase64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($schemaPath))
    $schemaLines.Add(("    '{0}' = '{1}'" -f $schemaName, $schemaBase64))
}
$schemaLines.Add('}')
$schemaLines.Add('# WINIR-BUNDLE:SCHEMAS-END')
$schemaPattern = '(?s)# WINIR-BUNDLE:SCHEMAS-START.*?# WINIR-BUNDLE:SCHEMAS-END'
if ([regex]::Matches($bundleSource, $schemaPattern).Count -ne 1) {
    throw 'The entry point must contain exactly one schema bundle marker block.'
}
$schemaReplacement = $schemaLines -join [Environment]::NewLine
$bundleSource = [regex]::Replace($bundleSource, $schemaPattern, [Text.RegularExpressions.MatchEvaluator]{ param($match) $schemaReplacement })

$policyLines = New-Object 'System.Collections.Generic.List[string]'
$policyLines.Add('# WINIR-BUNDLE:POLICIES-START')
$policyLines.Add('$script:EmbeddedPolicyDocuments = @{')
foreach ($policyName in @('candidate-policy-v1.json', 'event-profile-v1.json', 'sensitive-data-policy-v1.json')) {
    $policyPath = Join-Path $repositoryRoot (Join-Path 'policies' $policyName)
    if (-not (Test-Path -LiteralPath $policyPath -PathType Leaf)) {
        throw "Required policy is missing: $policyPath"
    }
    $policyBase64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($policyPath))
    $policyLines.Add(("    '{0}' = '{1}'" -f $policyName, $policyBase64))
}
$policyLines.Add('}')
$policyLines.Add('# WINIR-BUNDLE:POLICIES-END')
$policiesPattern = '(?s)# WINIR-BUNDLE:POLICIES-START.*?# WINIR-BUNDLE:POLICIES-END'
if ([regex]::Matches($bundleSource, $policiesPattern).Count -ne 1) {
    throw 'The entry point must contain exactly one policy document bundle marker block.'
}
$bundleSource = [regex]::Replace($bundleSource, $policiesPattern, [Text.RegularExpressions.MatchEvaluator]{ param($match) ($policyLines -join [Environment]::NewLine) })

$developmentCommitLine = '$CollectorSourceCommit = ''development'''
$releaseCommitLine = '$CollectorSourceCommit = ''{0}''' -f $SourceCommit
if ($bundleSource.IndexOf($developmentCommitLine, [StringComparison]::Ordinal) -lt 0) {
    throw 'CollectorSourceCommit development marker was not found.'
}
$bundleSource = $bundleSource.Replace($developmentCommitLine, $releaseCommitLine)

$tokens = $null
$parseErrors = $null
[void][Management.Automation.Language.Parser]::ParseInput(
    $bundleSource,
    [ref]$tokens,
    [ref]$parseErrors
)
if ($parseErrors.Count -gt 0) {
    throw ($parseErrors | Out-String)
}
if ($bundleSource -match "Import-Module\s+\`$coreModulePath") {
    throw 'The single-file bundle still imports the source core module.'
}
if ($bundleSource -match "Import-Module\s+\`$packagingModulePath") {
    throw 'The single-file bundle still imports the source packaging module.'
}
if ($bundleSource -match "Import-Module\s+\`$evidenceModulePath") {
    throw 'The single-file bundle still imports the source evidence module.'
}
if ($bundleSource -match "Import-Module\s+\`$runtimeModulePath") {
    throw 'The single-file bundle still imports the source runtime module.'
}
if ($bundleSource -match "Import-Module\s+\`$collectorsModulePath") {
    throw 'The single-file bundle still imports the source collector contract module.'
}
if ($bundleSource -match "Import-Module\s+\`$capabilityModulePath") {
    throw 'The single-file bundle still imports the source capability module.'
}
if ($bundleSource -match "Import-Module\s+\`$executionModulePath") {
    throw 'The single-file bundle still imports the source execution-context module.'
}
if ($bundleSource -match "Import-Module\s+\`$persistenceParserModulePath") {
    throw 'The single-file bundle still imports the source persistence parser module.'
}
if ($bundleSource -match "Import-Module\s+\`$eventingModulePath") {
    throw 'The single-file bundle still imports the source event-profile module.'
}
if ($bundleSource -match "Import-Module\s+\`$policyModulePath") {
    throw 'The single-file bundle still imports the source policy module.'
}

[void](New-Item -ItemType Directory -Path $resolvedOutputDirectory -Force)
$outputPath = Join-Path $resolvedOutputDirectory 'Invoke-WinIRCollector.ps1'
[IO.File]::WriteAllText(
    $outputPath,
    $bundleSource,
    (New-Object Text.UTF8Encoding($true))
)

$result = [PSCustomObject]@{
    OutputPath = $outputPath
    SizeBytes = [int64](Get-Item -LiteralPath $outputPath -Force).Length
    SHA256 = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256).Hash
    SourceCommit = $SourceCommit
    DirtyBuild = ($dirtyLines.Count -gt 0)
}
$result
