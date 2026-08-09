$packageModulePath = Join-Path $PSScriptRoot '..\src\Packaging\WinIR.Package.psm1'
$analysisModulePath = Join-Path $PSScriptRoot '..\src\Analysis\WinIR.Analysis.psm1'
$rulePath = Join-Path $PSScriptRoot '..\policies\analysis-rules-v1.json'
Import-Module $packageModulePath -Force
Import-Module $analysisModulePath -Force

Describe 'Offline timeline normalization' {
    It 'normalizes explicit offsets to UTC while preserving raw time and precision' {
        $time = ConvertTo-WinIRTimeRecord '2026-08-09T08:00:00.123+08:00'
        $time.Status | Should Be 'Normalized'
        $time.UtcTime | Should Be '2026-08-09T00:00:00.1230000Z'
        $time.OriginalOffset | Should Be '08:00:00'
        $time.Precision | Should Be 'FractionalSeconds:3'
    }

    It 'does not silently assign a timezone to an ambiguous local timestamp' {
        $time = ConvertTo-WinIRTimeRecord '2026-08-09 08:00:00'
        $time.Status | Should Be 'AmbiguousLocalTime'
        $time.UtcTime | Should Be ''
    }

    It 'emits deterministic facts from fixed source rows' {
        $dataSets = @{
            Stages = @([PSCustomObject]@{ Stage = 'A'; StartUtc = '2026-08-09T00:00:00Z'; EndUtc = '2026-08-09T00:00:01Z' })
            IndicatorMatches = @([PSCustomObject]@{ IndicatorIds = 'ioc-1'; ObservedUtc = '2026-08-09T00:00:00.5Z'; Context = 'fixture' })
        }
        $first = @(Get-WinIRTimelineRecords $dataSets)
        $second = @(Get-WinIRTimelineRecords $dataSets)
        $first.Count | Should Be 3
        (($first.EventId) -join '|') | Should Be (($second.EventId) -join '|')
        @($first | Where-Object { $_.Assertion -ne 'Fact' }).Count | Should Be 0
    }
}

Describe 'Offline entity relationships and bounded rules' {
    BeforeEach {
        $script:analysisDataSets = @{
            Processes = @([PSCustomObject]@{ ProcessId = 100; ParentProcessId = 4; Name = 'app.exe'; CreationDate = '2026-08-09T00:00:00Z' })
            Tcp = @([PSCustomObject]@{ OwningProcess = 100; RemoteAddress = '203.0.113.20'; RemotePort = 443 })
            Persistence = @([PSCustomObject]@{ Source = 'TaskA'; SourceKind = 'ScheduledTask'; ReferenceType = 'RemoteUrl'; RawValue = 'https://example.invalid/x'; NormalizedPath = ''; Confidence = 'High'; Fileless = 'True'; Remote = 'True' })
            CandidateDecisions = @([PSCustomObject]@{ Tier = 'Critical'; Decision = 'BudgetSkipped' })
            IndicatorMatches = @([PSCustomObject]@{ IndicatorIds = 'ioc-1' })
        }
    }

    It 'builds only evidence-backed process, network, and persistence edges' {
        $graph = Get-WinIRRelationshipGraph $script:analysisDataSets
        @($graph.Nodes).Count | Should Be 4
        @($graph.Edges).Count | Should Be 2
        (@($graph.Edges.Type) -contains 'ConnectedTo') | Should Be $true
        (@($graph.Edges.Type) -contains 'References') | Should Be $true
        @($graph.Edges | Where-Object { $_.Assertion -ne 'Fact' }).Count | Should Be 0
    }

    It 'labels every rule match as an inference with source-row evidence' {
        $rulePack = Import-WinIRAnalysisRulePack -Path $rulePath
        $findings = @(Invoke-WinIRAnalysisRulePack $rulePack $script:analysisDataSets)
        $findings.Count | Should Be 4
        @($findings | Where-Object { $_.Assertion -ne 'Inference' }).Count | Should Be 0
        @($findings | Where-Object { $_.EvidenceRow -lt 2 }).Count | Should Be 0
        @($findings.RuleId | Sort-Object -Unique).Count | Should Be 4
    }

    It 'rejects executable or unbounded rule semantics' {
        $document = [IO.File]::ReadAllText($rulePath) | ConvertFrom-Json
        $document.rules[0].conditions[0].operator = 'script'
        { Import-WinIRAnalysisRulePack -Json ($document | ConvertTo-Json -Depth 20) } | Should Throw
        $document = [IO.File]::ReadAllText($rulePath) | ConvertFrom-Json
        $document.rules[0].conditions[0].operator = 'matches'
        $document.rules[0].conditions[0].value = 'A' * 513
        { Import-WinIRAnalysisRulePack -Json ($document | ConvertTo-Json -Depth 20) } | Should Throw
    }
}

Describe 'Interoperable indicator exports' {
    It 'creates deterministic STIX 2.1 indicators only for supported normalized types' {
        $indicators = @(
            [PSCustomObject]@{ IndicatorId = 'ioc-domain'; Type = 'domain'; NormalizedValue = 'example.invalid' },
            [PSCustomObject]@{ IndicatorId = 'ioc-hash'; Type = 'sha256'; NormalizedValue = ('A' * 64) },
            [PSCustomObject]@{ IndicatorId = 'ioc-text'; Type = 'text'; NormalizedValue = 'not portable' }
        )
        $timestamp = [DateTime]::Parse('2026-08-09T00:00:00Z').ToUniversalTime()
        $first = ConvertTo-WinIRSTIXBundle $indicators $timestamp
        $second = ConvertTo-WinIRSTIXBundle $indicators $timestamp
        @($first.objects).Count | Should Be 2
        ($first | ConvertTo-Json -Depth 10 -Compress) | Should Be ($second | ConvertTo-Json -Depth 10 -Compress)
        @($first.objects | Where-Object { $_.spec_version -ne '2.1' }).Count | Should Be 0
    }
}
