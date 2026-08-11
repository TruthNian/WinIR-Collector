$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Import-Module (Join-Path $repositoryRoot 'src\Runtime\WinIR.Runtime.psm1') -Force

function New-TestCheckpointDocument {
    param(
        [Parameter(Mandatory = $true)]
        [string]$StagingRoot,

        [Parameter(Mandatory = $true)]
        [Collections.IDictionary]$WriterPaths,

        [Parameter(Mandatory = $true)]
        [string[]]$EvidencePath
    )

    $offsets = [ordered]@{}
    foreach ($name in $WriterPaths.Keys) {
        $offsets[$name] = [int64](Get-Item -LiteralPath $WriterPaths[$name] -Force).Length
    }
    $registered = [ordered]@{}
    $collectedBytes = [int64]0
    foreach ($path in @($EvidencePath)) {
        $evidenceItem = Get-Item -LiteralPath $path -Force
        $registered[$path.ToLowerInvariant()] = [ordered]@{
            FullPath = $path
            SizeBytes = [int64]$evidenceItem.Length
            Category = 'Test'
            SHA256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        }
        $collectedBytes += [int64]$evidenceItem.Length
    }
    return [ordered]@{
        schemaVersion = '1.0.0'
        runId = 'TEST_HOST_20260809_000000_abcd1234'
        caseId = 'TEST'
        computerName = 'HOST'
        runStamp = '20260809_000000'
        runNonce = 'abcd1234'
        collectionStartUtc = [DateTime]::UtcNow.ToString('o')
        configurationHash = ('B' * 64)
        collectorVersion = '0.1.3'
        collectorSourceCommit = 'development'
        sequence = 7
        resumeAttempt = 0
        updatedUtc = [DateTime]::UtcNow.ToString('o')
        status = 'InProgress'
        currentStage = 'Interrupted fixture stage'
        completedStages = @('Committed fixture stage')
        writerOffsets = $offsets
        state = [ordered]@{
            scalars = [ordered]@{ CollectedBytes = $collectedBytes }
            maps = [ordered]@{ RegisteredDestinations = $registered }
            arrays = [ordered]@{}
            sourceCoverageById = [ordered]@{}
        }
    }
}

Describe 'Atomic checkpoint rollback boundary' {
    It 'keeps live checkpoint output compact and within its resume reader boundary' {
        $collectorText = [IO.File]::ReadAllText((Join-Path $repositoryRoot 'Invoke-WinIRCollector.ps1'))
        $collectorText | Should Match 'Write-WinIRAtomicJson[^\r\n]+-Compress'
        $collectorText | Should Match 'Checkpoint exceeded its 64 MiB resumability boundary'
        $collectorText | Should Match 'Get-DnsClientCache\s*\|\s*Select-Object Entry, Name, Data, DataLength'
    }

    It 'serializes empty generic collector ledgers on Windows PowerShell 5.1' {
        $collectorPath = Join-Path $repositoryRoot 'Invoke-WinIRCollector.ps1'
        $tokens = $null
        $parseErrors = $null
        $collectorAst = [Management.Automation.Language.Parser]::ParseFile($collectorPath, [ref]$tokens, [ref]$parseErrors)
        $parseErrors.Count | Should Be 0
        $functionAst = @(
            $collectorAst.FindAll(
                {
                    param($candidateAst)
                    ($candidateAst -is [Management.Automation.Language.FunctionDefinitionAst]) -and
                    ($candidateAst.Name -eq 'Get-CollectionCheckpointState')
                },
                $true
            )
        )[0]
        . ([scriptblock]::Create($functionAst.Extent.Text))

        foreach ($name in @(
            'StageResults', 'OperationResults', 'ArtifactSetRows', 'CollectorPlanRows',
            'CoverageEventRows', 'EventQueryRows', 'DefenderCmdletCoverageRows',
            'SelectionCoverageRows', 'SensitiveScopeRows'
        )) {
            Set-Variable -Name $name -Scope Script -Value (New-Object 'System.Collections.Generic.List[object]')
        }
        $script:BrowserHistorySourceIds = New-Object 'System.Collections.Generic.List[string]'
        foreach ($name in @(
            'CaseIndicators', 'CollectionObjectiveRows', 'InitialDnsCache',
            'InitialProcessRecords', 'InitialTcp', 'InitialUdp',
            'SecurityCoreExportResults', 'SourceCoverageSnapshot', 'CapabilityRecords',
            'DriverRecords', 'ServiceRecords', 'StartupRecords',
            'TaskActionReferences', 'TaskRecords'
        )) {
            Set-Variable -Name $name -Scope Script -Value @()
        }
        $script:WindowsSupportDecision = $null
        foreach ($name in @(
            'CategoryBytes', 'OperationBytes', 'CopiedSources', 'CollectedHashes',
            'RegisteredDestinations', 'EventQueryFailureKeys', 'FileCandidates',
            'FileTrustAssessmentCache', 'NetworkIndicatorKeys', 'DomainIndicatorKeys',
            'HashIndicatorKeys', 'FileNameIndicatorKeys', 'IndicatorMetadataByValue',
            'IndicatorRecordsById', 'SensitiveScopeById', 'CollectorPlansByStage'
        )) {
            Set-Variable -Name $name -Scope Script -Value @{}
        }
        $script:SourceCoverageById = @{}

        $state = Get-CollectionCheckpointState
        @($state.arrays.ArtifactSetRows).Count | Should Be 0
        @($state.arrays.BrowserHistorySourceIds).Count | Should Be 0
        @($state.arrays.EventQueryRows).Count | Should Be 0
    }

    It 'atomically replaces and reads a configuration-bound checkpoint' {
        $path = Join-Path $TestDrive 'atomic.json'
        $first = [ordered]@{
            schemaVersion = '1.0.0'
            runId = 'run-one'
            configurationHash = ('A' * 64)
            sequence = 1
        }
        $second = [ordered]@{
            schemaVersion = '1.0.0'
            runId = 'run-two'
            configurationHash = ('C' * 64)
            sequence = 2
        }
        [void](Write-WinIRAtomicJson -Path $path -InputObject $first)
        [void](Write-WinIRAtomicJson -Path $path -InputObject $second)
        $readback = Read-WinIRCheckpoint $path
        $readback.runId | Should Be 'run-two'
        $readback.sequence | Should Be 2
        @(Get-ChildItem -LiteralPath $TestDrive -Filter 'atomic.json.tmp-*' -Force).Count | Should Be 0
    }

    It 'can write a compact checkpoint without changing its read contract' {
        $prettyPath = Join-Path $TestDrive 'pretty.json'
        $compactPath = Join-Path $TestDrive 'compact.json'
        $rows = @(1..100 | ForEach-Object {
            [PSCustomObject]@{ Id = $_; Name = ('fixture-' + $_); Value = ('A' * 128) }
        })
        $document = [ordered]@{
            schemaVersion = '1.0.0'
            runId = 'compact-run'
            configurationHash = ('D' * 64)
            sequence = 3
            rows = $rows
        }
        $pretty = Write-WinIRAtomicJson -Path $prettyPath -InputObject $document -Depth 8
        $compact = Write-WinIRAtomicJson -Path $compactPath -InputObject $document -Depth 8 -Compress
        ([int64]$compact.SizeBytes -lt [int64]$pretty.SizeBytes) | Should Be $true
        $readback = Read-WinIRCheckpoint $compactPath
        $readback.runId | Should Be 'compact-run'
        @($readback.rows).Count | Should Be 100
    }

    It 'removes uncommitted files and truncates every writer to its committed offset' {
        $root = Join-Path $TestDrive 'resume-good'
        [void](New-Item -ItemType Directory -Path (Join-Path $root '99_Logs') -Force)
        [void](New-Item -ItemType Directory -Path (Join-Path $root 'evidence') -Force)
        $markerPath = Join-Path $root '.winir_collector_staging'
        $checkpointPath = Join-Path $root '.winir_checkpoint.json'
        [IO.File]::WriteAllText($markerPath, 'Nonce=abcd1234')
        $writerPaths = [ordered]@{
            Log = Join-Path $root '99_Logs\collector.log'
            Manifest = Join-Path $root '99_Logs\manifest.tsv'
        }
        foreach ($path in $writerPaths.Values) {
            [IO.File]::WriteAllText($path, "committed`r`n")
        }
        $evidencePath = Join-Path $root 'evidence\committed.bin'
        [IO.File]::WriteAllBytes($evidencePath, (1..64))
        $document = New-TestCheckpointDocument $root $writerPaths $evidencePath
        [void](Write-WinIRAtomicJson -Path $checkpointPath -InputObject $document -Depth 20)

        foreach ($path in $writerPaths.Values) {
            [IO.File]::AppendAllText($path, "uncommitted`r`n")
        }
        $uncommittedPath = Join-Path $root 'evidence\uncommitted.bin'
        [IO.File]::WriteAllBytes($uncommittedPath, (65..96))

        $checkpoint = Read-WinIRCheckpoint $checkpointPath
        $result = Restore-WinIRCheckpointBoundary `
            -StagingRoot $root `
            -Checkpoint $checkpoint `
            -WriterPaths $writerPaths `
            -CheckpointPath $checkpointPath `
            -MarkerPath $markerPath

        $result.VerifiedRegisteredFiles | Should Be 1
        @($result.TruncatedWriterPaths).Count | Should Be 2
        @($result.RemovedUncommittedPaths).Count | Should Be 1
        (Test-Path -LiteralPath $uncommittedPath) | Should Be $false
        (Test-Path -LiteralPath $evidencePath) | Should Be $true
        foreach ($path in $writerPaths.Values) {
            [IO.File]::ReadAllText($path) | Should Be "committed`r`n"
        }
    }

    It 'refuses resume when committed evidence content changed at the same size' {
        $root = Join-Path $TestDrive 'resume-tampered'
        [void](New-Item -ItemType Directory -Path (Join-Path $root '99_Logs') -Force)
        [void](New-Item -ItemType Directory -Path (Join-Path $root 'evidence') -Force)
        $markerPath = Join-Path $root '.winir_collector_staging'
        $checkpointPath = Join-Path $root '.winir_checkpoint.json'
        [IO.File]::WriteAllText($markerPath, 'Nonce=abcd1234')
        $writerPaths = [ordered]@{ Log = Join-Path $root '99_Logs\collector.log' }
        [IO.File]::WriteAllText($writerPaths.Log, "committed`r`n")
        $evidencePath = Join-Path $root 'evidence\committed.bin'
        [IO.File]::WriteAllBytes($evidencePath, (1..64))
        $document = New-TestCheckpointDocument $root $writerPaths $evidencePath
        [void](Write-WinIRAtomicJson -Path $checkpointPath -InputObject $document -Depth 20)
        [IO.File]::WriteAllBytes($evidencePath, (64..127))
        $checkpoint = Read-WinIRCheckpoint $checkpointPath

        {
            Restore-WinIRCheckpointBoundary `
                -StagingRoot $root `
                -Checkpoint $checkpoint `
                -WriterPaths $writerPaths `
                -CheckpointPath $checkpointPath `
                -MarkerPath $markerPath
        } | Should Throw
    }

    It 'recovers exactly to randomized committed boundaries after interruption' {
        $random = New-Object Random 99173
        for ($iteration = 0; $iteration -lt 25; $iteration++) {
            $root = Join-Path $TestDrive ("resume-random-{0:D2}" -f $iteration)
            [void](New-Item -ItemType Directory -Path (Join-Path $root '99_Logs') -Force)
            [void](New-Item -ItemType Directory -Path (Join-Path $root 'evidence') -Force)
            $markerPath = Join-Path $root '.winir_collector_staging'
            $checkpointPath = Join-Path $root '.winir_checkpoint.json'
            [IO.File]::WriteAllText($markerPath, 'Nonce=abcd1234')

            $writerPaths = [ordered]@{}
            $expectedWriterBytes = @{}
            for ($writerIndex = 0; $writerIndex -lt $random.Next(1, 5); $writerIndex++) {
                $writerPath = Join-Path $root ("99_Logs\writer-{0}.tsv" -f $writerIndex)
                $committedBytes = New-Object byte[] $random.Next(1, 4096)
                $random.NextBytes($committedBytes)
                [IO.File]::WriteAllBytes($writerPath, $committedBytes)
                $writerPaths["Writer$writerIndex"] = $writerPath
                $expectedWriterBytes[$writerPath] = $committedBytes
            }

            $evidencePaths = New-Object 'System.Collections.Generic.List[string]'
            $evidenceHashes = @{}
            for ($evidenceIndex = 0; $evidenceIndex -lt $random.Next(1, 6); $evidenceIndex++) {
                $evidencePath = Join-Path $root ("evidence\committed-{0}.bin" -f $evidenceIndex)
                $evidenceBytes = New-Object byte[] $random.Next(1, 8192)
                $random.NextBytes($evidenceBytes)
                [IO.File]::WriteAllBytes($evidencePath, $evidenceBytes)
                $evidencePaths.Add($evidencePath)
                $evidenceHashes[$evidencePath] = (Get-FileHash -LiteralPath $evidencePath -Algorithm SHA256).Hash
            }
            $document = New-TestCheckpointDocument $root $writerPaths $evidencePaths.ToArray()
            [void](Write-WinIRAtomicJson -Path $checkpointPath -InputObject $document -Depth 20)

            foreach ($writerPath in $writerPaths.Values) {
                $tail = New-Object byte[] $random.Next(1, 2048)
                $random.NextBytes($tail)
                $stream = [IO.File]::Open($writerPath, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read)
                try { $stream.Write($tail, 0, $tail.Length) } finally { $stream.Dispose() }
            }
            $uncommittedPaths = New-Object 'System.Collections.Generic.List[string]'
            for ($uncommittedIndex = 0; $uncommittedIndex -lt $random.Next(1, 6); $uncommittedIndex++) {
                $uncommittedPath = Join-Path $root ("evidence\uncommitted-{0}.bin" -f $uncommittedIndex)
                [IO.File]::WriteAllBytes($uncommittedPath, (New-Object byte[] $random.Next(1, 1024)))
                $uncommittedPaths.Add($uncommittedPath)
            }

            $result = Restore-WinIRCheckpointBoundary -StagingRoot $root -Checkpoint (Read-WinIRCheckpoint $checkpointPath) -WriterPaths $writerPaths -CheckpointPath $checkpointPath -MarkerPath $markerPath
            $result.VerifiedRegisteredFiles | Should Be $evidencePaths.Count
            foreach ($writerPath in $writerPaths.Values) {
                ([Convert]::ToBase64String([IO.File]::ReadAllBytes($writerPath))) | Should Be ([Convert]::ToBase64String($expectedWriterBytes[$writerPath]))
            }
            foreach ($evidencePath in $evidencePaths) {
                (Get-FileHash -LiteralPath $evidencePath -Algorithm SHA256).Hash | Should Be $evidenceHashes[$evidencePath]
            }
            foreach ($uncommittedPath in $uncommittedPaths) {
                (Test-Path -LiteralPath $uncommittedPath) | Should Be $false
            }
        }
    }
}
