$modulePath = Join-Path $PSScriptRoot '..\src\Packaging\WinIR.Package.psm1'
Import-Module $modulePath -Force

function New-SyntheticWinIRPackage {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Root,

        [Security.Cryptography.X509Certificates.X509Certificate2]$SigningCertificate,

        [string]$ProtocolManifestVersion = '1.0.0',

        [switch]$TamperEmbeddedSchema
    )

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [void](New-Item -ItemType Directory -Path $Root -Force)

    $runId = 'CASE_HOST_20260809_000000_abcd1234'
    $sourceCommit = '0123456789abcdef0123456789abcdef01234567'
    $repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
    $candidatePolicyJson = [IO.File]::ReadAllText((Join-Path $repositoryRoot 'policies\candidate-policy-v1.json'))
    $candidatePolicyId = [string](($candidatePolicyJson | ConvertFrom-Json).policyId)
    $policyHashAlgorithm = [Security.Cryptography.SHA256]::Create()
    try {
        $candidatePolicyHash = ([BitConverter]::ToString($policyHashAlgorithm.ComputeHash((New-Object Text.UTF8Encoding($false)).GetBytes($candidatePolicyJson)))).Replace('-', '')
    }
    finally {
        $policyHashAlgorithm.Dispose()
    }
    $sensitivePolicyJson = [IO.File]::ReadAllText((Join-Path $repositoryRoot 'policies\sensitive-data-policy-v1.json'))
    $sensitivePolicyId = [string](($sensitivePolicyJson | ConvertFrom-Json).policyId)
    $sensitivePolicyHashAlgorithm = [Security.Cryptography.SHA256]::Create()
    try {
        $sensitivePolicyHash = ([BitConverter]::ToString($sensitivePolicyHashAlgorithm.ComputeHash((New-Object Text.UTF8Encoding($false)).GetBytes($sensitivePolicyJson)))).Replace('-', '')
    }
    finally {
        $sensitivePolicyHashAlgorithm.Dispose()
    }
    $eventProfileJson = [IO.File]::ReadAllText((Join-Path $repositoryRoot 'policies\event-profile-v1.json'))
    $eventProfileId = [string](($eventProfileJson | ConvertFrom-Json).profileId)
    $eventProfileHashAlgorithm = [Security.Cryptography.SHA256]::Create()
    try {
        $eventProfileHash = ([BitConverter]::ToString($eventProfileHashAlgorithm.ComputeHash((New-Object Text.UTF8Encoding($false)).GetBytes($eventProfileJson)))).Replace('-', '')
    }
    finally {
        $eventProfileHashAlgorithm.Dispose()
    }
    $fixtureUtc = '2026-08-09T00:00:00.0000000Z'
    $entryContent = [ordered]@{
        '.winir_checkpoint.json' = ([ordered]@{
            schemaVersion = '1.0.0'
            runId = $runId
            caseId = 'CASE'
            computerName = 'HOST'
            runStamp = '20260809_000000'
            runNonce = 'abcd1234'
            collectionStartUtc = [DateTime]::UtcNow.ToString('o')
            configurationHash = ('A' * 64)
            collectorVersion = '0.1.3'
            collectorSourceCommit = $sourceCommit
            sequence = 1
            resumeAttempt = 0
            updatedUtc = [DateTime]::UtcNow.ToString('o')
            status = 'AcquisitionComplete'
            currentStage = ''
            completedStages = @('Synthetic')
            writerOffsets = [ordered]@{ EvidenceManifest = 12 }
            state = [ordered]@{
                scalars = [ordered]@{}
                maps = [ordered]@{}
                arrays = [ordered]@{}
                sourceCoverageById = [ordered]@{}
            }
        } | ConvertTo-Json -Depth 8)
        '00_Metadata/package.json' = ([ordered]@{
            schemaVersion = '1.0.0'
            packageFormat = 'WinIR Evidence Package'
            runId = $runId
            collector = [ordered]@{
                version = '0.1.3'
                sourceCommit = $sourceCommit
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
                policyId = $candidatePolicyId
                profile = 'Standard'
                sha256 = $candidatePolicyHash
                signatureStatus = 'BUILT_IN_RELEASE_POLICY'
                signerThumbprint = ''
            }
            sensitiveDataPolicy = [ordered]@{
                policyId = $sensitivePolicyId
                sha256 = $sensitivePolicyHash
                signatureStatus = 'BUILT_IN_RELEASE_POLICY'
                signerThumbprint = ''
            }
            eventProfile = [ordered]@{
                profileId = $eventProfileId
                profile = 'Standard'
                sha256 = $eventProfileHash
                signatureStatus = 'BUILT_IN_RELEASE_POLICY'
                signerThumbprint = ''
            }
            integrity = [ordered]@{
                algorithm = 'SHA-256'
                archiveVerification = 'Synthetic test verification'
            }
        } | ConvertTo-Json -Depth 8)
        '00_Metadata/coverage.json' = ([ordered]@{
            schemaVersion = '1.0.0'
            scope = 'AcquisitionPrePackage'
            runId = $runId
            generatedUtc = [DateTime]::UtcNow.ToString('o')
            states = @(
                'Collected',
                'Empty',
                'Unavailable',
                'Bounded',
                'Failed',
                'NotApplicable',
                'NotRequested'
            )
            sources = @()
            objectives = @()
        } | ConvertTo-Json -Depth 8)
        '00_Metadata/capability_matrix.json' = ([ordered]@{
            schemaVersion = '1.0.0'
            runId = $runId
            generatedUtc = [DateTime]::UtcNow.ToString('o')
            supportPolicy = [ordered]@{
                SchemaVersion = '1.0.0'
                PolicyVersion = 'WinIR-Windows-Support/1.0.0'
                State = 'Supported'
                Caption = 'Synthetic Windows client'
                BuildNumber = 19045
                ProductType = 1
                PlatformClass = 'Client'
                PowerShellVersion = '5.1.19041.6456'
                Is64BitOperatingSystem = $true
                Is64BitProcess = $true
                Reasons = @('Synthetic fixture meets the supported baseline.')
            }
            capabilities = @()
        } | ConvertTo-Json -Depth 8)
        '00_Metadata/collector_contracts.json' = ([ordered]@{
            schemaVersion = '1.0.0'
            runId = $runId
            generatedUtc = [DateTime]::UtcNow.ToString('o')
            contracts = @([ordered]@{
                SchemaVersion = '1.0.0'
                CollectorId = 'synthetic.collector'
                StageName = 'Synthetic'
                Priority = 'P0'
                RequestKey = 'CollectSynthetic'
                RequiredCapabilities = @()
                OptionalCapabilities = @()
                OutputPrefixes = @('00_Metadata/synthetic')
                DataClasses = @('Metadata')
                AffectsCompleteness = $true
                Lifecycle = 'PlanCollectResultCoverage'
                ResultStates = @('Collected', 'Empty', 'Unavailable', 'Bounded', 'Failed', 'NotApplicable', 'NotRequested')
                CoverageProtocol = '1.0.0'
            })
            plans = @([ordered]@{
                SchemaVersion = '1.0.0'
                CollectorId = 'synthetic.collector'
                StageName = 'Synthetic'
                Requested = $true
                PlanState = 'Ready'
                MissingRequiredCapabilities = @()
                MissingOptionalCapabilities = @()
                PlannedUtc = [DateTime]::UtcNow.ToString('o')
            })
        } | ConvertTo-Json -Depth 8)
        '00_Metadata/artifact_sets.json' = ([ordered]@{
            schemaVersion = '1.0.0'
            runId = $runId
            generatedUtc = [DateTime]::UtcNow.ToString('o')
            sets = @()
        } | ConvertTo-Json -Depth 8)
        '00_Metadata/Policies/candidate-policy.json' = $candidatePolicyJson
        '00_Metadata/Policies/sensitive-data-policy.json' = $sensitivePolicyJson
        '00_Metadata/Policies/event-profile.json' = $eventProfileJson
        '00_Metadata/Schemas/protocol-compatibility-v1.json' = $(
            $compatibilityPath = Join-Path $repositoryRoot 'schemas\protocol-compatibility-v1.json'
            if ($ProtocolManifestVersion -eq '1.0.0') {
                [IO.File]::ReadAllText($compatibilityPath)
            }
            else {
                $compatibilityFixture = [IO.File]::ReadAllText($compatibilityPath) | ConvertFrom-Json
                $compatibilityFixture.schemaVersion = $ProtocolManifestVersion
                $compatibilityFixture | ConvertTo-Json -Depth 8
            }
        )
        '00_Metadata/event_query_coverage.json' = ([ordered]@{
            schemaVersion = '1.0.0'
            runId = $runId
            generatedUtc = [DateTime]::UtcNow.ToString('o')
            profile = [ordered]@{
                profileId = $eventProfileId
                profileName = 'Standard'
                sha256 = $eventProfileHash
                configuredQueryCount = 1
            }
            queries = @([ordered]@{
                SchemaVersion = '1.0.0'
                QueryId = 'channel.system'
                Kind = 'Channel'
                Channel = 'System'
                OutputName = 'System_recent.evtx'
                Required = $true
                State = 'Empty'
                AttemptCount = 1
                CollectedAttemptCount = 0
                EmptyAttemptCount = 1
                Bytes = 0
                Message = ''
            })
            attempts = @([ordered]@{
                SchemaVersion = '1.0.0'
                Sequence = 1
                ProfileId = $eventProfileId
                ProfileName = 'Standard'
                ProfileSHA256 = $eventProfileHash
                QueryId = 'channel.system'
                Channel = 'System'
                OutputName = 'System_recent.evtx'
                XPathSHA256 = ('B' * 64)
                Required = $true
                State = 'Empty'
                Status = 'EmptyOrMissing'
                ExitCode = 0
                Bytes = 0
                Message = 'Synthetic valid empty query.'
                ObservedUtc = [DateTime]::UtcNow.ToString('o')
            })
        } | ConvertTo-Json -Depth 8)
        '00_Metadata/sensitive_scope_results.json' = ([ordered]@{
            schemaVersion = '1.0.0'
            runId = $runId
            generatedUtc = [DateTime]::UtcNow.ToString('o')
            policy = [ordered]@{
                policyId = $sensitivePolicyId
                sha256 = $sensitivePolicyHash
            }
            scopes = @()
        } | ConvertTo-Json -Depth 8)
        '01_Volatile/initial_processes.csv' = (@([PSCustomObject]@{
            ProcessId = 4242
            ParentProcessId = 4
            Name = 'sample.exe'
            ExecutablePath = 'C:\Program Files\Sample\sample.exe'
            CommandLine = 'sample.exe --fixture'
            CreationDate = $fixtureUtc
        }) | ConvertTo-Csv -NoTypeInformation) -join "`r`n"
        '01_Volatile/initial_tcp_connections.csv' = (@([PSCustomObject]@{
            OwningProcess = 4242
            RemoteAddress = '203.0.113.10'
            RemotePort = 443
            State = 'Established'
        }) | ConvertTo-Csv -NoTypeInformation) -join "`r`n"
        '05_Persistence/parsed_persistence_references.csv' = (@([PSCustomObject]@{
            ReferenceId = 'pref-synthetic'
            Source = 'SyntheticTask'
            SourceKind = 'ScheduledTask'
            ReferenceType = 'RemoteUrl'
            RawValue = 'https://example.invalid/payload'
            NormalizedPath = ''
            Confidence = 'High'
            Fileless = 'True'
            Remote = 'True'
        }) | ConvertTo-Csv -NoTypeInformation) -join "`r`n"
        '00_Metadata/file_candidate_decisions.csv' = (@([PSCustomObject]@{
            CandidateId = 'candidate-synthetic'
            Tier = 'Critical'
            Decision = 'BudgetSkipped'
        }) | ConvertTo-Csv -NoTypeInformation) -join "`r`n"
        '00_Metadata/case_indicators.csv' = (@([PSCustomObject]@{
            IndicatorId = 'ioc-synthetic'
            Type = 'domain'
            Value = 'example.invalid'
            NormalizedValue = 'example.invalid'
            Role = 'watch'
            Confidence = 'medium'
        }) | ConvertTo-Csv -NoTypeInformation) -join "`r`n"
        '99_Logs/indicator_matches.tsv' = (@([PSCustomObject]@{
            ObservedUtc = $fixtureUtc
            IndicatorIds = 'ioc-synthetic'
            Source = 'SyntheticSource'
            Context = "`t=HYPERLINK(`"https://example.invalid`",`"x`")"
        }) | ConvertTo-Csv -NoTypeInformation -Delimiter ([char]9)) -join "`r`n"
        '00_Metadata/stage_results.csv' = (@([PSCustomObject]@{
            Stage = 'Synthetic'
            Status = 'Success'
            StartUtc = $fixtureUtc
            EndUtc = '2026-08-09T00:00:01.0000000Z'
        }) | ConvertTo-Csv -NoTypeInformation) -join "`r`n"
        '06_EventLogs/event_query_attempts.csv' = (@([PSCustomObject]@{
            QueryId = 'channel.system'
            Channel = 'System'
            State = 'Empty'
            ObservedUtc = $fixtureUtc
        }) | ConvertTo-Csv -NoTypeInformation) -join "`r`n"
        '99_Logs/evidence_manifest.tsv' = 'CollectedUtc'
    }

    foreach ($schemaName in @(
        'artifact-sets.schema.json', 'capability-matrix.schema.json',
        'candidate-policy.schema.json', 'checkpoint.schema.json',
        'collector-contracts.schema.json', 'coverage.schema.json',
        'event-profile.schema.json', 'event-query-coverage.schema.json',
        'final-receipt.schema.json', 'package.schema.json',
        'protocol-compatibility.schema.json', 'sensitive-data-policy.schema.json'
    )) {
        $schemaText = [IO.File]::ReadAllText((Join-Path $repositoryRoot ('schemas\' + $schemaName)))
        if ($TamperEmbeddedSchema -and $schemaName -eq 'coverage.schema.json') { $schemaText += ' ' }
        $entryContent['00_Metadata/Schemas/' + $schemaName] = $schemaText
    }

    $utf8 = New-Object Text.UTF8Encoding($false)
    $hashAlgorithm = [Security.Cryptography.SHA256]::Create()
    try {
        $catalogLines = New-Object 'System.Collections.Generic.List[string]'
        $catalogLines.Add(('RelativePath{0}SizeBytes{0}SHA256' -f [char]9))
        foreach ($entryName in $entryContent.Keys) {
            $bytes = $utf8.GetBytes([string]$entryContent[$entryName])
            $hash = ([BitConverter]::ToString($hashAlgorithm.ComputeHash($bytes))).Replace('-', '')
            $catalogLines.Add(('{1}{0}{2}{0}{3}' -f [char]9, $entryName.Replace('/', '\'), $bytes.Length, $hash))
        }
        $entryContent['00_Metadata/package_file_hashes.tsv'] = $catalogLines -join [Environment]::NewLine
    }
    finally {
        $hashAlgorithm.Dispose()
    }

    $zipPath = Join-Path $Root 'synthetic.zip'
    $zipStream = New-Object IO.FileStream(
        $zipPath,
        [IO.FileMode]::CreateNew,
        [IO.FileAccess]::ReadWrite,
        [IO.FileShare]::None
    )
    $archive = $null
    try {
        $archive = New-Object IO.Compression.ZipArchive(
            $zipStream,
            [IO.Compression.ZipArchiveMode]::Create,
            $false,
            $utf8
        )
        foreach ($entryName in $entryContent.Keys) {
            $entry = $archive.CreateEntry($entryName)
            $stream = $null
            try {
                $stream = $entry.Open()
                $bytes = $utf8.GetBytes([string]$entryContent[$entryName])
                $stream.Write($bytes, 0, $bytes.Length)
            }
            finally {
                if ($null -ne $stream) {
                    $stream.Dispose()
                }
            }
        }
    }
    finally {
        if ($null -ne $archive) {
            $archive.Dispose()
        }
        $zipStream.Dispose()
    }

    $zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
    $zipHashPath = $zipPath + '.sha256.txt'
    [IO.File]::WriteAllText(
        $zipHashPath,
        ("{0} *{1}" -f $zipHash, (Split-Path -Leaf $zipPath)),
        (New-Object Text.ASCIIEncoding)
    )

    $coverageBytes = $utf8.GetBytes([string]$entryContent['00_Metadata/coverage.json'])
    $catalogBytes = $utf8.GetBytes([string]$entryContent['00_Metadata/package_file_hashes.tsv'])
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $coverageHash = ([BitConverter]::ToString($sha256.ComputeHash($coverageBytes))).Replace('-', '')
        $catalogHash = ([BitConverter]::ToString($sha256.ComputeHash($catalogBytes))).Replace('-', '')
    }
    finally {
        $sha256.Dispose()
    }

    $receiptPath = $zipPath + '.receipt.json'
    $receiptAuthenticity = if ($null -ne $SigningCertificate) {
        [ordered]@{
            receiptSignatureStatus = 'CMS_DETACHED'
            signatureFile = 'synthetic.zip.receipt.json.p7s'
            signatureFormat = 'CMS_DETACHED_DER'
            signerThumbprint = (ConvertTo-WinIRCertificateThumbprint $SigningCertificate.Thumbprint)
            signerSubject = [string]$SigningCertificate.Subject
            integritySidecar = 'synthetic.zip.receipt.json.sha256.txt'
        }
    }
    else {
        [ordered]@{
            receiptSignatureStatus = 'UNSIGNED_DEVELOPMENT_BUILD'
            integritySidecar = 'synthetic.zip.receipt.json.sha256.txt'
            caution = 'Synthetic'
        }
    }
    $receipt = [ordered]@{
        schemaVersion = '1.0.0'
        runId = $runId
        caseId = 'CASE'
        host = 'HOST'
        operator = 'TEST'
        collectorVersion = '0.1.3'
        sourceCommit = $sourceCommit
        generatedUtc = [DateTime]::UtcNow.ToString('o')
        finalStatus = [ordered]@{
            SchemaVersion = '1.0.0'
            AcquisitionStatus = 'COMPLETE'
            PackageStatus = 'VERIFIED'
            AuthenticityStatus = if ($null -ne $SigningCertificate) { 'VERIFIED' } else { 'UNSIGNED' }
            OverallStatus = 'COMPLETE'
            CleanupStatus = 'OK'
            ExitCode = 0
        }
        acquisition = [ordered]@{}
        package = [ordered]@{
            status = 'VERIFIED'
            fileName = (Split-Path -Leaf $zipPath)
            sizeBytes = [int64](Get-Item -LiteralPath $zipPath -Force).Length
            sha256 = $zipHash
            entryCount = $entryContent.Count
            verification = 'Synthetic'
            coverageJsonSHA256 = $coverageHash
            hashCatalogSHA256 = $catalogHash
        }
        toolComponents = @()
        staging = [ordered]@{
            retained = $false
            cleanupStatus = 'OK'
        }
        authenticity = $receiptAuthenticity
    } | ConvertTo-Json -Depth 10
    [IO.File]::WriteAllText($receiptPath, $receipt, $utf8)
    $receiptHash = (Get-FileHash -LiteralPath $receiptPath -Algorithm SHA256).Hash
    $receiptHashPath = $receiptPath + '.sha256.txt'
    [IO.File]::WriteAllText(
        $receiptHashPath,
        ("{0} *{1}" -f $receiptHash, (Split-Path -Leaf $receiptPath)),
        (New-Object Text.ASCIIEncoding)
    )
    $receiptSignaturePath = $receiptPath + '.p7s'
    if ($null -ne $SigningCertificate) {
        [void](New-WinIRDetachedCmsSignature -ContentPath $receiptPath -SignaturePath $receiptSignaturePath -Certificate $SigningCertificate)
    }

    return [PSCustomObject]@{
        ZipPath = $zipPath
        ReceiptPath = $receiptPath
        ZipHashPath = $zipHashPath
        ReceiptHashPath = $receiptHashPath
        ReceiptSignaturePath = $receiptSignaturePath
        EntryCount = $entryContent.Count
    }
}

Describe 'Independent package verifier' {
    It 'applies trusted schemas without JSON type coercion or extra root fields' {
        InModuleScope WinIR.Package {
            $document = [PSCustomObject][ordered]@{
                schemaVersion = '1.0.0'
                runId = 'CASE_HOST_20260809_000000_abcd1234'
                caseId = 'CASE'
                host = 'HOST'
                collectorVersion = '0.1.3'
                sourceCommit = '0123456789abcdef0123456789abcdef01234567'
                generatedUtc = '2026-08-09T00:00:00.0000000Z'
                finalStatus = [PSCustomObject][ordered]@{
                    SchemaVersion = '1.0.0'
                    AcquisitionStatus = 'COMPLETE'
                    PackageStatus = 'VERIFIED'
                    AuthenticityStatus = 'UNSIGNED'
                    OverallStatus = 'COMPLETE'
                    CleanupStatus = 'OK'
                    ExitCode = 0
                }
                package = [PSCustomObject][ordered]@{
                    status = 'VERIFIED'
                    fileName = 'fixture.zip'
                    sizeBytes = [int64]1
                    sha256 = ('A' * 64)
                    entryCount = 1
                    coverageJsonSHA256 = ('B' * 64)
                    hashCatalogSHA256 = ('C' * 64)
                }
                authenticity = [PSCustomObject][ordered]@{
                    receiptSignatureStatus = 'UNSIGNED_DEVELOPMENT_BUILD'
                }
            }
            { Assert-WinIRTrustedProtocolDocument -Document $document -SchemaName 'final-receipt.schema.json' -Context 'fixture' } | Should Not Throw

            $typed = ($document | ConvertTo-Json -Depth 10) | ConvertFrom-Json
            $typed.package.entryCount = '1'
            { Assert-WinIRTrustedProtocolDocument -Document $typed -SchemaName 'final-receipt.schema.json' -Context 'typed fixture' } | Should Throw

            $extended = ($document | ConvertTo-Json -Depth 10) | ConvertFrom-Json
            $extended | Add-Member -NotePropertyName unexpected -NotePropertyValue $true
            { Assert-WinIRTrustedProtocolDocument -Document $extended -SchemaName 'final-receipt.schema.json' -Context 'extended fixture' } | Should Throw
        }
    }

    It 'verifies every entry, catalog binding, coverage identity, and receipt binding' {
        $fixture = New-SyntheticWinIRPackage (Join-Path $TestDrive 'valid')
        $result = Test-WinIREvidencePackage -ZipPath $fixture.ZipPath -RequireReleaseIdentity
        $result.Verified | Should Be $true
        $result.EntryCount | Should Be $fixture.EntryCount
        $result.OverallStatus | Should Be 'COMPLETE'
        @($result.Warnings).Count | Should Be 1
    }

    It 'produces deterministic bounded analysis outside the immutable package' {
        $fixture = New-SyntheticWinIRPackage (Join-Path $TestDrive 'analysis-source')
        $zipHashBefore = (Get-FileHash -LiteralPath $fixture.ZipPath -Algorithm SHA256).Hash
        $analysisOutput = Join-Path $TestDrive 'analysis-output'
        $analyzerPath = Join-Path $PSScriptRoot '..\tools\Analyze-WinIRPackage.ps1'
        $results = @(& $analyzerPath -ZipPath $fixture.ZipPath -OutputDirectory $analysisOutput -RequireReleaseIdentity)
        $result = @($results | Where-Object { $null -ne $_.PSObject.Properties['AnalysisReport'] })
        $result.Count | Should Be 1
        $result[0].Verified | Should Be $true
        $result[0].TimelineRecords | Should Be 5
        $result[0].EntityCount | Should Be 4
        $result[0].RelationshipCount | Should Be 2
        $result[0].FindingCount | Should Be 4
        (Get-FileHash -LiteralPath $fixture.ZipPath -Algorithm SHA256).Hash | Should Be $zipHashBefore

        $report = ConvertFrom-WinIRBoundedJson -Text ([IO.File]::ReadAllText((Join-Path $analysisOutput 'analysis.json')))
        $report.verification.integrity | Should Be 'VERIFIED'
        @($report.facts).Count | Should Be 3
        @($report.inferences).Count | Should Be 4
        $report.analyzer.rawEvidenceMutation | Should Match '^None'
        $previewText = [IO.File]::ReadAllText((Join-Path $analysisOutput 'previews\99_Logs\indicator_matches.preview.csv'))
        $previewText | Should Match "'<U\+0009>=HYPERLINK"

        $manifestRows = @([IO.File]::ReadAllText((Join-Path $analysisOutput 'analysis_manifest.tsv')) | ConvertFrom-Csv -Delimiter ([char]9))
        foreach ($manifestRow in $manifestRows) {
            $derivedPath = Join-Path $analysisOutput ([string]$manifestRow.RelativePath).Replace('/', '\')
            (Test-Path -LiteralPath $derivedPath -PathType Leaf) | Should Be $true
            (Get-FileHash -LiteralPath $derivedPath -Algorithm SHA256).Hash | Should Be ([string]$manifestRow.SHA256)
        }

        $secondOutput = Join-Path $TestDrive 'analysis-output-second'
        [void](& $analyzerPath -ZipPath $fixture.ZipPath -OutputDirectory $secondOutput -RequireReleaseIdentity)
        foreach ($deterministicRelativePath in @(
            'timeline\timeline.jsonl',
            'relationships\entities.jsonl',
            'relationships\relationships.jsonl',
            'findings\findings.jsonl',
            'coverage\gaps.csv',
            'exports\indicators.stix2.json'
        )) {
            (Get-FileHash -LiteralPath (Join-Path $analysisOutput $deterministicRelativePath) -Algorithm SHA256).Hash |
                Should Be (Get-FileHash -LiteralPath (Join-Path $secondOutput $deterministicRelativePath) -Algorithm SHA256).Hash
        }
    }

    It 'rejects a ZIP changed after its sidecar and receipt were written' {
        $fixture = New-SyntheticWinIRPackage (Join-Path $TestDrive 'tampered')
        $stream = New-Object IO.FileStream(
            $fixture.ZipPath,
            [IO.FileMode]::Append,
            [IO.FileAccess]::Write,
            [IO.FileShare]::None
        )
        try {
            $stream.WriteByte(0x41)
        }
        finally {
            $stream.Dispose()
        }
        { Test-WinIREvidencePackage -ZipPath $fixture.ZipPath } | Should Throw
    }

    It 'rejects unsafe archive entry names before extraction' {
        (Test-WinIRArchiveEntryName '../escape.txt') | Should Be $false
        (Test-WinIRArchiveEntryName '/absolute.txt') | Should Be $false
        (Test-WinIRArchiveEntryName 'C:/drive.txt') | Should Be $false
        (Test-WinIRArchiveEntryName 'safe/path.txt') | Should Be $true
    }

    It 'rejects malformed, legacy, and future protocol versions instead of guessing' {
        (Assert-WinIRProtocolVersion -Component 'Fixture' -Version '1.0.0').Supported | Should Be $true
        { Assert-WinIRProtocolVersion -Component 'Fixture' -Version '0.9.0' } | Should Throw
        { Assert-WinIRProtocolVersion -Component 'Fixture' -Version '1.1.0' } | Should Throw
        { Assert-WinIRProtocolVersion -Component 'Fixture' -Version '2.0.0' } | Should Throw
        { Assert-WinIRProtocolVersion -Component 'Fixture' -Version 'v1' } | Should Throw

        $futureFixture = New-SyntheticWinIRPackage -Root (Join-Path $TestDrive 'future-protocol') -ProtocolManifestVersion '1.1.0'
        { Test-WinIREvidencePackage -ZipPath $futureFixture.ZipPath } | Should Throw
    }

    It 'rejects an internally consistent package that substitutes an embedded protocol schema' {
        $fixture = New-SyntheticWinIRPackage (Join-Path $TestDrive 'schema-substitution') -TamperEmbeddedSchema
        { Test-WinIREvidencePackage -ZipPath $fixture.ZipPath } | Should Throw
    }

    It 'can require a trusted receipt signature' {
        $fixture = New-SyntheticWinIRPackage (Join-Path $TestDrive 'unsigned')
        { Test-WinIREvidencePackage -ZipPath $fixture.ZipPath -RequireSignedReceipt } | Should Throw
    }

    It 'cryptographically verifies a detached CMS receipt signature against an explicit pin' {
        $certificate = New-SelfSignedCertificate -Subject ('CN=WinIR Package Test ' + [Guid]::NewGuid().ToString('N')) -CertStoreLocation 'Cert:\CurrentUser\My' -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -KeyUsage DigitalSignature -NotAfter (Get-Date).AddDays(2)
        try {
            $fixture = New-SyntheticWinIRPackage (Join-Path $TestDrive 'signed') $certificate
            $result = Test-WinIREvidencePackage -ZipPath $fixture.ZipPath -RequireSignedReceipt -RequirePinnedSigner -TrustedSignerThumbprint $certificate.Thumbprint
            $result.SignatureStatus | Should Be 'VALID_CMS_PINNED'
            $result.SignatureVerification.SignatureValid | Should Be $true
            $result.SignatureVerification.SignerThumbprint | Should Be (ConvertTo-WinIRCertificateThumbprint $certificate.Thumbprint)
            @($result.Warnings).Count | Should Be 0
        }
        finally {
            if ($null -ne $certificate) {
                Remove-Item -LiteralPath $certificate.PSPath -Force -ErrorAction SilentlyContinue
            }
        }
    }
}
