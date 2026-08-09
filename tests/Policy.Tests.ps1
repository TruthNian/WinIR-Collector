$modulePath = Join-Path $PSScriptRoot '..\src\Policy\WinIR.Policy.psm1'
$policyPath = Join-Path $PSScriptRoot '..\policies\candidate-policy-v1.json'
$sensitivePolicyPath = Join-Path $PSScriptRoot '..\policies\sensitive-data-policy-v1.json'
Import-Module $modulePath -Force

$collectorPath = Join-Path $PSScriptRoot '..\Invoke-WinIRCollector.ps1'
$collectorTokens = $null
$collectorParseErrors = $null
$collectorAst = [Management.Automation.Language.Parser]::ParseFile($collectorPath, [ref]$collectorTokens, [ref]$collectorParseErrors)
if ($collectorParseErrors.Count -gt 0) { throw ($collectorParseErrors | Out-String) }
foreach ($functionName in @('Get-RelativePathFromRoot', 'Get-SensitiveScopeReconciliationRows')) {
    $functionAst = @($collectorAst.FindAll({ param($candidateAst) ($candidateAst -is [Management.Automation.Language.FunctionDefinitionAst]) -and ($candidateAst.Name -eq $functionName) }, $true))
    if ($functionAst.Count -ne 1) { throw "Expected exactly one collector function named $functionName." }
    . ([scriptblock]::Create($functionAst[0].Extent.Text))
}

Describe 'Versioned candidate policy' {
    It 'loads every supported profile with a stable identity and explainable signals' {
        $quick = Import-WinIRCandidatePolicy -Path $policyPath -Profile Quick
        $standard = Import-WinIRCandidatePolicy -Path $policyPath -Profile Standard
        $deep = Import-WinIRCandidatePolicy -Path $policyPath -Profile Deep

        $standard.SchemaVersion | Should Be '1.0.0'
        $standard.PolicyId | Should Be 'winir-candidate-policy-2026.08'
        $standard.SHA256 | Should Match '^[A-F0-9]{64}$'
        $quick.SHA256 | Should Be $standard.SHA256
        $deep.SHA256 | Should Be $standard.SHA256
        ([double]$quick.Profile.candidateBudgetFraction -lt [double]$standard.Profile.candidateBudgetFraction) | Should Be $true
        ([double]$standard.Profile.candidateBudgetFraction -lt [double]$deep.Profile.candidateBudgetFraction) | Should Be $true
        (Get-WinIRCandidateSignalExplanation -Policy $standard -SignalIds @('WmiPersistence', 'UnsignedOrUnknown')) | Should Match 'WmiPersistence\(\+80\)'
        (Get-WinIRCandidateSignalExplanation -Policy $standard -SignalIds @()) | Should Be ''
    }

    It 'declares every signal emitted by the collector' {
        $policy = Import-WinIRCandidatePolicy -Path $policyPath -Profile Standard
        $collectorSignals = @(
            'ExplicitHashIndicator',
            'ExplicitFileNameIndicator',
            'IndicatorConnectedProcessExecutable',
            'WmiPersistence',
            'UnsignedServiceDll',
            'ShellWrappedServicePayload',
            'StartupOrTaskHighRiskPath',
            'HighRiskWritablePath',
            'LoadedByIndicatorConnectedProcess',
            'RandomLikeName',
            'UnsignedOrUnknown',
            'NonStandardPath',
            'NetworkActiveProcess',
            'PersistenceReference',
            'ProcessExecutable',
            'LoadedModule',
            'CommunicationRuntime',
            'ValidThirdPartySignature',
            'ValidMicrosoftSignature'
        )
        foreach ($signalId in $collectorSignals) {
            (Get-WinIRCandidateSignalDefinition -Policy $policy -SignalId $signalId).signalId | Should Be $signalId
        }
        { Get-WinIRCandidateSignalDefinition -Policy $policy -SignalId 'UndeclaredSignal' } | Should Throw
    }

    It 'keeps a fixed attack corpus above the bounded-copy threshold' {
        $policy = Import-WinIRCandidatePolicy -Path $policyPath -Profile Standard
        $corpus = @(
            [PSCustomObject]@{ Name = 'WMI fileless launcher'; Signals = @('WmiPersistence', 'UnsignedOrUnknown'); ExpectedTier = 'Critical' },
            [PSCustomObject]@{ Name = 'Unsigned service DLL'; Signals = @('UnsignedServiceDll', 'PersistenceReference', 'UnsignedOrUnknown'); ExpectedTier = 'Critical' },
            [PSCustomObject]@{ Name = 'Network-active random payload'; Signals = @('NetworkActiveProcess', 'HighRiskWritablePath', 'RandomLikeName', 'UnsignedOrUnknown'); ExpectedTier = 'Critical' },
            [PSCustomObject]@{ Name = 'Microsoft runtime only'; Signals = @('LoadedModule', 'ValidMicrosoftSignature'); ExpectedTier = 'MetadataOnly' }
        )
        foreach ($sample in $corpus) {
            $score = 0
            foreach ($signalId in $sample.Signals) {
                $score += Get-WinIRCandidateSignalWeight -Policy $policy -SignalId $signalId
            }
            (Get-WinIRCandidateTierFromPolicy -Policy $policy -Score $score -Required $false) | Should Be $sample.ExpectedTier
        }
    }

    It 'produces exact non-overlapping byte budgets and never exceeds the hard maximum' {
        $hardMaximum = [int64](5GB)
        $expected = @{
            Quick = @{ Candidate = [int64](307.2MB); Uncertainty = [int64](46.08MB) }
            Standard = @{ Candidate = [int64](512MB); Uncertainty = [int64](102.4MB) }
            Deep = @{ Candidate = [int64](1GB); Uncertainty = [int64](256MB) }
        }
        $previousCandidateBudget = [int64]0
        foreach ($profileName in @('Quick', 'Standard', 'Deep')) {
            $policy = Import-WinIRCandidatePolicy -Path $policyPath -Profile $profileName
            $plan = Get-WinIRCandidateBudgetPlan -Policy $policy -HardMaximumBytes $hardMaximum
            $plan.CandidateBudgetBytes | Should Be $expected[$profileName].Candidate
            $plan.UncertaintyReserveBytes | Should Be $expected[$profileName].Uncertainty
            ($plan.HighConfidenceBytes + $plan.UncertaintyReserveBytes) | Should Be $plan.CandidateBudgetBytes
            ($plan.CandidateBudgetBytes -le $plan.HardMaximumBytes) | Should Be $true
            ($plan.CandidateBudgetBytes -gt $previousCandidateBudget) | Should Be $true
            $previousCandidateBudget = $plan.CandidateBudgetBytes
        }

        $quick = Import-WinIRCandidatePolicy -Path $policyPath -Profile Quick
        $tinyPlan = Get-WinIRCandidateBudgetPlan -Policy $quick -HardMaximumBytes 32MB
        $tinyPlan.CandidateBudgetBytes | Should Be 32MB
        ($tinyPlan.HighConfidenceBytes + $tinyPlan.UncertaintyReserveBytes) | Should Be 32MB
    }

    It 'rejects duplicate signals and non-monotonic tier thresholds' {
        $raw = Get-Content -LiteralPath $policyPath -Raw | ConvertFrom-Json
        $raw.signals += $raw.signals[0]
        { Import-WinIRCandidatePolicy -Json ($raw | ConvertTo-Json -Depth 10) -Profile Standard } | Should Throw

        $raw = Get-Content -LiteralPath $policyPath -Raw | ConvertFrom-Json
        $raw.tiers.criticalMinimum = 50
        { Import-WinIRCandidatePolicy -Json ($raw | ConvertTo-Json -Depth 10) -Profile Standard } | Should Throw

        $raw = Get-Content -LiteralPath $policyPath -Raw | ConvertFrom-Json
        $raw.profiles.Standard.candidateBudgetFloorMiB = 641
        { Import-WinIRCandidatePolicy -Json ($raw | ConvertTo-Json -Depth 10) -Profile Standard } | Should Throw
    }
}

Describe 'Fine-grained sensitive-data policy' {
    It 'fails closed by request, data class, user, and application scope' {
        $policy = Import-WinIRSensitiveDataPolicy -Path $sensitivePolicyPath
        $notRequested = Get-WinIRSensitiveDataDecision -Policy $policy -DataClass 'CommunicationContent' -UserSid 'S-1-5-21-1-2-3-1001' -Application 'WeChat' -Requested $false -RequestedLookbackDays 365
        $notRequested.Allowed | Should Be $false
        $notRequested.Decision | Should Be 'NotRequestedByOperator'

        $unknownClass = Get-WinIRSensitiveDataDecision -Policy $policy -DataClass 'UnknownPrivateClass' -UserSid 'S-1-5-21-1-2-3-1001' -Application 'WeChat' -Requested $true
        $unknownClass.Allowed | Should Be $false
        $unknownClass.Decision | Should Be 'DeniedNoPolicyRule'

        $excludedUser = Get-WinIRSensitiveDataDecision -Policy $policy -DataClass 'CommunicationContent' -UserSid 'S-1-5-18' -Application 'WeChat' -Requested $true
        $excludedUser.Allowed | Should Be $false
        $excludedUser.Decision | Should Be 'UserOutsidePolicyScope'

        $excludedApplication = Get-WinIRSensitiveDataDecision -Policy $policy -DataClass 'CommunicationContent' -UserSid 'S-1-5-21-1-2-3-1001' -Application 'UnapprovedChat' -Requested $true
        $excludedApplication.Allowed | Should Be $false
        $excludedApplication.Decision | Should Be 'ApplicationOutsidePolicyScope'
    }

    It 'applies the stricter policy lookback and reports its enforcement method' {
        $policy = Import-WinIRSensitiveDataPolicy -Path $sensitivePolicyPath
        $decision = Get-WinIRSensitiveDataDecision -Policy $policy -DataClass 'CommunicationContent' -UserSid 'S-1-5-21-1-2-3-1001' -Application 'Feishu_Lark' -Requested $true -RequestedLookbackDays 365
        $decision.Allowed | Should Be $true
        $decision.EffectiveLookbackDays | Should Be 90
        $decision.TimeScopeMethod | Should Be 'FileLastWriteUtc'
        $decision.PolicySHA256 | Should Match '^[A-F0-9]{64}$'
    }

    It 'rejects duplicate class rules and unsafe wildcard syntax' {
        $raw = Get-Content -LiteralPath $sensitivePolicyPath -Raw | ConvertFrom-Json
        $raw.rules += $raw.rules[0]
        { Import-WinIRSensitiveDataPolicy -Json ($raw | ConvertTo-Json -Depth 10) } | Should Throw

        $raw = Get-Content -LiteralPath $sensitivePolicyPath -Raw | ConvertFrom-Json
        $raw.rules[0].applications[0] = '[a-z]'
        { Import-WinIRSensitiveDataPolicy -Json ($raw | ConvertTo-Json -Depth 10) } | Should Throw
    }

    It 'reconciles every allowed and denied scope against the actual registered outputs' {
        $script:StagingRoot = $TestDrive
        $script:PartialCollection = $false
        $script:SensitiveScopeRows = New-Object 'System.Collections.Generic.List[object]'
        $script:RegisteredDestinations = @{}
        $deniedScope = [PSCustomObject]@{
            ScopeId = 'scope-denied'; PolicyId = 'policy'; PolicySHA256 = ('A' * 64); RuleId = 'deny'
            DataClass = 'CommunicationContent'; UserSid = 'S-1-5-21-1'; Application = 'WeChat'
            Requested = $true; Allowed = $false; Decision = 'DeniedByPolicy'
            RequestedLookbackDays = 90; EffectiveLookbackDays = 0; TimeScopeMethod = 'FileLastWriteUtc'
            DestinationPrefix = '10_Communications/Users/S-1-5-21-1/WeChat'
        }
        $allowedScope = [PSCustomObject]@{
            ScopeId = 'scope-allowed'; PolicyId = 'policy'; PolicySHA256 = ('A' * 64); RuleId = 'allow'
            DataClass = 'BrowserNavigation'; UserSid = 'S-1-5-21-1'; Application = 'Chromium'
            Requested = $true; Allowed = $true; Decision = 'Allowed'
            RequestedLookbackDays = 90; EffectiveLookbackDays = 30; TimeScopeMethod = 'ContainerSelectedByLastWriteUtc'
            DestinationPrefix = '09_Browsers/Users/S-1-5-21-1/Chromium'
        }
        $notRequestedScope = [PSCustomObject]@{
            ScopeId = 'scope-not-requested'; PolicyId = 'policy'; PolicySHA256 = ('A' * 64); RuleId = 'optional'
            DataClass = 'WindowsNotificationContent'; UserSid = 'S-1-5-21-1'; Application = 'WindowsNotifications'
            Requested = $false; Allowed = $false; Decision = 'NotRequestedByOperator'
            RequestedLookbackDays = 0; EffectiveLookbackDays = 0; TimeScopeMethod = 'FileLastWriteUtc'
            DestinationPrefix = '08_Execution/Users/S-1-5-21-1/Notifications'
        }
        $script:SensitiveScopeRows.Add($deniedScope)
        $script:SensitiveScopeRows.Add($allowedScope)
        $script:SensitiveScopeRows.Add($notRequestedScope)

        $deniedPath = Join-Path $TestDrive '10_Communications\Users\S-1-5-21-1\WeChat\message.db'
        $allowedPath = Join-Path $TestDrive '09_Browsers\Users\S-1-5-21-1\Chromium\History'
        $adjacentPath = Join-Path $TestDrive '09_Browsers\Users\S-1-5-21-1\ChromiumBackup\History'
        foreach ($path in @($deniedPath, $allowedPath, $adjacentPath)) {
            [void](New-Item -ItemType Directory -Path (Split-Path -Parent $path) -Force)
            [IO.File]::WriteAllText($path, 'fixture')
            $script:RegisteredDestinations[$path.ToLowerInvariant()] = [PSCustomObject]@{ FullPath = $path; SizeBytes = 7 }
        }

        $rows = @(Get-SensitiveScopeReconciliationRows)
        $denied = @($rows | Where-Object { $_.ScopeId -eq 'scope-denied' })[0]
        $allowed = @($rows | Where-Object { $_.ScopeId -eq 'scope-allowed' })[0]
        $notRequested = @($rows | Where-Object { $_.ScopeId -eq 'scope-not-requested' })[0]
        $denied.Outcome | Should Be 'POLICY_VIOLATION'
        $denied.CollectedFileCount | Should Be 1
        $script:PartialCollection | Should Be $true
        $allowed.Outcome | Should Be 'Collected'
        $allowed.CollectedFileCount | Should Be 1
        $notRequested.Outcome | Should Be 'NotRequested'
        $notRequested.CollectedFileCount | Should Be 0
    }
}
