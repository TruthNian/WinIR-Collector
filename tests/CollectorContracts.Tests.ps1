$modulePath = Join-Path $PSScriptRoot '..\src\Core\WinIR.Core.psm1'
Import-Module $modulePath -Force
$capabilityModulePath = Join-Path $PSScriptRoot '..\src\Capability\WinIR.Capability.psm1'
Import-Module $capabilityModulePath -Force

$collectorPath = Join-Path $PSScriptRoot '..\Invoke-WinIRCollector.ps1'
$tokens = $null
$parseErrors = $null
$collectorAst = [Management.Automation.Language.Parser]::ParseFile(
    $collectorPath,
    [ref]$tokens,
    [ref]$parseErrors
)
if ($parseErrors.Count -gt 0) {
    throw ($parseErrors | Out-String)
}

$requiredFunctionNames = @(
    'Register-SourceCoverage',
    'Get-SourceCoverageRows',
    'Set-ArtifactSetCoverage',
    'Get-CompositeCoverageState',
    'Get-CoverageMetricTotal',
    'Update-CoreObjectiveSourceCoverage',
    'Get-CollectionObjectiveRows',
    'Get-IndicatorTypeFromValue',
    'ConvertTo-NormalizedIndicatorRole',
    'ConvertTo-NormalizedIndicatorConfidence',
    'ConvertTo-NormalizedIndicatorType',
    'ConvertTo-NormalizedIndicatorValue',
    'Get-IndicatorVariantDescriptors',
    'Add-IndicatorMetadataVariant',
    'Get-IndicatorMetadata',
    'Test-IndicatorShouldPrioritize',
    'Initialize-CaseIndicators',
    'Get-NetworkIndicatorMatch',
    'Get-DomainIndicatorMatch',
    'Get-FileIndicatorMatch'
)

$functionAsts = @(
    $collectorAst.FindAll(
        {
            param($ast)
            ($ast -is [Management.Automation.Language.FunctionDefinitionAst]) -and
            ($requiredFunctionNames -contains $ast.Name)
        },
        $true
    )
)
foreach ($functionName in $requiredFunctionNames) {
    $functionAst = @($functionAsts | Where-Object { $_.Name -eq $functionName })
    if ($functionAst.Count -ne 1) {
        throw "Expected exactly one collector function named $functionName."
    }
    $functionDefinition = [scriptblock]::Create($functionAst[0].Extent.Text)
    . $functionDefinition
}

Describe 'Indicator integration contract' {
    BeforeEach {
        $script:CaseIndicators = @()
        $script:NetworkIndicatorKeys = @{}
        $script:DomainIndicatorKeys = @{}
        $script:HashIndicatorKeys = @{}
        $script:FileNameIndicatorKeys = @{}
        $script:IndicatorMetadataByValue = @{}
        $script:IndicatorRecordsById = @{}

        function Import-LocalIndicatorFile {
            param([string]$Path)
            return @(
                [PSCustomObject]@{
                    Type = 'domain'
                    Value = 'www.bad.example'
                    Role = 'malicious'
                    Confidence = 'high'
                    Context = 'test malicious domain'
                    Source = 'IndicatorFile'
                },
                [PSCustomObject]@{
                    Type = 'ip_port'
                    Value = '203.0.113.10:443'
                    Role = 'malicious'
                    Confidence = 'medium'
                    Context = 'test malicious endpoint'
                    Source = 'IndicatorFile'
                },
                [PSCustomObject]@{
                    Type = 'domain'
                    Value = 'dual.example'
                    Role = 'allowlist'
                    Confidence = 'high'
                    Context = 'test conflicting allowlist'
                    Source = 'IndicatorFile'
                },
                [PSCustomObject]@{
                    Type = 'domain'
                    Value = 'dual.example'
                    Role = 'malicious'
                    Confidence = 'medium'
                    Context = 'test conflicting malicious'
                    Source = 'IndicatorFile'
                },
                [PSCustomObject]@{
                    Type = 'url'
                    Value = 'HTTPS://WWW.Example.Invalid:443/drop?id=1'
                    Role = 'malicious'
                    Confidence = 'medium'
                    Context = 'test URL normalization'
                    Source = 'IndicatorFile'
                },
                [PSCustomObject]@{
                    Type = 'ip_port'
                    Value = '[2001:0DB8:0:0:0:0:0:7]:8443'
                    Role = 'malicious'
                    Confidence = 'high'
                    Context = 'test IPv6 endpoint normalization'
                    Source = 'IndicatorFile'
                },
                [PSCustomObject]@{
                    Type = 'domain'
                    Value = ([string][char]0x4F8B) + ([string][char]0x5B50) + '.invalid'
                    Role = 'watch'
                    Confidence = 'low'
                    Context = 'test IDN normalization'
                    Source = 'IndicatorFile'
                }
            )
        }
    }

    It 'preserves identity, role, confidence, and provenance for derived variants' {
        Initialize-CaseIndicators @() 'synthetic.csv'

        $domainMetadata = Get-IndicatorMetadata 'bad.example'
        $domainMetadata.Role | Should Be 'malicious'
        $domainMetadata.Confidence | Should Be 'high'
        [string]::IsNullOrWhiteSpace([string]$domainMetadata.IndicatorIds) | Should Be $false
        $domainMetadata.NormalizationRules | Should Match 'strip_www'

        $endpointMetadata = Get-IndicatorMetadata '203.0.113.10'
        $endpointMetadata.Role | Should Be 'malicious'
        $endpointMetadata.Confidence | Should Be 'medium'
        $endpointMetadata.NormalizationRules | Should Match 'endpoint_address'

        (Get-DomainIndicatorMatch 'bad.example') | Should Be 'bad.example'
        (Test-IndicatorShouldPrioritize 'bad.example') | Should Be $true
    }

    It 'retains conflicting records and applies fail-safe precedence' {
        Initialize-CaseIndicators @() 'synthetic.csv'
        $metadata = Get-IndicatorMetadata 'dual.example'
        $metadata.Role | Should Be 'malicious'
        $metadata.Confidence | Should Be 'high'
        $metadata.MetadataConflict | Should Be $true
        @($metadata.IndicatorIds.Split(';')).Count | Should Be 2
        (Test-IndicatorShouldPrioritize 'dual.example') | Should Be $true
    }

    It 'normalizes URL hosts, IPv6 endpoints, and Unicode IDNs without losing provenance' {
        Initialize-CaseIndicators @() 'synthetic.csv'

        (Get-DomainIndicatorMatch 'www.example.invalid.') | Should Be 'www.example.invalid'
        $urlMetadata = Get-IndicatorMetadata 'www.example.invalid'
        $urlMetadata.Role | Should Be 'malicious'
        $urlMetadata.NormalizationRules | Should Match 'url_host'

        (Get-NetworkIndicatorMatch '2001:db8::7' 8443) | Should Be '[2001:db8::7]:8443'
        $ipv6Metadata = Get-IndicatorMetadata '2001:db8::7'
        $ipv6Metadata.Role | Should Be 'malicious'
        $ipv6Metadata.NormalizationRules | Should Match 'endpoint_address'

        $unicodeDomain = ([string][char]0x4F8B) + ([string][char]0x5B50) + '.invalid'
        (Get-IndicatorTypeFromValue $unicodeDomain) | Should Be 'domain'
        $asciiDomain = ConvertTo-NormalizedIndicatorValue 'domain' $unicodeDomain
        $asciiDomain | Should Be 'xn--fsqu00a.invalid'
        (Get-DomainIndicatorMatch $unicodeDomain) | Should Be $asciiDomain
        (Get-IndicatorMetadata $asciiDomain).IndicatorIds | Should Not Be ''
    }
}

Describe 'Source coverage and objective aggregation contract' {
    BeforeEach {
        $script:SourceCoverageById = @{}
        $script:CoverageEventRows = New-Object 'System.Collections.Generic.List[object]'
        $script:CoverageSequence = 0
        $script:SecurityCoreExportResults = @()
        $script:DefenderCmdletCoverageRows = New-Object 'System.Collections.Generic.List[object]'
        $script:OperationResults = New-Object 'System.Collections.Generic.List[object]'
        $script:SecurityProductCount = 0
        $script:PartialCollection = $false
        $script:CapabilityRecords = @()
        $script:WindowsSupportDecision = [PSCustomObject]@{ PlatformClass = 'Client' }
        $script:BrowserHistorySourceIds = New-Object 'System.Collections.Generic.List[string]'
        $script:CollectMessagingArtifacts = $false
        $script:SelectionCoverageRows = New-Object 'System.Collections.Generic.List[object]'
        $script:StagingRoot = $TestDrive
        Set-Variable -Name IncludeSensitiveMessagingData -Scope Script -Value $false

        foreach ($directory in @(
            '01_Volatile',
            '05_Persistence',
            '07_Registry',
            '09_Browsers',
            '12_Defender'
        )) {
            [void](New-Item -ItemType Directory -Path (Join-Path $TestDrive $directory) -Force)
        }
    }

    It 'does not report persistence success from services.csv alone' {
        [IO.File]::WriteAllText(
            (Join-Path $TestDrive '05_Persistence\services.csv'),
            'sentinel'
        )
        $row = Get-CollectionObjectiveRows |
            Where-Object { $_.Objective -eq 'Persistence configuration' }
        $row.Status | Should Be 'Partial'
    }

    It 'does not report browser success from an arbitrary History file' {
        [IO.File]::WriteAllText(
            (Join-Path $TestDrive '09_Browsers\History'),
            'sentinel'
        )
        $row = Get-CollectionObjectiveRows |
            Where-Object { $_.Objective -eq 'Browser delivery evidence' }
        $row.Status | Should Be 'NotApplicable'
    }

    It 'does not report bounded zero-result recent collection as success' {
        [void](Register-SourceCoverage -SourceId 'source-recent-test' -CollectorId 'RecentFiles' -State 'Bounded' -Target 'synthetic' -Required:$true -Discovered 1 -Attempted 0 -Collected 0)
        $row = Get-CollectionObjectiveRows |
            Where-Object { $_.Objective -eq 'Recent delivery content' }
        $row.Status | Should Be 'Missing'
    }

    It 'does not report endpoint protection success with no accounted sources' {
        [IO.File]::WriteAllText(
            (Join-Path $TestDrive '12_Defender\sentinel.txt'),
            'sentinel'
        )
        $script:SecurityProductCount = 1
        $row = Get-CollectionObjectiveRows |
            Where-Object { $_.Objective -eq 'Endpoint protection evidence' }
        $row.Status | Should Be 'Missing'
    }

    It 'treats unavailable SecurityCenter2 as covered on Windows Server without attempting the provider' {
        $script:WindowsSupportDecision = [PSCustomObject]@{ PlatformClass = 'Server' }
        $script:CapabilityRecords = @(
            New-WinIRCapabilityRecord 'cim.securitycenter' 'Unavailable' 'root/SecurityCenter2:AntiVirusProduct; localized invalid namespace'
        )
        $script:DefenderCmdletCoverageRows.Add([PSCustomObject]@{
            Status = 'Collected'
        })

        $row = Get-CollectionObjectiveRows |
            Where-Object { $_.Objective -eq 'Endpoint protection evidence' }
        $row.Status | Should Be 'Success'
        $coverage = Get-SourceCoverageRows |
            Where-Object { $_.SourceId -eq 'endpoint.security-products' }
        $coverage.State | Should Be 'NotApplicable'
        $coverage.Attempted | Should Be 0
        $script:PartialCollection | Should Be $false
        @(
            $script:OperationResults |
                Where-Object { $_.Target -eq 'SecurityCenter2 AntiVirusProduct' }
        ).Count | Should Be 0
    }

    It 'requires both core registry hives and reports total absence as Missing' {
        $row = Get-CollectionObjectiveRows |
            Where-Object { $_.Objective -eq 'Registry mechanism evidence' }
        $row.Status | Should Be 'Missing'

        [IO.File]::WriteAllText(
            (Join-Path $TestDrive '07_Registry\SYSTEM.hiv'),
            'system'
        )
        $row = Get-CollectionObjectiveRows |
            Where-Object { $_.Objective -eq 'Registry mechanism evidence' }
        $row.Status | Should Be 'Partial'
    }

    It 'reports an explicitly requested communication layer with no supported roots as not applicable' {
        $script:CollectMessagingArtifacts = $true
        [void](Register-SourceCoverage -SourceId 'communications.discovery.metadata' -CollectorId 'Communications' -State 'NotApplicable' -Target 'synthetic missing roots' -Requested:$true -Required:$false -Discovered 0 -Attempted 1 -Collected 0 -ConsistencyMode 'BoundedRootDiscovery')

        $row = Get-CollectionObjectiveRows |
            Where-Object { $_.Objective -eq 'Messaging metadata and delivery evidence' }
        $row.Status | Should Be 'NotApplicable'
        $canonical = Get-SourceCoverageRows |
            Where-Object { $_.SourceId -eq 'communications.metadata' }
        $canonical.State | Should Be 'NotApplicable'
        $canonical.Attempted | Should Be 1
    }
}
