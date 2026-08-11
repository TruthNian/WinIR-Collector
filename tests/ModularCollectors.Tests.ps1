$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Import-Module (Join-Path $repositoryRoot 'src\Collectors\WinIR.Collectors.psm1') -Force
Import-Module (Join-Path $repositoryRoot 'src\Capability\WinIR.Capability.psm1') -Force

Describe 'Versioned modular collector contracts' {
    It 'maps every executable collection stage to exactly one valid contract' {
        $contracts = @(Get-WinIRBuiltInCollectorContracts)
        $contracts.Count | Should Be 17
        @($contracts | Select-Object -ExpandProperty CollectorId -Unique).Count | Should Be $contracts.Count
        @($contracts | Select-Object -ExpandProperty StageName -Unique).Count | Should Be $contracts.Count
        foreach ($contract in $contracts) {
            (Test-WinIRCollectorContract $contract).Valid | Should Be $true
            (@($contract.Lifecycle) -join '|') | Should Be 'Plan|Collect|Result|Coverage'
        }

        $collectorText = [IO.File]::ReadAllText((Join-Path $repositoryRoot 'Invoke-WinIRCollector.ps1'))
        $stageNames = @(
            [regex]::Matches($collectorText, "(?m)^\s*Invoke-CollectionStage\s+'([^']+)'\s*\{") |
                ForEach-Object { $_.Groups[1].Value }
        )
        (($stageNames | Sort-Object) -join '|') | Should Be (($contracts.StageName | Sort-Object) -join '|')
    }

    It 'plans from capability state and enforces terminal result invariants' {
        $contract = @(Get-WinIRBuiltInCollectorContracts | Where-Object { $_.CollectorId -eq 'volatile.initial' })[0]
        $allCapabilities = @(
            @($contract.RequiredCapabilities) + @($contract.OptionalCapabilities) |
                ForEach-Object { New-WinIRCapabilityRecord $_ 'Available' 'fixture' }
        )
        $ready = New-WinIRCollectorPlan -Contract $contract -CapabilityRecords $allCapabilities -Requests @{}
        $ready.PlanState | Should Be 'Ready'
        $result = New-WinIRCollectorResult -Contract $contract -Plan $ready -State 'Collected' -Discovered 2 -Attempted 2 -Collected 2 -Bytes 10
        $result.State | Should Be 'Collected'
        $result.CoverageProtocol | Should Be 'WinIRCoverage/1.0.0'
        { New-WinIRCollectorResult -Contract $contract -Plan $ready -State 'Collected' } | Should Throw

        $unsupported = New-WinIRCollectorPlan -Contract $contract -CapabilityRecords @() -Requests @{}
        $unsupported.PlanState | Should Be 'Unsupported'
        @($unsupported.MissingRequiredCapabilities).Count | Should BeGreaterThan 0
    }

    It 'keeps an unrequested optional collector distinct from unsupported' {
        $contract = @(Get-WinIRBuiltInCollectorContracts | Where-Object { $_.CollectorId -eq 'communications.delivery' })[0]
        $plan = New-WinIRCollectorPlan -Contract $contract -CapabilityRecords @() -Requests @{ Communications = $false }
        $plan.Requested | Should Be $false
        $plan.PlanState | Should Be 'NotRequested'
        $result = New-WinIRCollectorResult -Contract $contract -Plan $plan -State 'NotRequested'
        $result.State | Should Be 'NotRequested'
    }
}

Describe 'Capability state lookup' {
    It 'treats localized unavailable SecurityCenter2 evidence as not applicable on Windows Server' {
        $localizedInvalidNamespace = -join @(
            [char]0x65E0,
            [char]0x6548,
            [char]0x547D,
            [char]0x540D,
            [char]0x7A7A,
            [char]0x95F4
        )
        $records = @(
            New-WinIRCapabilityRecord 'cim.securitycenter' 'Unavailable' ('root/SecurityCenter2:AntiVirusProduct; ' + $localizedInvalidNamespace)
        )

        (Get-WinIRCapabilityState -CapabilityRecords $records -CapabilityId 'cim.securitycenter') | Should Be 'Unavailable'
        (Test-WinIRSecurityCenterApplicable -CapabilityRecords $records -PlatformClass Server) | Should Be $false
        (Test-WinIRSecurityCenterApplicable -CapabilityRecords $records -PlatformClass Client) | Should Be $true
    }

    It 'distinguishes available and missing capability records' {
        $records = @(
            New-WinIRCapabilityRecord 'cim.securitycenter' 'Available' 'root/SecurityCenter2:AntiVirusProduct'
        )

        (Get-WinIRCapabilityState -CapabilityRecords $records -CapabilityId 'cim.securitycenter') | Should Be 'Available'
        (Test-WinIRSecurityCenterApplicable -CapabilityRecords $records -PlatformClass Server) | Should Be $true
        (Get-WinIRCapabilityState -CapabilityRecords $records -CapabilityId 'cim.missing-provider') | Should Be 'Unknown'
    }
}

Describe 'Windows support policy' {
    It 'accepts the documented client/server baseline and rejects older or 32-bit hosts' {
        $client = Get-WinIRWindowsSupportDecision 14393 ([Version]'5.1') $true $true 1 'Windows client fixture'
        $client.State | Should Be 'Supported'
        $client.PlatformClass | Should Be 'Client'

        $server = Get-WinIRWindowsSupportDecision 20348 ([Version]'5.1') $true $true 3 'Windows Server fixture'
        $server.State | Should Be 'Supported'
        $server.PlatformClass | Should Be 'Server'

        (Get-WinIRWindowsSupportDecision 14392 ([Version]'5.1') $true $true).State | Should Be 'Unsupported'
        (Get-WinIRWindowsSupportDecision 22631 ([Version]'4.0') $true $true).State | Should Be 'Unsupported'
        (Get-WinIRWindowsSupportDecision 22631 ([Version]'5.1') $true $false).State | Should Be 'Unsupported'
    }
}
