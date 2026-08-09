$modulePath = Join-Path $PSScriptRoot '..\src\Eventing\WinIR.Eventing.psm1'
$profilePath = Join-Path $PSScriptRoot '..\policies\event-profile-v1.json'
Import-Module $modulePath -Force

Describe 'Versioned event acquisition profiles' {
    It 'loads every supported profile with one stable raw-document hash' {
        $loaded = @(
            Import-WinIREventProfile -Path $profilePath -Profile Quick
            Import-WinIREventProfile -Path $profilePath -Profile Standard
            Import-WinIREventProfile -Path $profilePath -Profile Deep
        )
        @($loaded | Select-Object -ExpandProperty SHA256 -Unique).Count | Should Be 1
        foreach ($loadedProfile in $loaded) {
            $queries = @(Get-WinIREventProfileQueries -EventProfile $loadedProfile)
            $loadedProfile.QueryCount | Should Be $queries.Count
            @($queries.QueryId | Sort-Object -Unique).Count | Should Be $queries.Count
            @($queries | Where-Object { $_.Required }).Count | Should BeGreaterThan 0
        }
    }

    It 'preserves the core security and system query identities and event IDs' {
        $loadedProfile = Import-WinIREventProfile -Path $profilePath -Profile Standard
        $queries = @(Get-WinIREventProfileQueries -EventProfile $loadedProfile)
        (@($queries.QueryId) -contains 'security.core') | Should Be $true
        (@($queries.QueryId) -contains 'security.logons') | Should Be $true
        (@($queries.QueryId) -contains 'system.priority') | Should Be $true
        (@($loadedProfile.SelectedProfile.securityCore.eventIds) -contains 1102) | Should Be $true
        (@($loadedProfile.SelectedProfile.securityCore.eventIds) -contains 4688) | Should Be $true
        (@($loadedProfile.SelectedProfile.securityLogons.eventIds) -contains 4624) | Should Be $true
        (@($loadedProfile.SelectedProfile.priorityQueries[0].eventIds) -contains 7045) | Should Be $true
    }

    It 'rejects duplicate query identities and unsafe output names' {
        $duplicatePolicy = [IO.File]::ReadAllText($profilePath) | ConvertFrom-Json
        $duplicatePolicy.profiles.Standard.channels[1].queryId = $duplicatePolicy.profiles.Standard.channels[0].queryId
        $duplicateJson = $duplicatePolicy | ConvertTo-Json -Depth 20
        { Import-WinIREventProfile -Json $duplicateJson -Profile Standard } | Should Throw

        $unsafePolicy = [IO.File]::ReadAllText($profilePath) | ConvertFrom-Json
        $unsafePolicy.profiles.Standard.channels[0].outputName = '..\escape.evtx'
        $unsafeJson = $unsafePolicy | ConvertTo-Json -Depth 20
        { Import-WinIREventProfile -Json $unsafeJson -Profile Standard } | Should Throw

        $duplicateOutputPolicy = [IO.File]::ReadAllText($profilePath) | ConvertFrom-Json
        $duplicateOutputPolicy.profiles.Standard.channels[0].outputName = $duplicateOutputPolicy.profiles.Standard.securityCore.outputName
        { Import-WinIREventProfile -Json ($duplicateOutputPolicy | ConvertTo-Json -Depth 20) -Profile Standard } | Should Throw

        $invalidWindowPolicy = [IO.File]::ReadAllText($profilePath) | ConvertFrom-Json
        $invalidWindowPolicy.profiles.Standard.securityCore.windowDays = 0
        { Import-WinIREventProfile -Json ($invalidWindowPolicy | ConvertTo-Json -Depth 20) -Profile Standard } | Should Throw
    }
}

Describe 'Per-query event coverage reconciliation' {
    BeforeEach {
        $script:configuredQuery = [PSCustomObject]@{
            QueryId = 'channel.system'
            Kind = 'Channel'
            Channel = 'System'
            OutputName = 'System_recent.evtx'
            Required = $true
        }
    }

    It 'reports a configured query with no attempt as unavailable' {
        $result = @(Resolve-WinIREventQueryCoverage -ConfiguredQueries @($script:configuredQuery) -Attempts @())
        $result.Count | Should Be 1
        $result[0].State | Should Be 'Unavailable'
        $result[0].AttemptCount | Should Be 0
    }

    It 'distinguishes disabled or inaccessible from a valid empty query' {
        $disabled = [PSCustomObject]@{ QueryId = 'channel.system'; State = 'Unavailable'; Bytes = 0 }
        $empty = [PSCustomObject]@{ QueryId = 'channel.system'; State = 'Empty'; Bytes = 0 }
        @(Resolve-WinIREventQueryCoverage -ConfiguredQueries @($script:configuredQuery) -Attempts @($disabled))[0].State | Should Be 'Unavailable'
        @(Resolve-WinIREventQueryCoverage -ConfiguredQueries @($script:configuredQuery) -Attempts @($empty))[0].State | Should Be 'Empty'
    }

    It 'keeps a bounded direct export visible even when a fallback collected data' {
        $attempts = @(
            [PSCustomObject]@{ QueryId = 'channel.system'; State = 'Bounded'; Bytes = 0 },
            [PSCustomObject]@{ QueryId = 'channel.system.window.0001'; State = 'Collected'; Bytes = 2048 }
        )
        $result = @(Resolve-WinIREventQueryCoverage -ConfiguredQueries @($script:configuredQuery) -Attempts $attempts)
        $result[0].State | Should Be 'Bounded'
        $result[0].AttemptCount | Should Be 2
        $result[0].CollectedAttemptCount | Should Be 1
        $result[0].Bytes | Should Be 2048
    }
}
