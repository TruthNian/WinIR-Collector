$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Import-Module (Join-Path $repositoryRoot 'src\Execution\WinIR.Execution.psm1') -Force
Import-Module (Join-Path $repositoryRoot 'src\Collectors\WinIR.Collectors.psm1') -Force
Import-Module (Join-Path $repositoryRoot 'src\Capability\WinIR.Capability.psm1') -Force

Describe 'Expanded process execution context' {
    It 'queries the current process token without modifying or impersonating it' {
        $beforeIdentity = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $row = @(Get-WinIRProcessSecurityContext -ProcessId $PID -MaximumProcesses 1)[0]
        $afterIdentity = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $row.ProcessId | Should Be $PID
        $row.QueryStatus | Should Be 'Collected'
        $row.UserSid | Should Be $beforeIdentity
        $afterIdentity | Should Be $beforeIdentity
        $row.IntegritySid | Should Match '^S-1-16-\d+$'
        $row.IntegrityLevel | Should Match '^(Untrusted|Low|Medium|High|System|Protected)$'
        [string]::IsNullOrWhiteSpace([string]$row.ProtectionName) | Should Be $false
    }

    It 'turns an inaccessible or nonexistent process into a row-level result' {
        $row = @(Get-WinIRProcessSecurityContext -ProcessId 2147483647 -MaximumProcesses 1)[0]
        $row.ProcessId | Should Be 2147483647
        $row.QueryStatus | Should Be 'Failed'
        ($row.Win32Error -gt 0 -or -not [string]::IsNullOrWhiteSpace([string]$row.ErrorMessage)) | Should Be $true
    }

    It 'bounds and deterministically orders the named-pipe namespace snapshot' {
        $rows = @(Get-WinIRNamedPipeSnapshot -MaximumPipes 10)
        ($rows.Count -le 10) | Should Be $true
        (($rows.Name) -join '|') | Should Be ((@($rows.Name) | Sort-Object) -join '|')
        @($rows | Where-Object { [string]::IsNullOrWhiteSpace([string]$_.ObservedUtc) }).Count | Should Be 0
    }
}

Describe 'Profile-gated expanded collector contracts' {
    It 'requests expanded volatile context for Standard or Deep but not Quick' {
        $contract = @(Get-WinIRBuiltInCollectorContracts | Where-Object { $_.CollectorId -eq 'volatile.execution-context' })[0]
        $capabilities = @($contract.RequiredCapabilities | ForEach-Object { New-WinIRCapabilityRecord $_ 'Available' 'fixture' })
        (New-WinIRCollectorPlan $contract $capabilities @{ StandardOrDeep = $false }).PlanState | Should Be 'NotRequested'
        (New-WinIRCollectorPlan $contract $capabilities @{ StandardOrDeep = $true }).Requested | Should Be $true
    }

    It 'requests extended platform evidence only for Deep' {
        $contract = @(Get-WinIRBuiltInCollectorContracts | Where-Object { $_.CollectorId -eq 'platform.extended' })[0]
        $capabilities = @($contract.RequiredCapabilities | ForEach-Object { New-WinIRCapabilityRecord $_ 'Available' 'fixture' })
        (New-WinIRCollectorPlan $contract $capabilities @{ Deep = $false }).PlanState | Should Be 'NotRequested'
        (New-WinIRCollectorPlan $contract $capabilities @{ Deep = $true }).Requested | Should Be $true
    }

    It 'keeps high-risk platform collection read-only and bounded in source' {
        $collectorText = [IO.File]::ReadAllText((Join-Path $repositoryRoot 'Invoke-WinIRCollector.ps1'))
        $collectorText | Should Match "Invoke-CollectionStage 'Expanded volatile execution context'"
        $collectorText | Should Match "Invoke-CollectionStage 'Extended platform evidence'"
        $collectorText | Should Match 'scheduled_task_com_handlers.csv'
        $collectorText | Should Match 'automaticMemoryAcquisition = \$false'
        $collectorText | Should Not Match 'Invoke-NativeTextCapture\s+[^\r\n]*docker\.exe'
        $collectorText | Should Not Match 'ext4\.vhdx[^\r\n]*Copy-ForensicFile'
    }
}
