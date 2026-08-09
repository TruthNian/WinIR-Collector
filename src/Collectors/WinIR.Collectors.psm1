Set-StrictMode -Version 2.0

function New-WinIRCollectorContract {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$CollectorId,
        [Parameter(Mandatory = $true)][string]$StageName,
        [ValidateSet('P0', 'P1', 'P2')][string]$Priority = 'P1',
        [ValidateSet('Always', 'Communications', 'Indicators', 'StandardOrDeep', 'Deep')][string]$RequestKey = 'Always',
        [string[]]$RequiredCapabilities = @(),
        [string[]]$OptionalCapabilities = @(),
        [string[]]$OutputPrefixes = @(),
        [string[]]$DataClasses = @(),
        [bool]$AffectsCompleteness = $true
    )

    $contract = [PSCustomObject]@{
        SchemaVersion = '1.0.0'
        CollectorId = $CollectorId
        StageName = $StageName
        Priority = $Priority
        RequestKey = $RequestKey
        RequiredCapabilities = @($RequiredCapabilities | Sort-Object -Unique)
        OptionalCapabilities = @($OptionalCapabilities | Sort-Object -Unique)
        OutputPrefixes = @($OutputPrefixes | Sort-Object -Unique)
        DataClasses = @($DataClasses | Sort-Object -Unique)
        AffectsCompleteness = $AffectsCompleteness
        Lifecycle = @('Plan', 'Collect', 'Result', 'Coverage')
        ResultStates = @('Collected', 'Empty', 'Unavailable', 'Bounded', 'Failed', 'NotApplicable', 'NotRequested')
        CoverageProtocol = 'WinIRCoverage/1.0.0'
    }
    [void](Test-WinIRCollectorContract $contract -ThrowOnError)
    return $contract
}

function Test-WinIRCollectorContract {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Contract,
        [switch]$ThrowOnError
    )

    $errors = New-Object 'System.Collections.Generic.List[string]'
    if ([string]$Contract.SchemaVersion -ne '1.0.0') { $errors.Add('SchemaVersion') }
    if ([string]$Contract.CollectorId -notmatch '^[a-z][a-z0-9.-]{2,63}$') { $errors.Add('CollectorId') }
    if ([string]::IsNullOrWhiteSpace([string]$Contract.StageName)) { $errors.Add('StageName') }
    if (@($Contract.Lifecycle).Count -ne 4 -or
        ((@($Contract.Lifecycle) -join '|') -ne 'Plan|Collect|Result|Coverage')) { $errors.Add('Lifecycle') }
    $expectedStates = @('Collected', 'Empty', 'Unavailable', 'Bounded', 'Failed', 'NotApplicable', 'NotRequested')
    if (((@($Contract.ResultStates) | Sort-Object) -join '|') -ne (($expectedStates | Sort-Object) -join '|')) { $errors.Add('ResultStates') }
    foreach ($capabilityId in @($Contract.RequiredCapabilities) + @($Contract.OptionalCapabilities)) {
        if ([string]$capabilityId -notmatch '^[a-z][a-z0-9._-]{2,95}$') { $errors.Add("Capability:$capabilityId") }
    }
    if ($ThrowOnError -and $errors.Count -gt 0) {
        throw "Invalid collector contract '$($Contract.CollectorId)': $($errors -join ', ')"
    }
    return [PSCustomObject]@{
        Valid = ($errors.Count -eq 0)
        Errors = $errors.ToArray()
    }
}

function Get-WinIRBuiltInCollectorContracts {
    [CmdletBinding()]
    param()

    return @(
        New-WinIRCollectorContract 'volatile.capsule' 'Volatile evidence capsule' 'P0' 'Always' @('runtime.dotnet-process', 'native.netstat') @() @('00_Metadata/volatile_capsule.json', '01_Volatile/capsule_') @('ProcessState', 'NetworkState') $true
        New-WinIRCollectorContract 'metadata.anchors' 'Metadata and time anchors' 'P0' 'Always' @('windows.admin', 'powershell.5.1') @('cim.win32-operatingsystem') @('00_Metadata/') @('CaseMetadata') $true
        New-WinIRCollectorContract 'volatile.initial' 'Initial volatile state' 'P0' 'Always' @('cim.win32-process', 'native.netstat') @('cmdlet.net-tcp', 'cmdlet.net-udp', 'cmdlet.dns-cache') @('01_Volatile/initial_', '01_Volatile/netstat_') @('ProcessState', 'NetworkState', 'SessionState') $true
        New-WinIRCollectorContract 'volatile.execution-context' 'Expanded volatile execution context' 'P2' 'StandardOrDeep' @('filesystem.local') @('runtime.process-token-query', 'filesystem.named-pipes', 'cmdlet.process-mitigation') @('01_Volatile/ExecutionContext/', '02_System/ExecutionContext/') @('ProcessTokenState', 'NamedPipes', 'ExecutionSecurityConfiguration') $false
        New-WinIRCollectorContract 'system.configuration' 'System, account, and network configuration' 'P1' 'Always' @('cim.core') @('native.ipconfig', 'native.route') @('02_System/', '03_Network/', '04_Accounts/') @('SystemConfiguration', 'AccountMetadata', 'NetworkConfiguration') $true
        New-WinIRCollectorContract 'persistence.execution' 'Persistence and execution configuration' 'P0' 'Always' @('registry.read', 'cim.win32-service') @('native.schtasks', 'cim.wmi-subscription') @('05_Persistence/') @('PersistenceConfiguration') $true
        New-WinIRCollectorContract 'eventlogs.highvalue' 'High-value event logs' 'P0' 'Always' @('native.wevtutil') @('eventlog.powershell', 'eventlog.defender', 'eventlog.sysmon') @('06_EventLogs/') @('WindowsEventLogs') $true
        New-WinIRCollectorContract 'registry.evidence' 'Registry evidence' 'P0' 'Always' @('native.reg', 'registry.read') @('vss.create') @('07_Registry/') @('Registry', 'CredentialRegistry') $true
        New-WinIRCollectorContract 'execution.history' 'Execution-history artifacts' 'P1' 'Always' @('filesystem.local') @('vss.create') @('08_ExecutionArtifacts/') @('ExecutionHistory', 'NotificationContent') $true
        New-WinIRCollectorContract 'browser.history' 'Browser download and navigation artifacts' 'P0' 'Always' @('filesystem.local') @('vss.create') @('09_Browsers/') @('BrowserNavigation') $true
        New-WinIRCollectorContract 'platform.extended' 'Extended platform evidence' 'P2' 'Deep' @('filesystem.local', 'registry.read') @('feature.wsl', 'feature.containers', 'native.wsl') @('02_System/ExtendedPlatform/', '05_Persistence/Extended/', '09_Browsers/ExtensionCode/') @('ExtendedPersistence', 'BrowserExtensionCode', 'RemoteManagement', 'CloudAndDeveloperMetadata', 'WslAndContainers') $false
        New-WinIRCollectorContract 'security.products' 'Windows Defender and security-product evidence' 'P0' 'Always' @('filesystem.local') @('cim.securitycenter', 'cmdlet.defender', 'eventlog.defender') @('12_Defender/') @('EndpointProtection') $true
        New-WinIRCollectorContract 'delivery.recent' 'Recent suspicious delivery files' 'P1' 'Always' @('filesystem.local') @() @('11_RecentFiles/') @('RecentFiles') $false
        New-WinIRCollectorContract 'communications.delivery' 'Optional messaging-client delivery artifacts' 'P1' 'Communications' @('filesystem.local') @('registry.read') @('10_Communications/') @('CommunicationMetadata', 'CommunicationContent') $false
        New-WinIRCollectorContract 'volatile.final' 'Final volatile state' 'P0' 'Always' @('cim.win32-process', 'native.netstat') @('cmdlet.net-tcp', 'cmdlet.net-udp') @('01_Volatile/final_') @('ProcessState', 'NetworkState') $true
        New-WinIRCollectorContract 'indicators.localmatch' 'Offline indicator matching within small text artifacts' 'P2' 'Indicators' @('filesystem.local') @() @('99_Logs/indicator_matches.tsv') @('Indicators') $false
        New-WinIRCollectorContract 'summary.protocol' 'Collection summary' 'P0' 'Always' @('filesystem.local') @() @('00_Metadata/', '99_Logs/') @('PackageMetadata') $true
    )
}

function New-WinIRCollectorPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Contract,
        [object[]]$CapabilityRecords = @(),
        [Collections.IDictionary]$Requests = @{}
    )

    [void](Test-WinIRCollectorContract $Contract -ThrowOnError)
    $requested = switch ([string]$Contract.RequestKey) {
        'Always' { $true }
        default {
            $Requests.ContainsKey([string]$Contract.RequestKey) -and
            [bool]$Requests[[string]$Contract.RequestKey]
        }
    }
    $capabilityById = @{}
    foreach ($record in @($CapabilityRecords)) {
        $capabilityById[[string]$record.CapabilityId] = $record
    }
    $missingRequired = @(
        $Contract.RequiredCapabilities |
            Where-Object {
                (-not $capabilityById.ContainsKey([string]$_)) -or
                ([string]$capabilityById[[string]$_].State -ne 'Available')
            }
    )
    $missingOptional = @(
        $Contract.OptionalCapabilities |
            Where-Object {
                (-not $capabilityById.ContainsKey([string]$_)) -or
                ([string]$capabilityById[[string]$_].State -ne 'Available')
            }
    )
    $state = if (-not $requested) {
        'NotRequested'
    }
    elseif ($missingRequired.Count -gt 0) {
        'Unsupported'
    }
    elseif ($missingOptional.Count -gt 0) {
        'Degraded'
    }
    else {
        'Ready'
    }
    return [PSCustomObject]@{
        SchemaVersion = '1.0.0'
        CollectorId = $Contract.CollectorId
        StageName = $Contract.StageName
        Requested = $requested
        PlanState = $state
        MissingRequiredCapabilities = @($missingRequired)
        MissingOptionalCapabilities = @($missingOptional)
        PlannedUtc = [DateTime]::UtcNow.ToString('o')
    }
}

function New-WinIRCollectorResult {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Contract,
        [Parameter(Mandatory = $true)]$Plan,
        [Parameter(Mandatory = $true)]
        [ValidateSet('Collected', 'Empty', 'Unavailable', 'Bounded', 'Failed', 'NotApplicable', 'NotRequested')]
        [string]$State,
        [long]$Discovered = 0,
        [long]$Attempted = 0,
        [long]$Collected = 0,
        [long]$Bytes = 0,
        [string]$Message = ''
    )

    if ([string]$Plan.CollectorId -ne [string]$Contract.CollectorId) {
        throw 'Collector plan and contract identities differ.'
    }
    if (($State -eq 'Collected') -and ($Collected -le 0) -and ($Bytes -le 0)) {
        throw 'A Collected collector result requires a collected item or byte count.'
    }
    if (($State -eq 'NotRequested') -and [bool]$Plan.Requested) {
        throw 'A requested collector cannot return NotRequested.'
    }
    return [PSCustomObject]@{
        SchemaVersion = '1.0.0'
        CollectorId = $Contract.CollectorId
        StageName = $Contract.StageName
        PlanState = $Plan.PlanState
        State = $State
        Discovered = $Discovered
        Attempted = $Attempted
        Collected = $Collected
        Bytes = $Bytes
        Message = $Message
        CompletedUtc = [DateTime]::UtcNow.ToString('o')
        CoverageProtocol = $Contract.CoverageProtocol
    }
}

Export-ModuleMember -Function @(
    'New-WinIRCollectorContract',
    'Test-WinIRCollectorContract',
    'Get-WinIRBuiltInCollectorContracts',
    'New-WinIRCollectorPlan',
    'New-WinIRCollectorResult'
)
