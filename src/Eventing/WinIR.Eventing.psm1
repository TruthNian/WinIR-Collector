Set-StrictMode -Version 2.0

function Import-WinIREventProfile {
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'Path')][string]$Path,
        [Parameter(Mandatory = $true, ParameterSetName = 'Json')][string]$Json,
        [Parameter(Mandatory = $true)][ValidateSet('Quick', 'Standard', 'Deep')][string]$Profile
    )

    $bytes = if ($PSCmdlet.ParameterSetName -eq 'Path') {
        $resolved = [IO.Path]::GetFullPath($Path)
        if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) { throw "Event profile is missing: $resolved" }
        if ([int64](Get-Item -LiteralPath $resolved -Force).Length -gt 4MB) { throw 'Event profile exceeds 4 MiB.' }
        [IO.File]::ReadAllBytes($resolved)
    }
    else {
        (New-Object Text.UTF8Encoding($false)).GetBytes($Json)
    }
    $policyJson = (New-Object Text.UTF8Encoding($false, $true)).GetString($bytes)
    $policy = $policyJson | ConvertFrom-Json
    foreach ($name in @('schemaVersion', 'profileId', 'description', 'profiles')) {
        if ($null -eq $policy.PSObject.Properties[$name]) { throw "Event profile is missing property '$name'." }
    }
    if ([string]$policy.schemaVersion -ne '1.0.0' -or
        [string]$policy.profileId -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$') {
        throw 'Event profile identity is invalid.'
    }
    $selected = $policy.profiles.PSObject.Properties[$Profile].Value
    if ($null -eq $selected) { throw "Event profile lacks '$Profile'." }
    foreach ($name in @('securityCore', 'securityLogons', 'priorityQueries', 'channels')) {
        if ($null -eq $selected.PSObject.Properties[$name]) { throw "Event profile '$Profile' lacks '$name'." }
    }

    $queryIds = @{}
    $channelKeys = @{}
    $outputKeys = @{}
    $allQueries = @($selected.securityCore, $selected.securityLogons) + @($selected.priorityQueries) + @($selected.channels)
    foreach ($query in $allQueries) {
        foreach ($requiredProperty in @('queryId', 'channel', 'outputName', 'required', 'windowDays')) {
            if ($null -eq $query.PSObject.Properties[$requiredProperty]) {
                throw "Event query is missing '$requiredProperty'."
            }
        }
        $queryId = [string]$query.queryId
        if ($queryId -notmatch '^[a-z][a-z0-9._-]{2,95}$') { throw "Invalid event query ID: $queryId" }
        if ($queryIds.ContainsKey($queryId)) { throw "Duplicate event query ID: $queryId" }
        $queryIds[$queryId] = $true
        if ([string]$query.channel -match '[\x00-\x1F]' -or [string]::IsNullOrWhiteSpace([string]$query.channel)) { throw "Invalid event channel for query: $queryId" }
        if ([string]$query.outputName -notmatch '^[A-Za-z0-9_. -]{1,160}\.evtx$') { throw "Unsafe event output name: $($query.outputName)" }
        $outputKey = ([string]$query.outputName).ToLowerInvariant()
        if ($outputKeys.ContainsKey($outputKey)) { throw "Duplicate event output name: $($query.outputName)" }
        $outputKeys[$outputKey] = $true
        if (($null -eq $query.required) -or ([string]$query.required -notin @('True', 'False'))) { throw "Event query required flag is invalid: $queryId" }
        if (([int]$query.windowDays -lt 1) -or ([int]$query.windowDays -gt 3650)) { throw "Event query windowDays is out of range: $queryId" }
        if ($null -ne $query.PSObject.Properties['eventIds']) {
            $ids = @($query.eventIds | ForEach-Object { [int]$_ })
            if ($ids.Count -eq 0 -or @($ids | Sort-Object -Unique).Count -ne $ids.Count -or
                @($ids | Where-Object { $_ -lt 1 -or $_ -gt 65535 }).Count -gt 0) {
                throw "Event IDs are empty, duplicated, or out of range: $queryId"
            }
        }
        if ($query -in @($selected.channels)) {
            $channelKey = ([string]$query.channel).ToLowerInvariant()
            if ($channelKeys.ContainsKey($channelKey)) { throw "Duplicate channel in event profile: $($query.channel)" }
            $channelKeys[$channelKey] = $true
        }
    }
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try { $hash = ([BitConverter]::ToString($sha256.ComputeHash($bytes))).Replace('-', '') }
    finally { $sha256.Dispose() }
    return [PSCustomObject]@{
        SchemaVersion = [string]$policy.schemaVersion
        ProfileId = [string]$policy.profileId
        Description = [string]$policy.description
        ProfileName = $Profile
        SelectedProfile = $selected
        SHA256 = $hash
        CanonicalJson = $policyJson
        QueryCount = $queryIds.Count
    }
}

function ConvertTo-WinIREventIdCondition {
    param([Parameter(Mandatory = $true)][int[]]$EventIds)

    $ids = @($EventIds | Sort-Object -Unique)
    if ($ids.Count -eq 0) { return '' }
    return '(' + (($ids | ForEach-Object { "EventID=$_" }) -join ' or ') + ')'
}

function Get-WinIREventProfileQueries {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$EventProfile
    )

    if ($null -eq $EventProfile.PSObject.Properties['SelectedProfile']) {
        throw 'The imported event profile does not contain SelectedProfile.'
    }
    $selected = $EventProfile.SelectedProfile
    $queries = New-Object 'System.Collections.Generic.List[object]'
    foreach ($definition in @(
        [PSCustomObject]@{ Kind = 'SecurityCore'; Query = $selected.securityCore },
        [PSCustomObject]@{ Kind = 'SecurityLogons'; Query = $selected.securityLogons }
    )) {
        $query = $definition.Query
        $queries.Add([PSCustomObject]@{
            QueryId = [string]$query.queryId
            Kind = [string]$definition.Kind
            Channel = [string]$query.channel
            OutputName = [string]$query.outputName
            Required = [bool]$query.required
            WindowDays = [int]$query.windowDays
            EventIds = @($query.eventIds | ForEach-Object { [int]$_ })
        })
    }
    foreach ($query in @($selected.priorityQueries)) {
        $queries.Add([PSCustomObject]@{
            QueryId = [string]$query.queryId
            Kind = 'PriorityQuery'
            Channel = [string]$query.channel
            OutputName = [string]$query.outputName
            Required = [bool]$query.required
            WindowDays = [int]$query.windowDays
            EventIds = @($query.eventIds | ForEach-Object { [int]$_ })
        })
    }
    foreach ($query in @($selected.channels)) {
        $queries.Add([PSCustomObject]@{
            QueryId = [string]$query.queryId
            Kind = 'Channel'
            Channel = [string]$query.channel
            OutputName = [string]$query.outputName
            Required = [bool]$query.required
            WindowDays = [int]$query.windowDays
            EventIds = @()
        })
    }
    return $queries.ToArray()
}

function Resolve-WinIREventQueryCoverage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$ConfiguredQueries,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$Attempts
    )

    $results = New-Object 'System.Collections.Generic.List[object]'
    foreach ($query in @($ConfiguredQueries)) {
        $queryId = [string]$query.QueryId
        if ([string]::IsNullOrWhiteSpace($queryId)) {
            throw 'A configured event query has no QueryId.'
        }
        $prefix = $queryId + '.'
        $matching = @(
            $Attempts | Where-Object {
                ([string]$_.QueryId -eq $queryId) -or
                ([string]$_.QueryId).StartsWith($prefix, [StringComparison]::Ordinal)
            }
        )
        $states = @($matching | ForEach-Object { [string]$_.State })
        $terminalState = if ($matching.Count -eq 0) {
            'Unavailable'
        }
        elseif ($states -contains 'Failed') {
            'Failed'
        }
        elseif ($states -contains 'Bounded') {
            # A successful fallback does not erase an explicitly uncollected
            # interval. This intentionally favors truthful incompleteness.
            'Bounded'
        }
        elseif (($states -contains 'Collected') -and ($states -notcontains 'Unavailable')) {
            'Collected'
        }
        elseif ($states -contains 'Unavailable') {
            'Unavailable'
        }
        elseif (@($states | Where-Object { $_ -ne 'Empty' }).Count -eq 0) {
            'Empty'
        }
        elseif ($states -contains 'NotApplicable') {
            'NotApplicable'
        }
        else {
            'NotRequested'
        }
        $totalBytes = [int64]0
        foreach ($matchingAttempt in $matching) {
            $totalBytes += [int64]$matchingAttempt.Bytes
        }
        $results.Add([PSCustomObject]@{
            SchemaVersion = '1.0.0'
            QueryId = $queryId
            Kind = [string]$query.Kind
            Channel = [string]$query.Channel
            OutputName = [string]$query.OutputName
            Required = [bool]$query.Required
            State = $terminalState
            AttemptCount = $matching.Count
            CollectedAttemptCount = @($matching | Where-Object { [string]$_.State -eq 'Collected' }).Count
            EmptyAttemptCount = @($matching | Where-Object { [string]$_.State -eq 'Empty' }).Count
            Bytes = $totalBytes
            Message = if ($matching.Count -eq 0) { 'Configured query was not attempted.' } else { '' }
        })
    }
    return $results.ToArray()
}

Export-ModuleMember -Function @(
    'Import-WinIREventProfile',
    'ConvertTo-WinIREventIdCondition',
    'Get-WinIREventProfileQueries',
    'Resolve-WinIREventQueryCoverage'
)
