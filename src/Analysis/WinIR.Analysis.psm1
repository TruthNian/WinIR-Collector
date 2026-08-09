Set-StrictMode -Version 2.0

function Get-WinIRAnalysisStableId {
    param(
        [Parameter(Mandatory = $true)][string]$Prefix,
        [Parameter(Mandatory = $true)][string]$Identity,
        [ValidateRange(8, 64)][int]$HexCharacters = 32
    )

    $algorithm = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($Identity)
        $hash = ([BitConverter]::ToString($algorithm.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $algorithm.Dispose()
    }
    return $Prefix + '-' + $hash.Substring(0, $HexCharacters)
}

function Get-WinIRAnalysisPropertyValue {
    param(
        [AllowNull()]$InputObject,
        [Parameter(Mandatory = $true)][string]$Name,
        $DefaultValue = ''
    )

    if (($null -eq $InputObject) -or ($null -eq $InputObject.PSObject.Properties[$Name])) {
        return $DefaultValue
    }
    return $InputObject.PSObject.Properties[$Name].Value
}

function ConvertTo-WinIRSafePreviewValue {
    [CmdletBinding()]
    param(
        [AllowNull()]
        $Value,

        [ValidateRange(32, 65536)]
        [int]$MaximumCharacters = 4096
    )

    $raw = if ($null -eq $Value) {
        ''
    }
    elseif ($Value -is [DateTime]) {
        $Value.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    }
    elseif ($Value -is [DateTimeOffset]) {
        $Value.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    }
    elseif ($Value -is [IFormattable]) {
        $Value.ToString($null, [Globalization.CultureInfo]::InvariantCulture)
    }
    else {
        [string]$Value
    }

    $probeIndex = 0
    while ($probeIndex -lt $raw.Length) {
        $probeCharacter = $raw[$probeIndex]
        $probeCategory = [Globalization.CharUnicodeInfo]::GetUnicodeCategory($probeCharacter)
        if (([char]::IsWhiteSpace($probeCharacter)) -or
            ([char]::IsControl($probeCharacter)) -or
            ($probeCategory -eq [Globalization.UnicodeCategory]::Format)) {
            $probeIndex++
            continue
        }
        break
    }
    $probe = if ($probeIndex -lt $raw.Length) { $raw.Substring($probeIndex) } else { '' }
    $neutralize = (
        (-not [string]::IsNullOrEmpty($probe)) -and
        (($probe[0] -in @('=', '+', '-', '@')) -or
         ($probe -match '^(?i:(?:https?|ftp|file)://|www\.|\\\\)'))
    )

    $builder = New-Object Text.StringBuilder
    $inputLimit = [Math]::Min($raw.Length, $MaximumCharacters)
    for ($index = 0; $index -lt $inputLimit; $index++) {
        $character = $raw[$index]
        $code = [int][char]$character
        $category = [Globalization.CharUnicodeInfo]::GetUnicodeCategory($character)
        if (([char]::IsControl($character)) -or
            ($category -eq [Globalization.UnicodeCategory]::Format) -or
            ($code -eq 0x7F)) {
            [void]$builder.Append(('<U+{0:X4}>' -f $code))
        }
        elseif (($code -ge 0xD800) -and ($code -le 0xDFFF)) {
            # Preserve valid surrogate pairs; make isolated surrogates visible.
            if (($code -le 0xDBFF) -and ($index + 1 -lt $inputLimit) -and
                ([int][char]$raw[$index + 1] -ge 0xDC00) -and
                ([int][char]$raw[$index + 1] -le 0xDFFF)) {
                [void]$builder.Append($character)
                $index++
                [void]$builder.Append($raw[$index])
            }
            else {
                [void]$builder.Append(('<U+{0:X4}>' -f $code))
            }
        }
        else {
            [void]$builder.Append($character)
        }
        if ($builder.Length -ge ($MaximumCharacters - 32)) {
            break
        }
    }
    $rendered = $builder.ToString()
    if (($inputLimit -lt $raw.Length) -or ($builder.Length -ge ($MaximumCharacters - 32))) {
        $marker = '<TRUNCATED chars={0}>' -f $raw.Length
        $allowedPrefixLength = [Math]::Max(0, $MaximumCharacters - $marker.Length)
        if ($rendered.Length -gt $allowedPrefixLength) {
            $rendered = $rendered.Substring(0, $allowedPrefixLength)
        }
        $rendered += $marker
    }
    if ($neutralize) {
        $rendered = "'" + $rendered
        if ($rendered.Length -gt $MaximumCharacters) {
            $rendered = $rendered.Substring(0, $MaximumCharacters)
        }
    }
    return $rendered
}

function ConvertTo-WinIRSafePreviewRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        $InputObject,

        [ValidateRange(32, 65536)]
        [int]$MaximumFieldCharacters = 4096
    )

    process {
        $record = [ordered]@{}
        foreach ($property in @($InputObject.PSObject.Properties)) {
            $record[[string]$property.Name] = ConvertTo-WinIRSafePreviewValue -Value $property.Value -MaximumCharacters $MaximumFieldCharacters
        }
        [PSCustomObject]$record
    }
}

function ConvertTo-WinIRSafeCsvPreview {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$InputObject,

        [ValidateRange(32, 65536)]
        [int]$MaximumFieldCharacters = 4096
    )

    if ($InputObject.Count -eq 0) {
        return @()
    }
    $safeRows = @($InputObject | ConvertTo-WinIRSafePreviewRecord -MaximumFieldCharacters $MaximumFieldCharacters)
    return @($safeRows | ConvertTo-Csv -NoTypeInformation)
}

function Test-WinIRSafePreviewEntryName {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$EntryName)

    $normalized = $EntryName.Replace('\', '/').ToLowerInvariant()
    if ($normalized -match '(^|/)(?:raw|evidence|policies|schemas)(/|$)' -or
        $normalized -match '\.(?:evidence|evtx|hiv|dat|db|sqlite|sqlite3|edb|exe|dll|sys|ps1|bat|cmd|js|vbs|hta|lnk|url|zip|7z|rar|cab)$') {
        return $false
    }
    if ($normalized -match '^00_metadata/(?:[^/]+\.(?:csv|txt)|event_query_coverage\.json|coverage\.json)$') {
        return $true
    }
    if ($normalized -match '^99_logs/[^/]+\.(?:tsv|txt|log)$') {
        return $true
    }
    return ($normalized -match '^(?:01_volatile|02_system|03_network|04_accounts|05_persistence|06_eventlogs|12_defender|13_lateralmovement)/[^/]+\.csv$')
}

function ConvertTo-WinIRTimeRecord {
    [CmdletBinding()]
    param(
        [AllowNull()][string]$Value,
        [switch]$AssumeUtc
    )

    $raw = [string]$Value
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return [PSCustomObject]@{ RawTime = $raw; UtcTime = ''; OriginalOffset = ''; Precision = 'Unknown'; Status = 'Missing' }
    }
    $trimmed = $raw.Trim()
    $precision = if ($trimmed -match '\.(?<fraction>\d+)') {
        'FractionalSeconds:{0}' -f $Matches.fraction.Length
    }
    elseif ($trimmed -match '\d{2}:\d{2}:\d{2}') {
        'Seconds'
    }
    elseif ($trimmed -match '^\d{4}-\d{2}-\d{2}$') {
        'Date'
    }
    else {
        'SourceDefined'
    }

    if ($trimmed -match '^\d{14}\.\d{6}[+-]\d{3}$') {
        try {
            $converted = [Management.ManagementDateTimeConverter]::ToDateTime($trimmed)
            return [PSCustomObject]@{
                RawTime = $raw
                UtcTime = $converted.ToUniversalTime().ToString('o')
                OriginalOffset = ([TimeZoneInfo]::Local.GetUtcOffset($converted)).ToString()
                Precision = 'Microseconds'
                Status = 'Normalized'
            }
        }
        catch {
            return [PSCustomObject]@{ RawTime = $raw; UtcTime = ''; OriginalOffset = ''; Precision = $precision; Status = 'Invalid' }
        }
    }

    $hasExplicitOffset = ($trimmed -match '(?i:Z|[+-]\d{2}:?\d{2})$')
    if ((-not $hasExplicitOffset) -and (-not $AssumeUtc)) {
        return [PSCustomObject]@{ RawTime = $raw; UtcTime = ''; OriginalOffset = ''; Precision = $precision; Status = 'AmbiguousLocalTime' }
    }
    $dateTimeOffset = [DateTimeOffset]::MinValue
    $styles = [Globalization.DateTimeStyles]::AllowWhiteSpaces
    if (-not $hasExplicitOffset) {
        $styles = $styles -bor [Globalization.DateTimeStyles]::AssumeUniversal
    }
    if (-not [DateTimeOffset]::TryParse($trimmed, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$dateTimeOffset)) {
        return [PSCustomObject]@{ RawTime = $raw; UtcTime = ''; OriginalOffset = ''; Precision = $precision; Status = 'Invalid' }
    }
    return [PSCustomObject]@{
        RawTime = $raw
        UtcTime = $dateTimeOffset.UtcDateTime.ToString('o')
        OriginalOffset = $dateTimeOffset.Offset.ToString()
        Precision = $precision
        Status = 'Normalized'
    }
}

function New-WinIRTimelineRecord {
    param(
        [Parameter(Mandatory = $true)][string]$EventType,
        [Parameter(Mandatory = $true)][string]$RawTime,
        [Parameter(Mandatory = $true)][string]$SourceEntry,
        [Parameter(Mandatory = $true)][int]$SourceRow,
        [string]$EntityType = 'Evidence',
        [string]$EntityId = '',
        [string]$Summary = '',
        [switch]$AssumeUtc
    )

    $time = ConvertTo-WinIRTimeRecord -Value $RawTime -AssumeUtc:$AssumeUtc
    $identity = '{0}|{1}|{2}|{3}|{4}|{5}' -f $EventType, $time.UtcTime, $time.RawTime, $SourceEntry, $SourceRow, $EntityId
    return [PSCustomObject]@{
        SchemaVersion = '1.0.0'
        EventId = Get-WinIRAnalysisStableId 'timeline' $identity 32
        UtcTime = $time.UtcTime
        RawTime = ConvertTo-WinIRSafePreviewValue $time.RawTime 2048
        OriginalOffset = $time.OriginalOffset
        Precision = $time.Precision
        NormalizationStatus = $time.Status
        EventType = $EventType
        EntityType = $EntityType
        EntityId = $EntityId
        Summary = ConvertTo-WinIRSafePreviewValue $Summary 2048
        SourceEntry = $SourceEntry
        SourceRow = $SourceRow
        Assertion = 'Fact'
    }
}

function Get-WinIRTimelineRecords {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][hashtable]$DataSets)

    $events = New-Object 'System.Collections.Generic.List[object]'
    function Add-TimeRows {
        param(
            [string]$DataSetName,
            [string]$SourceEntry,
            [string]$TimeProperty,
            [string]$EventType,
            [string]$EntityType,
            [string]$EntityProperty,
            [string]$SummaryProperty,
            [bool]$AssumeUtc
        )
        if (-not $DataSets.ContainsKey($DataSetName)) { return }
        $rowNumber = 1
        foreach ($row in @($DataSets[$DataSetName])) {
            $rowNumber++
            $rawTime = [string](Get-WinIRAnalysisPropertyValue $row $TimeProperty '')
            if ([string]::IsNullOrWhiteSpace($rawTime)) { continue }
            $entityValue = [string](Get-WinIRAnalysisPropertyValue $row $EntityProperty '')
            $entityId = if ([string]::IsNullOrWhiteSpace($entityValue)) { '' } else { Get-WinIRAnalysisStableId $EntityType $entityValue 32 }
            $summary = [string](Get-WinIRAnalysisPropertyValue $row $SummaryProperty $entityValue)
            $events.Add((New-WinIRTimelineRecord $EventType $rawTime $SourceEntry $rowNumber $EntityType $entityId $summary -AssumeUtc:$AssumeUtc))
        }
    }

    Add-TimeRows 'Manifest' '99_Logs/evidence_manifest.tsv' 'CollectedUtc' 'EvidenceCollected' 'file' 'DestinationRelativePath' 'DestinationRelativePath' $true
    Add-TimeRows 'Manifest' '99_Logs/evidence_manifest.tsv' 'SourceCreationUtc' 'FileCreated' 'file' 'SourcePath' 'SourcePath' $true
    Add-TimeRows 'Manifest' '99_Logs/evidence_manifest.tsv' 'SourceLastWriteUtc' 'FileLastWritten' 'file' 'SourcePath' 'SourcePath' $true
    Add-TimeRows 'Manifest' '99_Logs/evidence_manifest.tsv' 'SourceChangeUtc' 'NtfsMetadataChanged' 'file' 'SourcePath' 'SourcePath' $true
    Add-TimeRows 'Processes' '01_Volatile/initial_processes.csv' 'CreationDate' 'ProcessStarted' 'process' 'ProcessId' 'Name' $false
    Add-TimeRows 'Stages' '00_Metadata/stage_results.csv' 'StartUtc' 'CollectionStageStarted' 'stage' 'Stage' 'Stage' $true
    Add-TimeRows 'Stages' '00_Metadata/stage_results.csv' 'EndUtc' 'CollectionStageEnded' 'stage' 'Stage' 'Stage' $true
    Add-TimeRows 'EventAttempts' '06_EventLogs/event_query_attempts.csv' 'ObservedUtc' 'EventQueryAttempted' 'event-query' 'QueryId' 'Channel' $true
    Add-TimeRows 'IndicatorMatches' '99_Logs/indicator_matches.tsv' 'ObservedUtc' 'IndicatorMatched' 'indicator' 'IndicatorIds' 'Context' $true

    return @($events.ToArray() | Sort-Object @{ Expression = { if ([string]::IsNullOrWhiteSpace($_.UtcTime)) { '9999-12-31T23:59:59Z' } else { $_.UtcTime } } }, EventId)
}

function Get-WinIRRelationshipGraph {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][hashtable]$DataSets)

    $nodes = @{}
    $edges = @{}
    $processByPid = @{}
    function Add-Node {
        param([string]$Type, [string]$Key, [string]$DisplayName, [string]$SourceEntry, [int]$SourceRow)
        if ([string]::IsNullOrWhiteSpace($Key)) { return '' }
        $nodeId = Get-WinIRAnalysisStableId $Type ("$Type|$Key") 32
        if (-not $nodes.ContainsKey($nodeId)) {
            $nodes[$nodeId] = [PSCustomObject]@{
                SchemaVersion = '1.0.0'
                NodeId = $nodeId
                Type = $Type
                Key = ConvertTo-WinIRSafePreviewValue $Key 4096
                DisplayName = ConvertTo-WinIRSafePreviewValue $DisplayName 2048
                SourceEntry = $SourceEntry
                SourceRow = $SourceRow
                Assertion = 'Fact'
            }
        }
        return $nodeId
    }
    function Add-Edge {
        param([string]$From, [string]$To, [string]$Type, [string]$SourceEntry, [int]$SourceRow, [string]$Confidence = 'Observed')
        if ([string]::IsNullOrWhiteSpace($From) -or [string]::IsNullOrWhiteSpace($To)) { return }
        $edgeId = Get-WinIRAnalysisStableId 'edge' ("$From|$Type|$To|$SourceEntry|$SourceRow") 32
        if (-not $edges.ContainsKey($edgeId)) {
            $edges[$edgeId] = [PSCustomObject]@{
                SchemaVersion = '1.0.0'
                EdgeId = $edgeId
                FromNodeId = $From
                ToNodeId = $To
                Type = $Type
                Confidence = $Confidence
                SourceEntry = $SourceEntry
                SourceRow = $SourceRow
                Assertion = 'Fact'
            }
        }
    }

    if ($DataSets.ContainsKey('Processes')) {
        $rowNumber = 1
        foreach ($row in @($DataSets['Processes'])) {
            $rowNumber++
            $pidText = [string](Get-WinIRAnalysisPropertyValue $row 'ProcessId' '')
            if ([string]::IsNullOrWhiteSpace($pidText)) { continue }
            $creation = [string](Get-WinIRAnalysisPropertyValue $row 'CreationDate' '')
            $name = [string](Get-WinIRAnalysisPropertyValue $row 'Name' $pidText)
            $nodeId = Add-Node 'process' ("$pidText|$creation") ("$name (PID $pidText)") '01_Volatile/initial_processes.csv' $rowNumber
            $processByPid[$pidText] = $nodeId
        }
        $rowNumber = 1
        foreach ($row in @($DataSets['Processes'])) {
            $rowNumber++
            $pidText = [string](Get-WinIRAnalysisPropertyValue $row 'ProcessId' '')
            $parentPid = [string](Get-WinIRAnalysisPropertyValue $row 'ParentProcessId' '')
            if ($processByPid.ContainsKey($pidText) -and $processByPid.ContainsKey($parentPid)) {
                Add-Edge $processByPid[$parentPid] $processByPid[$pidText] 'ParentOf' '01_Volatile/initial_processes.csv' $rowNumber
            }
        }
    }
    if ($DataSets.ContainsKey('Tcp')) {
        $rowNumber = 1
        foreach ($row in @($DataSets['Tcp'])) {
            $rowNumber++
            $pidText = [string](Get-WinIRAnalysisPropertyValue $row 'OwningProcess' '')
            $address = [string](Get-WinIRAnalysisPropertyValue $row 'RemoteAddress' '')
            $port = [string](Get-WinIRAnalysisPropertyValue $row 'RemotePort' '')
            if ([string]::IsNullOrWhiteSpace($address) -or ($address -in @('0.0.0.0', '::', '*'))) { continue }
            $endpoint = if ([string]::IsNullOrWhiteSpace($port)) { $address } else { "$address`:$port" }
            $endpointNode = Add-Node 'network-endpoint' $endpoint $endpoint '01_Volatile/initial_tcp_connections.csv' $rowNumber
            if ($processByPid.ContainsKey($pidText)) {
                Add-Edge $processByPid[$pidText] $endpointNode 'ConnectedTo' '01_Volatile/initial_tcp_connections.csv' $rowNumber
            }
        }
    }
    if ($DataSets.ContainsKey('Persistence')) {
        $rowNumber = 1
        foreach ($row in @($DataSets['Persistence'])) {
            $rowNumber++
            $source = [string](Get-WinIRAnalysisPropertyValue $row 'Source' '')
            $sourceKind = [string](Get-WinIRAnalysisPropertyValue $row 'SourceKind' 'Unknown')
            $referenceType = [string](Get-WinIRAnalysisPropertyValue $row 'ReferenceType' 'Unknown')
            $target = [string](Get-WinIRAnalysisPropertyValue $row 'NormalizedPath' '')
            if ([string]::IsNullOrWhiteSpace($target)) { $target = [string](Get-WinIRAnalysisPropertyValue $row 'RawValue' '') }
            if ([string]::IsNullOrWhiteSpace($source) -or [string]::IsNullOrWhiteSpace($target)) { continue }
            $sourceNode = Add-Node 'persistence-source' ("$sourceKind|$source") $source '05_Persistence/parsed_persistence_references.csv' $rowNumber
            $targetType = if ($referenceType -eq 'LocalFile') { 'file' } elseif ($referenceType -eq 'RemoteUrl') { 'remote-resource' } else { 'inline-artifact' }
            $targetNode = Add-Node $targetType $target $target '05_Persistence/parsed_persistence_references.csv' $rowNumber
            $confidence = [string](Get-WinIRAnalysisPropertyValue $row 'Confidence' 'Observed')
            Add-Edge $sourceNode $targetNode 'References' '05_Persistence/parsed_persistence_references.csv' $rowNumber $confidence
        }
    }

    return [PSCustomObject]@{
        SchemaVersion = '1.0.0'
        Nodes = @($nodes.Values | Sort-Object NodeId)
        Edges = @($edges.Values | Sort-Object EdgeId)
    }
}

function Get-WinIRCoverageGapAssessment {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Sources = @(),
        [AllowEmptyCollection()][object[]]$Objectives = @()
    )

    $gaps = @{}
    foreach ($source in @($Sources)) {
        $state = [string](Get-WinIRAnalysisPropertyValue $source 'State' '')
        if ($state -notin @('Unavailable', 'Bounded', 'Failed', 'NotRequested')) { continue }
        $sourceId = [string](Get-WinIRAnalysisPropertyValue $source 'SourceId' '')
        $collectorId = [string](Get-WinIRAnalysisPropertyValue $source 'CollectorId' '')
        $target = [string](Get-WinIRAnalysisPropertyValue $source 'Target' '')
        $required = [string](Get-WinIRAnalysisPropertyValue $source 'Required' 'False') -eq 'True'
        $identity = "source|$sourceId|$state"
        $gapId = Get-WinIRAnalysisStableId 'gap' $identity 32
        $gaps[$gapId] = [PSCustomObject]@{
            SchemaVersion = '1.0.0'
            GapId = $gapId
            Scope = 'Source'
            SourceId = $sourceId
            CollectorId = $collectorId
            ObjectiveId = ''
            Target = ConvertTo-WinIRSafePreviewValue $target 4096
            State = $state
            Priority = if ($required) { 'Required' } else { 'Optional' }
            Assertion = 'Unknown'
            Recommendation = "Re-run collector '$collectorId' after resolving capability, access, time, or capacity constraints; preserve this package as the original observation."
        }
    }
    foreach ($objective in @($Objectives)) {
        $status = [string](Get-WinIRAnalysisPropertyValue $objective 'Status' '')
        if ($status -notin @('Partial', 'Missing')) { continue }
        $objectiveId = [string](Get-WinIRAnalysisPropertyValue $objective 'ObjectiveId' '')
        $identity = "objective|$objectiveId|$status"
        $gapId = Get-WinIRAnalysisStableId 'gap' $identity 32
        $gaps[$gapId] = [PSCustomObject]@{
            SchemaVersion = '1.0.0'
            GapId = $gapId
            Scope = 'Objective'
            SourceId = ''
            CollectorId = ''
            ObjectiveId = $objectiveId
            Target = ConvertTo-WinIRSafePreviewValue (Get-WinIRAnalysisPropertyValue $objective 'Name' $objectiveId) 4096
            State = $status
            Priority = [string](Get-WinIRAnalysisPropertyValue $objective 'Priority' 'Unknown')
            Assertion = 'Unknown'
            Recommendation = ConvertTo-WinIRSafePreviewValue (Get-WinIRAnalysisPropertyValue $objective 'AnalyticalImpact' 'Review missing source coverage and perform targeted recollection.') 4096
        }
    }
    return @($gaps.Values | Sort-Object GapId)
}

function Import-WinIRAnalysisRulePack {
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'Path')][string]$Path,
        [Parameter(Mandatory = $true, ParameterSetName = 'Json')][string]$Json
    )

    $bytes = if ($PSCmdlet.ParameterSetName -eq 'Path') {
        $resolvedPath = [IO.Path]::GetFullPath($Path)
        if (-not (Test-Path -LiteralPath $resolvedPath -PathType Leaf)) { throw "Analysis rule pack is missing: $resolvedPath" }
        if ([int64](Get-Item -LiteralPath $resolvedPath -Force).Length -gt 2MB) { throw 'Analysis rule pack exceeds 2 MiB.' }
        [IO.File]::ReadAllBytes($resolvedPath)
    }
    else {
        (New-Object Text.UTF8Encoding($false)).GetBytes($Json)
    }
    if ($bytes.Length -gt 2MB) { throw 'Analysis rule pack exceeds 2 MiB.' }
    $text = (New-Object Text.UTF8Encoding($false, $true)).GetString($bytes)
    $boundedJsonCommand = Get-Command ConvertFrom-WinIRBoundedJson -ErrorAction SilentlyContinue
    $document = if ($null -ne $boundedJsonCommand) {
        ConvertFrom-WinIRBoundedJson -Text $text -MaximumCharacters 2097152 -MaximumDepth 32 -MaximumStringCharacters 65536
    }
    else {
        $text | ConvertFrom-Json
    }
    foreach ($propertyName in @('schemaVersion', 'rulePackId', 'version', 'description', 'rules')) {
        if ($null -eq $document.PSObject.Properties[$propertyName]) { throw "Analysis rule pack is missing '$propertyName'." }
    }
    if ([string]$document.schemaVersion -ne '1.0.0' -or
        [string]$document.rulePackId -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$' -or
        [string]$document.version -notmatch '^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$') {
        throw 'Analysis rule-pack identity is invalid.'
    }
    $rules = @($document.rules)
    if (($rules.Count -eq 0) -or ($rules.Count -gt 500)) { throw 'Analysis rule pack must contain 1 to 500 rules.' }
    $ruleIds = @{}
    foreach ($rule in $rules) {
        foreach ($propertyName in @('ruleId', 'title', 'description', 'targetDataSet', 'confidence', 'conditions', 'recommendation')) {
            if ($null -eq $rule.PSObject.Properties[$propertyName]) { throw "Analysis rule is missing '$propertyName'." }
        }
        $ruleId = [string]$rule.ruleId
        if ($ruleId -notmatch '^[a-z][a-z0-9._-]{2,95}$' -or $ruleIds.ContainsKey($ruleId)) { throw "Analysis rule ID is invalid or duplicated: $ruleId" }
        $ruleIds[$ruleId] = $true
        if ([string]$rule.targetDataSet -notmatch '^[A-Za-z][A-Za-z0-9]{1,63}$' -or
            [string]$rule.confidence -notin @('Low', 'Medium', 'High')) {
            throw "Analysis rule target or confidence is invalid: $ruleId"
        }
        $conditions = @($rule.conditions)
        if (($conditions.Count -eq 0) -or ($conditions.Count -gt 16)) { throw "Analysis rule must contain 1 to 16 conditions: $ruleId" }
        foreach ($condition in $conditions) {
            if ($null -eq $condition.PSObject.Properties['field'] -or $null -eq $condition.PSObject.Properties['operator']) {
                throw "Analysis rule condition is incomplete: $ruleId"
            }
            if ([string]$condition.field -notmatch '^[A-Za-z][A-Za-z0-9_]{0,95}$' -or
                [string]$condition.operator -notin @('exists', 'equals', 'notEquals', 'contains', 'startsWith', 'matches')) {
                throw "Analysis rule condition is invalid: $ruleId"
            }
            if ([string]$condition.operator -ne 'exists') {
                if ($null -eq $condition.PSObject.Properties['value'] -or ([string]$condition.value).Length -gt 4096) {
                    throw "Analysis rule condition value is absent or too long: $ruleId"
                }
            }
            if ([string]$condition.operator -eq 'matches' -and ([string]$condition.value).Length -gt 512) {
                throw "Analysis regular expression exceeds 512 characters: $ruleId"
            }
        }
    }
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { $hash = ([BitConverter]::ToString($algorithm.ComputeHash($bytes))).Replace('-', '') }
    finally { $algorithm.Dispose() }
    return [PSCustomObject]@{
        SchemaVersion = [string]$document.schemaVersion
        RulePackId = [string]$document.rulePackId
        Version = [string]$document.version
        Description = [string]$document.description
        Rules = $rules
        SHA256 = $hash
        CanonicalJson = $text
    }
}

function Invoke-WinIRAnalysisRulePack {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$RulePack,
        [Parameter(Mandatory = $true)][hashtable]$DataSets,
        [ValidateRange(1, 50000)][int]$MaximumFindings = 10000
    )

    $sourceEntryByDataSet = @{
        Persistence = '05_Persistence/parsed_persistence_references.csv'
        CandidateDecisions = '00_Metadata/file_candidate_decisions.csv'
        IndicatorMatches = '99_Logs/indicator_matches.tsv'
        Processes = '01_Volatile/initial_processes.csv'
        Tcp = '01_Volatile/initial_tcp_connections.csv'
    }
    $findings = New-Object 'System.Collections.Generic.List[object]'
    foreach ($rule in @($RulePack.Rules | Sort-Object ruleId)) {
        $dataSetName = [string]$rule.targetDataSet
        if (-not $DataSets.ContainsKey($dataSetName)) { continue }
        $rowNumber = 1
        foreach ($row in @($DataSets[$dataSetName])) {
            $rowNumber++
            $matchesRule = $true
            foreach ($condition in @($rule.conditions)) {
                $fieldValue = [string](Get-WinIRAnalysisPropertyValue $row ([string]$condition.field) '')
                $conditionValue = [string](Get-WinIRAnalysisPropertyValue $condition 'value' '')
                $comparison = [StringComparison]::OrdinalIgnoreCase
                if (($null -ne $condition.PSObject.Properties['caseSensitive']) -and [bool]$condition.caseSensitive) {
                    $comparison = [StringComparison]::Ordinal
                }
                $conditionMatched = switch ([string]$condition.operator) {
                    'exists' { -not [string]::IsNullOrWhiteSpace($fieldValue) }
                    'equals' { $fieldValue.Equals($conditionValue, $comparison) }
                    'notEquals' { -not $fieldValue.Equals($conditionValue, $comparison) }
                    'contains' { $fieldValue.IndexOf($conditionValue, $comparison) -ge 0 }
                    'startsWith' { $fieldValue.StartsWith($conditionValue, $comparison) }
                    'matches' {
                        $options = if ($comparison -eq [StringComparison]::Ordinal) { [Text.RegularExpressions.RegexOptions]::CultureInvariant } else { [Text.RegularExpressions.RegexOptions]::CultureInvariant -bor [Text.RegularExpressions.RegexOptions]::IgnoreCase }
                        $expression = New-Object Text.RegularExpressions.Regex($conditionValue, $options, [TimeSpan]::FromMilliseconds(100))
                        $expression.IsMatch($fieldValue)
                    }
                    default { $false }
                }
                if (-not $conditionMatched) { $matchesRule = $false; break }
            }
            if (-not $matchesRule) { continue }
            $sourceEntry = if ($sourceEntryByDataSet.ContainsKey($dataSetName)) { $sourceEntryByDataSet[$dataSetName] } else { $dataSetName }
            $findingId = Get-WinIRAnalysisStableId 'finding' ("$($RulePack.RulePackId)|$($rule.ruleId)|$sourceEntry|$rowNumber") 32
            $evidence = New-Object 'System.Collections.Generic.List[string]'
            foreach ($condition in @($rule.conditions)) {
                $fieldName = [string]$condition.field
                $evidence.Add(('{0}={1}' -f $fieldName, (ConvertTo-WinIRSafePreviewValue (Get-WinIRAnalysisPropertyValue $row $fieldName '') 1024)))
            }
            $findings.Add([PSCustomObject]@{
                SchemaVersion = '1.0.0'
                FindingId = $findingId
                RulePackId = $RulePack.RulePackId
                RulePackVersion = $RulePack.Version
                RuleId = [string]$rule.ruleId
                Title = ConvertTo-WinIRSafePreviewValue $rule.title 1024
                Assertion = 'Inference'
                Confidence = [string]$rule.confidence
                Description = ConvertTo-WinIRSafePreviewValue $rule.description 4096
                Evidence = $evidence.ToArray()
                EvidenceSource = $sourceEntry
                EvidenceRow = $rowNumber
                Recommendation = ConvertTo-WinIRSafePreviewValue $rule.recommendation 4096
            })
            if ($findings.Count -ge $MaximumFindings) { return $findings.ToArray() }
        }
    }
    return $findings.ToArray()
}

function ConvertTo-WinIRSTIXBundle {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Indicators = @(),
        [Parameter(Mandatory = $true)][DateTime]$CreatedUtc
    )

    $objects = New-Object 'System.Collections.Generic.List[object]'
    foreach ($indicator in @($Indicators | Sort-Object IndicatorId)) {
        $type = [string](Get-WinIRAnalysisPropertyValue $indicator 'Type' '')
        $value = [string](Get-WinIRAnalysisPropertyValue $indicator 'NormalizedValue' '')
        if ([string]::IsNullOrWhiteSpace($value)) { $value = [string](Get-WinIRAnalysisPropertyValue $indicator 'Value' '') }
        $stixType = ''
        $stixProperty = 'value'
        switch ($type.ToLowerInvariant()) {
            'ip' { $stixType = if ($value.Contains(':')) { 'ipv6-addr' } else { 'ipv4-addr' } }
            'domain' { $stixType = 'domain-name' }
            'url' { $stixType = 'url' }
            'sha256' { $stixType = 'file'; $stixProperty = "hashes.'SHA-256'" }
        }
        if ([string]::IsNullOrWhiteSpace($stixType)) { continue }
        $escapedValue = $value.Replace('\', '\\').Replace("'", "\'")
        $hashText = (Get-WinIRAnalysisStableId 'stix' ("$type|$value") 32).Substring(5)
        $guidCharacters = $hashText.ToCharArray()
        $guidCharacters[12] = '5'
        $guidCharacters[16] = '8'
        $guidHex = -join $guidCharacters
        $guid = '{0}-{1}-{2}-{3}-{4}' -f $guidHex.Substring(0, 8), $guidHex.Substring(8, 4), $guidHex.Substring(12, 4), $guidHex.Substring(16, 4), $guidHex.Substring(20, 12)
        $objects.Add([ordered]@{
            type = 'indicator'
            spec_version = '2.1'
            id = 'indicator--' + $guid
            created = $CreatedUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
            modified = $CreatedUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
            name = ConvertTo-WinIRSafePreviewValue (Get-WinIRAnalysisPropertyValue $indicator 'IndicatorId' ('{0}:{1}' -f $type, $value)) 512
            description = 'Operator-supplied indicator exported by WinIR offline analysis; not a maliciousness verdict.'
            indicator_types = @('unknown')
            pattern_type = 'stix'
            pattern_version = '2.1'
            pattern = "[$stixType`:$stixProperty = '$escapedValue']"
            valid_from = $CreatedUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
            confidence = 50
            labels = @('winir-operator-supplied')
        })
    }
    $bundleIdentity = (@($objects | ForEach-Object { $_.id }) -join '|')
    $bundleHash = (Get-WinIRAnalysisStableId 'stix' ("bundle|$bundleIdentity") 32).Substring(5)
    $bundleGuid = '{0}-{1}-{2}-{3}-{4}' -f $bundleHash.Substring(0, 8), $bundleHash.Substring(8, 4), ('5' + $bundleHash.Substring(13, 3)), ('8' + $bundleHash.Substring(17, 3)), $bundleHash.Substring(20, 12)
    return [ordered]@{
        type = 'bundle'
        id = 'bundle--' + $bundleGuid
        objects = $objects.ToArray()
    }
}

Export-ModuleMember -Function @(
    'Get-WinIRAnalysisStableId',
    'ConvertTo-WinIRSafePreviewValue',
    'ConvertTo-WinIRSafePreviewRecord',
    'ConvertTo-WinIRSafeCsvPreview',
    'Test-WinIRSafePreviewEntryName',
    'ConvertTo-WinIRTimeRecord',
    'New-WinIRTimelineRecord',
    'Get-WinIRTimelineRecords',
    'Get-WinIRRelationshipGraph',
    'Get-WinIRCoverageGapAssessment',
    'Import-WinIRAnalysisRulePack',
    'Invoke-WinIRAnalysisRulePack',
    'ConvertTo-WinIRSTIXBundle'
)
