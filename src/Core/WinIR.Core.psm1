Set-StrictMode -Version 2.0

function ConvertTo-WinIRProcessArgument {
    <#
    .SYNOPSIS
        Encodes one Windows argv element for ProcessStartInfo.Arguments.

    .DESCRIPTION
        Implements the inverse of the CommandLineToArgvW backslash and quote rules. Arguments stay structured until this final compatibility layer because Windows PowerShell 5.1 does not expose ProcessStartInfo.ArgumentList.
    #>
    param(
        [AllowNull()]
        [string]$Argument
    )

    if ([string]::IsNullOrEmpty($Argument)) {
        return '""'
    }
    if ($Argument -notmatch '[\s"]') {
        return $Argument
    }

    $encoded = New-Object Text.StringBuilder
    [void]$encoded.Append('"')
    $pendingBackslashes = 0

    foreach ($character in $Argument.ToCharArray()) {
        if ($character -eq '\') {
            $pendingBackslashes++
            continue
        }

        if ($character -eq '"') {
            if ($pendingBackslashes -gt 0) {
                [void]$encoded.Append(('\' * ($pendingBackslashes * 2)))
            }
            [void]$encoded.Append('\"')
            $pendingBackslashes = 0
            continue
        }

        if ($pendingBackslashes -gt 0) {
            [void]$encoded.Append(('\' * $pendingBackslashes))
            $pendingBackslashes = 0
        }
        [void]$encoded.Append($character)
    }

    # Backslashes immediately before the closing quote must be doubled so the quote terminates the argument instead of becoming part of it.
    if ($pendingBackslashes -gt 0) {
        [void]$encoded.Append(('\' * ($pendingBackslashes * 2)))
    }
    [void]$encoded.Append('"')
    return $encoded.ToString()
}

function Get-WinIRStableId {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Namespace,

        [Parameter(Mandatory = $true)]
        [string]$Material,

        [ValidateRange(8, 64)]
        [int]$HexLength = 24
    )

    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes(('{0}|{1}' -f $Namespace, $Material))
        $hash = $sha256.ComputeHash($bytes)
        $hex = ([BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
        return ('{0}-{1}' -f $Namespace.ToLowerInvariant(), $hex.Substring(0, $HexLength))
    }
    finally {
        $sha256.Dispose()
    }
}

function Get-WinIRIndicatorMetadataAggregate {
    param(
        [object[]]$Records = @(),

        [string]$MatchedVariant = ''
    )

    $recordsArray = @($Records | Where-Object { $null -ne $_ })
    if ($recordsArray.Count -eq 0) {
        return [PSCustomObject]@{
            IndicatorIds = ''
            IndicatorTypes = ''
            OriginalValues = ''
            Role = 'watch'
            Confidence = 'unknown'
            MetadataConflict = $false
            MatchedVariant = $MatchedVariant
            NormalizationRules = ''
        }
    }

    $roleRank = @{
        malicious = 50
        honeypot = 40
        watch = 30
        benign = 20
        allowlist = 10
    }
    $confidenceRank = @{
        high = 40
        medium = 30
        low = 20
        unknown = 10
    }

    $effectiveRole = 'watch'
    $effectiveRoleRank = 0
    $effectiveConfidence = 'unknown'
    $effectiveConfidenceRank = 0
    $roles = New-Object 'System.Collections.Generic.List[string]'
    $indicatorIds = New-Object 'System.Collections.Generic.List[string]'
    $indicatorTypes = New-Object 'System.Collections.Generic.List[string]'
    $originalValues = New-Object 'System.Collections.Generic.List[string]'
    $normalizationRules = New-Object 'System.Collections.Generic.List[string]'

    foreach ($record in $recordsArray) {
        $role = ([string]$record.Role).ToLowerInvariant()
        if (-not $roleRank.ContainsKey($role)) {
            $role = 'watch'
        }
        $confidence = ([string]$record.Confidence).ToLowerInvariant()
        if (-not $confidenceRank.ContainsKey($confidence)) {
            $confidence = 'unknown'
        }
        if ([int]$roleRank[$role] -gt $effectiveRoleRank) {
            $effectiveRole = $role
            $effectiveRoleRank = [int]$roleRank[$role]
        }
        if ([int]$confidenceRank[$confidence] -gt $effectiveConfidenceRank) {
            $effectiveConfidence = $confidence
            $effectiveConfidenceRank = [int]$confidenceRank[$confidence]
        }
        if (-not $roles.Contains($role)) {
            $roles.Add($role)
        }
        foreach ($propertySpec in @(
            [PSCustomObject]@{ Property = 'IndicatorId'; List = $indicatorIds },
            [PSCustomObject]@{ Property = 'Type'; List = $indicatorTypes },
            [PSCustomObject]@{ Property = 'Value'; List = $originalValues },
            [PSCustomObject]@{ Property = 'NormalizationRule'; List = $normalizationRules }
        )) {
            $property = $record.PSObject.Properties[$propertySpec.Property]
            if (($null -ne $property) -and
                (-not [string]::IsNullOrWhiteSpace([string]$property.Value)) -and
                (-not $propertySpec.List.Contains([string]$property.Value))) {
                $propertySpec.List.Add([string]$property.Value)
            }
        }
    }

    return [PSCustomObject]@{
        IndicatorIds = ($indicatorIds -join ';')
        IndicatorTypes = ($indicatorTypes -join ';')
        OriginalValues = ($originalValues -join ';')
        Role = $effectiveRole
        Confidence = $effectiveConfidence
        MetadataConflict = ($roles.Count -gt 1)
        MatchedVariant = $MatchedVariant
        NormalizationRules = ($normalizationRules -join ';')
    }
}

function Get-WinIRObjectiveStatus {
    <#
    .DESCRIPTION
        Aggregates explicit source results. Source states are intentionally more precise than objective states. A required Bounded, Failed, Unavailable, or missing source can never be promoted to Success.
    #>
    param(
        [object[]]$SourceResults = @(),

        [string[]]$RequiredSourceIds = @(),

        [switch]$NotRequested
    )

    if ($NotRequested) {
        return 'NotRequested'
    }

    $rows = @($SourceResults)
    $covered = 0
    $impaired = 0
    foreach ($requiredSourceId in @($RequiredSourceIds)) {
        $sourceMatches = @(
            $rows |
                Where-Object { ([string]$_.SourceId) -eq $requiredSourceId }
        )
        if ($sourceMatches.Count -eq 0) {
            $impaired++
            continue
        }

        $states = @($sourceMatches | ForEach-Object { [string]$_.State })
        if (@($states | Where-Object { $_ -in @('Bounded', 'Failed', 'Unavailable') }).Count -gt 0) {
            $impaired++
            $hasPartialMaterial = @(
                $sourceMatches |
                    Where-Object {
                        ($null -ne $_.PSObject.Properties['Collected']) -and
                        ([long]$_.Collected -gt 0)
                    }
            ).Count -gt 0
            if ($hasPartialMaterial -or
                (@($states | Where-Object { $_ -in @('Collected', 'Empty', 'NotApplicable') }).Count -gt 0)) {
                $covered++
            }
            continue
        }
        if (@($states | Where-Object { $_ -in @('Collected', 'Empty', 'NotApplicable') }).Count -gt 0) {
            $covered++
        }
        else {
            $impaired++
        }
    }

    if (($RequiredSourceIds.Count -gt 0) -and ($impaired -eq 0) -and
        ($covered -eq $RequiredSourceIds.Count)) {
        return 'Success'
    }
    if ($covered -gt 0) {
        return 'Partial'
    }
    return 'Missing'
}

function Get-WinIRFinalStatus {
    param(
        [bool]$AcquisitionPartial,

        [bool]$RequestedOptionalBounds,

        [ValidateSet('Pending', 'Verified', 'Failed')]
        [string]$PackageStatus,

        [bool]$CleanupWarning = $false,

        [ValidateSet('Pending', 'Verified', 'Unsigned', 'Failed')]
        [string]$AuthenticityStatus = 'Unsigned'
    )

    $acquisitionStatus = if ($AcquisitionPartial) {
        'PARTIAL'
    }
    elseif ($RequestedOptionalBounds) {
        'COMPLETED_WITH_BOUNDS'
    }
    else {
        'COMPLETE'
    }

    $overallStatus = if (($PackageStatus -eq 'Failed') -or ($AuthenticityStatus -eq 'Failed')) {
        'FAILED'
    }
    elseif (($PackageStatus -eq 'Pending') -or ($AuthenticityStatus -eq 'Pending')) {
        'PENDING'
    }
    elseif ($AcquisitionPartial) {
        'PARTIAL'
    }
    elseif ($RequestedOptionalBounds) {
        'COMPLETED_WITH_BOUNDS'
    }
    else {
        'COMPLETE'
    }

    $exitCode = if (($PackageStatus -eq 'Failed') -or ($AuthenticityStatus -eq 'Failed')) {
        3
    }
    elseif (($PackageStatus -eq 'Pending') -or ($AuthenticityStatus -eq 'Pending')) {
        -1
    }
    elseif ($AcquisitionPartial) {
        2
    }
    else {
        0
    }

    return [PSCustomObject]@{
        SchemaVersion = '1.0.0'
        AcquisitionStatus = $acquisitionStatus
        PackageStatus = $PackageStatus.ToUpperInvariant()
        AuthenticityStatus = $AuthenticityStatus.ToUpperInvariant()
        OverallStatus = $overallStatus
        CleanupStatus = if ($CleanupWarning) { 'WARNING' } else { 'OK' }
        ExitCode = $exitCode
    }
}

function Get-WinIRBudgetCeiling {
    param(
        [Parameter(Mandatory = $true)]
        [long]$MaximumBytes,

        [Parameter(Mandatory = $true)]
        [string]$Category,

        [bool]$CriticalPending = $false,
        [long]$CriticalReserveBytes = 0,
        [bool]$ProtectedPending = $false,
        [long]$ProtectedReserveBytes = 0,
        [string[]]$ProtectedCategories = @(),
        [bool]$CommunicationsPending = $false,
        [long]$CommunicationsReserveBytes = 0,
        [bool]$SensitiveCommunicationsPending = $false,
        [long]$SensitiveCommunicationsReserveBytes = 0
    )

    if ($MaximumBytes -lt 0) {
        throw 'MaximumBytes must not be negative.'
    }
    $reservedBytes = [int64]0
    $reasons = New-Object 'System.Collections.Generic.List[string]'
    if ($CriticalPending -and ($Category -ne 'VolatileCore')) {
        $reservedBytes += [Math]::Max([int64]0, $CriticalReserveBytes)
        $reasons.Add('CriticalVolatile')
    }
    if ($ProtectedPending -and ($Category -notin $ProtectedCategories)) {
        $reservedBytes += [Math]::Max([int64]0, $ProtectedReserveBytes)
        $reasons.Add('ProtectedEvidence')
    }
    if ($CommunicationsPending -and ($Category -ne 'Communications')) {
        $reservedBytes += [Math]::Max([int64]0, $CommunicationsReserveBytes)
        $reasons.Add('Communications')
    }
    if ($SensitiveCommunicationsPending -and ($Category -ne 'CommunicationsSensitive')) {
        $reservedBytes += [Math]::Max([int64]0, $SensitiveCommunicationsReserveBytes)
        $reasons.Add('SensitiveCommunications')
    }
    $reservedBytes = [Math]::Min([int64]$MaximumBytes, $reservedBytes)
    return [PSCustomObject]@{
        MaximumBytes = [int64]$MaximumBytes
        Category = $Category
        ReservedBytes = $reservedBytes
        CeilingBytes = [Math]::Max([int64]0, ([int64]$MaximumBytes - $reservedBytes))
        ReserveReasons = $reasons.ToArray()
    }
}

function Resolve-WinIRCollectionOptions {
    [CmdletBinding()]
    param(
        [ValidateSet('Quick', 'Standard', 'Deep')]
        [string]$CollectionProfile = 'Deep',

        [bool]$IncludeSensitiveArtifacts = $false,
        [bool]$IncludeSensitiveRegistryHives = $false,
        [bool]$IncludeMessagingArtifacts = $false,
        [bool]$IncludeSensitiveMessagingData = $false
    )

    if ($IncludeSensitiveArtifacts) {
        $IncludeSensitiveRegistryHives = $true
        $IncludeMessagingArtifacts = $true
        $IncludeSensitiveMessagingData = $true
    }
    elseif ($IncludeSensitiveMessagingData) {
        $IncludeMessagingArtifacts = $true
    }

    return [PSCustomObject]@{
        CollectionProfile = $CollectionProfile
        IncludeSensitiveArtifacts = $IncludeSensitiveArtifacts
        IncludeSensitiveRegistryHives = $IncludeSensitiveRegistryHives
        IncludeMessagingArtifacts = $IncludeMessagingArtifacts
        IncludeSensitiveMessagingData = $IncludeSensitiveMessagingData
    }
}

Export-ModuleMember -Function @(
    'ConvertTo-WinIRProcessArgument',
    'Get-WinIRStableId',
    'Get-WinIRIndicatorMetadataAggregate',
    'Get-WinIRObjectiveStatus',
    'Get-WinIRFinalStatus',
    'Get-WinIRBudgetCeiling',
    'Resolve-WinIRCollectionOptions'
)
