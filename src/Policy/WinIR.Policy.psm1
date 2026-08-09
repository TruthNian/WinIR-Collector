Set-StrictMode -Version 2.0

function Import-WinIRCandidatePolicy {
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'Path')]
        [string]$Path,

        [Parameter(Mandatory = $true, ParameterSetName = 'Json')]
        [string]$Json,

        [Parameter(Mandatory = $true)]
        [ValidateSet('Quick', 'Standard', 'Deep')]
        [string]$Profile
    )

    $policyBytes = if ($PSCmdlet.ParameterSetName -eq 'Path') {
        $resolvedPath = [IO.Path]::GetFullPath($Path)
        if (-not (Test-Path -LiteralPath $resolvedPath -PathType Leaf)) {
            throw "Candidate policy is missing: $resolvedPath"
        }
        if ([int64](Get-Item -LiteralPath $resolvedPath -Force).Length -gt 2MB) {
            throw 'Candidate policy exceeds the 2 MiB safety limit.'
        }
        [IO.File]::ReadAllBytes($resolvedPath)
    }
    else {
        (New-Object Text.UTF8Encoding($false)).GetBytes($Json)
    }
    $policyJson = (New-Object Text.UTF8Encoding($false, $true)).GetString($policyBytes)
    $policy = $policyJson | ConvertFrom-Json
    foreach ($propertyName in @('schemaVersion', 'policyId', 'description', 'signals', 'tiers', 'profiles')) {
        if ($null -eq $policy.PSObject.Properties[$propertyName]) {
            throw "Candidate policy is missing property '$propertyName'."
        }
    }
    if ([string]$policy.schemaVersion -ne '1.0.0') {
        throw "Unsupported candidate policy schema version: $($policy.schemaVersion)"
    }
    if ([string]::IsNullOrWhiteSpace([string]$policy.policyId)) {
        throw 'Candidate policy ID must not be empty.'
    }

    $signalById = @{}
    foreach ($signal in @($policy.signals)) {
        $signalId = [string]$signal.signalId
        if ($signalId -notmatch '^[A-Za-z][A-Za-z0-9]{2,63}$') {
            throw "Invalid candidate signal ID: $signalId"
        }
        $signalKey = $signalId.ToLowerInvariant()
        if ($signalById.ContainsKey($signalKey)) {
            throw "Duplicate candidate signal ID: $signalId"
        }
        if (($null -eq $signal.PSObject.Properties['weight']) -or
            ([int]$signal.weight -lt -1000) -or ([int]$signal.weight -gt 1000)) {
            throw "Candidate signal has an invalid weight: $signalId"
        }
        if ([string]::IsNullOrWhiteSpace([string]$signal.explanation) -or
            [string]::IsNullOrWhiteSpace([string]$signal.evidenceBasis)) {
            throw "Candidate signal lacks an explanation or evidence basis: $signalId"
        }
        $signalById[$signalKey] = $signal
    }

    $criticalMinimum = [int]$policy.tiers.criticalMinimum
    $highMinimum = [int]$policy.tiers.highMinimum
    $uncertainMinimum = [int]$policy.tiers.uncertainMinimum
    if (($criticalMinimum -le $highMinimum) -or ($highMinimum -le $uncertainMinimum)) {
        throw 'Candidate tier thresholds must satisfy Critical > High > Uncertain.'
    }
    $profileRecord = $policy.profiles.PSObject.Properties[$Profile].Value
    if ($null -eq $profileRecord) {
        throw "Candidate policy lacks profile '$Profile'."
    }
    if (([double]$profileRecord.candidateBudgetFraction -le 0) -or
        ([double]$profileRecord.candidateBudgetFraction -gt 1) -or
        ([double]$profileRecord.uncertaintyFraction -lt 0) -or
        ([double]$profileRecord.uncertaintyFraction -gt 0.5) -or
        ([int64]$profileRecord.candidateBudgetFloorMiB -lt 1) -or
        ([int64]$profileRecord.candidateBudgetCapMiB -lt [int64]$profileRecord.candidateBudgetFloorMiB) -or
        ([double]$profileRecord.enumerationMultiplier -le 0)) {
        throw "Candidate profile '$Profile' contains invalid fractions."
    }

    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $policyHash = ([BitConverter]::ToString($sha256.ComputeHash($policyBytes))).Replace('-', '')
    }
    finally {
        $sha256.Dispose()
    }
    return [PSCustomObject]@{
        SchemaVersion = [string]$policy.schemaVersion
        PolicyId = [string]$policy.policyId
        Description = [string]$policy.description
        ProfileName = $Profile
        Profile = $profileRecord
        Signals = @($policy.signals)
        SignalById = $signalById
        Tiers = $policy.tiers
        SHA256 = $policyHash
        CanonicalJson = $policyJson
    }
}

function Get-WinIRCandidateBudgetPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Policy,

        [Parameter(Mandatory = $true)]
        [ValidateRange(1, [long]::MaxValue)]
        [long]$HardMaximumBytes
    )

    $budgetProfile = $Policy.Profile
    foreach ($propertyName in @(
        'candidateBudgetFraction',
        'candidateBudgetCapMiB',
        'candidateBudgetFloorMiB',
        'uncertaintyFraction'
    )) {
        if ($null -eq $budgetProfile.PSObject.Properties[$propertyName]) {
            throw "Candidate profile is missing '$propertyName'."
        }
    }

    $fraction = [double]$budgetProfile.candidateBudgetFraction
    $uncertaintyFraction = [double]$budgetProfile.uncertaintyFraction
    $floorMiB = [int64]$budgetProfile.candidateBudgetFloorMiB
    $capMiB = [int64]$budgetProfile.candidateBudgetCapMiB
    if (($fraction -le 0) -or ($fraction -gt 1) -or
        ($uncertaintyFraction -lt 0) -or ($uncertaintyFraction -gt 0.5) -or
        ($floorMiB -lt 1) -or ($capMiB -lt $floorMiB)) {
        throw 'Candidate profile contains an invalid budget definition.'
    }
    if ($capMiB -gt [int64]([long]::MaxValue / 1MB)) {
        throw 'Candidate budget cap exceeds the supported byte range.'
    }

    $floorBytes = [int64]($floorMiB * 1MB)
    $capBytes = [int64]($capMiB * 1MB)
    $fractionBytes = [int64][Math]::Floor([double]$HardMaximumBytes * $fraction)
    $candidateBudgetBytes = [Math]::Min(
        [int64]$HardMaximumBytes,
        [Math]::Min($capBytes, [Math]::Max($floorBytes, $fractionBytes))
    )
    $uncertaintyReserveBytes = [int64][Math]::Floor(
        [double]$candidateBudgetBytes * $uncertaintyFraction
    )
    $highConfidenceBytes = [int64]($candidateBudgetBytes - $uncertaintyReserveBytes)

    if (($candidateBudgetBytes -lt 1) -or
        ($candidateBudgetBytes -gt $HardMaximumBytes) -or
        ($uncertaintyReserveBytes -lt 0) -or
        ($highConfidenceBytes -lt 0) -or
        (($uncertaintyReserveBytes + $highConfidenceBytes) -ne $candidateBudgetBytes)) {
        throw 'Candidate budget plan violated its hard-byte invariants.'
    }

    return [PSCustomObject]@{
        SchemaVersion = '1.0.0'
        PolicyId = [string]$Policy.PolicyId
        ProfileName = [string]$Policy.ProfileName
        HardMaximumBytes = [int64]$HardMaximumBytes
        CandidateBudgetBytes = $candidateBudgetBytes
        HighConfidenceBytes = $highConfidenceBytes
        UncertaintyReserveBytes = $uncertaintyReserveBytes
        CandidateBudgetFraction = $fraction
        UncertaintyFraction = $uncertaintyFraction
    }
}

function Get-WinIRCandidateSignalDefinition {
    param(
        [Parameter(Mandatory = $true)]
        $Policy,

        [Parameter(Mandatory = $true)]
        [string]$SignalId
    )

    $key = $SignalId.ToLowerInvariant()
    if (-not $Policy.SignalById.ContainsKey($key)) {
        throw "Candidate signal '$SignalId' is not declared by policy '$($Policy.PolicyId)'."
    }
    return $Policy.SignalById[$key]
}

function Get-WinIRCandidateSignalWeight {
    param(
        [Parameter(Mandatory = $true)]$Policy,
        [Parameter(Mandatory = $true)][string]$SignalId
    )

    return [int](Get-WinIRCandidateSignalDefinition -Policy $Policy -SignalId $SignalId).weight
}

function Get-WinIRCandidateTierFromPolicy {
    param(
        [Parameter(Mandatory = $true)]$Policy,
        [int]$Score,
        [bool]$Required
    )

    if ($Required -or ($Score -ge [int]$Policy.Tiers.criticalMinimum)) {
        return 'Critical'
    }
    if ($Score -ge [int]$Policy.Tiers.highMinimum) {
        return 'High'
    }
    if ($Score -ge [int]$Policy.Tiers.uncertainMinimum) {
        return 'Uncertain'
    }
    return 'MetadataOnly'
}

function Get-WinIRCandidateSignalExplanation {
    param(
        [Parameter(Mandatory = $true)]$Policy,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$SignalIds
    )

    $rows = foreach ($signalId in @($SignalIds | Sort-Object -Unique)) {
        $signal = Get-WinIRCandidateSignalDefinition -Policy $Policy -SignalId $signalId
        '{0}({1:+0;-0;0}): {2} [{3}]' -f $signal.signalId, [int]$signal.weight, $signal.explanation, $signal.evidenceBasis
    }
    return ($rows -join ' | ')
}

function Import-WinIRSensitiveDataPolicy {
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'Path')]
        [string]$Path,

        [Parameter(Mandatory = $true, ParameterSetName = 'Json')]
        [string]$Json
    )

    $policyBytes = if ($PSCmdlet.ParameterSetName -eq 'Path') {
        $resolvedPath = [IO.Path]::GetFullPath($Path)
        if (-not (Test-Path -LiteralPath $resolvedPath -PathType Leaf)) {
            throw "Sensitive-data policy is missing: $resolvedPath"
        }
        if ([int64](Get-Item -LiteralPath $resolvedPath -Force).Length -gt 2MB) {
            throw 'Sensitive-data policy exceeds the 2 MiB safety limit.'
        }
        [IO.File]::ReadAllBytes($resolvedPath)
    }
    else {
        (New-Object Text.UTF8Encoding($false)).GetBytes($Json)
    }
    $policyJson = (New-Object Text.UTF8Encoding($false, $true)).GetString($policyBytes)
    $policy = $policyJson | ConvertFrom-Json
    foreach ($propertyName in @('schemaVersion', 'policyId', 'description', 'rules')) {
        if ($null -eq $policy.PSObject.Properties[$propertyName]) {
            throw "Sensitive-data policy is missing property '$propertyName'."
        }
    }
    if ([string]$policy.schemaVersion -ne '1.0.0') {
        throw "Unsupported sensitive-data policy schema version: $($policy.schemaVersion)"
    }
    if ([string]$policy.policyId -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$') {
        throw 'Sensitive-data policy ID is invalid.'
    }

    $ruleByDataClass = @{}
    foreach ($rule in @($policy.rules)) {
        foreach ($propertyName in @(
            'ruleId', 'dataClass', 'allowed', 'userSidPatterns',
            'applications', 'maximumLookbackDays', 'timeScopeMethod', 'justification'
        )) {
            if ($null -eq $rule.PSObject.Properties[$propertyName]) {
                throw "Sensitive-data policy rule is missing property '$propertyName'."
            }
        }
        $dataClass = [string]$rule.dataClass
        if ($dataClass -notmatch '^[A-Za-z][A-Za-z0-9]{2,63}$') {
            throw "Invalid sensitive data class: $dataClass"
        }
        $dataClassKey = $dataClass.ToLowerInvariant()
        if ($ruleByDataClass.ContainsKey($dataClassKey)) {
            throw "Duplicate sensitive-data rule for class: $dataClass"
        }
        if ([string]$rule.ruleId -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$') {
            throw "Invalid sensitive-data rule ID: $($rule.ruleId)"
        }
        if (($null -eq $rule.allowed) -or
            ([string]$rule.allowed -notin @('True', 'False'))) {
            throw "Sensitive-data rule allowed value is invalid: $($rule.ruleId)"
        }
        if (([int]$rule.maximumLookbackDays -lt 0) -or
            ([int]$rule.maximumLookbackDays -gt 3650)) {
            throw "Sensitive-data rule lookback is invalid: $($rule.ruleId)"
        }
        if ([string]$rule.timeScopeMethod -notin @(
            'FileLastWriteUtc',
            'ContainerSelectedByLastWriteUtc',
            'NotApplicable'
        )) {
            throw "Sensitive-data rule time-scope method is invalid: $($rule.ruleId)"
        }
        if ((@($rule.userSidPatterns).Count -eq 0) -or
            (@($rule.applications).Count -eq 0) -or
            [string]::IsNullOrWhiteSpace([string]$rule.justification)) {
            throw "Sensitive-data rule scope or justification is empty: $($rule.ruleId)"
        }
        foreach ($pattern in @($rule.userSidPatterns) + @($rule.applications)) {
            if ([string]$pattern -notmatch '^[A-Za-z0-9*?._-]{1,128}$') {
                throw "Sensitive-data scope pattern is invalid: $pattern"
            }
        }
        $ruleByDataClass[$dataClassKey] = $rule
    }

    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $policyHash = ([BitConverter]::ToString($sha256.ComputeHash($policyBytes))).Replace('-', '')
    }
    finally {
        $sha256.Dispose()
    }
    return [PSCustomObject]@{
        SchemaVersion = [string]$policy.schemaVersion
        PolicyId = [string]$policy.policyId
        Description = [string]$policy.description
        Rules = @($policy.rules)
        RuleByDataClass = $ruleByDataClass
        SHA256 = $policyHash
        CanonicalJson = $policyJson
    }
}

function Get-WinIRSensitiveDataDecision {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Policy,

        [Parameter(Mandatory = $true)]
        [string]$DataClass,

        [string]$UserSid = '*',

        [string]$Application = '*',

        [bool]$Requested = $true,

        [ValidateRange(0, 3650)]
        [int]$RequestedLookbackDays = 0
    )

    $rule = $null
    $reason = ''
    $allowed = $false
    if (-not $Requested) {
        $reason = 'NotRequestedByOperator'
    }
    else {
        $key = $DataClass.ToLowerInvariant()
        if (-not $Policy.RuleByDataClass.ContainsKey($key)) {
            $reason = 'DeniedNoPolicyRule'
        }
        else {
            $rule = $Policy.RuleByDataClass[$key]
            if (-not [bool]$rule.allowed) {
                $reason = 'DeniedByPolicy'
            }
            elseif (@($rule.userSidPatterns | Where-Object { $UserSid -like [string]$_ }).Count -eq 0) {
                $reason = 'UserOutsidePolicyScope'
            }
            elseif (@($rule.applications | Where-Object { $Application -like [string]$_ }).Count -eq 0) {
                $reason = 'ApplicationOutsidePolicyScope'
            }
            else {
                $allowed = $true
                $reason = 'Allowed'
            }
        }
    }

    $maximumLookback = if ($null -ne $rule) { [int]$rule.maximumLookbackDays } else { 0 }
    $effectiveLookback = if (($RequestedLookbackDays -gt 0) -and ($maximumLookback -gt 0)) {
        [Math]::Min($RequestedLookbackDays, $maximumLookback)
    }
    elseif ($maximumLookback -gt 0) {
        $maximumLookback
    }
    else {
        0
    }
    return [PSCustomObject]@{
        SchemaVersion = '1.0.0'
        PolicyId = [string]$Policy.PolicyId
        PolicySHA256 = [string]$Policy.SHA256
        RuleId = if ($null -ne $rule) { [string]$rule.ruleId } else { '' }
        DataClass = $DataClass
        UserSid = $UserSid
        Application = $Application
        Requested = $Requested
        Allowed = $allowed
        Decision = $reason
        RequestedLookbackDays = $RequestedLookbackDays
        MaximumLookbackDays = $maximumLookback
        EffectiveLookbackDays = $effectiveLookback
        TimeScopeMethod = if ($null -ne $rule) { [string]$rule.timeScopeMethod } else { '' }
        Justification = if ($null -ne $rule) { [string]$rule.justification } else { '' }
    }
}

Export-ModuleMember -Function @(
    'Import-WinIRCandidatePolicy',
    'Get-WinIRCandidateSignalDefinition',
    'Get-WinIRCandidateSignalWeight',
    'Get-WinIRCandidateTierFromPolicy',
    'Get-WinIRCandidateSignalExplanation',
    'Get-WinIRCandidateBudgetPlan',
    'Import-WinIRSensitiveDataPolicy',
    'Get-WinIRSensitiveDataDecision'
)
