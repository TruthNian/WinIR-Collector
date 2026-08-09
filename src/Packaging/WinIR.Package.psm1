Set-StrictMode -Version 2.0

function ConvertTo-WinIRDiagnosticText {
    [CmdletBinding()]
    param(
        [AllowNull()][string]$Text,
        [ValidateRange(16, 1024)][int]$MaximumLength = 256
    )

    if ($null -eq $Text) { return '' }
    $safeText = [regex]::Replace($Text, '[\x00-\x1F\x7F-\x9F\u202A-\u202E\u2066-\u2069]', '?')
    if ($safeText.Length -gt $MaximumLength) { return $safeText.Substring(0, $MaximumLength) + '...[truncated]' }
    return $safeText
}

function Assert-WinIRProtocolVersion {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Component,

        [Parameter(Mandatory = $true)]
        [string]$Version,

        [string[]]$SupportedVersions = @('1.0.0')
    )

    $parsedVersion = $null
    if (($Version -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$') -or
        (-not [Version]::TryParse($Version, [ref]$parsedVersion))) {
        throw "$(ConvertTo-WinIRDiagnosticText $Component) declares an invalid semantic protocol version."
    }
    $normalizedSupported = @(
        $SupportedVersions |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
            ForEach-Object { ([string]$_).Trim() } |
            Sort-Object -Unique
    )
    if ($normalizedSupported.Count -eq 0) {
        throw "No supported protocol versions are configured for $Component."
    }
    if ($Version -cnotin $normalizedSupported) {
        throw "Unsupported $(ConvertTo-WinIRDiagnosticText $Component) protocol version; an explicitly supported exact version is required."
    }
    return [PSCustomObject]@{
        Component = $Component
        Version = $Version
        Compatibility = 'ExactVersion'
        Supported = $true
    }
}

function Get-WinIRStreamSha256 {
    param(
        [Parameter(Mandatory = $true)]
        [IO.Stream]$Stream
    )

    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha256.ComputeHash($Stream)
        return ([BitConverter]::ToString($hash)).Replace('-', '')
    }
    finally {
        $sha256.Dispose()
    }
}

function Read-WinIRHashSidecar {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Hash sidecar is missing: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Length -gt 4096) {
        throw "Hash sidecar exceeds the 4 KiB safety limit: $Path"
    }
    $lines = @(
        [IO.File]::ReadAllLines($item.FullName) |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    )
    if ($lines.Count -ne 1) {
        throw "Hash sidecar must contain exactly one non-empty line: $Path"
    }
    $sidecarMatch = [regex]::Match(
        $lines[0],
        '^(?<hash>[A-Fa-f0-9]{64})[ \t]+\*(?<name>[^\r\n]+)$'
    )
    if (-not $sidecarMatch.Success) {
        throw "Hash sidecar has an invalid format: $Path"
    }
    return [PSCustomObject]@{
        SHA256 = $sidecarMatch.Groups['hash'].Value.ToUpperInvariant()
        FileName = $sidecarMatch.Groups['name'].Value
    }
}

function Test-WinIRArchiveEntryName {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    if ([string]::IsNullOrWhiteSpace($Name) -or
        ($Name.Length -gt 1024) -or
        $Name -match '[\x00-\x1F\x7F-\x9F\u202A-\u202E\u2066-\u2069]' -or
        $Name.StartsWith('/') -or
        $Name.StartsWith('\') -or
        $Name.Contains('\') -or
        $Name.Contains(':') -or
        $Name.EndsWith('/')) {
        return $false
    }
    $segments = @($Name.Split('/'))
    if ($segments.Count -eq 0) {
        return $false
    }
    foreach ($segment in $segments) {
        if ([string]::IsNullOrWhiteSpace($segment) -or
            ($segment.Length -gt 255) -or
            ($segment -eq '.') -or
            ($segment -eq '..') -or
            $segment.EndsWith('.') -or
            $segment.EndsWith(' ') -or
            $segment -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)') {
            return $false
        }
    }
    return $true
}

function Test-WinIRArchiveEntrySet {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$EntryNames
    )

    $names = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($entryName in @($EntryNames)) {
        if ((-not (Test-WinIRArchiveEntryName $entryName)) -or (-not $names.Add($entryName))) {
            return $false
        }
    }
    return $true
}

function Read-WinIRZipEntryText {
    param(
        [Parameter(Mandatory = $true)]
        $Entry,

        [long]$MaximumBytes = 64MB
    )

    if ([int64]$Entry.Length -gt $MaximumBytes) {
        throw "ZIP entry exceeds the bounded text-reader limit: $(ConvertTo-WinIRDiagnosticText ([string]$Entry.FullName))"
    }
    $stream = $null
    $reader = $null
    try {
        $stream = $Entry.Open()
        $reader = New-Object IO.StreamReader(
            $stream,
            (New-Object Text.UTF8Encoding($false, $true)),
            $true,
            65536,
            $true
        )
        return $reader.ReadToEnd()
    }
    finally {
        if ($null -ne $reader) {
            $reader.Dispose()
        }
        if ($null -ne $stream) {
            $stream.Dispose()
        }
    }
}

function Test-WinIRJsonStructuralLimits {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Text,

        [ValidateRange(1, 268435456)]
        [int]$MaximumCharacters = 67108864,

        [ValidateRange(1, 256)]
        [int]$MaximumDepth = 64,

        [ValidateRange(1, 10000000)]
        [int]$MaximumStructuralTokens = 2000000,

        [ValidateRange(1, 67108864)]
        [int]$MaximumStringCharacters = 8388608
    )

    if ($Text.Length -gt $MaximumCharacters) {
        throw "JSON text exceeds the $MaximumCharacters-character safety limit."
    }
    $depth = 0
    $inString = $false
    $escaped = $false
    $stringCharacters = 0
    $structuralTokens = 0
    for ($index = 0; $index -lt $Text.Length; $index++) {
        $character = $Text[$index]
        if ($inString) {
            $stringCharacters++
            if ($stringCharacters -gt $MaximumStringCharacters) {
                throw "JSON string exceeds the $MaximumStringCharacters-character safety limit."
            }
            if ($escaped) {
                $escaped = $false
            }
            elseif ($character -eq '\') {
                $escaped = $true
            }
            elseif ($character -eq '"') {
                $inString = $false
            }
            continue
        }
        if ($character -eq '"') {
            $inString = $true
            $stringCharacters = 0
            continue
        }
        if (($character -eq '{') -or ($character -eq '[')) {
            $depth++
            $structuralTokens++
            if ($depth -gt $MaximumDepth) {
                throw "JSON nesting exceeds the depth-$MaximumDepth safety limit."
            }
        }
        elseif (($character -eq '}') -or ($character -eq ']')) {
            $depth--
            $structuralTokens++
            if ($depth -lt 0) {
                throw 'JSON structural delimiters are unbalanced.'
            }
        }
        elseif (($character -eq ',') -or ($character -eq ':')) {
            $structuralTokens++
        }
        if ($structuralTokens -gt $MaximumStructuralTokens) {
            throw "JSON structural token count exceeds the $MaximumStructuralTokens safety limit."
        }
    }
    if ($inString -or ($depth -ne 0)) {
        throw 'JSON strings or structural delimiters are unbalanced.'
    }
    return $true
}

function ConvertFrom-WinIRBoundedJson {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Text,
        [int]$MaximumCharacters = 67108864,
        [int]$MaximumDepth = 64,
        [int]$MaximumStructuralTokens = 2000000,
        [int]$MaximumStringCharacters = 8388608
    )

    [void](Test-WinIRJsonStructuralLimits -Text $Text -MaximumCharacters $MaximumCharacters -MaximumDepth $MaximumDepth -MaximumStructuralTokens $MaximumStructuralTokens -MaximumStringCharacters $MaximumStringCharacters)
    return ($Text | ConvertFrom-Json)
}

function Test-WinIRJsonIntegerValue {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowNull()]$Value)

    return (
        ($Value -is [byte]) -or ($Value -is [sbyte]) -or
        ($Value -is [int16]) -or ($Value -is [uint16]) -or
        ($Value -is [int32]) -or ($Value -is [uint32]) -or
        ($Value -is [int64]) -or ($Value -is [uint64])
    )
}

function Test-WinIRJsonSchemaType {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowNull()]$Value,
        [Parameter(Mandatory = $true)][string]$TypeName
    )

    switch ($TypeName) {
        'null' { return ($null -eq $Value) }
        'object' { return ($Value -is [PSCustomObject]) }
        'array' { return ($Value -is [array]) }
        'string' { return ($Value -is [string]) }
        'integer' { return (Test-WinIRJsonIntegerValue $Value) }
        'number' {
            return (
                (Test-WinIRJsonIntegerValue $Value) -or
                ($Value -is [single]) -or ($Value -is [double]) -or
                ($Value -is [decimal])
            )
        }
        'boolean' { return ($Value -is [bool]) }
        default { throw "Trusted JSON schema uses unsupported type '$TypeName'." }
    }
}

function Test-WinIRJsonSchemaScalarEqual {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowNull()]$Left,
        [Parameter(Mandatory = $true)][AllowNull()]$Right
    )

    if (($null -eq $Left) -or ($null -eq $Right)) { return ($null -eq $Left -and $null -eq $Right) }
    if (($Left -is [string]) -or ($Right -is [string])) {
        return (($Left -is [string]) -and ($Right -is [string]) -and ([string]$Left -ceq [string]$Right))
    }
    if (($Left -is [bool]) -or ($Right -is [bool])) {
        return (($Left -is [bool]) -and ($Right -is [bool]) -and ([bool]$Left -eq [bool]$Right))
    }
    if ((Test-WinIRJsonSchemaType $Left 'number') -and (Test-WinIRJsonSchemaType $Right 'number')) {
        return ([decimal]$Left -eq [decimal]$Right)
    }
    return (($Left | ConvertTo-Json -Depth 64 -Compress) -ceq ($Right | ConvertTo-Json -Depth 64 -Compress))
}

function Resolve-WinIRJsonSchemaReference {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][PSCustomObject]$RootSchema,
        [Parameter(Mandatory = $true)][string]$Reference
    )

    if (-not $Reference.StartsWith('#/', [StringComparison]::Ordinal)) {
        throw "Trusted JSON schema uses unsupported non-local reference '$Reference'."
    }
    $current = $RootSchema
    foreach ($encodedToken in @($Reference.Substring(2).Split('/'))) {
        $token = $encodedToken.Replace('~1', '/').Replace('~0', '~')
        if (($null -eq $current) -or (-not ($current -is [PSCustomObject])) -or
            ($null -eq $current.PSObject.Properties[$token])) {
            throw "Trusted JSON schema reference cannot be resolved: $Reference"
        }
        $current = $current.PSObject.Properties[$token].Value
    }
    if (-not ($current -is [PSCustomObject])) {
        throw "Trusted JSON schema reference does not name an object: $Reference"
    }
    return $current
}

function Assert-WinIRJsonSchema {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowNull()]$Value,
        [Parameter(Mandatory = $true)][PSCustomObject]$Schema,
        [Parameter(Mandatory = $true)][PSCustomObject]$RootSchema,
        [string]$InstancePath = '$',
        [ValidateRange(0, 128)][int]$Depth = 0,
        [AllowNull()][hashtable]$ValidationState = $null
    )

    if ($null -eq $ValidationState) {
        $ValidationState = @{ Nodes = 0; MaximumNodes = 2000000 }
    }
    $ValidationState.Nodes = [int64]$ValidationState.Nodes + 1
    if ([int64]$ValidationState.Nodes -gt [int64]$ValidationState.MaximumNodes) {
        throw 'JSON schema validation exceeded its node boundary.'
    }
    if ($Depth -gt 128) { throw "JSON schema validation exceeded its depth boundary at $InstancePath." }

    $referenceProperty = $Schema.PSObject.Properties['$ref']
    if ($null -ne $referenceProperty) {
        if (-not ($referenceProperty.Value -is [string])) { throw 'Trusted JSON schema reference must be a string.' }
        $resolvedSchema = Resolve-WinIRJsonSchemaReference -RootSchema $RootSchema -Reference ([string]$referenceProperty.Value)
        Assert-WinIRJsonSchema -Value $Value -Schema $resolvedSchema -RootSchema $RootSchema -InstancePath $InstancePath -Depth ($Depth + 1) -ValidationState $ValidationState
        return
    }

    $typeProperty = $Schema.PSObject.Properties['type']
    if ($null -ne $typeProperty) {
        $acceptedTypes = @($typeProperty.Value)
        if ($acceptedTypes.Count -eq 0 -or @($acceptedTypes | Where-Object { -not ($_ -is [string]) }).Count -gt 0) {
            throw 'Trusted JSON schema type must be a string or non-empty string array.'
        }
        $typeMatched = $false
        foreach ($acceptedType in $acceptedTypes) {
            if (Test-WinIRJsonSchemaType -Value $Value -TypeName ([string]$acceptedType)) { $typeMatched = $true; break }
        }
        if (-not $typeMatched) {
            throw "JSON value at $InstancePath does not match trusted type '$($acceptedTypes -join '|')'."
        }
    }

    $constProperty = $Schema.PSObject.Properties['const']
    if (($null -ne $constProperty) -and
        (-not (Test-WinIRJsonSchemaScalarEqual -Left $Value -Right $constProperty.Value))) {
        throw "JSON value at $InstancePath differs from its trusted constant."
    }
    $enumProperty = $Schema.PSObject.Properties['enum']
    if ($null -ne $enumProperty) {
        $enumMatched = $false
        foreach ($allowedValue in @($enumProperty.Value)) {
            if (Test-WinIRJsonSchemaScalarEqual -Left $Value -Right $allowedValue) { $enumMatched = $true; break }
        }
        if (-not $enumMatched) { throw "JSON value at $InstancePath is outside its trusted enumeration." }
    }

    if ($null -eq $Value) { return }

    if ($Value -is [string]) {
        $minLengthProperty = $Schema.PSObject.Properties['minLength']
        $maxLengthProperty = $Schema.PSObject.Properties['maxLength']
        $patternProperty = $Schema.PSObject.Properties['pattern']
        $formatProperty = $Schema.PSObject.Properties['format']
        if (($null -ne $minLengthProperty) -and $Value.Length -lt [int]$minLengthProperty.Value) {
            throw "JSON string at $InstancePath is shorter than its trusted minimum."
        }
        if (($null -ne $maxLengthProperty) -and $Value.Length -gt [int]$maxLengthProperty.Value) {
            throw "JSON string at $InstancePath exceeds its trusted maximum."
        }
        if (($null -ne $patternProperty) -and $Value -notmatch [string]$patternProperty.Value) {
            throw "JSON string at $InstancePath does not match its trusted pattern."
        }
        if (($null -ne $formatProperty) -and [string]$formatProperty.Value -eq 'date-time') {
            $dateValue = [DateTimeOffset]::MinValue
            if ($Value -notmatch '^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$' -or
                (-not [DateTimeOffset]::TryParse($Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$dateValue))) {
                throw "JSON string at $InstancePath is not a valid date-time."
            }
        }
    }

    if (Test-WinIRJsonSchemaType $Value 'number') {
        $minimumProperty = $Schema.PSObject.Properties['minimum']
        $exclusiveMinimumProperty = $Schema.PSObject.Properties['exclusiveMinimum']
        $maximumProperty = $Schema.PSObject.Properties['maximum']
        if (($null -ne $minimumProperty) -and ([decimal]$Value -lt [decimal]$minimumProperty.Value)) {
            throw "JSON number at $InstancePath is below its trusted minimum."
        }
        if (($null -ne $exclusiveMinimumProperty) -and ([decimal]$Value -le [decimal]$exclusiveMinimumProperty.Value)) {
            throw "JSON number at $InstancePath is not above its trusted exclusive minimum."
        }
        if (($null -ne $maximumProperty) -and ([decimal]$Value -gt [decimal]$maximumProperty.Value)) {
            throw "JSON number at $InstancePath exceeds its trusted maximum."
        }
    }

    if ($Value -is [array]) {
        $minItemsProperty = $Schema.PSObject.Properties['minItems']
        $maxItemsProperty = $Schema.PSObject.Properties['maxItems']
        if (($null -ne $minItemsProperty) -and $Value.Count -lt [int]$minItemsProperty.Value) {
            throw "JSON array at $InstancePath is shorter than its trusted minimum."
        }
        if (($null -ne $maxItemsProperty) -and $Value.Count -gt [int]$maxItemsProperty.Value) {
            throw "JSON array at $InstancePath exceeds its trusted maximum."
        }
        $uniqueProperty = $Schema.PSObject.Properties['uniqueItems']
        if (($null -ne $uniqueProperty) -and ($uniqueProperty.Value -is [bool]) -and [bool]$uniqueProperty.Value) {
            $seenItems = @{}
            foreach ($item in $Value) {
                $identity = if ($null -eq $item) { 'null:' } else { $item.GetType().FullName + ':' + ($item | ConvertTo-Json -Depth 64 -Compress) }
                if ($seenItems.ContainsKey($identity)) { throw "JSON array at $InstancePath contains a duplicate item." }
                $seenItems[$identity] = $true
            }
        }
        $itemsProperty = $Schema.PSObject.Properties['items']
        if (($null -ne $itemsProperty) -and ($itemsProperty.Value -is [PSCustomObject])) {
            for ($index = 0; $index -lt $Value.Count; $index++) {
                Assert-WinIRJsonSchema -Value $Value[$index] -Schema $itemsProperty.Value -RootSchema $RootSchema -InstancePath "$InstancePath[$index]" -Depth ($Depth + 1) -ValidationState $ValidationState
            }
        }
    }

    if ($Value -is [PSCustomObject]) {
        $instancePropertyNames = @($Value.PSObject.Properties | ForEach-Object { $_.Name })
        $requiredProperty = $Schema.PSObject.Properties['required']
        if ($null -ne $requiredProperty) {
            foreach ($requiredName in @($requiredProperty.Value)) {
                if (-not ($requiredName -is [string]) -or [string]$requiredName -cnotin $instancePropertyNames) {
                    throw "JSON object at $InstancePath lacks trusted property '$requiredName'."
                }
            }
        }
        $minPropertiesProperty = $Schema.PSObject.Properties['minProperties']
        if (($null -ne $minPropertiesProperty) -and $instancePropertyNames.Count -lt [int]$minPropertiesProperty.Value) {
            throw "JSON object at $InstancePath has too few properties."
        }
        $propertiesProperty = $Schema.PSObject.Properties['properties']
        $declaredPropertyNames = @()
        if (($null -ne $propertiesProperty) -and ($propertiesProperty.Value -is [PSCustomObject])) {
            $declaredPropertyNames = @($propertiesProperty.Value.PSObject.Properties | ForEach-Object { $_.Name })
            foreach ($declaredName in $declaredPropertyNames) {
                if ($declaredName -cin $instancePropertyNames) {
                    Assert-WinIRJsonSchema -Value $Value.PSObject.Properties[$declaredName].Value -Schema $propertiesProperty.Value.PSObject.Properties[$declaredName].Value -RootSchema $RootSchema -InstancePath "$InstancePath.$declaredName" -Depth ($Depth + 1) -ValidationState $ValidationState
                }
            }
        }
        $additionalProperty = $Schema.PSObject.Properties['additionalProperties']
        foreach ($instancePropertyName in $instancePropertyNames) {
            if ($instancePropertyName -cin $declaredPropertyNames) { continue }
            if (($null -ne $additionalProperty) -and ($additionalProperty.Value -is [bool]) -and (-not [bool]$additionalProperty.Value)) {
                throw "JSON object at $InstancePath contains an unsupported property."
            }
            if (($null -ne $additionalProperty) -and ($additionalProperty.Value -is [PSCustomObject])) {
                Assert-WinIRJsonSchema -Value $Value.PSObject.Properties[$instancePropertyName].Value -Schema $additionalProperty.Value -RootSchema $RootSchema -InstancePath "$InstancePath.$instancePropertyName" -Depth ($Depth + 1) -ValidationState $ValidationState
            }
        }
    }
}

function Get-WinIRTrustedProtocolFilePath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet(
            'artifact-sets.schema.json', 'candidate-policy.schema.json',
            'capability-matrix.schema.json', 'checkpoint.schema.json',
            'collector-contracts.schema.json', 'coverage.schema.json',
            'event-profile.schema.json', 'event-query-coverage.schema.json',
            'final-receipt.schema.json', 'package.schema.json',
            'protocol-compatibility.schema.json', 'protocol-compatibility-v1.json',
            'sensitive-data-policy.schema.json'
        )]
        [string]$Name
    )

    $schemaRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\schemas')).TrimEnd('\')
    $schemaPath = [IO.Path]::GetFullPath((Join-Path $schemaRoot $Name))
    if (-not $schemaPath.StartsWith(($schemaRoot + '\'), [StringComparison]::OrdinalIgnoreCase) -or
        (-not (Test-Path -LiteralPath $schemaPath -PathType Leaf))) {
        throw "Trusted package protocol file is missing: $Name"
    }
    return $schemaPath
}

function Read-WinIRTrustedProtocolSchema {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet(
            'artifact-sets.schema.json', 'candidate-policy.schema.json',
            'capability-matrix.schema.json', 'checkpoint.schema.json',
            'collector-contracts.schema.json', 'coverage.schema.json',
            'event-profile.schema.json', 'event-query-coverage.schema.json',
            'final-receipt.schema.json', 'package.schema.json',
            'protocol-compatibility.schema.json', 'sensitive-data-policy.schema.json'
        )]
        [string]$Name
    )

    $schemaPath = Get-WinIRTrustedProtocolFilePath -Name $Name
    $schemaItem = Get-Item -LiteralPath $schemaPath -Force
    if ([int64]$schemaItem.Length -le 0 -or [int64]$schemaItem.Length -gt 4MB) {
        throw "Trusted package schema is empty or oversized: $Name"
    }
    $schema = ConvertFrom-WinIRBoundedJson -Text ([IO.File]::ReadAllText($schemaPath, (New-Object Text.UTF8Encoding($false, $true)))) -MaximumCharacters 4194304 -MaximumDepth 64 -MaximumStructuralTokens 250000 -MaximumStringCharacters 1048576
    if (-not ($schema -is [PSCustomObject])) { throw "Trusted package schema is not a JSON object: $Name" }
    return $schema
}

function Assert-WinIRTrustedProtocolDocument {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowNull()]$Document,
        [Parameter(Mandatory = $true)][string]$SchemaName,
        [Parameter(Mandatory = $true)][string]$Context
    )

    $trustedSchema = Read-WinIRTrustedProtocolSchema -Name $SchemaName
    Assert-WinIRJsonSchema -Value $Document -Schema $trustedSchema -RootSchema $trustedSchema -InstancePath $Context
}

function Test-WinIRArchiveExpansion {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][long]$UncompressedLength,
        [Parameter(Mandatory = $true)][long]$CompressedLength,
        [ValidateRange(1, 1000000)][double]$MaximumRatio = 1000,
        [ValidateRange(0, 1073741824)][long]$MinimumLengthForRatio = 1MB
    )

    if (($UncompressedLength -lt 0) -or ($CompressedLength -lt 0)) {
        return $false
    }
    if ($UncompressedLength -eq 0) {
        return $true
    }
    if ($UncompressedLength -lt $MinimumLengthForRatio) {
        return $true
    }
    if ($CompressedLength -eq 0) {
        return $false
    }
    return (($UncompressedLength / [double]$CompressedLength) -le $MaximumRatio)
}

function Assert-WinIRObjectProperties {
    param(
        [Parameter(Mandatory = $true)]
        $InputObject,

        [Parameter(Mandatory = $true)]
        [string[]]$PropertyNames,

        [Parameter(Mandatory = $true)]
        [string]$ObjectName
    )

    foreach ($propertyName in $PropertyNames) {
        if (($null -eq $InputObject) -or
            ($null -eq $InputObject.PSObject.Properties[$propertyName])) {
            throw "$ObjectName is missing required property '$propertyName'."
        }
    }
}

function ConvertTo-WinIRCertificateThumbprint {
    param(
        [AllowNull()]
        [string]$Thumbprint
    )

    if ([string]::IsNullOrWhiteSpace($Thumbprint)) {
        return ''
    }
    $normalized = ($Thumbprint -replace '[^A-Fa-f0-9]', '').ToUpperInvariant()
    if ($normalized -notmatch '^[A-F0-9]{40,128}$') {
        throw "Invalid certificate thumbprint: $Thumbprint"
    }
    return $normalized
}

function Get-WinIRCertificateByThumbprint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Thumbprint,

        [ValidateSet('CurrentUser', 'LocalMachine')]
        [string]$StoreLocation = 'CurrentUser',

        [switch]$RequirePrivateKey
    )

    $normalizedThumbprint = ConvertTo-WinIRCertificateThumbprint $Thumbprint
    $location = [Security.Cryptography.X509Certificates.StoreLocation]::$StoreLocation
    $store = New-Object Security.Cryptography.X509Certificates.X509Store('My', $location)
    try {
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
        $matchingCertificates = @(
            $store.Certificates |
                Where-Object {
                    (ConvertTo-WinIRCertificateThumbprint $_.Thumbprint) -eq $normalizedThumbprint
                }
        )
        if ($matchingCertificates.Count -ne 1) {
            throw "Expected exactly one certificate with thumbprint $normalizedThumbprint in $StoreLocation\\My; found $($matchingCertificates.Count)."
        }
        $certificate = $matchingCertificates[0]
        if ($RequirePrivateKey -and (-not $certificate.HasPrivateKey)) {
            throw "Certificate $normalizedThumbprint does not expose a private key."
        }
        $now = Get-Date
        if (($certificate.NotBefore -gt $now) -or ($certificate.NotAfter -lt $now)) {
            throw "Certificate $normalizedThumbprint is not currently valid."
        }
        return $certificate
    }
    finally {
        $store.Close()
    }
}

function New-WinIRDetachedCmsSignature {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ContentPath,

        [Parameter(Mandatory = $true)]
        [string]$SignaturePath,

        [Parameter(Mandatory = $true)]
        [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $resolvedContentPath = [IO.Path]::GetFullPath($ContentPath)
    $resolvedSignaturePath = [IO.Path]::GetFullPath($SignaturePath)
    if (-not (Test-Path -LiteralPath $resolvedContentPath -PathType Leaf)) {
        throw "CMS content file is missing: $resolvedContentPath"
    }
    if (Test-Path -LiteralPath $resolvedSignaturePath) {
        throw "Refusing to overwrite an existing CMS signature: $resolvedSignaturePath"
    }
    if (-not $Certificate.HasPrivateKey) {
        throw 'The CMS signing certificate does not expose a private key.'
    }

    Add-Type -AssemblyName System.Security
    $contentBytes = [IO.File]::ReadAllBytes($resolvedContentPath)
    $contentInfo = New-Object Security.Cryptography.Pkcs.ContentInfo -ArgumentList (,$contentBytes)
    $signedCms = New-Object Security.Cryptography.Pkcs.SignedCms -ArgumentList @($contentInfo, $true)
    $cmsSigner = New-Object Security.Cryptography.Pkcs.CmsSigner -ArgumentList $Certificate
    $cmsSigner.IncludeOption = [Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
    $cmsSigner.SignedAttributes.Add((New-Object Security.Cryptography.Pkcs.Pkcs9SigningTime([DateTime]::UtcNow)))
    $signedCms.ComputeSignature($cmsSigner, $true)
    [IO.File]::WriteAllBytes($resolvedSignaturePath, $signedCms.Encode())

    return [PSCustomObject]@{
        SignaturePath = $resolvedSignaturePath
        SignatureFormat = 'CMS_DETACHED_DER'
        SignerThumbprint = (ConvertTo-WinIRCertificateThumbprint $Certificate.Thumbprint)
        SignerSubject = [string]$Certificate.Subject
        SignerNotBeforeUtc = $Certificate.NotBefore.ToUniversalTime().ToString('o')
        SignerNotAfterUtc = $Certificate.NotAfter.ToUniversalTime().ToString('o')
        SignatureSHA256 = (Get-FileHash -LiteralPath $resolvedSignaturePath -Algorithm SHA256).Hash
    }
}

function Test-WinIRDetachedCmsSignature {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ContentPath,

        [Parameter(Mandatory = $true)]
        [string]$SignaturePath,

        [string[]]$TrustedSignerThumbprint = @(),

        [string[]]$TrustedSignerCertificatePath = @()
    )

    $resolvedContentPath = [IO.Path]::GetFullPath($ContentPath)
    $resolvedSignaturePath = [IO.Path]::GetFullPath($SignaturePath)
    if (-not (Test-Path -LiteralPath $resolvedContentPath -PathType Leaf)) {
        throw "CMS content file is missing: $resolvedContentPath"
    }
    if (-not (Test-Path -LiteralPath $resolvedSignaturePath -PathType Leaf)) {
        throw "Detached CMS signature is missing: $resolvedSignaturePath"
    }
    if ([int64](Get-Item -LiteralPath $resolvedSignaturePath -Force).Length -gt 10MB) {
        throw 'Detached CMS signature exceeds the 10 MiB safety limit.'
    }

    $trustedThumbprints = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($trustedThumbprint in @($TrustedSignerThumbprint)) {
        if (-not [string]::IsNullOrWhiteSpace($trustedThumbprint)) {
            [void]$trustedThumbprints.Add((ConvertTo-WinIRCertificateThumbprint $trustedThumbprint))
        }
    }
    foreach ($certificatePath in @($TrustedSignerCertificatePath)) {
        $resolvedCertificatePath = [IO.Path]::GetFullPath($certificatePath)
        if (-not (Test-Path -LiteralPath $resolvedCertificatePath -PathType Leaf)) {
            throw "Trusted signer certificate is missing: $resolvedCertificatePath"
        }
        $trustedCertificate = New-Object Security.Cryptography.X509Certificates.X509Certificate2($resolvedCertificatePath)
        try {
            [void]$trustedThumbprints.Add((ConvertTo-WinIRCertificateThumbprint $trustedCertificate.Thumbprint))
        }
        finally {
            $trustedCertificate.Dispose()
        }
    }

    Add-Type -AssemblyName System.Security
    $contentBytes = [IO.File]::ReadAllBytes($resolvedContentPath)
    $contentInfo = New-Object Security.Cryptography.Pkcs.ContentInfo -ArgumentList (,$contentBytes)
    $signedCms = New-Object Security.Cryptography.Pkcs.SignedCms -ArgumentList @($contentInfo, $true)
    $signedCms.Decode([IO.File]::ReadAllBytes($resolvedSignaturePath))
    $signedCms.CheckSignature($true)
    if ($signedCms.SignerInfos.Count -ne 1) {
        throw "Expected exactly one CMS signer; found $($signedCms.SignerInfos.Count)."
    }
    $signerInfo = $signedCms.SignerInfos[0]
    $signerCertificate = $signerInfo.Certificate
    if ($null -eq $signerCertificate) {
        throw 'The CMS signature does not carry its signer certificate.'
    }
    $signerThumbprint = ConvertTo-WinIRCertificateThumbprint $signerCertificate.Thumbprint
    $pinnedTrusted = $trustedThumbprints.Contains($signerThumbprint)

    $chainTrusted = $false
    $chainStatus = New-Object 'System.Collections.Generic.List[string]'
    $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
    try {
        $chain.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
        $chain.ChainPolicy.VerificationFlags = [Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag
        $chainTrusted = [bool]$chain.Build($signerCertificate)
        foreach ($status in @($chain.ChainStatus)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$status.Status)) {
                $chainStatus.Add(([string]$status.Status).Trim())
            }
        }
    }
    finally {
        $chain.Dispose()
    }

    $signingTimeUtc = ''
    foreach ($attribute in @($signerInfo.SignedAttributes)) {
        foreach ($attributeValue in @($attribute.Values)) {
            if ($attributeValue -is [Security.Cryptography.Pkcs.Pkcs9SigningTime]) {
                $signingTimeUtc = $attributeValue.SigningTime.ToUniversalTime().ToString('o')
            }
        }
    }
    return [PSCustomObject]@{
        SignatureValid = $true
        SignatureFormat = 'CMS_DETACHED_DER'
        SignerThumbprint = $signerThumbprint
        SignerSubject = [string]$signerCertificate.Subject
        SigningTimeUtc = $signingTimeUtc
        PinnedTrusted = $pinnedTrusted
        ChainTrusted = $chainTrusted
        Trusted = [bool]($pinnedTrusted -or $chainTrusted)
        ChainStatus = $chainStatus.ToArray()
        SignatureSHA256 = (Get-FileHash -LiteralPath $resolvedSignaturePath -Algorithm SHA256).Hash
    }
}

function Test-WinIREvidencePackage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ZipPath,

        [string]$ReceiptPath = '',

        [string]$ZipHashPath = '',

        [string]$ReceiptHashPath = '',

        [string]$ReceiptSignaturePath = '',

        [string[]]$TrustedSignerThumbprint = @(),

        [string[]]$TrustedSignerCertificatePath = @(),

        [switch]$RequireSignedReceipt,

        [switch]$RequirePinnedSigner,

        [switch]$RequireReleaseIdentity
    )

    $resolvedZipPath = [IO.Path]::GetFullPath($ZipPath)
    if (-not (Test-Path -LiteralPath $resolvedZipPath -PathType Leaf)) {
        throw "Evidence ZIP is missing: $resolvedZipPath"
    }
    if ([string]::IsNullOrWhiteSpace($ReceiptPath)) {
        $ReceiptPath = $resolvedZipPath + '.receipt.json'
    }
    if ([string]::IsNullOrWhiteSpace($ZipHashPath)) {
        $ZipHashPath = $resolvedZipPath + '.sha256.txt'
    }
    if ([string]::IsNullOrWhiteSpace($ReceiptHashPath)) {
        $ReceiptHashPath = $ReceiptPath + '.sha256.txt'
    }
    if ([string]::IsNullOrWhiteSpace($ReceiptSignaturePath)) {
        $ReceiptSignaturePath = $ReceiptPath + '.p7s'
    }
    $resolvedReceiptPath = [IO.Path]::GetFullPath($ReceiptPath)
    $resolvedZipHashPath = [IO.Path]::GetFullPath($ZipHashPath)
    $resolvedReceiptHashPath = [IO.Path]::GetFullPath($ReceiptHashPath)
    $resolvedReceiptSignaturePath = [IO.Path]::GetFullPath($ReceiptSignaturePath)

    if (-not (Test-Path -LiteralPath $resolvedReceiptPath -PathType Leaf)) {
        throw "Final receipt is missing: $resolvedReceiptPath"
    }
    if ([int64](Get-Item -LiteralPath $resolvedReceiptPath -Force).Length -gt 10MB) {
        throw 'Final receipt exceeds the 10 MiB safety limit.'
    }

    $zipSidecar = Read-WinIRHashSidecar $resolvedZipHashPath
    if ($zipSidecar.FileName -cne (Split-Path -Leaf $resolvedZipPath)) {
        throw 'ZIP hash sidecar names a different file.'
    }
    $actualZipHash = (Get-FileHash -LiteralPath $resolvedZipPath -Algorithm SHA256).Hash
    if ($actualZipHash -cne $zipSidecar.SHA256) {
        throw 'ZIP SHA-256 does not match its sidecar.'
    }

    $receiptSidecar = Read-WinIRHashSidecar $resolvedReceiptHashPath
    if ($receiptSidecar.FileName -cne (Split-Path -Leaf $resolvedReceiptPath)) {
        throw 'Receipt hash sidecar names a different file.'
    }
    $actualReceiptHash = (Get-FileHash -LiteralPath $resolvedReceiptPath -Algorithm SHA256).Hash
    if ($actualReceiptHash -cne $receiptSidecar.SHA256) {
        throw 'Receipt SHA-256 does not match its sidecar.'
    }

    $receipt = ConvertFrom-WinIRBoundedJson -Text ([IO.File]::ReadAllText($resolvedReceiptPath)) -MaximumCharacters 10485760
    Assert-WinIRTrustedProtocolDocument -Document $receipt -SchemaName 'final-receipt.schema.json' -Context 'final receipt'
    Assert-WinIRObjectProperties $receipt @(
        'schemaVersion',
        'runId',
        'caseId',
        'host',
        'collectorVersion',
        'sourceCommit',
        'generatedUtc',
        'finalStatus',
        'package',
        'authenticity'
    ) 'Final receipt'
    Assert-WinIRObjectProperties $receipt.finalStatus @(
        'AcquisitionStatus',
        'PackageStatus',
        'AuthenticityStatus',
        'OverallStatus',
        'ExitCode'
    ) 'Final receipt status'
    Assert-WinIRObjectProperties $receipt.package @(
        'status',
        'fileName',
        'sizeBytes',
        'sha256',
        'entryCount',
        'coverageJsonSHA256',
        'hashCatalogSHA256'
    ) 'Final receipt package'

    [void](Assert-WinIRProtocolVersion -Component 'FinalReceipt' -Version ([string]$receipt.schemaVersion))
    if ([string]$receipt.package.status -ne 'VERIFIED' -or
        [string]$receipt.finalStatus.PackageStatus -ne 'VERIFIED') {
        throw 'The final receipt does not attest to a verified package.'
    }
    if ([string]$receipt.package.fileName -cne (Split-Path -Leaf $resolvedZipPath)) {
        throw 'The final receipt names a different ZIP.'
    }
    if ([string]$receipt.package.sha256 -cne $actualZipHash) {
        throw 'The final receipt ZIP hash does not match the verified ZIP.'
    }
    if ([int64]$receipt.package.sizeBytes -ne [int64](Get-Item -LiteralPath $resolvedZipPath -Force).Length) {
        throw 'The final receipt ZIP size does not match the verified ZIP.'
    }
    if ($RequireReleaseIdentity -and
        ([string]$receipt.sourceCommit -notmatch '^[A-Fa-f0-9]{40}$')) {
        throw 'The receipt does not contain a release source commit.'
    }

    $declaredSignatureStatus = [string]$receipt.authenticity.receiptSignatureStatus
    $signatureStatus = 'UNSIGNED'
    $signatureVerification = $null
    $warnings = New-Object 'System.Collections.Generic.List[string]'
    if (Test-Path -LiteralPath $resolvedReceiptSignaturePath -PathType Leaf) {
        if ($declaredSignatureStatus -ne 'CMS_DETACHED') {
            throw "A CMS signature exists, but the receipt declares status '$declaredSignatureStatus'."
        }
        $signatureVerification = Test-WinIRDetachedCmsSignature -ContentPath $resolvedReceiptPath -SignaturePath $resolvedReceiptSignaturePath -TrustedSignerThumbprint $TrustedSignerThumbprint -TrustedSignerCertificatePath $TrustedSignerCertificatePath
        if (($null -ne $receipt.authenticity.PSObject.Properties['signatureFile']) -and
            ([string]$receipt.authenticity.signatureFile -cne (Split-Path -Leaf $resolvedReceiptSignaturePath))) {
            throw 'The receipt names a different detached CMS signature file.'
        }
        if (($null -ne $receipt.authenticity.PSObject.Properties['signerThumbprint']) -and
            ((ConvertTo-WinIRCertificateThumbprint ([string]$receipt.authenticity.signerThumbprint)) -cne $signatureVerification.SignerThumbprint)) {
            throw 'The receipt signer thumbprint differs from the CMS signer certificate.'
        }
        if ($signatureVerification.PinnedTrusted) {
            $signatureStatus = 'VALID_CMS_PINNED'
        }
        elseif ($signatureVerification.ChainTrusted) {
            $signatureStatus = 'VALID_CMS_CHAIN_TRUSTED'
        }
        else {
            $signatureStatus = 'VALID_CMS_UNTRUSTED'
            $warnings.Add("The CMS signature is cryptographically valid but its signer is not pinned and does not build to a locally trusted root; thumbprint=$($signatureVerification.SignerThumbprint)")
        }
        if ($RequirePinnedSigner -and (-not $signatureVerification.PinnedTrusted)) {
            throw 'A pinned receipt signer was required, but the CMS signer did not match a supplied trusted thumbprint or certificate.'
        }
        if ($RequireSignedReceipt -and (-not $signatureVerification.Trusted)) {
            throw 'A trusted receipt signature was required, but the CMS signer is neither pinned nor chain-trusted.'
        }
    }
    else {
        if ($declaredSignatureStatus -eq 'CMS_DETACHED') {
            throw 'The receipt declares a detached CMS signature, but the signature file is missing.'
        }
        if ($RequireSignedReceipt -or $RequirePinnedSigner) {
            throw "A trusted receipt signature was required, but no signature file exists; declared status is '$declaredSignatureStatus'."
        }
        $warnings.Add("Receipt authenticity is not cryptographically verified; declared status=$declaredSignatureStatus")
    }

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zipStream = $null
    $archive = $null
    try {
        $zipStream = New-Object IO.FileStream(
            $resolvedZipPath,
            [IO.FileMode]::Open,
            [IO.FileAccess]::Read,
            [IO.FileShare]::Read
        )
        $archive = New-Object IO.Compression.ZipArchive(
            $zipStream,
            [IO.Compression.ZipArchiveMode]::Read,
            $false,
            (New-Object Text.UTF8Encoding($false, $true))
        )
        if ($archive.Entries.Count -gt 250000) {
            throw 'ZIP entry count exceeds the 250,000-entry verifier limit.'
        }
        if ([int]$receipt.package.entryCount -ne $archive.Entries.Count) {
            throw 'ZIP entry count does not match the final receipt.'
        }

        $entryMap = @{}
        $totalUncompressedBytes = [int64]0
        $totalCompressedBytes = [int64]0
        foreach ($entry in $archive.Entries) {
            if (-not (Test-WinIRArchiveEntryName $entry.FullName)) {
                throw "Unsafe or unsupported ZIP entry name: $(ConvertTo-WinIRDiagnosticText ([string]$entry.FullName))"
            }
            $entryKey = $entry.FullName.ToLowerInvariant()
            if ($entryMap.ContainsKey($entryKey)) {
                throw "Duplicate case-insensitive ZIP entry name: $(ConvertTo-WinIRDiagnosticText ([string]$entry.FullName))"
            }
            if ([int64]$entry.Length -gt 2GB) {
                throw "ZIP entry exceeds the 2 GiB verifier limit: $(ConvertTo-WinIRDiagnosticText ([string]$entry.FullName))"
            }
            if (-not (Test-WinIRArchiveExpansion -UncompressedLength ([int64]$entry.Length) -CompressedLength ([int64]$entry.CompressedLength))) {
                throw "ZIP entry exceeds the 1000:1 expansion-ratio safety limit: $(ConvertTo-WinIRDiagnosticText ([string]$entry.FullName))"
            }
            $totalUncompressedBytes += [int64]$entry.Length
            $totalCompressedBytes += [int64]$entry.CompressedLength
            if ($totalUncompressedBytes -gt 64GB) {
                throw 'ZIP uncompressed total exceeds the 64 GiB verifier limit.'
            }
            $entryMap[$entryKey] = $entry
        }
        if (-not (Test-WinIRArchiveExpansion -UncompressedLength $totalUncompressedBytes -CompressedLength $totalCompressedBytes -MaximumRatio 500 -MinimumLengthForRatio 64MB)) {
            throw 'ZIP aggregate exceeds the 500:1 expansion-ratio safety limit.'
        }

        $trustedProtocolFileNames = @(
            'artifact-sets.schema.json', 'capability-matrix.schema.json',
            'candidate-policy.schema.json', 'checkpoint.schema.json',
            'collector-contracts.schema.json', 'coverage.schema.json',
            'event-profile.schema.json', 'event-query-coverage.schema.json',
            'final-receipt.schema.json', 'package.schema.json',
            'protocol-compatibility.schema.json', 'protocol-compatibility-v1.json',
            'sensitive-data-policy.schema.json'
        )
        $requiredEntryNames = @(
            '.winir_checkpoint.json',
            '00_metadata/package.json',
            '00_metadata/capability_matrix.json',
            '00_metadata/collector_contracts.json',
            '00_metadata/coverage.json',
            '00_metadata/artifact_sets.json',
            '00_metadata/policies/candidate-policy.json',
            '00_metadata/policies/sensitive-data-policy.json',
            '00_metadata/sensitive_scope_results.json',
            '00_metadata/policies/event-profile.json',
            '00_metadata/event_query_coverage.json',
            '00_metadata/package_file_hashes.tsv',
            '99_logs/evidence_manifest.tsv'
        ) + @($trustedProtocolFileNames | ForEach-Object { '00_metadata/schemas/' + $_ })
        foreach ($requiredEntryName in $requiredEntryNames) {
            if (-not $entryMap.ContainsKey($requiredEntryName)) {
                throw "Required package entry is missing: $requiredEntryName"
            }
        }

        $catalogEntry = $entryMap['00_metadata/package_file_hashes.tsv']
        $catalogStream = $null
        try {
            $catalogStream = $catalogEntry.Open()
            $catalogHash = Get-WinIRStreamSha256 $catalogStream
        }
        finally {
            if ($null -ne $catalogStream) {
                $catalogStream.Dispose()
            }
        }
        if ($catalogHash -cne ([string]$receipt.package.hashCatalogSHA256).ToUpperInvariant()) {
            throw 'Package hash catalog SHA-256 does not match the final receipt.'
        }

        $catalogText = Read-WinIRZipEntryText $catalogEntry 64MB
        $catalogRows = @($catalogText | ConvertFrom-Csv -Delimiter ([char]9))
        $catalogMap = @{}
        foreach ($catalogRow in $catalogRows) {
            $catalogPropertyNames = @($catalogRow.PSObject.Properties | ForEach-Object { $_.Name })
            if ($catalogPropertyNames.Count -ne 3 -or
                'RelativePath' -cnotin $catalogPropertyNames -or
                'SizeBytes' -cnotin $catalogPropertyNames -or
                'SHA256' -cnotin $catalogPropertyNames) {
                throw 'Package hash catalog has an invalid column contract.'
            }
            $relativePath = ([string]$catalogRow.RelativePath).Replace('\', '/')
            if (-not (Test-WinIRArchiveEntryName $relativePath)) {
                throw "Unsafe path in package hash catalog: $(ConvertTo-WinIRDiagnosticText $relativePath)"
            }
            $catalogKey = $relativePath.ToLowerInvariant()
            if ($catalogMap.ContainsKey($catalogKey)) {
                throw "Duplicate path in package hash catalog: $(ConvertTo-WinIRDiagnosticText $relativePath)"
            }
            if ([string]$catalogRow.SHA256 -notmatch '^[A-Fa-f0-9]{64}$') {
                throw "Invalid SHA-256 in package hash catalog: $(ConvertTo-WinIRDiagnosticText $relativePath)"
            }
            $catalogSize = [int64]0
            if (-not [int64]::TryParse([string]$catalogRow.SizeBytes, [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$catalogSize) -or
                $catalogSize -lt 0 -or $catalogSize -gt 2GB) {
                throw "Invalid size in package hash catalog: $(ConvertTo-WinIRDiagnosticText $relativePath)"
            }
            $catalogRow | Add-Member -NotePropertyName VerifiedSizeBytes -NotePropertyValue $catalogSize
            $catalogMap[$catalogKey] = $catalogRow
        }

        $verifiedEntryHashes = @{}
        foreach ($entryKey in $entryMap.Keys) {
            if ($entryKey -eq '00_metadata/package_file_hashes.tsv') {
                continue
            }
            if (-not $catalogMap.ContainsKey($entryKey)) {
                throw "ZIP entry is absent from the package hash catalog: $(ConvertTo-WinIRDiagnosticText $entryKey)"
            }
            $entry = $entryMap[$entryKey]
            $catalogRow = $catalogMap[$entryKey]
            if ([int64]$catalogRow.VerifiedSizeBytes -ne [int64]$entry.Length) {
                throw "ZIP entry size differs from the package hash catalog: $(ConvertTo-WinIRDiagnosticText ([string]$entry.FullName))"
            }
            $entryStream = $null
            try {
                $entryStream = $entry.Open()
                $entryHash = Get-WinIRStreamSha256 $entryStream
            }
            finally {
                if ($null -ne $entryStream) {
                    $entryStream.Dispose()
                }
            }
            if ($entryHash -cne ([string]$catalogRow.SHA256).ToUpperInvariant()) {
                throw "ZIP entry SHA-256 differs from the package hash catalog: $(ConvertTo-WinIRDiagnosticText ([string]$entry.FullName))"
            }
            $verifiedEntryHashes[$entryKey] = $entryHash
        }
        foreach ($catalogKey in $catalogMap.Keys) {
            if (-not $entryMap.ContainsKey($catalogKey)) {
                throw "Package hash catalog references a missing ZIP entry: $(ConvertTo-WinIRDiagnosticText $catalogKey)"
            }
        }

        foreach ($trustedProtocolFileName in $trustedProtocolFileNames) {
            $trustedProtocolPath = Get-WinIRTrustedProtocolFilePath -Name $trustedProtocolFileName
            $trustedProtocolHash = (Get-FileHash -LiteralPath $trustedProtocolPath -Algorithm SHA256).Hash
            $embeddedProtocolKey = ('00_metadata/schemas/' + $trustedProtocolFileName).ToLowerInvariant()
            if ($verifiedEntryHashes[$embeddedProtocolKey] -cne $trustedProtocolHash) {
                throw "Embedded package protocol file differs from the trusted verifier copy: $trustedProtocolFileName"
            }
        }

        $coverageEntry = $entryMap['00_metadata/coverage.json']
        $coverageStream = $null
        try {
            $coverageStream = $coverageEntry.Open()
            $coverageHash = Get-WinIRStreamSha256 $coverageStream
        }
        finally {
            if ($null -ne $coverageStream) {
                $coverageStream.Dispose()
            }
        }
        if ($coverageHash -cne ([string]$receipt.package.coverageJsonSHA256).ToUpperInvariant()) {
            throw 'coverage.json SHA-256 does not match the final receipt.'
        }
        $coverage = ConvertFrom-WinIRBoundedJson -Text (Read-WinIRZipEntryText $coverageEntry 64MB)
        Assert-WinIRTrustedProtocolDocument -Document $coverage -SchemaName 'coverage.schema.json' -Context 'coverage.json'
        Assert-WinIRObjectProperties $coverage @(
            'schemaVersion',
            'scope',
            'runId',
            'states',
            'sources',
            'objectives'
        ) 'coverage.json'
        [void](Assert-WinIRProtocolVersion -Component 'CoverageLedger' -Version ([string]$coverage.schemaVersion))
        if ([string]$coverage.scope -ne 'AcquisitionPrePackage' -or
            [string]$coverage.runId -ne [string]$receipt.runId) {
            throw 'coverage.json identity does not match the final receipt.'
        }

        $packageDescriptor = ConvertFrom-WinIRBoundedJson -Text (Read-WinIRZipEntryText $entryMap['00_metadata/package.json'] 1MB) -MaximumCharacters 1048576
        Assert-WinIRTrustedProtocolDocument -Document $packageDescriptor -SchemaName 'package.schema.json' -Context 'package.json'
        Assert-WinIRObjectProperties $packageDescriptor @(
            'schemaVersion',
            'packageFormat',
            'runId',
            'collector',
            'statusScopes',
            'paths',
            'policy',
            'sensitiveDataPolicy',
            'eventProfile',
            'integrity'
        ) 'package.json'
        [void](Assert-WinIRProtocolVersion -Component 'PackageDescriptor' -Version ([string]$packageDescriptor.schemaVersion))
        if ([string]$packageDescriptor.packageFormat -ne 'WinIR Evidence Package' -or
            [string]$packageDescriptor.runId -ne [string]$receipt.runId -or
            [string]$packageDescriptor.collector.version -ne [string]$receipt.collectorVersion) {
            throw 'package.json identity does not match the final receipt.'
        }
        Assert-WinIRObjectProperties $packageDescriptor.paths @(
            'checkpoint',
            'capabilityMatrix',
            'collectorContracts',
            'coverage',
            'artifactSets',
            'candidatePolicy',
            'sensitiveDataPolicy',
            'sensitiveScopeResults',
            'eventProfile',
            'eventQueryCoverage',
            'protocolCompatibility',
            'manifest',
            'hashCatalog'
        ) 'package.json paths'
        if ([string]$packageDescriptor.paths.checkpoint -cne '.winir_checkpoint.json') {
            throw 'package.json names an unsupported acquisition-checkpoint path.'
        }
        if ([string]$packageDescriptor.paths.capabilityMatrix -cne '00_Metadata/capability_matrix.json' -or
            [string]$packageDescriptor.paths.collectorContracts -cne '00_Metadata/collector_contracts.json') {
            throw 'package.json names an unsupported capability-matrix or collector-contract path.'
        }
        if ([string]$packageDescriptor.paths.artifactSets -cne '00_Metadata/artifact_sets.json') {
            throw 'package.json names an unsupported artifact-set ledger path.'
        }
        if ([string]$packageDescriptor.paths.candidatePolicy -cne '00_Metadata/Policies/candidate-policy.json') {
            throw 'package.json names an unsupported candidate-policy path.'
        }
        if ([string]$packageDescriptor.paths.sensitiveDataPolicy -cne '00_Metadata/Policies/sensitive-data-policy.json' -or
            [string]$packageDescriptor.paths.sensitiveScopeResults -cne '00_Metadata/sensitive_scope_results.json') {
            throw 'package.json names an unsupported sensitive-data policy or reconciliation path.'
        }
        if ([string]$packageDescriptor.paths.eventProfile -cne '00_Metadata/Policies/event-profile.json' -or
            [string]$packageDescriptor.paths.eventQueryCoverage -cne '00_Metadata/event_query_coverage.json') {
            throw 'package.json names an unsupported event profile or event-query coverage path.'
        }
        if ([string]$packageDescriptor.paths.protocolCompatibility -cne '00_Metadata/Schemas/protocol-compatibility-v1.json') {
            throw 'package.json names an unsupported protocol-compatibility path.'
        }
        $protocolCompatibility = ConvertFrom-WinIRBoundedJson -Text (Read-WinIRZipEntryText $entryMap['00_metadata/schemas/protocol-compatibility-v1.json'] 1MB) -MaximumCharacters 1048576
        Assert-WinIRTrustedProtocolDocument -Document $protocolCompatibility -SchemaName 'protocol-compatibility.schema.json' -Context 'protocol compatibility manifest'
        Assert-WinIRObjectProperties $protocolCompatibility @(
            'schemaVersion',
            'protocolId',
            'compatibilityMode',
            'components',
            'migrationPolicy'
        ) 'protocol compatibility manifest'
        [void](Assert-WinIRProtocolVersion -Component 'ProtocolCompatibilityManifest' -Version ([string]$protocolCompatibility.schemaVersion))
        if ([string]$protocolCompatibility.compatibilityMode -ne 'ExactVersionOnly') {
            throw 'The package requests an unsupported protocol compatibility mode.'
        }
        $compatibilityComponents = @($protocolCompatibility.components)
        foreach ($requiredComponent in @(
            'PackageDescriptor', 'FinalReceipt', 'CoverageLedger', 'ArtifactSets',
            'Checkpoint', 'CapabilityMatrix', 'CollectorContracts',
            'CandidatePolicy', 'SensitiveDataPolicy', 'EventProfile',
            'EventQueryCoverage'
        )) {
            $componentRows = @($compatibilityComponents | Where-Object { [string]$_.component -eq $requiredComponent })
            if ($componentRows.Count -ne 1) {
                throw "Protocol compatibility manifest must declare exactly one $requiredComponent component."
            }
            [void](Assert-WinIRProtocolVersion -Component $requiredComponent -Version ([string]$componentRows[0].writeVersion) -SupportedVersions @($componentRows[0].readVersions))
        }
        $artifactSetDocument = ConvertFrom-WinIRBoundedJson -Text (Read-WinIRZipEntryText $entryMap['00_metadata/artifact_sets.json'] 64MB)
        Assert-WinIRTrustedProtocolDocument -Document $artifactSetDocument -SchemaName 'artifact-sets.schema.json' -Context 'artifact_sets.json'
        Assert-WinIRObjectProperties $artifactSetDocument @(
            'schemaVersion',
            'runId',
            'generatedUtc',
            'sets'
        ) 'artifact_sets.json'
        if ([string]$artifactSetDocument.schemaVersion -ne '1.0.0' -or
            [string]$artifactSetDocument.runId -ne [string]$receipt.runId) {
            throw 'artifact_sets.json identity does not match the final receipt.'
        }
        $capabilityDocument = ConvertFrom-WinIRBoundedJson -Text (Read-WinIRZipEntryText $entryMap['00_metadata/capability_matrix.json'] 16MB) -MaximumCharacters 16777216
        Assert-WinIRTrustedProtocolDocument -Document $capabilityDocument -SchemaName 'capability-matrix.schema.json' -Context 'capability_matrix.json'
        Assert-WinIRObjectProperties $capabilityDocument @(
            'schemaVersion',
            'runId',
            'supportPolicy',
            'capabilities'
        ) 'capability_matrix.json'
        if ([string]$capabilityDocument.schemaVersion -ne '1.0.0' -or
            [string]$capabilityDocument.runId -ne [string]$receipt.runId) {
            throw 'capability_matrix.json identity does not match the final receipt.'
        }
        $contractDocument = ConvertFrom-WinIRBoundedJson -Text (Read-WinIRZipEntryText $entryMap['00_metadata/collector_contracts.json'] 16MB) -MaximumCharacters 16777216
        Assert-WinIRTrustedProtocolDocument -Document $contractDocument -SchemaName 'collector-contracts.schema.json' -Context 'collector_contracts.json'
        Assert-WinIRObjectProperties $contractDocument @(
            'schemaVersion',
            'runId',
            'contracts',
            'plans'
        ) 'collector_contracts.json'
        if ([string]$contractDocument.schemaVersion -ne '1.0.0' -or
            [string]$contractDocument.runId -ne [string]$receipt.runId -or
            @($contractDocument.contracts).Count -eq 0 -or
            @($contractDocument.plans).Count -ne @($contractDocument.contracts).Count) {
            throw 'collector_contracts.json identity or plan cardinality is invalid.'
        }
        $contractIds = @($contractDocument.contracts | ForEach-Object { [string]$_.CollectorId })
        $planIds = @($contractDocument.plans | ForEach-Object { [string]$_.CollectorId })
        if (@($contractIds | Sort-Object -Unique).Count -ne $contractIds.Count -or
            (($contractIds | Sort-Object) -join '|') -cne (($planIds | Sort-Object) -join '|')) {
            throw 'Collector contract IDs are duplicated or do not match plan IDs.'
        }
        $checkpoint = ConvertFrom-WinIRBoundedJson -Text (Read-WinIRZipEntryText $entryMap['.winir_checkpoint.json'] 64MB)
        Assert-WinIRTrustedProtocolDocument -Document $checkpoint -SchemaName 'checkpoint.schema.json' -Context '.winir_checkpoint.json'
        Assert-WinIRObjectProperties $checkpoint @(
            'schemaVersion',
            'runId',
            'configurationHash',
            'sequence',
            'status',
            'currentStage',
            'completedStages',
            'writerOffsets',
            'state'
        ) '.winir_checkpoint.json'
        if ([string]$checkpoint.schemaVersion -ne '1.0.0' -or
            [string]$checkpoint.runId -ne [string]$receipt.runId -or
            [string]$checkpoint.status -ne 'AcquisitionComplete' -or
            (-not [string]::IsNullOrWhiteSpace([string]$checkpoint.currentStage)) -or
            ([string]$checkpoint.configurationHash -notmatch '^[A-Fa-f0-9]{64}$')) {
            throw 'The acquisition checkpoint is not a completed checkpoint for this package.'
        }
        Assert-WinIRObjectProperties $packageDescriptor.policy @(
            'policyId',
            'profile',
            'sha256',
            'signatureStatus',
            'signerThumbprint'
        ) 'package.json policy'
        $candidatePolicyEntry = $entryMap['00_metadata/policies/candidate-policy.json']
        $candidatePolicyStream = $null
        try {
            $candidatePolicyStream = $candidatePolicyEntry.Open()
            $candidatePolicyHash = Get-WinIRStreamSha256 $candidatePolicyStream
        }
        finally {
            if ($null -ne $candidatePolicyStream) {
                $candidatePolicyStream.Dispose()
            }
        }
        if ($candidatePolicyHash -cne ([string]$packageDescriptor.policy.sha256).ToUpperInvariant()) {
            throw 'The candidate policy hash differs from package.json.'
        }
        $candidatePolicy = ConvertFrom-WinIRBoundedJson -Text (Read-WinIRZipEntryText $candidatePolicyEntry 2MB) -MaximumCharacters 2097152
        Assert-WinIRTrustedProtocolDocument -Document $candidatePolicy -SchemaName 'candidate-policy.schema.json' -Context 'candidate policy'
        Assert-WinIRObjectProperties $candidatePolicy @(
            'schemaVersion',
            'policyId',
            'signals',
            'tiers',
            'profiles'
        ) 'candidate policy'
        if ([string]$candidatePolicy.schemaVersion -ne '1.0.0' -or
            [string]$candidatePolicy.policyId -ne [string]$packageDescriptor.policy.policyId) {
            throw 'The candidate policy identity differs from package.json.'
        }
        Assert-WinIRObjectProperties $packageDescriptor.sensitiveDataPolicy @(
            'policyId',
            'sha256',
            'signatureStatus',
            'signerThumbprint'
        ) 'package.json sensitiveDataPolicy'
        $sensitivePolicyEntry = $entryMap['00_metadata/policies/sensitive-data-policy.json']
        $sensitivePolicyStream = $null
        try {
            $sensitivePolicyStream = $sensitivePolicyEntry.Open()
            $sensitivePolicyHash = Get-WinIRStreamSha256 $sensitivePolicyStream
        }
        finally {
            if ($null -ne $sensitivePolicyStream) {
                $sensitivePolicyStream.Dispose()
            }
        }
        if ($sensitivePolicyHash -cne ([string]$packageDescriptor.sensitiveDataPolicy.sha256).ToUpperInvariant()) {
            throw 'The sensitive-data policy hash differs from package.json.'
        }
        $sensitivePolicy = ConvertFrom-WinIRBoundedJson -Text (Read-WinIRZipEntryText $sensitivePolicyEntry 2MB) -MaximumCharacters 2097152
        Assert-WinIRTrustedProtocolDocument -Document $sensitivePolicy -SchemaName 'sensitive-data-policy.schema.json' -Context 'sensitive-data policy'
        Assert-WinIRObjectProperties $sensitivePolicy @(
            'schemaVersion',
            'policyId',
            'rules'
        ) 'sensitive-data policy'
        if ([string]$sensitivePolicy.schemaVersion -ne '1.0.0' -or
            [string]$sensitivePolicy.policyId -ne [string]$packageDescriptor.sensitiveDataPolicy.policyId) {
            throw 'The sensitive-data policy identity differs from package.json.'
        }
        $sensitiveScopeResults = ConvertFrom-WinIRBoundedJson -Text (Read-WinIRZipEntryText $entryMap['00_metadata/sensitive_scope_results.json'] 64MB)
        Assert-WinIRObjectProperties $sensitiveScopeResults @(
            'schemaVersion',
            'runId',
            'policy',
            'scopes'
        ) 'sensitive_scope_results.json'
        if ([string]$sensitiveScopeResults.schemaVersion -ne '1.0.0' -or
            [string]$sensitiveScopeResults.runId -ne [string]$receipt.runId -or
            [string]$sensitiveScopeResults.policy.policyId -ne [string]$packageDescriptor.sensitiveDataPolicy.policyId -or
            [string]$sensitiveScopeResults.policy.sha256 -cne [string]$packageDescriptor.sensitiveDataPolicy.sha256 -or
            @($sensitiveScopeResults.scopes | Where-Object { [string]$_.Outcome -eq 'POLICY_VIOLATION' }).Count -gt 0) {
            throw 'Sensitive-data scope reconciliation is invalid or reports a policy violation.'
        }
        Assert-WinIRObjectProperties $packageDescriptor.eventProfile @(
            'profileId',
            'profile',
            'sha256',
            'signatureStatus',
            'signerThumbprint'
        ) 'package.json eventProfile'
        $eventProfileEntry = $entryMap['00_metadata/policies/event-profile.json']
        $eventProfileStream = $null
        try {
            $eventProfileStream = $eventProfileEntry.Open()
            $eventProfileHash = Get-WinIRStreamSha256 $eventProfileStream
        }
        finally {
            if ($null -ne $eventProfileStream) {
                $eventProfileStream.Dispose()
            }
        }
        if ($eventProfileHash -cne ([string]$packageDescriptor.eventProfile.sha256).ToUpperInvariant()) {
            throw 'The event-profile hash differs from package.json.'
        }
        $eventProfile = ConvertFrom-WinIRBoundedJson -Text (Read-WinIRZipEntryText $eventProfileEntry 4MB) -MaximumCharacters 4194304
        Assert-WinIRTrustedProtocolDocument -Document $eventProfile -SchemaName 'event-profile.schema.json' -Context 'event profile'
        Assert-WinIRObjectProperties $eventProfile @(
            'schemaVersion',
            'profileId',
            'profiles'
        ) 'event profile'
        $selectedEventProfile = $eventProfile.profiles.PSObject.Properties[[string]$packageDescriptor.eventProfile.profile].Value
        if ([string]$eventProfile.schemaVersion -ne '1.0.0' -or
            [string]$eventProfile.profileId -ne [string]$packageDescriptor.eventProfile.profileId -or
            $null -eq $selectedEventProfile) {
            throw 'The selected event-profile identity differs from package.json.'
        }
        $eventQueryCoverage = ConvertFrom-WinIRBoundedJson -Text (Read-WinIRZipEntryText $entryMap['00_metadata/event_query_coverage.json'] 64MB)
        Assert-WinIRTrustedProtocolDocument -Document $eventQueryCoverage -SchemaName 'event-query-coverage.schema.json' -Context 'event_query_coverage.json'
        Assert-WinIRObjectProperties $eventQueryCoverage @(
            'schemaVersion',
            'runId',
            'generatedUtc',
            'profile',
            'queries',
            'attempts'
        ) 'event_query_coverage.json'
        Assert-WinIRObjectProperties $eventQueryCoverage.profile @(
            'profileId',
            'profileName',
            'sha256',
            'configuredQueryCount'
        ) 'event_query_coverage.json profile'
        $configuredEventQueryRows = @($eventQueryCoverage.queries)
        if ([string]$eventQueryCoverage.schemaVersion -ne '1.0.0' -or
            [string]$eventQueryCoverage.runId -ne [string]$receipt.runId -or
            [string]$eventQueryCoverage.profile.profileId -ne [string]$packageDescriptor.eventProfile.profileId -or
            [string]$eventQueryCoverage.profile.profileName -ne [string]$packageDescriptor.eventProfile.profile -or
            [string]$eventQueryCoverage.profile.sha256 -cne [string]$packageDescriptor.eventProfile.sha256 -or
            [int]$eventQueryCoverage.profile.configuredQueryCount -ne $configuredEventQueryRows.Count -or
            $configuredEventQueryRows.Count -eq 0) {
            throw 'Event-query coverage identity or configured query cardinality is invalid.'
        }
        $configuredEventQueryIds = @($configuredEventQueryRows | ForEach-Object { [string]$_.QueryId })
        if (@($configuredEventQueryIds | Sort-Object -Unique).Count -ne $configuredEventQueryIds.Count -or
            @($configuredEventQueryRows | Where-Object {
                ([string]$_.State -notin @('Collected', 'Empty', 'Unavailable', 'Bounded', 'Failed', 'NotApplicable', 'NotRequested')) -or
                ([string]$_.QueryId -notmatch '^[a-z][a-z0-9._-]{2,95}$')
            }).Count -gt 0) {
            throw 'Event-query coverage contains duplicate IDs or invalid terminal states.'
        }
        foreach ($eventQueryAttempt in @($eventQueryCoverage.attempts)) {
            $attemptQueryId = [string]$eventQueryAttempt.QueryId
            $matchingRootCount = @(
                $configuredEventQueryIds | Where-Object {
                    ($attemptQueryId -eq $_) -or
                    $attemptQueryId.StartsWith(($_ + '.'), [StringComparison]::Ordinal)
                }
            ).Count
            if ($matchingRootCount -ne 1 -or
                [string]$eventQueryAttempt.ProfileId -ne [string]$packageDescriptor.eventProfile.profileId -or
                [string]$eventQueryAttempt.ProfileName -ne [string]$packageDescriptor.eventProfile.profile -or
                [string]$eventQueryAttempt.ProfileSHA256 -cne [string]$packageDescriptor.eventProfile.sha256) {
                throw "Event-query attempt is not bound to exactly one configured profile query: $(ConvertTo-WinIRDiagnosticText $attemptQueryId)"
            }
        }

        return [PSCustomObject]@{
            Verified = $true
            ZipPath = $resolvedZipPath
            SHA256 = $actualZipHash
            ReceiptPath = $resolvedReceiptPath
            RunId = [string]$receipt.runId
            CaseId = [string]$receipt.caseId
            HostName = [string]$receipt.host
            CollectorVersion = [string]$receipt.collectorVersion
            SourceCommit = [string]$receipt.sourceCommit
            OverallStatus = [string]$receipt.finalStatus.OverallStatus
            EntryCount = $archive.Entries.Count
            UncompressedBytes = $totalUncompressedBytes
            SignatureStatus = $signatureStatus
            SignatureVerification = $signatureVerification
            Warnings = $warnings.ToArray()
        }
    }
    finally {
        if ($null -ne $archive) {
            $archive.Dispose()
        }
        if ($null -ne $zipStream) {
            $zipStream.Dispose()
        }
    }
}

Export-ModuleMember -Function @(
    'Assert-WinIRProtocolVersion',
    'Get-WinIRStreamSha256',
    'Read-WinIRHashSidecar',
    'Test-WinIRArchiveEntryName',
    'Test-WinIRArchiveEntrySet',
    'Test-WinIRJsonStructuralLimits',
    'ConvertFrom-WinIRBoundedJson',
    'Assert-WinIRTrustedProtocolDocument',
    'Test-WinIRArchiveExpansion',
    'ConvertTo-WinIRCertificateThumbprint',
    'Get-WinIRCertificateByThumbprint',
    'New-WinIRDetachedCmsSignature',
    'Test-WinIRDetachedCmsSignature',
    'Test-WinIREvidencePackage'
)
