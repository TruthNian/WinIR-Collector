Set-StrictMode -Version 2.0

function ConvertTo-WinIRReleaseProcessArgument {
    param([AllowNull()][string]$Argument)

    if ([string]::IsNullOrEmpty($Argument)) { return '""' }
    if ($Argument -notmatch '[\s"]') { return $Argument }
    $builder = New-Object Text.StringBuilder
    [void]$builder.Append('"')
    $slashes = 0
    foreach ($character in $Argument.ToCharArray()) {
        if ($character -eq '\') { $slashes++; continue }
        if ($character -eq '"') {
            if ($slashes -gt 0) { [void]$builder.Append(('\' * ($slashes * 2))) }
            [void]$builder.Append('\"')
            $slashes = 0
            continue
        }
        if ($slashes -gt 0) { [void]$builder.Append(('\' * $slashes)); $slashes = 0 }
        [void]$builder.Append($character)
    }
    if ($slashes -gt 0) { [void]$builder.Append(('\' * ($slashes * 2))) }
    [void]$builder.Append('"')
    return $builder.ToString()
}

function Invoke-WinIRReleaseNativeProcess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$ArgumentList = @(),
        [string]$StandardInputText = '',
        [AllowNull()][byte[]]$StandardInputBytes = $null,
        [int]$TimeoutSeconds = 60
    )

    $hasByteInput = ($null -ne $StandardInputBytes) -and ($StandardInputBytes.Length -gt 0)
    if ($hasByteInput -and (-not [string]::IsNullOrEmpty($StandardInputText))) {
        throw 'Native release process input must be supplied as text or bytes, not both.'
    }
    [byte[]]$inputBytes = @()
    if ($hasByteInput) {
        $inputBytes = $StandardInputBytes
    }
    elseif (-not [string]::IsNullOrEmpty($StandardInputText)) {
        $inputBytes = (New-Object Text.UTF8Encoding($false)).GetBytes($StandardInputText)
    }

    $startInfo = New-Object Diagnostics.ProcessStartInfo
    $startInfo.FileName = $FilePath
    $startInfo.Arguments = @($ArgumentList | ForEach-Object { ConvertTo-WinIRReleaseProcessArgument $_ }) -join ' '
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.RedirectStandardInput = $true
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $startInfo
    try {
        $originalConsoleInputEncoding = [Console]::InputEncoding
        try {
            # Windows PowerShell constructs redirected standard input while Process.Start runs. A BOM-capable console encoding causes that writer to add a preamble before binary stdin, corrupting the signed payload. Start with a no-BOM encoding and immediately restore the process-wide setting after capturing the writer.
            [Console]::InputEncoding = New-Object Text.UTF8Encoding($false)
            if (-not $process.Start()) { throw "Unable to start native release process: $FilePath" }
            $standardInputWriter = $process.StandardInput
        }
        finally {
            [Console]::InputEncoding = $originalConsoleInputEncoding
        }
        $standardInputStream = $standardInputWriter.BaseStream
        if ($inputBytes.Length -gt 0) {
            $standardInputStream.Write($inputBytes, 0, $inputBytes.Length)
        }
        $standardInputStream.Flush()
        $standardInputWriter.Close()
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try { $process.Kill() } catch { Write-Verbose $_.Exception.Message }
            throw "Native release process timed out after $TimeoutSeconds seconds: $FilePath"
        }
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0) {
            throw "Native release process failed with exit code $($process.ExitCode): $FilePath; $stderr"
        }
        return [PSCustomObject]@{
            ExitCode = $process.ExitCode
            StdOut = $stdout
            StdErr = $stderr
        }
    }
    finally {
        $process.Dispose()
    }
}

function New-WinIRDeterministicZip {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$SourceRoot,
        [Parameter(Mandatory = $true)][string]$ZipPath
    )

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $resolvedRoot = [IO.Path]::GetFullPath($SourceRoot).TrimEnd('\')
    $resolvedZipPath = [IO.Path]::GetFullPath($ZipPath)
    if (-not (Test-Path -LiteralPath $resolvedRoot -PathType Container)) { throw "Release source root is missing: $resolvedRoot" }
    if (Test-Path -LiteralPath $resolvedZipPath) { throw "Refusing to overwrite release ZIP: $resolvedZipPath" }
    $files = @(Get-ChildItem -LiteralPath $resolvedRoot -File -Recurse -Force | Sort-Object FullName)
    if ($files.Count -eq 0) { throw 'Release payload is empty.' }
    $rootPrefix = $resolvedRoot + '\'
    $stream = New-Object IO.FileStream($resolvedZipPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $archive = $null
    try {
        $archive = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Create, $false, (New-Object Text.UTF8Encoding($false, $true)))
        foreach ($file in $files) {
            if (-not $file.FullName.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) { throw "Release file escaped source root: $($file.FullName)" }
            $entryName = $file.FullName.Substring($rootPrefix.Length).Replace('\', '/')
            if (($entryName -match '(^|/)\.\.(/|$)') -or $entryName.StartsWith('/') -or $entryName.Contains([char]0)) { throw "Unsafe release entry name: $entryName" }
            $entry = $archive.CreateEntry($entryName, [IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = [DateTimeOffset]::new(1980, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
            $entryStream = $null
            $sourceStream = $null
            try {
                $entryStream = $entry.Open()
                $sourceStream = New-Object IO.FileStream($file.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
                $sourceStream.CopyTo($entryStream, 1MB)
            }
            finally {
                if ($null -ne $sourceStream) { $sourceStream.Dispose() }
                if ($null -ne $entryStream) { $entryStream.Dispose() }
            }
        }
    }
    finally {
        if ($null -ne $archive) { $archive.Dispose() }
        $stream.Dispose()
    }
    return [PSCustomObject]@{
        Path = $resolvedZipPath
        SizeBytes = [int64](Get-Item -LiteralPath $resolvedZipPath -Force).Length
        SHA256 = (Get-FileHash -LiteralPath $resolvedZipPath -Algorithm SHA256).Hash
        EntryCount = $files.Count
    }
}

function Read-WinIRReleaseHashManifest {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)

    $resolvedPath = [IO.Path]::GetFullPath($Path)
    $item = Get-Item -LiteralPath $resolvedPath -Force -ErrorAction Stop
    if (($item.Length -le 0) -or ($item.Length -gt 1MB)) { throw 'Release hash manifest is empty or oversized.' }
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $names = @{}
    foreach ($line in [IO.File]::ReadAllLines($resolvedPath, (New-Object Text.UTF8Encoding($false, $true)))) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $match = [regex]::Match($line, '^([A-Fa-f0-9]{64}) \*([^\x00-\x1F]+)$')
        if (-not $match.Success) { throw "Invalid release hash-manifest line: $line" }
        $name = $match.Groups[2].Value
        if ([IO.Path]::IsPathRooted($name) -or $name.Contains('/') -or $name.Contains('\') -or $name -in @('.', '..')) { throw "Unsafe file name in release hash manifest: $name" }
        $key = $name.ToLowerInvariant()
        if ($names.ContainsKey($key)) { throw "Duplicate file in release hash manifest: $name" }
        $names[$key] = $true
        $rows.Add([PSCustomObject]@{ FileName = $name; SHA256 = $match.Groups[1].Value.ToUpperInvariant() })
    }
    if ($rows.Count -eq 0) { throw 'Release hash manifest has no rows.' }
    return $rows.ToArray()
}

function New-WinIRSshFileSignature {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$PrivateKeyPath,
        [string]$Namespace = 'winir-release'
    )

    $resolvedPath = [IO.Path]::GetFullPath($Path)
    $resolvedKeyPath = [IO.Path]::GetFullPath($PrivateKeyPath)
    if (-not (Test-Path -LiteralPath $resolvedPath -PathType Leaf)) { throw "Signature input is missing: $resolvedPath" }
    if (-not (Test-Path -LiteralPath $resolvedKeyPath -PathType Leaf)) { throw "SSH private key is missing: $resolvedKeyPath" }
    $signaturePath = $resolvedPath + '.sig'
    if (Test-Path -LiteralPath $signaturePath) { throw "Refusing to overwrite SSH signature: $signaturePath" }
    $sshKeygen = (Get-Command ssh-keygen.exe -ErrorAction Stop).Source
    [void](Invoke-WinIRReleaseNativeProcess -FilePath $sshKeygen -ArgumentList @('-Y', 'sign', '-f', $resolvedKeyPath, '-n', $Namespace, $resolvedPath))
    if (-not (Test-Path -LiteralPath $signaturePath -PathType Leaf)) { throw 'ssh-keygen did not create the expected signature file.' }
    return [PSCustomObject]@{
        Path = $signaturePath
        Namespace = $Namespace
        SHA256 = (Get-FileHash -LiteralPath $signaturePath -Algorithm SHA256).Hash
    }
}

function Test-WinIRSshFileSignature {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$SignaturePath,
        [Parameter(Mandatory = $true)][string]$AllowedSignersPath,
        [Parameter(Mandatory = $true)][string]$SignerIdentity,
        [string]$Namespace = 'winir-release'
    )

    $resolvedPath = [IO.Path]::GetFullPath($Path)
    $resolvedSignaturePath = [IO.Path]::GetFullPath($SignaturePath)
    $resolvedAllowedSignersPath = [IO.Path]::GetFullPath($AllowedSignersPath)
    foreach ($requiredPath in @($resolvedPath, $resolvedSignaturePath, $resolvedAllowedSignersPath)) {
        if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) { throw "SSH verification input is missing: $requiredPath" }
    }
    if ($SignerIdentity -notmatch '^[A-Za-z0-9@._+-]{1,254}$') { throw 'SSH signer identity is invalid.' }
    $sshKeygen = (Get-Command ssh-keygen.exe -ErrorAction Stop).Source
    $contentBytes = [IO.File]::ReadAllBytes($resolvedPath)
    $result = Invoke-WinIRReleaseNativeProcess -FilePath $sshKeygen -ArgumentList @('-Y', 'verify', '-f', $resolvedAllowedSignersPath, '-I', $SignerIdentity, '-n', $Namespace, '-s', $resolvedSignaturePath) -StandardInputBytes $contentBytes
    return [PSCustomObject]@{
        Verified = $true
        Identity = $SignerIdentity
        Namespace = $Namespace
        VerificationOutput = ([string]$result.StdOut).Trim()
        SignatureSHA256 = (Get-FileHash -LiteralPath $resolvedSignaturePath -Algorithm SHA256).Hash
    }
}

function ConvertFrom-WinIRReleaseBoundedJson {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Text,

        [ValidateRange(1, 4194304)]
        [int]$MaximumCharacters = 4194304,

        [ValidateRange(1, 64)]
        [int]$MaximumDepth = 32,

        [ValidateRange(1, 500000)]
        [int]$MaximumStructuralTokens = 250000,

        [ValidateRange(1, 2097152)]
        [int]$MaximumStringCharacters = 1048576
    )

    if ($Text.Length -gt $MaximumCharacters) {
        throw "Release JSON exceeds the $MaximumCharacters-character safety limit."
    }
    $depth = 0
    $structuralTokens = 0
    $stringCharacters = 0
    $inString = $false
    $escaped = $false
    foreach ($character in $Text.ToCharArray()) {
        if ($inString) {
            $stringCharacters++
            if ($stringCharacters -gt $MaximumStringCharacters) {
                throw 'Release JSON contains an oversized string.'
            }
            if ($escaped) { $escaped = $false }
            elseif ($character -eq '\') { $escaped = $true }
            elseif ($character -eq '"') { $inString = $false }
            continue
        }
        if ($character -eq '"') {
            $inString = $true
            $stringCharacters = 0
        }
        elseif (($character -eq '{') -or ($character -eq '[')) {
            $depth++
            $structuralTokens++
            if ($depth -gt $MaximumDepth) { throw 'Release JSON nesting is too deep.' }
        }
        elseif (($character -eq '}') -or ($character -eq ']')) {
            $depth--
            $structuralTokens++
            if ($depth -lt 0) { throw 'Release JSON structural delimiters are unbalanced.' }
        }
        elseif (($character -eq ',') -or ($character -eq ':')) {
            $structuralTokens++
        }
        if ($structuralTokens -gt $MaximumStructuralTokens) {
            throw 'Release JSON contains too many structural tokens.'
        }
    }
    if ($inString -or ($depth -ne 0)) {
        throw 'Release JSON strings or structural delimiters are unbalanced.'
    }
    return ($Text | ConvertFrom-Json)
}

function Assert-WinIRReleaseJsonObjectShape {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowNull()]$Value,
        [Parameter(Mandatory = $true)][string[]]$RequiredProperties,
        [Parameter(Mandatory = $true)][string[]]$AllowedProperties,
        [Parameter(Mandatory = $true)][string]$Context
    )

    if (($null -eq $Value) -or (-not ($Value -is [PSCustomObject]))) {
        throw "$Context must be a JSON object."
    }
    $propertyNames = @($Value.PSObject.Properties | ForEach-Object { $_.Name })
    foreach ($requiredProperty in $RequiredProperties) {
        if ($requiredProperty -cnotin $propertyNames) {
            throw "$Context is missing '$requiredProperty'."
        }
    }
    foreach ($propertyName in $propertyNames) {
        if ($propertyName -cnotin $AllowedProperties) {
            throw "$Context contains an unsupported property '$propertyName'."
        }
    }
}

function Test-WinIRReleaseJsonInteger {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowNull()]$Value)

    return (
        ($Value -is [byte]) -or ($Value -is [sbyte]) -or
        ($Value -is [int16]) -or ($Value -is [uint16]) -or
        ($Value -is [int32]) -or ($Value -is [uint32]) -or
        ($Value -is [int64])
    )
}

function Test-WinIRReleasePortableArchivePath {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.Length -gt 512 -or
        $Path.StartsWith('/') -or $Path.EndsWith('/') -or $Path.Contains('\') -or
        $Path -notmatch '^[A-Za-z0-9._/-]+$' -or $Path -match '(^|/)\.\.(/|$)') {
        return $false
    }
    foreach ($segment in @($Path.Split('/'))) {
        if ([string]::IsNullOrWhiteSpace($segment) -or $segment.Length -gt 128 -or
            $segment -in @('.', '..') -or $segment.EndsWith('.') -or $segment.EndsWith(' ') -or
            $segment -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)') {
            return $false
        }
    }
    return $true
}

function Test-WinIRReleaseBundle {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$ReleaseZipPath,
        [string]$HashManifestPath = '',
        [string]$SignaturePath = '',
        [string]$AllowedSignersPath = '',
        [string]$SignerIdentity = '',
        [switch]$RequireSshSignature,
        [switch]$AllowDirtyBuild
    )

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $resolvedZipPath = [IO.Path]::GetFullPath($ReleaseZipPath)
    if (-not (Test-Path -LiteralPath $resolvedZipPath -PathType Leaf)) { throw "Release ZIP is missing: $resolvedZipPath" }
    if ([string]::IsNullOrWhiteSpace($HashManifestPath)) { $HashManifestPath = Join-Path (Split-Path -Parent $resolvedZipPath) 'SHA256SUMS' }
    if ([string]::IsNullOrWhiteSpace($SignaturePath)) { $SignaturePath = [IO.Path]::GetFullPath($HashManifestPath) + '.sig' }
    $hashRows = @(Read-WinIRReleaseHashManifest $HashManifestPath)
    $zipRows = @($hashRows | Where-Object { $_.FileName -ceq (Split-Path -Leaf $resolvedZipPath) })
    if ($zipRows.Count -ne 1) { throw 'Release hash manifest must name the selected ZIP exactly once.' }
    $zipHash = (Get-FileHash -LiteralPath $resolvedZipPath -Algorithm SHA256).Hash
    if ($zipHash -cne $zipRows[0].SHA256) { throw 'Release ZIP hash differs from SHA256SUMS.' }

    $signatureVerification = $null
    if (Test-Path -LiteralPath $SignaturePath -PathType Leaf) {
        if ([string]::IsNullOrWhiteSpace($AllowedSignersPath) -or [string]::IsNullOrWhiteSpace($SignerIdentity)) {
            if ($RequireSshSignature) { throw 'SSH release verification requires an independently trusted allowed-signers file and signer identity.' }
        }
        else {
            $signatureVerification = Test-WinIRSshFileSignature -Path $HashManifestPath -SignaturePath $SignaturePath -AllowedSignersPath $AllowedSignersPath -SignerIdentity $SignerIdentity
        }
    }
    elseif ($RequireSshSignature) {
        throw 'A trusted SSH release signature was required, but SHA256SUMS.sig is missing.'
    }

    $zipStream = New-Object IO.FileStream($resolvedZipPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $archive = $null
    try {
        $archive = New-Object IO.Compression.ZipArchive($zipStream, [IO.Compression.ZipArchiveMode]::Read, $false, (New-Object Text.UTF8Encoding($false, $true)))
        if (($archive.Entries.Count -le 0) -or ($archive.Entries.Count -gt 10000)) { throw 'Release ZIP entry count is outside the accepted boundary.' }
        $entryMap = @{}
        $totalUncompressedBytes = [int64]0
        foreach ($entry in $archive.Entries) {
            $name = $entry.FullName
            if (-not (Test-WinIRReleasePortableArchivePath $name)) {
                throw "Unsafe release ZIP entry: $name"
            }
            $key = $name.ToLowerInvariant()
            if ($entryMap.ContainsKey($key)) { throw "Duplicate case-insensitive release ZIP entry: $name" }
            if ([int64]$entry.Length -gt 512MB) { throw "Release ZIP entry is oversized: $name" }
            if (([int64]::MaxValue - $totalUncompressedBytes) -lt [int64]$entry.Length) {
                throw 'Release ZIP uncompressed-size accounting overflowed.'
            }
            $totalUncompressedBytes += [int64]$entry.Length
            if ($totalUncompressedBytes -gt 1GB) { throw 'Release ZIP exceeds the 1 GiB total uncompressed boundary.' }
            if ([int64]$entry.Length -ge 1MB) {
                if (([int64]$entry.CompressedLength -le 0) -or
                    (([int64]$entry.Length / [double]$entry.CompressedLength) -gt 1000)) {
                    throw "Release ZIP entry exceeds the accepted compression ratio: $name"
                }
            }
            $entryMap[$key] = $entry
        }
        $provenanceEntries = @($archive.Entries | Where-Object { $_.FullName -match '^WinIR-Collector-v[^/]+/release-provenance\.json$' })
        if ($provenanceEntries.Count -ne 1) { throw 'Release ZIP must contain exactly one root release-provenance.json.' }
        $provenanceEntry = $provenanceEntries[0]
        if ([int64]$provenanceEntry.Length -gt 4MB) { throw 'Release provenance is oversized.' }
        $reader = $null
        try {
            $reader = New-Object IO.StreamReader($provenanceEntry.Open(), (New-Object Text.UTF8Encoding($false, $true)), $true, 65536)
            $provenanceText = $reader.ReadToEnd()
        }
        finally { if ($null -ne $reader) { $reader.Dispose() } }
        $provenance = ConvertFrom-WinIRReleaseBoundedJson -Text $provenanceText
        $rootProperties = @(
            'schemaVersion', 'version', 'tag', 'repository', 'sourceCommit',
            'sourceTree', 'sourceDateUtc', 'dirtyBuild',
            'collectorEmbeddedSourceIdentity', 'builder',
            'reproducibleArchive', 'payloadFiles'
        )
        Assert-WinIRReleaseJsonObjectShape `
            -Value $provenance `
            -RequiredProperties $rootProperties `
            -AllowedProperties $rootProperties `
            -Context 'Release provenance'
        foreach ($stringProperty in @(
            'schemaVersion', 'version', 'tag', 'repository', 'sourceCommit',
            'sourceTree', 'sourceDateUtc', 'collectorEmbeddedSourceIdentity'
        )) {
            if (-not ($provenance.$stringProperty -is [string])) {
                throw "Release provenance '$stringProperty' must be a JSON string."
            }
        }
        $sourceDate = [DateTimeOffset]::MinValue
        if ([string]$provenance.schemaVersion -ne '1.0.0' -or
            [string]$provenance.version -notmatch '^0\.[0-9]+\.[0-9]+$' -or
            [string]$provenance.tag -cne ('v' + [string]$provenance.version) -or
            [string]::IsNullOrWhiteSpace([string]$provenance.repository) -or
            ([string]$provenance.repository).Length -gt 2048 -or
            [string]$provenance.sourceCommit -notmatch '^[A-Fa-f0-9]{40}$' -or
            [string]$provenance.sourceTree -notmatch '^[A-Fa-f0-9]{40}$' -or
            (-not ($provenance.dirtyBuild -is [bool])) -or
            (-not [DateTimeOffset]::TryParse([string]$provenance.sourceDateUtc, [ref]$sourceDate)) -or
            ($sourceDate.Offset -ne [TimeSpan]::Zero)) {
            throw 'Release provenance identity is invalid.'
        }
        if ([bool]$provenance.dirtyBuild -and (-not $AllowDirtyBuild)) { throw 'A dirty development build cannot be accepted as a release.' }
        $expectedEmbeddedCommit = if ([bool]$provenance.dirtyBuild) { [string]$provenance.sourceCommit + '-dirty' } else { [string]$provenance.sourceCommit }
        if ([string]$provenance.collectorEmbeddedSourceIdentity -cne $expectedEmbeddedCommit) {
            throw 'Release provenance embedded collector identity is invalid.'
        }
        $builderProperties = @('path', 'sha256', 'powershellVersion', 'operatingSystem')
        Assert-WinIRReleaseJsonObjectShape -Value $provenance.builder -RequiredProperties $builderProperties -AllowedProperties $builderProperties -Context 'Release provenance builder'
        foreach ($stringProperty in $builderProperties) {
            if (-not ($provenance.builder.$stringProperty -is [string])) {
                throw "Release provenance builder '$stringProperty' must be a JSON string."
            }
        }
        if ([string]$provenance.builder.path -cne 'build/New-WinIRRelease.ps1' -or
            [string]$provenance.builder.sha256 -notmatch '^[A-Fa-f0-9]{64}$' -or
            [string]::IsNullOrWhiteSpace([string]$provenance.builder.powershellVersion) -or
            ([string]$provenance.builder.powershellVersion).Length -gt 128 -or
            [string]::IsNullOrWhiteSpace([string]$provenance.builder.operatingSystem) -or
            ([string]$provenance.builder.operatingSystem).Length -gt 512) {
            throw 'Release provenance builder identity is invalid.'
        }
        $archiveProperties = @('sortedEntries', 'fixedEntryTimestampUtc', 'sourceDateFromCommit')
        Assert-WinIRReleaseJsonObjectShape -Value $provenance.reproducibleArchive -RequiredProperties $archiveProperties -AllowedProperties $archiveProperties -Context 'Release provenance archive policy'
        if (-not ($provenance.reproducibleArchive.sortedEntries -is [bool]) -or
            (-not ($provenance.reproducibleArchive.fixedEntryTimestampUtc -is [string])) -or
            (-not ($provenance.reproducibleArchive.sourceDateFromCommit -is [bool])) -or
            (-not [bool]$provenance.reproducibleArchive.sortedEntries) -or
            [string]$provenance.reproducibleArchive.fixedEntryTimestampUtc -cne '1980-01-01T00:00:00.0000000+00:00' -or
            (-not [bool]$provenance.reproducibleArchive.sourceDateFromCommit)) {
            throw 'Release provenance archive policy is invalid.'
        }
        if (-not ($provenance.payloadFiles -is [array]) -or
            @($provenance.payloadFiles).Count -le 0 -or
            @($provenance.payloadFiles).Count -gt 9999) {
            throw 'Release provenance payloadFiles must be a bounded non-empty JSON array.'
        }
        $rootPrefix = "WinIR-Collector-v$($provenance.version)/"
        if (-not $provenanceEntry.FullName.StartsWith($rootPrefix, [StringComparison]::Ordinal)) { throw 'Release provenance root does not match its version.' }
        $declared = @{}
        $actualEntryHashes = @{}
        foreach ($payloadFile in @($provenance.payloadFiles)) {
            $payloadProperties = @('path', 'sizeBytes', 'sha256')
            Assert-WinIRReleaseJsonObjectShape -Value $payloadFile -RequiredProperties $payloadProperties -AllowedProperties $payloadProperties -Context 'Release provenance payload row'
            if ((-not ($payloadFile.path -is [string])) -or
                (-not (Test-WinIRReleaseJsonInteger $payloadFile.sizeBytes)) -or
                (-not ($payloadFile.sha256 -is [string]))) {
                throw 'Release provenance payload row has an invalid JSON type.'
            }
            $relativePath = [string]$payloadFile.path
            $declaredSize = [int64]$payloadFile.sizeBytes
            if (-not (Test-WinIRReleasePortableArchivePath $relativePath) -or
                [string]$payloadFile.sha256 -notmatch '^[A-Fa-f0-9]{64}$' -or
                $declaredSize -lt 0 -or $declaredSize -gt 512MB) {
                throw "Invalid release provenance file row: $relativePath"
            }
            $entryKey = ($rootPrefix + $relativePath).ToLowerInvariant()
            if ($declared.ContainsKey($entryKey)) { throw "Duplicate release provenance path: $relativePath" }
            if (-not $entryMap.ContainsKey($entryKey)) { throw "Release provenance references a missing entry: $relativePath" }
            $entry = $entryMap[$entryKey]
            if ([int64]$payloadFile.sizeBytes -ne [int64]$entry.Length) { throw "Release entry size differs from provenance: $relativePath" }
            $hash = [Security.Cryptography.SHA256]::Create()
            $entryStream = $null
            try {
                $entryStream = $entry.Open()
                $actualHash = ([BitConverter]::ToString($hash.ComputeHash($entryStream))).Replace('-', '')
            }
            finally {
                if ($null -ne $entryStream) { $entryStream.Dispose() }
                $hash.Dispose()
            }
            if ($actualHash -cne ([string]$payloadFile.sha256).ToUpperInvariant()) { throw "Release entry hash differs from provenance: $relativePath" }
            $declared[$entryKey] = $true
            $actualEntryHashes[$entryKey] = $actualHash
        }
        foreach ($entryKey in $entryMap.Keys) {
            if ($entryKey -eq $provenanceEntry.FullName.ToLowerInvariant()) { continue }
            if (-not $declared.ContainsKey($entryKey)) { throw "Undeclared release ZIP entry: $($entryMap[$entryKey].FullName)" }
        }
        foreach ($requiredRelativePath in @(
            'Invoke-WinIRCollector.ps1',
            'tools/Verify-WinIRPackage.ps1',
            'tools/Analyze-WinIRPackage.ps1',
            'tools/Verify-WinIRRelease.ps1',
            'tools/Test-WinIRPlatform.ps1',
            'tools/Invoke-WinIREndToEndSmoke.ps1',
            'tools/Complete-WinIREndToEndCleanup.ps1',
            'build/Build-WinIRCollector.ps1',
            'build/New-WinIRRelease.ps1',
            'src/Packaging/WinIR.Package.psm1',
            'src/Analysis/WinIR.Analysis.psm1',
            'src/Release/WinIR.Release.psm1',
            'policies/analysis-rules-v1.json',
            'schemas/release-provenance.schema.json',
            'README.md',
            'README.zh-CN.md',
            'CHANGELOG.md',
            'CONTRIBUTING.md',
            'CODE_OF_CONDUCT.md',
            'SECURITY.md',
            'LICENSE',
            'docs/V0.1.3_REQUIREMENTS.md',
            'docs/V0.1.3_ARCHITECTURE.md',
            'docs/V0.1.3_VALIDATION.md',
            'docs/V0.1.3_PUBLICATION_AUDIT.md',
            'docs/V0.1.3_RELEASE_NOTES.md',
            'docs/V0.1.4_VALIDATION.md',
            'docs/V0.1.4_RELEASE_NOTES.md',
            'docs/OPEN_SOURCE_RELEASE_CHECKLIST.md',
            'docs/RELEASE_VERIFICATION.md',
            'schemas/README.md',
            'schemas/COMPATIBILITY.md'
        )) {
            if (-not $declared.ContainsKey(($rootPrefix + $requiredRelativePath).ToLowerInvariant())) { throw "Required release payload is missing: $requiredRelativePath" }
        }
        $builderEntryKey = ($rootPrefix + 'build/New-WinIRRelease.ps1').ToLowerInvariant()
        if ($actualEntryHashes[$builderEntryKey] -cne ([string]$provenance.builder.sha256).ToUpperInvariant()) {
            throw 'Release builder payload differs from its provenance identity.'
        }
        $collectorEntry = $entryMap[($rootPrefix + 'Invoke-WinIRCollector.ps1').ToLowerInvariant()]
        if ([int64]$collectorEntry.Length -gt 32MB) { throw 'Single-file collector exceeds the 32 MiB verification boundary.' }
        $collectorReader = $null
        try {
            $collectorReader = New-Object IO.StreamReader($collectorEntry.Open(), (New-Object Text.UTF8Encoding($true, $true)), $true, 65536)
            $collectorText = $collectorReader.ReadToEnd()
        }
        finally { if ($null -ne $collectorReader) { $collectorReader.Dispose() } }
        if ($collectorText -notmatch [regex]::Escape("`$CollectorVersion = '$($provenance.version)'") -or
            $collectorText -notmatch [regex]::Escape("`$CollectorSourceCommit = '$expectedEmbeddedCommit'")) {
            throw 'Single-file collector identity differs from release provenance.'
        }

        $expectedReleaseFiles = @(
            "WinIR-Collector-v$($provenance.version).zip",
            "WinIR-Collector-v$($provenance.version).ps1",
            "WinIR-Collector-v$($provenance.version).provenance.json"
        )
        if (($hashRows.Count -ne $expectedReleaseFiles.Count) -or
            (@($hashRows | Where-Object { $_.FileName -notin $expectedReleaseFiles }).Count -ne 0)) {
            throw 'SHA256SUMS does not describe the exact release artifact set.'
        }
        $manifestDirectory = [IO.Path]::GetFullPath((Split-Path -Parent ([IO.Path]::GetFullPath($HashManifestPath))))
        foreach ($hashRow in $hashRows) {
            $artifactPath = Join-Path $manifestDirectory $hashRow.FileName
            if (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) {
                throw "A signed release artifact is missing: $($hashRow.FileName)"
            }
            if ((Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash -cne $hashRow.SHA256) {
                throw "A signed release artifact hash differs from SHA256SUMS: $($hashRow.FileName)"
            }
        }
        $externalCollectorPath = Join-Path $manifestDirectory "WinIR-Collector-v$($provenance.version).ps1"
        $externalProvenancePath = Join-Path $manifestDirectory "WinIR-Collector-v$($provenance.version).provenance.json"
        $embeddedCollectorHash = $actualEntryHashes[($rootPrefix + 'Invoke-WinIRCollector.ps1').ToLowerInvariant()]
        if ((Get-FileHash -LiteralPath $externalCollectorPath -Algorithm SHA256).Hash -cne $embeddedCollectorHash) {
            throw 'Standalone collector differs from the collector embedded in the release ZIP.'
        }
        $embeddedProvenanceHash = [Security.Cryptography.SHA256]::Create()
        try {
            $embeddedProvenanceBytes = (New-Object Text.UTF8Encoding($false)).GetBytes($provenanceText)
            $embeddedProvenanceDigest = ([BitConverter]::ToString($embeddedProvenanceHash.ComputeHash($embeddedProvenanceBytes))).Replace('-', '')
        }
        finally { $embeddedProvenanceHash.Dispose() }
        if ((Get-FileHash -LiteralPath $externalProvenancePath -Algorithm SHA256).Hash -cne $embeddedProvenanceDigest) {
            throw 'External release provenance differs from the provenance embedded in the release ZIP.'
        }
        return [PSCustomObject]@{
            Verified = $true
            Version = [string]$provenance.version
            SourceCommit = [string]$provenance.sourceCommit
            SourceTree = [string]$provenance.sourceTree
            DirtyBuild = [bool]$provenance.dirtyBuild
            ZipPath = $resolvedZipPath
            SHA256 = $zipHash
            EntryCount = $archive.Entries.Count
            SignatureVerified = ($null -ne $signatureVerification)
            SignatureVerification = $signatureVerification
        }
    }
    finally {
        if ($null -ne $archive) { $archive.Dispose() }
        $zipStream.Dispose()
    }
}

Export-ModuleMember -Function @(
    'ConvertTo-WinIRReleaseProcessArgument',
    'Invoke-WinIRReleaseNativeProcess',
    'New-WinIRDeterministicZip',
    'Read-WinIRReleaseHashManifest',
    'New-WinIRSshFileSignature',
    'Test-WinIRSshFileSignature',
    'ConvertFrom-WinIRReleaseBoundedJson',
    'Test-WinIRReleaseBundle'
)
