Set-StrictMode -Version 2.0

function Initialize-WinIRCommandLineParserType {
    if ($null -ne ('WinIRCollector.Native.CommandLineParser' -as [type])) {
        return
    }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace WinIRCollector.Native
{
    public static class CommandLineParser
    {
        [DllImport("shell32.dll", SetLastError = true)]
        private static extern IntPtr CommandLineToArgvW(
            [MarshalAs(UnmanagedType.LPWStr)] string commandLine,
            out int argumentCount);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr memory);

        public static string[] Parse(string commandLine)
        {
            int count;
            IntPtr argv = CommandLineToArgvW(commandLine, out count);
            if (argv == IntPtr.Zero)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            try
            {
                string[] result = new string[count];
                for (int index = 0; index < count; index++)
                {
                    IntPtr value = Marshal.ReadIntPtr(argv, index * IntPtr.Size);
                    result[index] = Marshal.PtrToStringUni(value);
                }
                return result;
            }
            finally
            {
                LocalFree(argv);
            }
        }
    }
}
'@
}

function Split-WinIRWindowsCommandLine {
    [CmdletBinding()]
    param([AllowEmptyString()][string]$CommandLine)

    if ([string]::IsNullOrWhiteSpace($CommandLine)) {
        return @()
    }
    Initialize-WinIRCommandLineParserType
    return @([WinIRCollector.Native.CommandLineParser]::Parse($CommandLine))
}

function Get-WinIRPersistenceTextHash {
    param([string]$Text)

    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes([string]$Text)
        return ([BitConverter]::ToString($sha256.ComputeHash($bytes))).Replace('-', '')
    }
    finally {
        $sha256.Dispose()
    }
}

function Resolve-WinIRPersistencePath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value,
        [string]$WorkingDirectory = '',
        [string]$SystemRoot = $env:SystemRoot
    )

    if ([string]::IsNullOrWhiteSpace($Value)) {
        return ''
    }
    try {
        $candidate = [Environment]::ExpandEnvironmentVariables(
            $Value.Trim().Trim([char[]]@('"', "'", ' ', "`t", ',', ';', '(', ')'))
        )
        if ($candidate -match '^\\\?\?\\([A-Za-z]:\\.*)$' -or
            $candidate -match '^\\\?\\([A-Za-z]:\\.*)$') {
            $candidate = $Matches[1]
        }
        elseif ($candidate -match '^(?i:\\SystemRoot\\)(.*)$' -or
            $candidate -match '^(?i:SystemRoot\\)(.*)$') {
            $candidate = Join-Path $SystemRoot $Matches[1]
        }
        if ([IO.Path]::IsPathRooted($candidate)) {
            return [IO.Path]::GetFullPath($candidate)
        }
        if (-not [string]::IsNullOrWhiteSpace($WorkingDirectory)) {
            $expandedWorkingDirectory = [Environment]::ExpandEnvironmentVariables($WorkingDirectory.Trim('"'))
            if ([IO.Path]::IsPathRooted($expandedWorkingDirectory)) {
                return [IO.Path]::GetFullPath((Join-Path $expandedWorkingDirectory $candidate))
            }
        }
        if ($candidate -match '^[A-Za-z0-9._-]+\.(exe|dll|sys|com|scr|cpl)$') {
            return [IO.Path]::GetFullPath((Join-Path (Join-Path $SystemRoot 'System32') $candidate))
        }
    }
    catch {
        return ''
    }
    return ''
}

function Split-WinIRShellSegments {
    param([string]$Text)

    $segments = New-Object 'System.Collections.Generic.List[string]'
    $builder = New-Object Text.StringBuilder
    $quote = [char]0
    $escaped = $false
    for ($index = 0; $index -lt $Text.Length; $index++) {
        $character = $Text[$index]
        if ($escaped) {
            [void]$builder.Append($character)
            $escaped = $false
            continue
        }
        if ($character -eq '^') {
            [void]$builder.Append($character)
            $escaped = $true
            continue
        }
        if (($character -eq '"') -or ($character -eq "'")) {
            if ($quote -eq [char]0) { $quote = $character }
            elseif ($quote -eq $character) { $quote = [char]0 }
            [void]$builder.Append($character)
            continue
        }
        if (($quote -eq [char]0) -and ($character -in @('&', '|'))) {
            $segment = $builder.ToString().Trim()
            if (-not [string]::IsNullOrWhiteSpace($segment)) { $segments.Add($segment) }
            [void]$builder.Clear()
            if (($index + 1 -lt $Text.Length) -and ($Text[$index + 1] -eq $character)) { $index++ }
            continue
        }
        [void]$builder.Append($character)
    }
    $last = $builder.ToString().Trim()
    if (-not [string]::IsNullOrWhiteSpace($last)) { $segments.Add($last) }
    return $segments.ToArray()
}

function Get-WinIRLiteralPersistenceTokens {
    param([string]$Text)

    $tokens = New-Object 'System.Collections.Generic.List[string]'
    $extensionPattern = '(?i)\.(?:exe|dll|sys|com|scr|cpl|msi|msp|msix|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|url|jar|py|ahk|xsl|sct)(?:,[-A-Za-z0-9_@?]+)?$'
    foreach ($quotedMatch in [regex]::Matches($Text, '"([^"\r\n]{1,32768})"|''([^''\r\n]{1,32768})''')) {
        $value = if ($quotedMatch.Groups[1].Success) { $quotedMatch.Groups[1].Value } else { $quotedMatch.Groups[2].Value }
        if ($value -match $extensionPattern) { $tokens.Add($value) }
    }
    $pathPattern = '(?i)(?:\\\?\?\\|\\\?\\)?[A-Z]:\\[^"''<>\r\n|&]{1,32768}?\.(?:exe|dll|sys|com|scr|cpl|msi|msp|msix|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|url|jar|py|ahk|xsl|sct)(?=\s|[,"''|&<>]|$)'
    foreach ($match in [regex]::Matches($Text, $pathPattern)) { $tokens.Add($match.Value) }
    $systemRootPattern = '(?i)(?:%SystemRoot%|\\SystemRoot|SystemRoot)\\[^"''<>\r\n|&]{1,32768}?\.(?:exe|dll|sys|com|scr|cpl)(?=\s|[,"''|&<>]|$)'
    foreach ($match in [regex]::Matches($Text, $systemRootPattern)) { $tokens.Add($match.Value) }
    return @($tokens | Select-Object -Unique)
}

function Get-WinIRPersistenceReferences {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$CommandLine,
        [string]$WorkingDirectory = '',
        [ValidateSet('ServiceImage', 'ServiceDll', 'DriverImage', 'StartupCommand', 'ScheduledTask', 'WmiCommandConsumer', 'WmiScriptConsumer', 'Unknown')]
        [string]$SourceKind = 'Unknown',
        [string]$Source = '',
        [string]$SystemRoot = $env:SystemRoot,
        [ValidateRange(0, 8)][int]$RecursionDepth = 0
    )

    $rows = New-Object 'System.Collections.Generic.List[object]'
    $seen = @{}
    function Add-ReferenceRow {
        param(
            [string]$ReferenceType,
            [string]$Role,
            [string]$RawValue,
            [string]$NormalizedPath = '',
            [string]$Interpreter = '',
            [string]$ExtractionRule = '',
            [string]$Confidence = 'High',
            [bool]$Fileless = $false,
            [bool]$Remote = $false,
            [int]$ArgumentIndex = -1,
            [string]$Notes = ''
        )
        $key = ('{0}|{1}|{2}|{3}' -f $ReferenceType, $Role, $RawValue, $NormalizedPath).ToLowerInvariant()
        if ($seen.ContainsKey($key)) { return }
        $seen[$key] = $true
        $identityText = '{0}|{1}|{2}|{3}|{4}' -f $SourceKind, $Source, $ReferenceType, $Role, $key
        $rows.Add([PSCustomObject]@{
            SchemaVersion = '1.0.0'
            ReferenceId = 'pref-' + (Get-WinIRPersistenceTextHash $identityText).Substring(0, 24).ToLowerInvariant()
            Source = $Source
            SourceKind = $SourceKind
            CommandLine = $CommandLine
            WorkingDirectory = $WorkingDirectory
            ReferenceType = $ReferenceType
            Role = $Role
            RawValue = $RawValue
            NormalizedPath = $NormalizedPath
            Interpreter = $Interpreter
            ArgumentIndex = $ArgumentIndex
            ExtractionRule = $ExtractionRule
            Confidence = $Confidence
            Fileless = $Fileless
            Remote = $Remote
            Exists = if ([string]::IsNullOrWhiteSpace($NormalizedPath)) { $false } else { Test-Path -LiteralPath $NormalizedPath -PathType Leaf }
            Notes = $Notes
        })
    }

    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return @() }
    $expanded = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    $arguments = @(Split-WinIRWindowsCommandLine $expanded)
    if ($arguments.Count -eq 0) { return @() }
    $imageToken = [string]$arguments[0]
    $imagePath = Resolve-WinIRPersistencePath $imageToken $WorkingDirectory $SystemRoot
    $imageName = if ($SourceKind -eq 'WmiScriptConsumer') {
        'wmi-script'
    }
    else {
        try {
            if (-not [string]::IsNullOrWhiteSpace($imagePath)) { [IO.Path]::GetFileName($imagePath) } else { [IO.Path]::GetFileName($imageToken) }
        }
        catch {
            ''
        }
    }
    $imageName = $imageName.ToLowerInvariant()
    if (-not [string]::IsNullOrWhiteSpace($imagePath)) {
        Add-ReferenceRow 'LocalFile' 'PrimaryExecutable' $imageToken $imagePath $imageName 'CommandLineToArgvW[0]' 'High' $false $false 0
    }

    if (($SourceKind -eq 'ServiceImage') -and (-not $expanded.StartsWith('"')) -and
        ($expanded -match '^(?<path>[A-Za-z]:\\.+?\.exe)(?:\s|$)')) {
        $intended = [string]$Matches['path']
        $pathParts = @($intended -split ' ')
        if ($pathParts.Count -gt 1) {
            for ($partIndex = 1; $partIndex -lt $pathParts.Count; $partIndex++) {
                $ambiguousRaw = (($pathParts[0..($partIndex - 1)] -join ' ') + '.exe')
                $ambiguousPath = Resolve-WinIRPersistencePath $ambiguousRaw $WorkingDirectory $SystemRoot
                Add-ReferenceRow 'LocalFile' 'UnquotedServicePathCandidate' $ambiguousRaw $ambiguousPath $imageName 'UnquotedServicePathPrefix' 'Medium' $false $false -1 'Windows may resolve this prefix before the intended image path.'
            }
        }
    }

    for ($index = 1; $index -lt $arguments.Count; $index++) {
        $token = [string]$arguments[$index]
        if ($token -match '^(?i:https?|ftp|file)://') {
            Add-ReferenceRow 'RemoteUrl' 'Argument' $token '' $imageName 'StructuredArgument' 'High' $true $true $index
            continue
        }
        $pathToken = $token
        if ($imageName -eq 'rundll32.exe' -and $index -eq 1) { $pathToken = ($token -split ',', 2)[0] }
        if ($token -match '^(?i:/i:)(.+)$') { $pathToken = $Matches[1].Trim('"') }
        if ($pathToken -match '^(?i:https?|ftp|file)://') {
            Add-ReferenceRow 'RemoteUrl' 'Payload' $pathToken '' $imageName 'StructuredProtocolArgument' 'High' $true $true $index
            continue
        }
        $path = Resolve-WinIRPersistencePath $pathToken $WorkingDirectory $SystemRoot
        if (-not [string]::IsNullOrWhiteSpace($path) -and
            ([IO.Path]::GetExtension($path) -match '^(?i:\.exe|\.dll|\.sys|\.com|\.scr|\.cpl|\.msi|\.msp|\.msix|\.bat|\.cmd|\.ps1|\.vbs|\.vbe|\.js|\.jse|\.wsf|\.hta|\.lnk|\.url|\.jar|\.py|\.ahk|\.xsl|\.sct)$')) {
            $role = if ($imageName -in @('rundll32.exe', 'regsvr32.exe', 'msiexec.exe', 'mshta.exe', 'wscript.exe', 'cscript.exe', 'powershell.exe', 'pwsh.exe')) { 'Payload' } else { 'ArgumentFile' }
            Add-ReferenceRow 'LocalFile' $role $pathToken $path $imageName 'StructuredArgument' 'High' $false $false $index
        }
    }

    foreach ($literalToken in @(Get-WinIRLiteralPersistenceTokens $expanded)) {
        $literalPath = Resolve-WinIRPersistencePath (($literalToken -split ',', 2)[0]) $WorkingDirectory $SystemRoot
        if (-not [string]::IsNullOrWhiteSpace($literalPath)) {
            Add-ReferenceRow 'LocalFile' 'EmbeddedLiteral' $literalToken $literalPath $imageName 'BoundedLiteralExtraction' 'Medium'
        }
    }

    if ($SourceKind -eq 'WmiScriptConsumer') {
        Add-ReferenceRow 'InlineScript' 'WmiScriptBody' ('SHA256:' + (Get-WinIRPersistenceTextHash $expanded)) '' 'WMI' 'WmiActiveScriptConsumer' 'High' $true $false -1 ('ScriptLength=' + $expanded.Length)
    }

    if (($RecursionDepth -lt 8) -and ($imageName -in @('cmd.exe', 'cmd'))) {
        $switchIndex = -1
        for ($index = 1; $index -lt $arguments.Count; $index++) {
            if ([string]$arguments[$index] -match '^(?i:/c|/k)$') { $switchIndex = $index; break }
        }
        if ($switchIndex -ge 0 -and ($switchIndex + 1 -lt $arguments.Count)) {
            $innerText = @($arguments[($switchIndex + 1)..($arguments.Count - 1)]) -join ' '
            foreach ($segment in @(Split-WinIRShellSegments $innerText)) {
                foreach ($innerRow in @(Get-WinIRPersistenceReferences -CommandLine $segment -WorkingDirectory $WorkingDirectory -SourceKind $SourceKind -Source $Source -SystemRoot $SystemRoot -RecursionDepth ($RecursionDepth + 1))) {
                    $innerKey = ([string]$innerRow.ReferenceId + '|cmd').ToLowerInvariant()
                    if (-not $seen.ContainsKey($innerKey)) { $seen[$innerKey] = $true; $rows.Add($innerRow) }
                }
            }
        }
    }

    if (($RecursionDepth -lt 8) -and ($imageName -in @('powershell.exe', 'powershell', 'pwsh.exe', 'pwsh'))) {
        for ($index = 1; $index -lt $arguments.Count; $index++) {
            $switch = [string]$arguments[$index]
            if (($switch -match '^(?i:-e|-enc|-encodedcommand)$') -and ($index + 1 -lt $arguments.Count)) {
                $encoded = [string]$arguments[$index + 1]
                try {
                    $decodedBytes = [Convert]::FromBase64String($encoded)
                    if ($decodedBytes.Length -gt 1MB) { throw 'Decoded command exceeds 1 MiB.' }
                    $decoded = [Text.Encoding]::Unicode.GetString($decodedBytes)
                    Add-ReferenceRow 'EncodedCommand' 'PowerShellEncodedCommand' ('SHA256:' + (Get-WinIRPersistenceTextHash $decoded)) '' $imageName 'PowerShellEncodedCommand' 'High' $true $false ($index + 1) ('DecodedLength=' + $decoded.Length)
                    foreach ($literalToken in @(Get-WinIRLiteralPersistenceTokens $decoded)) {
                        $literalPath = Resolve-WinIRPersistencePath $literalToken $WorkingDirectory $SystemRoot
                        if (-not [string]::IsNullOrWhiteSpace($literalPath)) {
                            Add-ReferenceRow 'LocalFile' 'DecodedScriptLiteral' $literalToken $literalPath $imageName 'PowerShellEncodedCommandLiteral' 'Medium'
                        }
                    }
                }
                catch {
                    Add-ReferenceRow 'EncodedCommand' 'PowerShellEncodedCommand' ('SHA256:' + (Get-WinIRPersistenceTextHash $encoded)) '' $imageName 'PowerShellEncodedCommandInvalid' 'Low' $true $false ($index + 1) $_.Exception.Message
                }
            }
            elseif (($switch -match '^(?i:-c|-command)$') -and ($index + 1 -lt $arguments.Count)) {
                $inline = @($arguments[($index + 1)..($arguments.Count - 1)]) -join ' '
                Add-ReferenceRow 'InlineScript' 'PowerShellCommand' ('SHA256:' + (Get-WinIRPersistenceTextHash $inline)) '' $imageName 'PowerShellCommand' 'High' $true $false ($index + 1) ('ScriptLength=' + $inline.Length)
                foreach ($literalToken in @(Get-WinIRLiteralPersistenceTokens $inline)) {
                    $literalPath = Resolve-WinIRPersistencePath $literalToken $WorkingDirectory $SystemRoot
                    if (-not [string]::IsNullOrWhiteSpace($literalPath)) {
                        Add-ReferenceRow 'LocalFile' 'InlineScriptLiteral' $literalToken $literalPath $imageName 'PowerShellCommandLiteral' 'Medium'
                    }
                }
                break
            }
        }
    }

    if ($imageName -in @('mshta.exe', 'regsvr32.exe', 'rundll32.exe', 'wmic.exe', 'msbuild.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe')) {
        foreach ($token in $arguments) {
            if ([string]$token -match '^(?i:javascript:|vbscript:|about:|script:)') {
                Add-ReferenceRow 'InlineScript' 'LolbinInlinePayload' ('SHA256:' + (Get-WinIRPersistenceTextHash ([string]$token))) '' $imageName 'LolbinProtocolPayload' 'High' $true
            }
            elseif ([string]$token -match '^(?i:https?|ftp)://') {
                Add-ReferenceRow 'RemoteUrl' 'LolbinRemotePayload' ([string]$token) '' $imageName 'LolbinRemoteArgument' 'High' $true $true
            }
        }
    }

    $deduplicatedRows = New-Object 'System.Collections.Generic.List[object]'
    $deduplicatedKeys = @{}
    foreach ($row in $rows) {
        $deduplicatedKey = ('{0}|{1}|{2}|{3}' -f $row.ReferenceType, $row.Role, $row.RawValue, $row.NormalizedPath).ToLowerInvariant()
        if (-not $deduplicatedKeys.ContainsKey($deduplicatedKey)) {
            $deduplicatedKeys[$deduplicatedKey] = $true
            $deduplicatedRows.Add($row)
        }
    }
    return $deduplicatedRows.ToArray()
}

Export-ModuleMember -Function @(
    'Split-WinIRWindowsCommandLine',
    'Resolve-WinIRPersistencePath',
    'Split-WinIRShellSegments',
    'Get-WinIRLiteralPersistenceTokens',
    'Get-WinIRPersistenceReferences'
)
