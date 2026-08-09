$analysisModulePath = Join-Path $PSScriptRoot '..\src\Analysis\WinIR.Analysis.psm1'
$packageModulePath = Join-Path $PSScriptRoot '..\src\Packaging\WinIR.Package.psm1'
Import-Module $analysisModulePath -Force
Import-Module $packageModulePath -Force

Describe 'Analyst-safe derived previews' {
    It 'neutralizes spreadsheet formulas after leading whitespace or controls' {
        (ConvertTo-WinIRSafePreviewValue '=cmd|'' /C calc''!A0') | Should Match "^'="
        (ConvertTo-WinIRSafePreviewValue '  +SUM(1,1)') | Should Match "^'"
        (ConvertTo-WinIRSafePreviewValue ("`t@SUM(1,1)")) | Should Match "^'<U\+0009>@"
        (ConvertTo-WinIRSafePreviewValue 'https://attacker.invalid/external') | Should Match "^'https://"
    }

    It 'makes terminal controls and bidirectional formatting visible' {
        $value = 'safe' + [char]27 + '[31m' + [char]0x202E + 'exe.txt'
        $safe = ConvertTo-WinIRSafePreviewValue $value
        $safe | Should Match '<U\+001B>'
        $safe | Should Match '<U\+202E>'
        $safe.IndexOf([char]27) | Should Be -1
        $safe.IndexOf([char]0x202E) | Should Be -1
    }

    It 'bounds long fields without losing the fact that truncation occurred' {
        $safe = ConvertTo-WinIRSafePreviewValue ('A' * 10000) 256
        $safe.Length | Should BeLessThan 257
        $safe | Should Match '<TRUNCATED chars=10000>'
    }

    It 'only previews inert, allowlisted structured entries' {
        (Test-WinIRSafePreviewEntryName '05_Persistence/services.csv') | Should Be $true
        (Test-WinIRSafePreviewEntryName '99_Logs/collection_errors.tsv') | Should Be $true
        (Test-WinIRSafePreviewEntryName '05_Persistence/payload.ps1') | Should Be $false
        (Test-WinIRSafePreviewEntryName '08_Execution/suspicious.evidence') | Should Be $false
        (Test-WinIRSafePreviewEntryName '00_Metadata/Policies/event-profile.json') | Should Be $false
    }
}

Describe 'Untrusted archive and parser limits' {
    It 'rejects traversal and case-insensitive path conflicts' {
        (Test-WinIRArchiveEntrySet @('safe/a.txt', 'safe/b.txt')) | Should Be $true
        (Test-WinIRArchiveEntrySet @('../escape.txt')) | Should Be $false
        (Test-WinIRArchiveEntrySet @('safe/Evidence.txt', 'SAFE/evidence.TXT')) | Should Be $false
        (Test-WinIRArchiveEntrySet @('safe/CON.txt')) | Should Be $false
        (Test-WinIRArchiveEntrySet @('safe/trailing.')) | Should Be $false
        (Test-WinIRArchiveEntrySet @('safe/' + ('A' * 256))) | Should Be $false
        (Test-WinIRArchiveEntrySet @('safe/' + [char]0x202E + 'exe.txt')) | Should Be $false
    }

    It 'bounds and removes terminal controls from verifier diagnostics' {
        InModuleScope WinIR.Package {
            $safe = ConvertTo-WinIRDiagnosticText (('A' * 400) + [char]27 + [char]0x202E) 64
            $safe.Length | Should BeLessThan 81
            $safe.IndexOf([char]27) | Should Be -1
            $safe.IndexOf([char]0x202E) | Should Be -1
            $safe | Should Match '\.\.\.\[truncated\]$'
        }
    }

    It 'rejects per-entry and aggregate zip-bomb expansion ratios' {
        (Test-WinIRArchiveExpansion -UncompressedLength 10MB -CompressedLength 1KB) | Should Be $false
        (Test-WinIRArchiveExpansion -UncompressedLength 10MB -CompressedLength 2MB) | Should Be $true
        (Test-WinIRArchiveExpansion -UncompressedLength 1GB -CompressedLength 1MB -MaximumRatio 500 -MinimumLengthForRatio 64MB) | Should Be $false
    }

    It 'accepts escaped JSON delimiters but rejects depth and string bombs before parsing' {
        [void](ConvertFrom-WinIRBoundedJson -Text '{"value":"[{}]\\\""}' -MaximumDepth 2)
        $deepJson = ('[' * 20) + '0' + (']' * 20)
        { ConvertFrom-WinIRBoundedJson -Text $deepJson -MaximumDepth 8 } | Should Throw
        { ConvertFrom-WinIRBoundedJson -Text ('{"value":"' + ('A' * 100) + '"}') -MaximumStringCharacters 32 } | Should Throw
    }
}
