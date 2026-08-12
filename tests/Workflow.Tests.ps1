$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$workflowDirectory = Join-Path $repositoryRoot '.github\workflows'

Describe 'GitHub workflow integrity and evidence boundaries' {
    It 'pins every workflow dependency and the Pester test runtime' {
        $workflowFiles = @(Get-ChildItem -LiteralPath $workflowDirectory -File -Filter '*.yml')
        $workflowFiles.Count | Should Be 3
        foreach ($workflowFile in $workflowFiles) {
            $text = [IO.File]::ReadAllText($workflowFile.FullName)
            $usesLines = @([regex]::Matches($text, '(?m)^\s*uses:\s*[^\r\n]+$'))
            $pinnedLines = @([regex]::Matches($text, '(?m)^\s*uses:\s*[^@\s]+@[a-f0-9]{40}(?:\s+#\s*[^\r\n]+)?\s*$'))
            $usesLines.Count | Should BeGreaterThan 0
            $pinnedLines.Count | Should Be $usesLines.Count
        }

        $testRunner = [IO.File]::ReadAllText((Join-Path $repositoryRoot 'tests\Run-Tests.ps1'))
        $testRunner | Should Match '(?m)^\$requiredPesterVersion = \[version\]''3\.4\.0''[ \t\r]*$'
        $testRunner | Should Match '(?s)Get-Module\s+-ListAvailable\s+-Name\s+Pester\s*\|\s*Where-Object\s*\{\s*\$_\.Version\s+-eq\s+\$requiredPesterVersion\s*\}'
        $testRunner | Should Match 'Remove-Module\s+-Name\s+Pester'
        $testRunner | Should Not Match 'Sort-Object\s+Version\s+-Descending'
    }

    It 'uses a keyless default release and only attests where GitHub supports it' {
        $text = [IO.File]::ReadAllText((Join-Path $workflowDirectory 'release.yml'))
        $text | Should Match '(?m)^\s*id-token:\s*write\s*$'
        $text | Should Match '(?m)^\s*attestations:\s*write\s*$'
        $text | Should Match '(?m)^\s*artifact-metadata:\s*write\s*$'
        $text | Should Match '(?m)^\s*environment:\s*winir-release\s*$'
        $text | Should Match 'actions/attest@[a-f0-9]{40}'
        $text | Should Match "(?m)^\s*if:\s*github\.event\.repository\.visibility\s*==\s*'public'\s*$"
        $text | Should Match "(?m)^\s*if:\s*github\.event\.repository\.visibility\s*!=\s*'public'\s*$"
        $text | Should Match 'artifact attestations are unavailable for user-owned private repositories'
        $text | Should Not Match 'attest-build-provenance@'
        $text | Should Match 'Release tags must be annotated tags'
        $text | Should Match 'Optional SSH release tag signature verification failed'
        $text | Should Match 'docs\\V\{0\}_RELEASE_NOTES\.md'
        $text | Should Match 'Release notes are missing'
        $text | Should Not Match 'docs\\V0\.1\.3_RELEASE_NOTES\.md'
        $text | Should Not Match 'WINIR_RELEASE_SSH_KEY'
        $text | Should Not Match 'SshSigningKeyPath'
        $text | Should Not Match 'RequireSshSignature'
        foreach ($subject in @('WinIR-Collector-\*\.zip', 'WinIR-Collector-\*\.ps1', 'WinIR-Collector-\*\.provenance\.json', 'SHA256SUMS')) {
            $text | Should Match $subject
        }
    }

    It 'keeps authorized lab uploads sanitized and sensitive evidence ephemeral' {
        $text = [IO.File]::ReadAllText((Join-Path $workflowDirectory 'platform-matrix.yml'))
        $validateText = [IO.File]::ReadAllText((Join-Path $workflowDirectory 'validate.yml'))
        foreach ($label in @('win10', 'win11', 'server2019', 'server2022', 'server2025')) {
            $text | Should Match ("runner: \[[^\]]*{0}[^\]]*\]" -f $label)
        }
        $text | Should Match '(?m)^\s*if:\s*always\(\)\s*$'
        $text | Should Match 'winir-platform-\$\{\{ matrix\.name \}\}\.json'
        $text | Should Match 'winir-e2e-\$\{\{ matrix\.name \}\}\.json'
        $text | Should Match 'Complete-WinIREndToEndCleanup\.ps1'
        $text | Should Match 'winir-cleanup-\$\{\{ matrix\.name \}\}\.json'
        $text | Should Match 'environment:\s*winir-authorized-lab'
        $text | Should Match 'Test-WinIRPlatform\.ps1[^\r\n]*-SanitizeForSharing'
        $validateText | Should Match 'Test-WinIRPlatform\.ps1[^\r\n]*-SanitizeForSharing'
        $text | Should Not Match 'KeepSensitiveEvidence'
        $text | Should Not Match '(?im)^\s*path:.*\.(zip|evtx|reg|dmp)\s*$'
    }
}
