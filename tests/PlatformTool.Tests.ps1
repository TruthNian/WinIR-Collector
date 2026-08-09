$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Import-Module (Join-Path $repositoryRoot 'src\Packaging\WinIR.Package.psm1') -Force

Describe 'Read-only Windows platform smoke tool' {
    It 'produces one internally consistent machine-readable support result' {
        $fullOutputPath = Join-Path $TestDrive 'platform-smoke-full.json'
        [void]@(& (Join-Path $repositoryRoot 'tools\Test-WinIRPlatform.ps1') -OutputPath $fullOutputPath)
        $fullDocument = [IO.File]::ReadAllText($fullOutputPath) | ConvertFrom-Json
        $fullDocument.sanitizedForSharing | Should Be $false
        ($null -ne $fullDocument.host.PSObject.Properties['computerName']) | Should Be $true
        ($null -ne $fullDocument.host.PSObject.Properties['manufacturer']) | Should Be $true
        ($null -ne $fullDocument.host.PSObject.Properties['model']) | Should Be $true

        $outputPath = Join-Path $TestDrive 'platform-smoke.json'
        $output = @(& (Join-Path $repositoryRoot 'tools\Test-WinIRPlatform.ps1') -OutputPath $outputPath -SanitizeForSharing)
        (Test-Path -LiteralPath $outputPath -PathType Leaf) | Should Be $true
        $document = [IO.File]::ReadAllText($outputPath) | ConvertFrom-Json
        $document.schemaVersion | Should Be '1.0.0'
        $document.sanitizedForSharing | Should Be $true
        $document.passed | Should Be $true
        $document.support.State | Should Be 'Supported'
        ($null -eq $document.host.PSObject.Properties['computerName']) | Should Be $true
        ($null -eq $document.host.PSObject.Properties['manufacturer']) | Should Be $true
        ($null -eq $document.host.PSObject.Properties['model']) | Should Be $true
        [string]::IsNullOrWhiteSpace([string]$document.host.caption) | Should Be $false
        @($document.capabilities).Count | Should BeGreaterThan 0
        @($document.plans).Count | Should BeGreaterThan 0
        @($document.plans).Count | Should Be @($output[0].plans).Count
        @($document.plans | Where-Object { $_.Requested -eq $false }).Count | Should Be 0
        $capabilityProtocolDocument = [PSCustomObject][ordered]@{
            schemaVersion = '1.0.0'
            runId = 'PLATFORM_SMOKE'
            generatedUtc = [string]$document.observedUtc
            supportPolicy = $document.support
            capabilities = @($document.capabilities)
        }
        { Assert-WinIRTrustedProtocolDocument -Document $capabilityProtocolDocument -SchemaName 'capability-matrix.schema.json' -Context 'platform capability fixture' } | Should Not Throw
    }
}
