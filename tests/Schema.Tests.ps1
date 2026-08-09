Describe 'Package protocol schemas' {
    $schemaRoot = Join-Path $PSScriptRoot '..\schemas'
    $schemaFiles = @(
        'analysis-report.schema.json',
        'analysis-rule-pack.schema.json',
        'artifact-sets.schema.json',
        'capability-matrix.schema.json',
        'candidate-policy.schema.json',
        'checkpoint.schema.json',
        'collector-contracts.schema.json',
        'coverage.schema.json',
        'event-profile.schema.json',
        'event-query-coverage.schema.json',
        'final-receipt.schema.json',
        'package.schema.json',
        'protocol-compatibility.schema.json',
        'release-provenance.schema.json',
        'sensitive-data-policy.schema.json'
    )

    foreach ($schemaFile in $schemaFiles) {
        It "parses $schemaFile and declares a stable schema identity" {
            $path = Join-Path $schemaRoot $schemaFile
            $schema = [IO.File]::ReadAllText($path) | ConvertFrom-Json
            $schema.'$schema' | Should Be 'https://json-schema.org/draft/2020-12/schema'
            [string]::IsNullOrWhiteSpace([string]$schema.'$id') | Should Be $false
            $schema.type | Should Be 'object'
            @($schema.required).Count | Should BeGreaterThan 0
        }
    }

    It 'keeps source terminal states identical to the implementation contract' {
        $path = Join-Path $schemaRoot 'coverage.schema.json'
        $schema = [IO.File]::ReadAllText($path) | ConvertFrom-Json
        $states = @($schema.properties.states.items.enum)
        $expected = @(
            'Collected',
            'Empty',
            'Unavailable',
            'Bounded',
            'Failed',
            'NotApplicable',
            'NotRequested'
        )
        (($states | Sort-Object) -join '|') | Should Be (($expected | Sort-Object) -join '|')
    }
}
