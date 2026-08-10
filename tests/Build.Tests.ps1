Describe 'Single-file collector build' {
    It 'embeds core functions, schemas, and source identity without runtime module imports' {
        $buildScript = Join-Path $PSScriptRoot '..\build\Build-WinIRCollector.ps1'
        $outputRoot = Join-Path $TestDrive 'bundle'
        $buildOutput = @(
            & $buildScript -OutputDirectory $outputRoot -AllowDirty |
                Where-Object {
                    ($null -ne $_) -and
                    ($null -ne $_.PSObject.Properties['OutputPath'])
                }
        )
        $buildOutput.Count | Should Be 1
        $bundlePath = $buildOutput[0].OutputPath
        (Test-Path -LiteralPath $bundlePath -PathType Leaf) | Should Be $true

        $tokens = $null
        $parseErrors = $null
        $bundleAst = [Management.Automation.Language.Parser]::ParseFile(
            $bundlePath,
            [ref]$tokens,
            [ref]$parseErrors
        )
        $parseErrors.Count | Should Be 0
        $bundleFunctions = @(
            $bundleAst.FindAll(
                {
                    param($candidateAst)
                    $candidateAst -is [Management.Automation.Language.FunctionDefinitionAst]
                },
                $true
            ) |
                ForEach-Object { $_.Name }
        )
        ($bundleFunctions -contains 'ConvertTo-WinIRProcessArgument') | Should Be $true
        ($bundleFunctions -contains 'Get-WinIRObjectiveStatus') | Should Be $true
        ($bundleFunctions -contains 'Resolve-WinIRCollectionOptions') | Should Be $true
        ($bundleFunctions -contains 'New-WinIRDetachedCmsSignature') | Should Be $true
        ($bundleFunctions -contains 'Get-WinIRFileProvenance') | Should Be $true
        ($bundleFunctions -contains 'Start-WinIRJobProcess') | Should Be $true
        ($bundleFunctions -contains 'Get-WinIRBuiltInCollectorContracts') | Should Be $true
        ($bundleFunctions -contains 'Get-WinIRCapabilityState') | Should Be $true
        ($bundleFunctions -contains 'Test-WinIRSecurityCenterApplicable') | Should Be $true
        ($bundleFunctions -contains 'Get-WinIRHostCapabilityMatrix') | Should Be $true
        ($bundleFunctions -contains 'Get-WinIRProcessSecurityContext') | Should Be $true
        ($bundleFunctions -contains 'Get-WinIRPersistenceReferences') | Should Be $true
        ($bundleFunctions -contains 'Import-WinIREventProfile') | Should Be $true
        ($bundleFunctions -contains 'Resolve-WinIREventQueryCoverage') | Should Be $true
        ($bundleFunctions -contains 'Import-WinIRCandidatePolicy') | Should Be $true
        ($bundleFunctions -contains 'Import-WinIRSensitiveDataPolicy') | Should Be $true

        $bundleText = [IO.File]::ReadAllText($bundlePath)
        $bundleText | Should Not Match 'Required collector core module is missing'
        $bundleText | Should Not Match 'Import-Module\s+\$coreModulePath'
        $bundleText | Should Not Match 'Import-Module\s+\$packagingModulePath'
        $bundleText | Should Not Match 'Import-Module\s+\$evidenceModulePath'
        $bundleText | Should Not Match 'Import-Module\s+\$runtimeModulePath'
        $bundleText | Should Not Match 'Import-Module\s+\$collectorsModulePath'
        $bundleText | Should Not Match 'Import-Module\s+\$capabilityModulePath'
        $bundleText | Should Not Match 'Import-Module\s+\$executionModulePath'
        $bundleText | Should Not Match 'Import-Module\s+\$persistenceParserModulePath'
        $bundleText | Should Not Match 'Import-Module\s+\$eventingModulePath'
        $bundleText | Should Not Match 'Import-Module\s+\$policyModulePath'
        $bundleText | Should Match 'coverage.schema.json'
        $bundleText | Should Match 'candidate-policy-v1.json'
        $bundleText | Should Match 'sensitive-data-policy-v1.json'
        $bundleText | Should Match 'event-profile-v1.json'
        $bundleText | Should Match 'event-query-coverage.schema.json'
        $bundleText | Should Match ([regex]::Escape('[IO.Directory]::CreateDirectory($embeddedSchemaDirectory)'))
        $bundleText | Should Match ([regex]::Escape(($buildOutput[0].SourceCommit)))

        $profileParameter = @(
            $bundleAst.ParamBlock.Parameters |
                Where-Object { $_.Name.VariablePath.UserPath -eq 'CollectionProfile' }
        )
        $profileParameter.Count | Should Be 1
        $profileParameter[0].DefaultValue.Extent.Text | Should Be "'Deep'"
        @(
            $bundleAst.ParamBlock.Parameters |
                Where-Object { $_.Name.VariablePath.UserPath -eq 'IncludeSensitiveArtifacts' }
        ).Count | Should Be 1
    }

    It 'keeps every modular function byte-equivalent and preserves representative behavior' {
        $repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
        $buildScript = Join-Path $repositoryRoot 'build\Build-WinIRCollector.ps1'
        $outputRoot = Join-Path $TestDrive 'equivalence-bundle'
        $buildOutput = @(& $buildScript -OutputDirectory $outputRoot -AllowDirty | Where-Object { $null -ne $_.PSObject.Properties['OutputPath'] })
        $bundlePath = [string]$buildOutput[0].OutputPath

        $tokens = $null
        $parseErrors = $null
        $bundleAst = [Management.Automation.Language.Parser]::ParseFile($bundlePath, [ref]$tokens, [ref]$parseErrors)
        $parseErrors.Count | Should Be 0
        $bundleFunctionAsts = @(
            $bundleAst.FindAll(
                { param($candidateAst) $candidateAst -is [Management.Automation.Language.FunctionDefinitionAst] },
                $true
            )
        )
        $modulePaths = @(
            'src\Core\WinIR.Core.psm1',
            'src\Packaging\WinIR.Package.psm1',
            'src\Evidence\WinIR.Evidence.psm1',
            'src\Runtime\WinIR.Runtime.psm1',
            'src\Collectors\WinIR.Collectors.psm1',
            'src\Capability\WinIR.Capability.psm1',
            'src\Execution\WinIR.Execution.psm1',
            'src\Parsing\WinIR.Persistence.psm1',
            'src\Eventing\WinIR.Eventing.psm1',
            'src\Policy\WinIR.Policy.psm1'
        )
        foreach ($relativeModulePath in $modulePaths) {
            $modulePath = Join-Path $repositoryRoot $relativeModulePath
            $moduleTokens = $null
            $moduleErrors = $null
            $moduleAst = [Management.Automation.Language.Parser]::ParseFile($modulePath, [ref]$moduleTokens, [ref]$moduleErrors)
            $moduleErrors.Count | Should Be 0
            foreach ($sourceFunction in @($moduleAst.FindAll({ param($candidateAst) $candidateAst -is [Management.Automation.Language.FunctionDefinitionAst] }, $true))) {
                $exactMatches = @(
                    $bundleFunctionAsts |
                        Where-Object {
                            ($_.Name -ceq $sourceFunction.Name) -and
                            ($_.Extent.Text -ceq $sourceFunction.Extent.Text)
                        }
                )
                ($exactMatches.Count -ge 1) | Should Be $true
            }
        }

        $coreModulePath = Join-Path $repositoryRoot 'src\Core\WinIR.Core.psm1'
        $coreTokens = $null
        $coreErrors = $null
        $coreAst = [Management.Automation.Language.Parser]::ParseFile($coreModulePath, [ref]$coreTokens, [ref]$coreErrors)
        $coreNames = @(
            $coreAst.FindAll({ param($candidateAst) $candidateAst -is [Management.Automation.Language.FunctionDefinitionAst] }, $true) |
                ForEach-Object { $_.Name } |
                Sort-Object -Unique
        )
        $sourceCoreText = @(
            $coreAst.FindAll({ param($candidateAst) $candidateAst -is [Management.Automation.Language.FunctionDefinitionAst] }, $true) |
                Sort-Object { $_.Extent.StartOffset } |
                ForEach-Object { $_.Extent.Text }
        ) -join [Environment]::NewLine
        $bundleCoreText = @(
            foreach ($coreName in $coreNames) {
                @($bundleFunctionAsts | Where-Object { $_.Name -eq $coreName })[0].Extent.Text
            }
        ) -join [Environment]::NewLine
        $sourceCoreModule = New-Module -ScriptBlock ([scriptblock]::Create($sourceCoreText))
        $bundleCoreModule = New-Module -ScriptBlock ([scriptblock]::Create($bundleCoreText))
        try {
            $arguments = @('', 'plain', 'C:\Path With Space\', 'slashes\\"quote')
            foreach ($argument in $arguments) {
                (& $sourceCoreModule { param($value) ConvertTo-WinIRProcessArgument $value } $argument) | Should Be (& $bundleCoreModule { param($value) ConvertTo-WinIRProcessArgument $value } $argument)
            }
            $sourceStatus = & $sourceCoreModule { Get-WinIRFinalStatus $true $false 'Verified' $true 'Unsigned' }
            $bundleStatus = & $bundleCoreModule { Get-WinIRFinalStatus $true $false 'Verified' $true 'Unsigned' }
            ($sourceStatus | ConvertTo-Json -Compress) | Should Be ($bundleStatus | ConvertTo-Json -Compress)
            $sourceBudget = & $sourceCoreModule { Get-WinIRBudgetCeiling -MaximumBytes 4096 -Category 'Inventory' -CriticalPending $true -CriticalReserveBytes 128 -CommunicationsPending $true -CommunicationsReserveBytes 512 }
            $bundleBudget = & $bundleCoreModule { Get-WinIRBudgetCeiling -MaximumBytes 4096 -Category 'Inventory' -CriticalPending $true -CriticalReserveBytes 128 -CommunicationsPending $true -CommunicationsReserveBytes 512 }
            ($sourceBudget | ConvertTo-Json -Compress) | Should Be ($bundleBudget | ConvertTo-Json -Compress)
        }
        finally {
            Remove-Module $sourceCoreModule -Force
            Remove-Module $bundleCoreModule -Force
        }
    }
}
