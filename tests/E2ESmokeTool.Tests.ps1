$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))

Describe 'Authorized end-to-end lab smoke harness' {
    It 'is parseable and preserves watchdog, verification, analysis, and cleanup gates' {
        $path = Join-Path $repositoryRoot 'tools\Invoke-WinIREndToEndSmoke.ps1'
        $tokens = $null
        $parseErrors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$parseErrors)
        $parseErrors.Count | Should Be 0
        $text = [IO.File]::ReadAllText($path)
        $text | Should Match 'Start-WinIRJobProcess'
        $text | Should Match 'Stop-WinIRJobProcess'
        $text | Should Match 'Test-WinIREvidencePackage'
        $text | Should Match 'Analyze-WinIRPackage\.ps1'
        $text | Should Match '\.cleanup\.json'
        $text | Should Match 'residualCollectorSnapshotCount'
        $text | Should Match '\$result\.operationFailureCount -eq 0'
        $text | Should Match '\$result\.collectionErrorCount -eq 0'
        $text | Should Match '\$result\.parameterContractErrorCount -eq 0'
        $text | Should Match '\$_.Action -eq ''Create'''
        $text | Should Match '\$_.Result -eq ''Success'''
        $text | Should Match 'Remove-WinIROrphanedShadowsFromLedger'
        $text | Should Match '\$MaxRuntimeMinutes \+ 30'
        $text | Should Match 'AllowSystemVolumeOutput'
        $text | Should Match 'LastCollectorState='
        $text | Should Match 'collectionErrorDiagnostics'
        $text | Should Match 'AffectsCompleteness = \(\[string\]\$_\.AffectsCompleteness -eq ''True''\)'
        $text | Should Match ([regex]::Escape('Remove-Item -LiteralPath $resolvedRunRoot -Recurse'))
        $text | Should Not Match 'Start-Process'
    }

    It 'removes a marker-bound interrupted run and its registration' {
        $cleanupToolPath = Join-Path $repositoryRoot 'tools\Complete-WinIREndToEndCleanup.ps1'
        $tokens = $null
        $parseErrors = $null
        [void][Management.Automation.Language.Parser]::ParseFile($cleanupToolPath, [ref]$tokens, [ref]$parseErrors)
        $parseErrors.Count | Should Be 0

        $workingRoot = Join-Path $TestDrive 'lab-root'
        [void][IO.Directory]::CreateDirectory($workingRoot)
        $nonce = '0123456789abcdef0123456789abcdef'
        $runRoot = Join-Path $workingRoot ('WinIR-E2E-' + $nonce)
        [void][IO.Directory]::CreateDirectory($runRoot)
        [IO.File]::WriteAllText((Join-Path $runRoot '.winir_e2e_smoke'), ('Nonce=' + $nonce), (New-Object Text.ASCIIEncoding))
        [IO.File]::WriteAllText((Join-Path $runRoot 'sensitive-fixture.txt'), 'fixture', (New-Object Text.UTF8Encoding($false)))
        $registrationPath = Join-Path $TestDrive 'e2e-result.json.cleanup.json'
        $registration = [ordered]@{
            schemaVersion = '1.0.0'
            nonce = $nonce
            workingRoot = [IO.Path]::GetFullPath($workingRoot).TrimEnd('\')
            runRoot = [IO.Path]::GetFullPath($runRoot).TrimEnd('\')
        }
        [IO.File]::WriteAllText($registrationPath, (($registration | ConvertTo-Json -Depth 4) + "`n"), (New-Object Text.UTF8Encoding($false)))
        $cleanupResultPath = Join-Path $TestDrive 'cleanup-result.json'
        $outputs = @(& $cleanupToolPath -RegistrationPath $registrationPath -ExpectedWorkingRoot $workingRoot -OutputPath $cleanupResultPath)
        $result = @($outputs | Where-Object { $null -ne $_.PSObject.Properties['passed'] })
        $result.Count | Should Be 1
        $result[0].passed | Should Be $true
        $result[0].markerVerified | Should Be $true
        $result[0].runRootRemoved | Should Be $true
        $result[0].registrationRemoved | Should Be $true
        (Test-Path -LiteralPath $runRoot) | Should Be $false
        (Test-Path -LiteralPath $registrationPath) | Should Be $false
        (Test-Path -LiteralPath $cleanupResultPath -PathType Leaf) | Should Be $true
    }

    It 'preserves a run when its cleanup marker does not match' {
        $cleanupToolPath = Join-Path $repositoryRoot 'tools\Complete-WinIREndToEndCleanup.ps1'
        $workingRoot = Join-Path $TestDrive 'mismatch-lab-root'
        [void][IO.Directory]::CreateDirectory($workingRoot)
        $nonce = 'fedcba9876543210fedcba9876543210'
        $runRoot = Join-Path $workingRoot ('WinIR-E2E-' + $nonce)
        [void][IO.Directory]::CreateDirectory($runRoot)
        [IO.File]::WriteAllText((Join-Path $runRoot '.winir_e2e_smoke'), 'Nonce=wrong', (New-Object Text.ASCIIEncoding))
        $registrationPath = Join-Path $TestDrive 'mismatch.cleanup.json'
        $registration = [ordered]@{
            schemaVersion = '1.0.0'
            nonce = $nonce
            workingRoot = [IO.Path]::GetFullPath($workingRoot).TrimEnd('\')
            runRoot = [IO.Path]::GetFullPath($runRoot).TrimEnd('\')
        }
        [IO.File]::WriteAllText($registrationPath, ($registration | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))
        { & $cleanupToolPath -RegistrationPath $registrationPath -ExpectedWorkingRoot $workingRoot } | Should Throw
        (Test-Path -LiteralPath $runRoot -PathType Container) | Should Be $true
        (Test-Path -LiteralPath $registrationPath -PathType Leaf) | Should Be $true
    }
}
