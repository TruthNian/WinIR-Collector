$modulePath = Join-Path $PSScriptRoot '..\src\Core\WinIR.Core.psm1'
Import-Module $modulePath -Force

if ($null -eq ('WinIRCollector.Tests.CommandLine' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace WinIRCollector.Tests {
    public static class CommandLine {
        [DllImport("shell32.dll", SetLastError = true)]
        private static extern IntPtr CommandLineToArgvW(
            [MarshalAs(UnmanagedType.LPWStr)] string commandLine,
            out int argumentCount);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr memory);

        public static string[] Parse(string commandLine) {
            int count;
            IntPtr argv = CommandLineToArgvW(commandLine, out count);
            if (argv == IntPtr.Zero)
                throw new System.ComponentModel.Win32Exception();
            try {
                var result = new List<string>();
                for (int i = 0; i < count; i++) {
                    IntPtr value = Marshal.ReadIntPtr(argv, i * IntPtr.Size);
                    result.Add(Marshal.PtrToStringUni(value));
                }
                return result.ToArray();
            }
            finally {
                LocalFree(argv);
            }
        }
    }
}
'@ -Language CSharp
}

function Test-ArgumentRoundTrip {
    param([string[]]$Arguments)

    $encoded = @($Arguments | ForEach-Object { ConvertTo-WinIRProcessArgument $_ })
    $parsed = @([WinIRCollector.Tests.CommandLine]::Parse(('collector.exe ' + ($encoded -join ' '))))
    $actual = if ($parsed.Count -gt 1) { @($parsed[1..($parsed.Count - 1)]) } else { @() }
    return (($Arguments -join [char]0x1f) -ceq ($actual -join [char]0x1f))
}

Describe 'Resolve-WinIRCollectionOptions' {
    It 'uses the most comprehensive non-sensitive profile by default' {
        $options = Resolve-WinIRCollectionOptions
        $options.CollectionProfile | Should Be 'Deep'
        $options.IncludeSensitiveArtifacts | Should Be $false
        $options.IncludeSensitiveRegistryHives | Should Be $false
        $options.IncludeMessagingArtifacts | Should Be $false
        $options.IncludeSensitiveMessagingData | Should Be $false
    }

    It 'enables every built-in sensitive scope with one umbrella switch' {
        $options = Resolve-WinIRCollectionOptions -IncludeSensitiveArtifacts $true
        $options.IncludeSensitiveArtifacts | Should Be $true
        $options.IncludeSensitiveRegistryHives | Should Be $true
        $options.IncludeMessagingArtifacts | Should Be $true
        $options.IncludeSensitiveMessagingData | Should Be $true
    }

    It 'preserves granular controls and messaging dependencies' {
        $registryOnly = Resolve-WinIRCollectionOptions -CollectionProfile Quick -IncludeSensitiveRegistryHives $true
        $registryOnly.CollectionProfile | Should Be 'Quick'
        $registryOnly.IncludeSensitiveRegistryHives | Should Be $true
        $registryOnly.IncludeMessagingArtifacts | Should Be $false
        $registryOnly.IncludeSensitiveMessagingData | Should Be $false

        $messaging = Resolve-WinIRCollectionOptions -IncludeSensitiveMessagingData $true
        $messaging.IncludeSensitiveRegistryHives | Should Be $false
        $messaging.IncludeMessagingArtifacts | Should Be $true
        $messaging.IncludeSensitiveMessagingData | Should Be $true
    }
}

Describe 'ConvertTo-WinIRProcessArgument' {
    It 'round trips fixed Windows quoting regressions' {
        $unicodeArgument = ([string][char]0x542b) + ' path\' + ([string][char]0x8def) + ([string][char]0x5f84) + '\'
        $unicodeTail = ([string][char]0x5c3e) + ([string][char]0x90e8)
        $cases = @(
            @('plain', 'second'),
            @('C:\Path With Space\file.txt', 'second'),
            @('C:\Path With Space\', 'second'),
            @('embedded"quote', 'second'),
            @('slashes\\"quote', 'second'),
            @('', 'second'),
            @($unicodeArgument, $unicodeTail)
        )
        foreach ($case in $cases) {
            (Test-ArgumentRoundTrip $case) | Should Be $true
        }
    }

    It 'round trips 10000 deterministic randomized argument vectors' {
        $random = New-Object Random 190713
        $alphabet = @(
            'a', 'Z', '0', ' ', [string][char]9, '\', '"', '-', '_', '.', ':',
            '/', '[', ']', [string][char]0x6d4b
        )
        for ($caseIndex = 0; $caseIndex -lt 10000; $caseIndex++) {
            $argumentCount = $random.Next(1, 6)
            $arguments = New-Object 'System.Collections.Generic.List[string]'
            for ($argumentIndex = 0; $argumentIndex -lt $argumentCount; $argumentIndex++) {
                $length = $random.Next(0, 40)
                $builder = New-Object Text.StringBuilder
                for ($characterIndex = 0; $characterIndex -lt $length; $characterIndex++) {
                    [void]$builder.Append($alphabet[$random.Next(0, $alphabet.Count)])
                }
                $arguments.Add($builder.ToString())
            }
            (Test-ArgumentRoundTrip $arguments.ToArray()) | Should Be $true
        }
    }
}

Describe 'Get-WinIRIndicatorMetadataAggregate' {
    It 'retains malicious metadata for a derived variant' {
        $record = [PSCustomObject]@{
            IndicatorId = 'ioc-1'
            Type = 'domain'
            Value = 'www.bad.example'
            Role = 'malicious'
            Confidence = 'high'
            NormalizationRule = 'strip_www'
        }
        $result = Get-WinIRIndicatorMetadataAggregate @($record) 'bad.example'
        $result.IndicatorIds | Should Be 'ioc-1'
        $result.Role | Should Be 'malicious'
        $result.Confidence | Should Be 'high'
        $result.MatchedVariant | Should Be 'bad.example'
    }

    It 'uses fail-safe precedence and reports conflicting roles' {
        $records = @(
            [PSCustomObject]@{
                IndicatorId = 'ioc-allow'
                Type = 'domain'
                Value = 'dual.example'
                Role = 'allowlist'
                Confidence = 'high'
            },
            [PSCustomObject]@{
                IndicatorId = 'ioc-bad'
                Type = 'domain'
                Value = 'dual.example'
                Role = 'malicious'
                Confidence = 'medium'
            }
        )
        $result = Get-WinIRIndicatorMetadataAggregate $records 'dual.example'
        $result.Role | Should Be 'malicious'
        $result.Confidence | Should Be 'high'
        $result.MetadataConflict | Should Be $true
        $result.IndicatorIds | Should Match 'ioc-allow'
        $result.IndicatorIds | Should Match 'ioc-bad'
    }
}

Describe 'Get-WinIRObjectiveStatus' {
    It 'does not promote a sentinel-only source set to Success' {
        $sources = @(
            [PSCustomObject]@{ SourceId = 'persistence.services'; State = 'Collected' }
        )
        (Get-WinIRObjectiveStatus $sources @(
            'persistence.services',
            'persistence.tasks',
            'persistence.wmi',
            'persistence.startup'
        )) | Should Be 'Partial'
    }

    It 'treats bounded zero-result collection as non-success' {
        $sources = @(
            [PSCustomObject]@{
                SourceId = 'recent.delivery'
                State = 'Bounded'
                Discovered = 1
                Attempted = 0
                Collected = 0
            }
        )
        (Get-WinIRObjectiveStatus $sources @('recent.delivery')) | Should Be 'Missing'
    }

    It 'requires every required source to be covered' {
        $sources = @(
            [PSCustomObject]@{ SourceId = 'one'; State = 'Collected' },
            [PSCustomObject]@{ SourceId = 'two'; State = 'Empty' },
            [PSCustomObject]@{ SourceId = 'three'; State = 'NotApplicable' }
        )
        (Get-WinIRObjectiveStatus $sources @('one', 'two', 'three')) | Should Be 'Success'
    }

    It 'never improves when a required source is replaced by a worse terminal state' {
        $random = New-Object Random 51873
        $statesByQuality = @('Collected', 'Empty', 'NotApplicable', 'Bounded', 'Unavailable', 'Failed', 'NotRequested')
        $rank = @{ Missing = 0; Partial = 1; Success = 2 }
        $violations = 0
        for ($iteration = 0; $iteration -lt 5000; $iteration++) {
            $sourceCount = $random.Next(1, 9)
            $requiredIds = @(for ($index = 0; $index -lt $sourceCount; $index++) { "source-$index" })
            $rows = @(
                for ($index = 0; $index -lt $sourceCount; $index++) {
                    [PSCustomObject]@{
                        SourceId = $requiredIds[$index]
                        State = $statesByQuality[$random.Next(0, $statesByQuality.Count)]
                        Collected = $random.Next(0, 2)
                    }
                }
            )
            $before = Get-WinIRObjectiveStatus $rows $requiredIds
            $targetIndex = $random.Next(0, $sourceCount)
            $currentIndex = [Array]::IndexOf($statesByQuality, [string]$rows[$targetIndex].State)
            $worseIndex = $random.Next($currentIndex, $statesByQuality.Count)
            $rows[$targetIndex].State = $statesByQuality[$worseIndex]
            if ($worseIndex -gt 2) { $rows[$targetIndex].Collected = 0 }
            $after = Get-WinIRObjectiveStatus $rows $requiredIds
            if ([int]$rank[$after] -gt [int]$rank[$before]) { $violations++ }
        }
        $violations | Should Be 0
    }
}

Describe 'Get-WinIRFinalStatus' {
    It 'derives all user-visible status and exit semantics from one model' {
        $complete = Get-WinIRFinalStatus $false $false 'Verified'
        $complete.AcquisitionStatus | Should Be 'COMPLETE'
        $complete.PackageStatus | Should Be 'VERIFIED'
        $complete.AuthenticityStatus | Should Be 'UNSIGNED'
        $complete.OverallStatus | Should Be 'COMPLETE'
        $complete.ExitCode | Should Be 0

        $bounded = Get-WinIRFinalStatus $false $true 'Verified'
        $bounded.OverallStatus | Should Be 'COMPLETED_WITH_BOUNDS'
        $bounded.ExitCode | Should Be 0

        $partial = Get-WinIRFinalStatus $true $false 'Verified'
        $partial.OverallStatus | Should Be 'PARTIAL'
        $partial.ExitCode | Should Be 2

        $failed = Get-WinIRFinalStatus $false $false 'Failed'
        $failed.OverallStatus | Should Be 'FAILED'
        $failed.ExitCode | Should Be 3

        $signatureFailed = Get-WinIRFinalStatus $false $false 'Verified' $false 'Failed'
        $signatureFailed.PackageStatus | Should Be 'VERIFIED'
        $signatureFailed.AuthenticityStatus | Should Be 'FAILED'
        $signatureFailed.OverallStatus | Should Be 'FAILED'
        $signatureFailed.ExitCode | Should Be 3
    }

    It 'keeps archive failure authoritative across receipt, console, and exit semantics' {
        $archiveFailure = Get-WinIRFinalStatus $false $false 'Failed' $false 'Unsigned'
        $archiveFailure.AcquisitionStatus | Should Be 'COMPLETE'
        $archiveFailure.PackageStatus | Should Be 'FAILED'
        $archiveFailure.OverallStatus | Should Be 'FAILED'
        $archiveFailure.ExitCode | Should Be 3
    }

    It 'reports a manifested-content mismatch as partial even after a verified archive' {
        $manifestMismatch = Get-WinIRFinalStatus $true $false 'Verified' $false 'Unsigned'
        $manifestMismatch.AcquisitionStatus | Should Be 'PARTIAL'
        $manifestMismatch.PackageStatus | Should Be 'VERIFIED'
        $manifestMismatch.OverallStatus | Should Be 'PARTIAL'
        $manifestMismatch.ExitCode | Should Be 2
    }
}

Describe 'Get-WinIRBudgetCeiling' {
    It 'adds independent protected reserves instead of allowing them to overlap' {
        $ordinary = Get-WinIRBudgetCeiling -MaximumBytes 1000 -Category 'Inventory' -CriticalPending $true -CriticalReserveBytes 100 -ProtectedPending $true -ProtectedReserveBytes 200 -ProtectedCategories @('Browsers') -CommunicationsPending $true -CommunicationsReserveBytes 150 -SensitiveCommunicationsPending $true -SensitiveCommunicationsReserveBytes 100
        $ordinary.ReservedBytes | Should Be 550
        $ordinary.CeilingBytes | Should Be 450

        $sensitive = Get-WinIRBudgetCeiling -MaximumBytes 1000 -Category 'CommunicationsSensitive' -CriticalPending $true -CriticalReserveBytes 100 -ProtectedPending $true -ProtectedReserveBytes 200 -ProtectedCategories @('Browsers') -CommunicationsPending $true -CommunicationsReserveBytes 150 -SensitiveCommunicationsPending $true -SensitiveCommunicationsReserveBytes 100
        $sensitive.ReservedBytes | Should Be 450
        $sensitive.CeilingBytes | Should Be 550

        $browser = Get-WinIRBudgetCeiling -MaximumBytes 1000 -Category 'Browsers' -CriticalPending $true -CriticalReserveBytes 100 -ProtectedPending $true -ProtectedReserveBytes 200 -ProtectedCategories @('Browsers') -CommunicationsPending $true -CommunicationsReserveBytes 150 -SensitiveCommunicationsPending $true -SensitiveCommunicationsReserveBytes 100
        $browser.ReservedBytes | Should Be 350
        $browser.CeilingBytes | Should Be 650
    }

    It 'preserves ceiling invariants for randomized reserve combinations' {
        $random = New-Object Random 8128
        $violations = 0
        for ($iteration = 0; $iteration -lt 10000; $iteration++) {
            $maximum = [int64]$random.Next(0, 1000000)
            $result = Get-WinIRBudgetCeiling -MaximumBytes $maximum -Category 'Inventory' -CriticalPending ([bool]$random.Next(0, 2)) -CriticalReserveBytes $random.Next(0, 400000) -ProtectedPending ([bool]$random.Next(0, 2)) -ProtectedReserveBytes $random.Next(0, 400000) -ProtectedCategories @('Browsers') -CommunicationsPending ([bool]$random.Next(0, 2)) -CommunicationsReserveBytes $random.Next(0, 400000) -SensitiveCommunicationsPending ([bool]$random.Next(0, 2)) -SensitiveCommunicationsReserveBytes $random.Next(0, 400000)
            if (($result.CeilingBytes -lt 0) -or
                ($result.ReservedBytes -lt 0) -or
                (($result.CeilingBytes + $result.ReservedBytes) -ne $maximum)) {
                $violations++
            }
        }
        $violations | Should Be 0
    }

    It 'prevents earlier categories and either communication layer from starving the other' {
        $ordinary = Get-WinIRBudgetCeiling -MaximumBytes 1000 -Category 'Inventory' -CommunicationsPending $true -CommunicationsReserveBytes 200 -SensitiveCommunicationsPending $true -SensitiveCommunicationsReserveBytes 300
        $ordinary.CeilingBytes | Should Be 500

        $sensitive = Get-WinIRBudgetCeiling -MaximumBytes 1000 -Category 'CommunicationsSensitive' -CommunicationsPending $true -CommunicationsReserveBytes 200 -SensitiveCommunicationsPending $true -SensitiveCommunicationsReserveBytes 300
        $sensitive.CeilingBytes | Should Be 800

        $metadataAfterSensitive = Get-WinIRBudgetCeiling -MaximumBytes 1000 -Category 'Communications' -CommunicationsPending $true -CommunicationsReserveBytes 200 -SensitiveCommunicationsPending $false -SensitiveCommunicationsReserveBytes 300
        $metadataAfterSensitive.CeilingBytes | Should Be 1000
    }
}
