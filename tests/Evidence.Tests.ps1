$modulePath = Join-Path $PSScriptRoot '..\src\Evidence\WinIR.Evidence.psm1'
Import-Module $modulePath -Force

$collectorPath = Join-Path $PSScriptRoot '..\Invoke-WinIRCollector.ps1'
$tokens = $null
$parseErrors = $null
$collectorAst = [Management.Automation.Language.Parser]::ParseFile($collectorPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) {
    throw ($parseErrors | Out-String)
}
foreach ($functionName in @('Test-CollectionDeadline', 'Copy-FileWithSharedRead')) {
    $functionAst = @(
        $collectorAst.FindAll(
            {
                param($candidateAst)
                ($candidateAst -is [Management.Automation.Language.FunctionDefinitionAst]) -and
                ($candidateAst.Name -eq $functionName)
            },
            $true
        )
    )
    if ($functionAst.Count -ne 1) {
        throw "Expected exactly one collector function named $functionName."
    }
    . ([scriptblock]::Create($functionAst[0].Extent.Text))
}

Describe 'Forensic file provenance' {
    It 'records stable NTFS identity, four timestamps, ACL ownership, and alternate streams' {
        $sourcePath = Join-Path $TestDrive 'identity-source.bin'
        [IO.File]::WriteAllBytes($sourcePath, (1..64))
        Set-Content -LiteralPath $sourcePath -Stream 'winir-test' -Value 'alternate stream evidence' -Encoding UTF8

        $before = Get-WinIRFileProvenance -Path $sourcePath
        $renamedPath = Join-Path $TestDrive 'identity-renamed.bin'
        Move-Item -LiteralPath $sourcePath -Destination $renamedPath
        $after = Get-WinIRFileProvenance -Path $renamedPath

        $before.FileSystem | Should Be 'NTFS'
        $before.VolumeSerialNumber | Should Match '^[A-F0-9]{8}$'
        $before.FileId | Should Match '^[A-F0-9]{16}$'
        $after.FileId | Should Be $before.FileId
        $after.VolumeSerialNumber | Should Be $before.VolumeSerialNumber
        $before.CreationTimeUtc | Should Not Be ''
        $before.ChangeTimeUtc | Should Not Be ''
        $before.LastWriteTimeUtc | Should Not Be ''
        $before.LastAccessTimeUtc | Should Not Be ''
        $before.Owner | Should Not Be ''
        $before.SddlSHA256 | Should Match '^[A-F0-9]{64}$'
        (@($before.Streams | ForEach-Object { $_.Stream }) -contains 'winir-test') | Should Be $true
        @($before.MetadataErrors).Count | Should Be 0
    }

    It 'records hard-link identity, sparse state, and reparse identity without following the link' {
        $hardLinkSource = Join-Path $TestDrive 'hardlink-source.bin'
        $hardLinkAlias = Join-Path $TestDrive 'hardlink-alias.bin'
        [IO.File]::WriteAllBytes($hardLinkSource, (1..32))
        [void](New-Item -ItemType HardLink -Path $hardLinkAlias -Target $hardLinkSource)
        $sourceProvenance = Get-WinIRFileProvenance -Path $hardLinkSource
        $aliasProvenance = Get-WinIRFileProvenance -Path $hardLinkAlias
        $aliasProvenance.FileId | Should Be $sourceProvenance.FileId
        ($aliasProvenance.LinkCount -ge 2) | Should Be $true

        $sparsePath = Join-Path $TestDrive 'sparse.bin'
        $sparseStream = [IO.File]::Open($sparsePath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
        try { $sparseStream.SetLength(16MB) } finally { $sparseStream.Dispose() }
        & fsutil.exe sparse setflag $sparsePath | Out-Null
        $LASTEXITCODE | Should Be 0
        (Get-WinIRFileProvenance -Path $sparsePath).IsSparseFile | Should Be $true

        $targetDirectory = Join-Path $TestDrive 'junction-target'
        $junctionPath = Join-Path $TestDrive 'junction-link'
        [void](New-Item -ItemType Directory -Path $targetDirectory)
        [void](New-Item -ItemType Junction -Path $junctionPath -Target $targetDirectory)
        $targetIdentity = Get-WinIRFileProvenance -Path $targetDirectory
        $junctionIdentity = Get-WinIRFileProvenance -Path $junctionPath
        $junctionIdentity.IsReparsePoint | Should Be $true
        $junctionIdentity.ReparseTag | Should Not Be '0x00000000'
        $junctionIdentity.FileId | Should Not Be $targetIdentity.FileId
    }

    It 'exposes EFS, sparse, compressed, and reparse flags from native attributes' {
        $symlinkTag = [Convert]::ToUInt32('A0000003', 16)
        $facts = ConvertFrom-WinIRNativeFileAttributes -NativeAttributes ([uint32](0x00004000 -bor 0x00000200 -bor 0x00000800 -bor 0x00000400)) -ReparseTag $symlinkTag
        $facts.IsEncrypted | Should Be $true
        $facts.IsSparseFile | Should Be $true
        $facts.IsCompressed | Should Be $true
        $facts.IsReparsePoint | Should Be $true
        $facts.ReparseTag | Should Be '0xA0000003'
    }

    It 'copies and hashes an alternate stream without rereading the live source' {
        $sourcePath = Join-Path $TestDrive 'stream-owner.bin'
        $destinationPath = Join-Path $TestDrive 'stream-copy.bin'
        [IO.File]::WriteAllBytes($sourcePath, (1..32))
        Set-Content -LiteralPath $sourcePath -Stream 'payload' -Value 'bounded alternate stream payload' -Encoding UTF8
        $script:CollectionDeadlineUtc = [DateTime]::UtcNow.AddMinutes(1)

        $copyResult = Copy-FileWithSharedRead ($sourcePath + ':payload') $destinationPath 1MB
        $destinationHash = (Get-FileHash -LiteralPath $destinationPath -Algorithm SHA256).Hash

        $copyResult.Bytes | Should Be ([int64](Get-Item -LiteralPath $destinationPath).Length)
        $copyResult.SourceReadSHA256 | Should Be $destinationHash
    }
}

Describe 'Artifact-set identity' {
    It 'is deterministic for a run and changes when set membership changes' {
        $first = New-WinIRArtifactSetDescriptor -RunId 'run-1' -CollectorId 'Browsers' -LogicalName 'History' -SourceRoot $TestDrive -RequestedMembers @('History', 'History-wal')
        $permuted = New-WinIRArtifactSetDescriptor -RunId 'run-1' -CollectorId 'Browsers' -LogicalName 'History' -SourceRoot $TestDrive -RequestedMembers @('History-wal', 'History')
        $different = New-WinIRArtifactSetDescriptor -RunId 'run-1' -CollectorId 'Browsers' -LogicalName 'History' -SourceRoot $TestDrive -RequestedMembers @('History')

        $first.ArtifactSetId | Should Be $permuted.ArtifactSetId
        $first.ArtifactSetId | Should Not Be $different.ArtifactSetId
        $first.ArtifactSetId | Should Match '^aset-[a-f0-9]{24}$'
        $first.ConsistencyMode | Should Be 'LiveBoundedWindow'
    }

    It 'reads every database member from one frozen snapshot while the live set changes' {
        $liveRoot = Join-Path $TestDrive 'live-db'
        $snapshotRoot = Join-Path $TestDrive 'snapshot-db'
        $collectedRoot = Join-Path $TestDrive 'collected-db'
        [void](New-Item -ItemType Directory -Path $liveRoot, $snapshotRoot, $collectedRoot)
        foreach ($memberName in @('History', 'History-wal', 'History-shm')) {
            [IO.File]::WriteAllText((Join-Path $liveRoot $memberName), "generation=1;member=$memberName")
            [IO.File]::WriteAllText((Join-Path $snapshotRoot $memberName), "generation=1;member=$memberName")
        }
        $snapshotRecord = [PSCustomObject]@{
            VolumeRoot = $liveRoot
            DeviceObject = $snapshotRoot
            ShadowId = 'fixture-shadow-001'
        }
        $descriptor = New-WinIRArtifactSetDescriptor -RunId 'run-live-write' -CollectorId 'Browsers' -LogicalName 'History' -SourceRoot $liveRoot -RequestedMembers @('History', 'History-wal', 'History-shm') -SnapshotId $snapshotRecord.ShadowId -ConsistencyMode 'VolumeShadowCopy'

        $generation = 2
        foreach ($memberName in @('History', 'History-wal', 'History-shm')) {
            [IO.File]::WriteAllText((Join-Path $liveRoot $memberName), "generation=$generation;member=$memberName")
            $readPlan = Resolve-WinIRArtifactSetReadPath -SourcePath (Join-Path $liveRoot $memberName) -SnapshotRecord $snapshotRecord
            [IO.File]::Copy($readPlan.ReadPath, (Join-Path $collectedRoot $memberName), $true)
            $readPlan.SnapshotId | Should Be $descriptor.SnapshotId
            $readPlan.ConsistencyMode | Should Be 'VolumeShadowCopy'
            $generation++
        }
        foreach ($memberName in @('History', 'History-wal', 'History-shm')) {
            [IO.File]::ReadAllText((Join-Path $collectedRoot $memberName)) | Should Match '^generation=1;'
        }
    }
}

Describe 'Order-resistant bounded selection' {
    It 'treats a legitimately empty discovery set as an empty result' {
        $selected = @(Select-WinIRStratifiedRecords -Records @() -MaxCount 100 -Seed 'empty-fixture')
        $selected.Count | Should Be 0
    }

    It 'produces the same seeded stratified sample for every input permutation' {
        $anchor = [DateTime]'2026-08-09T00:00:00Z'
        $records = @(
            for ($index = 0; $index -lt 2000; $index++) {
                [PSCustomObject]@{
                    FullName = ('C:\flood\bucket_{0:D2}\file_{1:D5}.bin' -f ($index % 31), $index)
                    LastWriteTimeUtc = $anchor.AddHours(-1 * ($index % 12000))
                }
            }
        )
        $expected = @(
            Select-WinIRStratifiedRecords -Records $records -MaxCount 128 -Seed 'case-seed' -AnchorUtc $anchor |
                ForEach-Object { $_.FullName }
        )
        $permutations = @(
            @($records | Sort-Object FullName -Descending),
            @($records[731..1999] + $records[0..730]),
            @($records | Sort-Object { Get-WinIRSeededRank -Seed 'different-order' -Key $_.FullName })
        )
        foreach ($permutation in $permutations) {
            $actual = @(
                Select-WinIRStratifiedRecords -Records $permutation -MaxCount 128 -Seed 'case-seed' -AnchorUtc $anchor |
                    ForEach-Object { $_.FullName }
            )
            ($actual -join '|') | Should Be ($expected -join '|')
        }
        $selectedIndexes = @(
            $expected |
                ForEach-Object {
                    if ($_ -match 'file_(\d+)\.bin$') {
                        [int]$Matches[1]
                    }
                }
        )
        (($selectedIndexes | Measure-Object -Maximum).Maximum -gt 1500) | Should Be $true
    }

    It 'retains a timestomped old record under a large recent-file flood' {
        $anchor = [DateTime]'2026-08-09T00:00:00Z'
        $records = New-Object 'System.Collections.Generic.List[object]'
        for ($index = 0; $index -lt 1000; $index++) {
            $records.Add([PSCustomObject]@{
                FullName = ('C:\Downloads\noise_{0:D5}.tmp' -f $index)
                LastWriteTimeUtc = $anchor.AddMinutes(-10)
            })
        }
        $records.Add([PSCustomObject]@{
            FullName = 'C:\Downloads\invoice_update.exe'
            LastWriteTimeUtc = $anchor.AddYears(-8)
        })

        $selectedPaths = @(
            Select-WinIRStratifiedRecords -Records $records.ToArray() -MaxCount 64 -Seed 'unpredictable-run-seed' -AnchorUtc $anchor |
                ForEach-Object { $_.FullName }
        )
        ($selectedPaths -contains 'C:\Downloads\invoice_update.exe') | Should Be $true
    }
}
