$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Import-Module (Join-Path $repositoryRoot 'src\Packaging\WinIR.Package.psm1') -Force
Import-Module (Join-Path $repositoryRoot 'src\Release\WinIR.Release.psm1') -Force

Describe 'Reproducible and authentic release bundle' {
    It 'rejects non-portable Windows release archive paths' {
        InModuleScope WinIR.Release {
            (Test-WinIRReleasePortableArchivePath 'WinIR-Collector-v0.1.3/tools/Verify-WinIRPackage.ps1') | Should Be $true
            foreach ($unsafePath in @('../payload', 'root/CON.txt', 'root/trailing.', 'root/double//name', 'root/name:stream')) {
                (Test-WinIRReleasePortableArchivePath $unsafePath) | Should Be $false
            }
        }
    }

    It 'rejects deeply nested release provenance before JSON interpretation' {
        $deepJson = ('[' * 33) + '0' + (']' * 33)
        { ConvertFrom-WinIRReleaseBoundedJson -Text $deepJson } | Should Throw
    }

    It 'rebuilds unsigned and optionally signed releases identically and rejects tampering' {
        $collectorText = [IO.File]::ReadAllText((Join-Path $repositoryRoot 'Invoke-WinIRCollector.ps1'))
        $version = [regex]::Match($collectorText, '(?m)^\$CollectorVersion = ''([^'']+)''\s*$').Groups[1].Value
        $stdinProbeBytes = [byte[]](0x00, 0x0A, 0x0D, 0x7F, 0x80, 0xEF, 0xBB, 0xBF, 0xFF)
        $stdinProbeHasher = [Security.Cryptography.SHA256]::Create()
        try {
            $expectedStdinHash = [BitConverter]::ToString($stdinProbeHasher.ComputeHash($stdinProbeBytes)).Replace('-', '')
        }
        finally {
            $stdinProbeHasher.Dispose()
        }
        $stdinProbeCommand = '$inputStream=[Console]::OpenStandardInput();$hasher=[Security.Cryptography.SHA256]::Create();try{$hash=$hasher.ComputeHash($inputStream)}finally{$hasher.Dispose();$inputStream.Dispose()};[BitConverter]::ToString($hash).Replace(''-'','''')'
        $originalConsoleInputEncoding = [Console]::InputEncoding
        try {
            [Console]::InputEncoding = New-Object Text.UTF8Encoding($true)
            $stdinProbe = Invoke-WinIRReleaseNativeProcess -FilePath (Get-Command powershell.exe).Source -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $stdinProbeCommand) -StandardInputBytes $stdinProbeBytes
            $stdinProbe.StdOut.Trim() | Should Be $expectedStdinHash
            [Console]::InputEncoding.GetPreamble().Length | Should Be 3
        }
        finally {
            [Console]::InputEncoding = $originalConsoleInputEncoding
        }
        { Invoke-WinIRReleaseNativeProcess -FilePath (Get-Command powershell.exe).Source -StandardInputText 'x' -StandardInputBytes ([byte[]](0x78)) } | Should Throw

        $identity = 'release-test@winir.invalid'
        $keyPath = Join-Path $TestDrive 'release-test-key'
        [void](Invoke-WinIRReleaseNativeProcess -FilePath (Get-Command ssh-keygen.exe).Source -ArgumentList @('-q', '-t', 'ed25519', '-N', '', '-f', $keyPath))
        $publicKeyParts = ([IO.File]::ReadAllText($keyPath + '.pub').Trim() -split '\s+')
        $allowedSignersPath = Join-Path $TestDrive 'allowed_signers'
        [IO.File]::WriteAllText($allowedSignersPath, ('{0} {1} {2}' -f $identity, $publicKeyParts[0], $publicKeyParts[1]), (New-Object Text.ASCIIEncoding))

        $firstOutput = Join-Path $TestDrive 'release-one'
        $secondOutput = Join-Path $TestDrive 'release-two'
        $first = @(& (Join-Path $repositoryRoot 'build\New-WinIRRelease.ps1') -OutputDirectory $firstOutput -Version $version -SshSigningKeyPath $keyPath -SshSigningIdentity $identity -AllowDirty | Where-Object { $null -ne $_.PSObject.Properties['ZipPath'] })
        $second = @(& (Join-Path $repositoryRoot 'build\New-WinIRRelease.ps1') -OutputDirectory $secondOutput -Version $version -SshSigningKeyPath $keyPath -SshSigningIdentity $identity -AllowDirty | Where-Object { $null -ne $_.PSObject.Properties['ZipPath'] })
        $first.Count | Should Be 1
        $second.Count | Should Be 1
        $first[0].Signed | Should Be $true
        $first[0].ZipSHA256 | Should Be $second[0].ZipSHA256
        (Get-FileHash -LiteralPath $first[0].StandaloneCollectorPath -Algorithm SHA256).Hash | Should Be (Get-FileHash -LiteralPath $second[0].StandaloneCollectorPath -Algorithm SHA256).Hash
        (Get-FileHash -LiteralPath $first[0].ProvenancePath -Algorithm SHA256).Hash | Should Be (Get-FileHash -LiteralPath $second[0].ProvenancePath -Algorithm SHA256).Hash

        $verification = Test-WinIRReleaseBundle -ReleaseZipPath $first[0].ZipPath -HashManifestPath $first[0].HashManifestPath -SignaturePath $first[0].SignaturePath -AllowedSignersPath $allowedSignersPath -SignerIdentity $identity -RequireSshSignature -AllowDirtyBuild
        $verification.Verified | Should Be $true
        $verification.SignatureVerified | Should Be $true
        $verification.Version | Should Be $version
        $verification.SourceCommit | Should Match '^[a-f0-9]{40}$'

        $unsignedFirstOutput = Join-Path $TestDrive 'release-unsigned-one'
        $unsignedSecondOutput = Join-Path $TestDrive 'release-unsigned-two'
        $unsignedFirst = @(& (Join-Path $repositoryRoot 'build\New-WinIRRelease.ps1') -OutputDirectory $unsignedFirstOutput -Version $version -AllowDirty | Where-Object { $null -ne $_.PSObject.Properties['ZipPath'] })
        $unsignedSecond = @(& (Join-Path $repositoryRoot 'build\New-WinIRRelease.ps1') -OutputDirectory $unsignedSecondOutput -Version $version -AllowDirty | Where-Object { $null -ne $_.PSObject.Properties['ZipPath'] })
        $unsignedFirst.Count | Should Be 1
        $unsignedSecond.Count | Should Be 1
        $unsignedFirst[0].Signed | Should Be $false
        [string]::IsNullOrEmpty([string]$unsignedFirst[0].SignaturePath) | Should Be $true
        (Test-Path -LiteralPath (Join-Path $unsignedFirstOutput 'SHA256SUMS.sig')) | Should Be $false
        foreach ($property in @('ZipPath', 'StandaloneCollectorPath', 'ProvenancePath', 'HashManifestPath')) {
            (Get-FileHash -LiteralPath $unsignedFirst[0].$property -Algorithm SHA256).Hash | Should Be (Get-FileHash -LiteralPath $unsignedSecond[0].$property -Algorithm SHA256).Hash
        }
        $unsignedVerification = Test-WinIRReleaseBundle -ReleaseZipPath $unsignedFirst[0].ZipPath -HashManifestPath $unsignedFirst[0].HashManifestPath -AllowDirtyBuild
        $unsignedVerification.Verified | Should Be $true
        $unsignedVerification.SignatureVerified | Should Be $false
        { Test-WinIRReleaseBundle -ReleaseZipPath $unsignedFirst[0].ZipPath -HashManifestPath $unsignedFirst[0].HashManifestPath -RequireSshSignature -AllowDirtyBuild } | Should Throw

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $typedSource = Join-Path $TestDrive 'typed-provenance-source'
        [IO.Compression.ZipFile]::ExtractToDirectory($first[0].ZipPath, $typedSource)
        $typedRoots = @(Get-ChildItem -LiteralPath $typedSource -Directory)
        $typedRoots.Count | Should Be 1
        $typedProvenancePath = Join-Path $typedRoots[0].FullName 'release-provenance.json'
        $typedProvenance = [IO.File]::ReadAllText($typedProvenancePath) | ConvertFrom-Json
        $typedProvenance.payloadFiles[0].sizeBytes = [string]$typedProvenance.payloadFiles[0].sizeBytes
        $typedProvenanceText = $typedProvenance | ConvertTo-Json -Depth 12
        [IO.File]::WriteAllText($typedProvenancePath, $typedProvenanceText, (New-Object Text.UTF8Encoding($false)))

        $typedOutput = Join-Path $TestDrive 'release-typed-provenance'
        [void][IO.Directory]::CreateDirectory($typedOutput)
        $typedZipPath = Join-Path $typedOutput (Split-Path -Leaf $first[0].ZipPath)
        [void](New-WinIRDeterministicZip -SourceRoot $typedSource -ZipPath $typedZipPath)
        $typedCollectorPath = Join-Path $typedOutput (Split-Path -Leaf $first[0].StandaloneCollectorPath)
        $typedExternalProvenancePath = Join-Path $typedOutput (Split-Path -Leaf $first[0].ProvenancePath)
        [IO.File]::Copy($first[0].StandaloneCollectorPath, $typedCollectorPath, $false)
        [IO.File]::WriteAllText($typedExternalProvenancePath, $typedProvenanceText, (New-Object Text.UTF8Encoding($false)))
        $typedHashManifestPath = Join-Path $typedOutput 'SHA256SUMS'
        $typedHashRows = @(
            foreach ($artifactPath in @($typedZipPath, $typedCollectorPath, $typedExternalProvenancePath) | Sort-Object { Split-Path -Leaf $_ }) {
                '{0} *{1}' -f (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash, (Split-Path -Leaf $artifactPath)
            }
        )
        [IO.File]::WriteAllText($typedHashManifestPath, (($typedHashRows -join "`n") + "`n"), (New-Object Text.ASCIIEncoding))
        $typedSignature = New-WinIRSshFileSignature -Path $typedHashManifestPath -PrivateKeyPath $keyPath
        { Test-WinIRReleaseBundle -ReleaseZipPath $typedZipPath -HashManifestPath $typedHashManifestPath -SignaturePath $typedSignature.Path -AllowedSignersPath $allowedSignersPath -SignerIdentity $identity -RequireSshSignature -AllowDirtyBuild } | Should Throw

        $tamperStream = [IO.File]::Open($first[0].ZipPath, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $tamperStream.WriteByte(0x41) } finally { $tamperStream.Dispose() }
        { Test-WinIRReleaseBundle -ReleaseZipPath $first[0].ZipPath -HashManifestPath $first[0].HashManifestPath -SignaturePath $first[0].SignaturePath -AllowedSignersPath $allowedSignersPath -SignerIdentity $identity -RequireSshSignature -AllowDirtyBuild } | Should Throw
    }
}
