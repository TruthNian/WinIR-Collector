Set-StrictMode -Version 2.0

function Get-WinIRTextSha256 {
    param(
        [AllowNull()]
        [string]$Text
    )

    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes([string]$Text)
        return ([BitConverter]::ToString($sha256.ComputeHash($bytes))).Replace('-', '')
    }
    finally {
        $sha256.Dispose()
    }
}

function Initialize-WinIRNativeFileMetadataType {
    if ($null -ne ('WinIRCollector.Native.FileMetadata' -as [type])) {
        return
    }

    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace WinIRCollector.Native
{
    public sealed class FileMetadataRecord
    {
        public string VolumeSerialNumber { get; set; }
        public string FileId { get; set; }
        public uint LinkCount { get; set; }
        public DateTime CreationTimeUtc { get; set; }
        public DateTime LastAccessTimeUtc { get; set; }
        public DateTime LastWriteTimeUtc { get; set; }
        public DateTime ChangeTimeUtc { get; set; }
        public uint NativeAttributes { get; set; }
        public uint ReparseTag { get; set; }
    }

    public static class FileMetadata
    {
        private const uint FILE_READ_ATTRIBUTES = 0x00000080;
        private const uint GENERIC_READ = 0x80000000;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint FILE_SHARE_DELETE = 0x00000004;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        private const int FILE_BASIC_INFORMATION_CLASS = 4;

        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME
        {
            public uint LowDateTime;
            public uint HighDateTime;

            public long ToLong()
            {
                return ((long)HighDateTime << 32) | LowDateTime;
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BY_HANDLE_FILE_INFORMATION
        {
            public uint FileAttributes;
            public FILETIME CreationTime;
            public FILETIME LastAccessTime;
            public FILETIME LastWriteTime;
            public uint VolumeSerialNumber;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint NumberOfLinks;
            public uint FileIndexHigh;
            public uint FileIndexLow;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IO_STATUS_BLOCK
        {
            public IntPtr Status;
            public IntPtr Information;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILE_BASIC_INFORMATION
        {
            public long CreationTime;
            public long LastAccessTime;
            public long LastWriteTime;
            public long ChangeTime;
            public uint FileAttributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILE_ATTRIBUTE_TAG_INFO
        {
            public uint FileAttributes;
            public uint ReparseTag;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(
            string fileName,
            uint desiredAccess,
            uint shareMode,
            IntPtr securityAttributes,
            uint creationDisposition,
            uint flagsAndAttributes,
            IntPtr templateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(
            SafeFileHandle fileHandle,
            out BY_HANDLE_FILE_INFORMATION fileInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandleEx(
            SafeFileHandle fileHandle,
            int fileInformationClass,
            out FILE_ATTRIBUTE_TAG_INFO fileInformation,
            uint bufferSize);

        [DllImport("ntdll.dll")]
        private static extern int NtQueryInformationFile(
            SafeFileHandle fileHandle,
            ref IO_STATUS_BLOCK ioStatusBlock,
            out FILE_BASIC_INFORMATION fileInformation,
            int length,
            int fileInformationClass);

        private static DateTime FromFileTimeUtc(long value)
        {
            return value > 0 ? DateTime.FromFileTimeUtc(value) : DateTime.MinValue;
        }

        public static FileMetadataRecord Query(string path)
        {
            using (SafeFileHandle handle = CreateFile(
                path,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                IntPtr.Zero))
            {
                if (handle.IsInvalid)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }

                BY_HANDLE_FILE_INFORMATION handleInfo;
                if (!GetFileInformationByHandle(handle, out handleInfo))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }

                IO_STATUS_BLOCK ioStatus = new IO_STATUS_BLOCK();
                FILE_BASIC_INFORMATION basicInfo;
                int ntStatus = NtQueryInformationFile(
                    handle,
                    ref ioStatus,
                    out basicInfo,
                    Marshal.SizeOf(typeof(FILE_BASIC_INFORMATION)),
                    FILE_BASIC_INFORMATION_CLASS);

                ulong fileId = ((ulong)handleInfo.FileIndexHigh << 32) | handleInfo.FileIndexLow;
                FileMetadataRecord record = new FileMetadataRecord();
                record.VolumeSerialNumber = handleInfo.VolumeSerialNumber.ToString("X8");
                record.FileId = fileId.ToString("X16");
                record.LinkCount = handleInfo.NumberOfLinks;
                record.CreationTimeUtc = FromFileTimeUtc(handleInfo.CreationTime.ToLong());
                record.LastAccessTimeUtc = FromFileTimeUtc(handleInfo.LastAccessTime.ToLong());
                record.LastWriteTimeUtc = FromFileTimeUtc(handleInfo.LastWriteTime.ToLong());
                record.ChangeTimeUtc = ntStatus >= 0 ? FromFileTimeUtc(basicInfo.ChangeTime) : DateTime.MinValue;
                record.NativeAttributes = ntStatus >= 0 ? basicInfo.FileAttributes : handleInfo.FileAttributes;
                FILE_ATTRIBUTE_TAG_INFO tagInfo;
                if (GetFileInformationByHandleEx(
                    handle,
                    9,
                    out tagInfo,
                    (uint)Marshal.SizeOf(typeof(FILE_ATTRIBUTE_TAG_INFO))))
                {
                    record.ReparseTag = tagInfo.ReparseTag;
                }
                return record;
            }
        }

        public static FileStream OpenReadShared(string path)
        {
            SafeFileHandle handle = CreateFile(
                path,
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero,
                OPEN_EXISTING,
                0,
                IntPtr.Zero);
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new Win32Exception(error);
            }
            try
            {
                FileStream stream = new FileStream(handle, FileAccess.Read, 65536, false);
                handle = null;
                return stream;
            }
            finally
            {
                if (handle != null)
                {
                    handle.Dispose();
                }
            }
        }
    }
}
'@
}

function ConvertFrom-WinIRNativeFileAttributes {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [uint32]$NativeAttributes,

        [uint32]$ReparseTag = 0
    )

    return [PSCustomObject]@{
        IsReadOnly = [bool]($NativeAttributes -band 0x00000001)
        IsHidden = [bool]($NativeAttributes -band 0x00000002)
        IsSystem = [bool]($NativeAttributes -band 0x00000004)
        IsDirectory = [bool]($NativeAttributes -band 0x00000010)
        IsArchive = [bool]($NativeAttributes -band 0x00000020)
        IsSparseFile = [bool]($NativeAttributes -band 0x00000200)
        IsReparsePoint = [bool]($NativeAttributes -band 0x00000400)
        IsCompressed = [bool]($NativeAttributes -band 0x00000800)
        IsOffline = [bool]($NativeAttributes -band 0x00001000)
        IsEncrypted = [bool]($NativeAttributes -band 0x00004000)
        ReparseTag = ('0x{0:X8}' -f $ReparseTag)
    }
}

function Resolve-WinIRArtifactSetReadPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcePath,

        [AllowNull()]
        $SnapshotRecord = $null
    )

    $resolvedSourcePath = [IO.Path]::GetFullPath($SourcePath)
    if ($null -eq $SnapshotRecord) {
        return [PSCustomObject]@{
            SourcePath = $resolvedSourcePath
            ReadPath = $resolvedSourcePath
            SnapshotId = ''
            ConsistencyMode = 'LiveSharedRead'
        }
    }

    foreach ($requiredProperty in @('VolumeRoot', 'DeviceObject', 'ShadowId')) {
        if (($null -eq $SnapshotRecord.PSObject.Properties[$requiredProperty]) -or
            [string]::IsNullOrWhiteSpace([string]$SnapshotRecord.$requiredProperty)) {
            throw "Snapshot record is missing '$requiredProperty'."
        }
    }
    $volumeRoot = [IO.Path]::GetFullPath([string]$SnapshotRecord.VolumeRoot).TrimEnd('\')
    $sourcePrefix = $volumeRoot + '\'
    if (($resolvedSourcePath -ne $volumeRoot) -and
        (-not $resolvedSourcePath.StartsWith($sourcePrefix, [StringComparison]::OrdinalIgnoreCase))) {
        throw "Snapshot volume does not contain source path: $resolvedSourcePath"
    }
    $relativePath = $resolvedSourcePath.Substring($volumeRoot.Length).TrimStart('\')
    $readPath = ([string]$SnapshotRecord.DeviceObject).TrimEnd('\')
    if (-not [string]::IsNullOrWhiteSpace($relativePath)) {
        $readPath += '\' + $relativePath
    }
    return [PSCustomObject]@{
        SourcePath = $resolvedSourcePath
        ReadPath = $readPath
        SnapshotId = [string]$SnapshotRecord.ShadowId
        ConsistencyMode = 'VolumeShadowCopy'
    }
}

function Open-WinIRSharedReadStream {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    Initialize-WinIRNativeFileMetadataType
    return [WinIRCollector.Native.FileMetadata]::OpenReadShared($Path)
}

function Get-WinIRFileProvenance {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $resolvedPath = [IO.Path]::GetFullPath($Path)
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $nativeRecord = $null
    try {
        Initialize-WinIRNativeFileMetadataType
        $nativeRecord = [WinIRCollector.Native.FileMetadata]::Query($resolvedPath)
    }
    catch {
        $errors.Add('NativeIdentity=' + $_.Exception.Message)
    }

    $fileItem = $null
    try {
        $fileItem = Get-Item -LiteralPath $resolvedPath -Force -ErrorAction Stop
    }
    catch {
        $errors.Add('FileItem=' + $_.Exception.Message)
    }

    $owner = ''
    $sddl = ''
    try {
        $acl = Get-Acl -LiteralPath $resolvedPath -ErrorAction Stop
        $owner = [string]$acl.Owner
        $sddl = [string]$acl.Sddl
    }
    catch {
        $errors.Add('Acl=' + $_.Exception.Message)
    }

    $fileSystem = ''
    try {
        $volumeRoot = [IO.Path]::GetPathRoot($resolvedPath)
        if (-not [string]::IsNullOrWhiteSpace($volumeRoot)) {
            $fileSystem = (New-Object IO.DriveInfo($volumeRoot)).DriveFormat
        }
    }
    catch {
        $errors.Add('FileSystem=' + $_.Exception.Message)
    }

    $streams = New-Object 'System.Collections.Generic.List[object]'
    try {
        foreach ($stream in @(Get-Item -LiteralPath $resolvedPath -Stream * -ErrorAction Stop)) {
            $streams.Add([PSCustomObject]@{
                Stream = [string]$stream.Stream
                Length = [int64]$stream.Length
            })
        }
    }
    catch {
        $errors.Add('Streams=' + $_.Exception.Message)
    }

    $creationUtc = if ($null -ne $nativeRecord) { $nativeRecord.CreationTimeUtc } elseif ($null -ne $fileItem) { $fileItem.CreationTimeUtc } else { [DateTime]::MinValue }
    $lastAccessUtc = if ($null -ne $nativeRecord) { $nativeRecord.LastAccessTimeUtc } elseif ($null -ne $fileItem) { $fileItem.LastAccessTimeUtc } else { [DateTime]::MinValue }
    $lastWriteUtc = if ($null -ne $nativeRecord) { $nativeRecord.LastWriteTimeUtc } elseif ($null -ne $fileItem) { $fileItem.LastWriteTimeUtc } else { [DateTime]::MinValue }
    $changeUtc = if ($null -ne $nativeRecord) { $nativeRecord.ChangeTimeUtc } else { [DateTime]::MinValue }
    $attributeFacts = if ($null -ne $nativeRecord) {
        ConvertFrom-WinIRNativeFileAttributes -NativeAttributes ([uint32]$nativeRecord.NativeAttributes) -ReparseTag ([uint32]$nativeRecord.ReparseTag)
    }
    else {
        ConvertFrom-WinIRNativeFileAttributes -NativeAttributes 0
    }

    return [PSCustomObject]@{
        SchemaVersion = '1.0.0'
        Path = $resolvedPath
        FileSystem = $fileSystem
        VolumeSerialNumber = if ($null -ne $nativeRecord) { [string]$nativeRecord.VolumeSerialNumber } else { '' }
        FileId = if ($null -ne $nativeRecord) { [string]$nativeRecord.FileId } else { '' }
        IdentityMethod = if ($null -ne $nativeRecord) { 'BY_HANDLE_FILE_INFORMATION' } else { 'Unavailable' }
        LinkCount = if ($null -ne $nativeRecord) { [uint32]$nativeRecord.LinkCount } else { 0 }
        CreationTimeUtc = if ($creationUtc -ne [DateTime]::MinValue) { $creationUtc.ToString('o') } else { '' }
        ChangeTimeUtc = if ($changeUtc -ne [DateTime]::MinValue) { $changeUtc.ToString('o') } else { '' }
        LastWriteTimeUtc = if ($lastWriteUtc -ne [DateTime]::MinValue) { $lastWriteUtc.ToString('o') } else { '' }
        LastAccessTimeUtc = if ($lastAccessUtc -ne [DateTime]::MinValue) { $lastAccessUtc.ToString('o') } else { '' }
        Attributes = if ($null -ne $fileItem) { [string]$fileItem.Attributes } else { '' }
        NativeAttributes = if ($null -ne $nativeRecord) { ('0x{0:X8}' -f [uint32]$nativeRecord.NativeAttributes) } else { '' }
        IsSparseFile = $attributeFacts.IsSparseFile
        IsReparsePoint = $attributeFacts.IsReparsePoint
        IsCompressed = $attributeFacts.IsCompressed
        IsEncrypted = $attributeFacts.IsEncrypted
        ReparseTag = $attributeFacts.ReparseTag
        Owner = $owner
        Sddl = $sddl
        SddlSHA256 = if ([string]::IsNullOrWhiteSpace($sddl)) { '' } else { Get-WinIRTextSha256 $sddl }
        Streams = $streams.ToArray()
        MetadataErrors = $errors.ToArray()
    }
}

function New-WinIRArtifactSetDescriptor {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RunId,

        [Parameter(Mandatory = $true)]
        [string]$CollectorId,

        [Parameter(Mandatory = $true)]
        [string]$LogicalName,

        [Parameter(Mandatory = $true)]
        [string]$SourceRoot,

        [string[]]$RequestedMembers = @(),

        [string]$SnapshotId = '',

        [string]$ConsistencyMode = 'LiveBoundedWindow'
    )

    $normalizedRoot = [IO.Path]::GetFullPath($SourceRoot).TrimEnd('\')
    $memberKey = @($RequestedMembers | Sort-Object -Unique) -join '|'
    $identityInput = '{0}|{1}|{2}|{3}|{4}' -f $RunId, $CollectorId, $LogicalName, $normalizedRoot.ToLowerInvariant(), $memberKey.ToLowerInvariant()
    $artifactSetId = 'aset-' + (Get-WinIRTextSha256 $identityInput).Substring(0, 24).ToLowerInvariant()
    return [PSCustomObject]@{
        SchemaVersion = '1.0.0'
        ArtifactSetId = $artifactSetId
        RunId = $RunId
        CollectorId = $CollectorId
        LogicalName = $LogicalName
        SourceRoot = $normalizedRoot
        RequestedMembers = @($RequestedMembers)
        SnapshotId = $SnapshotId
        ConsistencyMode = $ConsistencyMode
        AcquisitionStartUtc = ''
        AcquisitionEndUtc = ''
        State = 'Planned'
        Discovered = 0
        Attempted = 0
        Collected = 0
        Bytes = 0
        MissingMembers = @()
        Errors = @()
    }
}

function Get-WinIRSeededRank {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Seed,

        [AllowNull()]
        [string]$Key
    )

    return Get-WinIRTextSha256 ($Seed + '|' + [string]$Key)
}

function Select-WinIRStratifiedRecords {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$Records,

        [Parameter(Mandatory = $true)]
        [ValidateRange(1, 1000000)]
        [int]$MaxCount,

        [Parameter(Mandatory = $true)]
        [string]$Seed,

        [string]$KeyProperty = 'FullName',

        [string]$TimestampProperty = 'LastWriteTimeUtc',

        [DateTime]$AnchorUtc = [DateTime]::UtcNow,

        [ValidateRange(1, 256)]
        [int]$PathBucketCount = 16
    )

    if ($Records.Count -le $MaxCount) {
        return @($Records | Sort-Object { [string]$_.PSObject.Properties[$KeyProperty].Value })
    }

    $strata = @{}
    foreach ($record in @($Records)) {
        $keyPropertyRecord = $record.PSObject.Properties[$KeyProperty]
        if ($null -eq $keyPropertyRecord) {
            throw "Record is missing key property '$KeyProperty'."
        }
        $key = [string]$keyPropertyRecord.Value
        $rank = Get-WinIRSeededRank -Seed $Seed -Key $key.ToLowerInvariant()
        $pathBucket = ([Convert]::ToInt32($rank.Substring(0, 4), 16) % $PathBucketCount)

        $timestamp = [DateTime]::MinValue
        $timestampPropertyRecord = $record.PSObject.Properties[$TimestampProperty]
        if (($null -ne $timestampPropertyRecord) -and ($null -ne $timestampPropertyRecord.Value)) {
            try {
                $timestamp = ([DateTime]$timestampPropertyRecord.Value).ToUniversalTime()
            }
            catch {
                $timestamp = [DateTime]::MinValue
            }
        }
        $age = $AnchorUtc.ToUniversalTime() - $timestamp
        $timeStratum = if ($timestamp -eq [DateTime]::MinValue) {
            'Unknown'
        }
        elseif ($age.TotalSeconds -lt 0) {
            'Future'
        }
        elseif ($age.TotalDays -le 1) {
            'D00_01'
        }
        elseif ($age.TotalDays -le 7) {
            'D01_07'
        }
        elseif ($age.TotalDays -le 30) {
            'D07_30'
        }
        elseif ($age.TotalDays -le 365) {
            'D030_365'
        }
        else {
            'D365_PLUS'
        }
        $stratumKey = '{0}|{1:D3}' -f $timeStratum, $pathBucket
        if (-not $strata.ContainsKey($stratumKey)) {
            $strata[$stratumKey] = New-Object 'System.Collections.Generic.List[object]'
        }
        $strata[$stratumKey].Add([PSCustomObject]@{
            Rank = $rank
            Key = $key
            Record = $record
        })
    }

    $orderedStrata = @($strata.Keys | Sort-Object)
    $queues = @{}
    foreach ($stratumKey in $orderedStrata) {
        $queues[$stratumKey] = @(
            $strata[$stratumKey] |
                Sort-Object Rank, Key
        )
    }
    $positions = @{}
    $selected = New-Object 'System.Collections.Generic.List[object]'
    while ($selected.Count -lt $MaxCount) {
        $addedInRound = $false
        foreach ($stratumKey in $orderedStrata) {
            if ($selected.Count -ge $MaxCount) {
                break
            }
            $position = if ($positions.ContainsKey($stratumKey)) { [int]$positions[$stratumKey] } else { 0 }
            if ($position -lt $queues[$stratumKey].Count) {
                $selected.Add($queues[$stratumKey][$position].Record)
                $positions[$stratumKey] = $position + 1
                $addedInRound = $true
            }
        }
        if (-not $addedInRound) {
            break
        }
    }
    return @($selected.ToArray() | Sort-Object { [string]$_.PSObject.Properties[$KeyProperty].Value })
}

Export-ModuleMember -Function @(
    'Get-WinIRTextSha256',
    'Initialize-WinIRNativeFileMetadataType',
    'ConvertFrom-WinIRNativeFileAttributes',
    'Resolve-WinIRArtifactSetReadPath',
    'Open-WinIRSharedReadStream',
    'Get-WinIRFileProvenance',
    'New-WinIRArtifactSetDescriptor',
    'Get-WinIRSeededRank',
    'Select-WinIRStratifiedRecords'
)
