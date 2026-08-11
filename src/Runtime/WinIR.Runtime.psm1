Set-StrictMode -Version 2.0

function Initialize-WinIRJobProcessType {
    if ($null -ne ('WinIRCollector.Native.JobProcess' -as [type])) {
        return
    }

    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace WinIRCollector.Native
{
    public static class AtomicFile
    {
        private const uint MOVEFILE_REPLACE_EXISTING = 0x00000001;
        private const uint MOVEFILE_WRITE_THROUGH = 0x00000008;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool MoveFileEx(
            string existingFileName,
            string newFileName,
            uint flags);

        public static void Replace(string temporaryPath, string destinationPath)
        {
            if (!MoveFileEx(
                temporaryPath,
                destinationPath,
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            {
                throw new Win32Exception(
                    Marshal.GetLastWin32Error(),
                    "Atomic MoveFileEx replacement failed");
            }
        }
    }

    // A process is created suspended, assigned to a kill-on-close Job Object,
    // and only then resumed. This removes the start/assignment race that would
    // otherwise allow a fast child process to escape the collector watchdog.
    public sealed class JobProcess : IDisposable
    {
        private const uint CREATE_SUSPENDED = 0x00000004;
        private const uint CREATE_NO_WINDOW = 0x08000000;
        private const uint STARTF_USESTDHANDLES = 0x00000100;
        private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
        private const uint HANDLE_FLAG_INHERIT = 0x00000001;
        private const uint WAIT_OBJECT_0 = 0x00000000;
        private const uint WAIT_TIMEOUT = 0x00000102;
        private const int ERROR_MORE_DATA = 234;

        private IntPtr jobHandle;
        private IntPtr processHandle;
        private bool disposed;

        public int ProcessId { get; private set; }
        public FileStream StandardOutput { get; private set; }
        public FileStream StandardError { get; private set; }

        [StructLayout(LayoutKind.Sequential)]
        private struct SECURITY_ATTRIBUTES
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            public int bInheritHandle;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFO
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public uint dwX;
            public uint dwY;
            public uint dwXSize;
            public uint dwYSize;
            public uint dwXCountChars;
            public uint dwYCountChars;
            public uint dwFillAttribute;
            public uint dwFlags;
            public ushort wShowWindow;
            public ushort cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public uint dwProcessId;
            public uint dwThreadId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
        {
            public long TotalUserTime;
            public long TotalKernelTime;
            public long ThisPeriodTotalUserTime;
            public long ThisPeriodTotalKernelTime;
            public uint TotalPageFaultCount;
            public uint TotalProcesses;
            public uint ActiveProcesses;
            public uint TotalTerminatedProcesses;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObject(IntPtr securityAttributes, string name);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetInformationJobObject(
            IntPtr job,
            int informationClass,
            IntPtr information,
            uint informationLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryInformationJobObject(
            IntPtr job,
            int informationClass,
            IntPtr information,
            uint informationLength,
            out uint returnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TerminateJobObject(IntPtr job, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreatePipe(
            out SafeFileHandle readPipe,
            out SafeFileHandle writePipe,
            ref SECURITY_ATTRIBUTES attributes,
            int size);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetHandleInformation(
            SafeFileHandle handle,
            uint mask,
            uint flags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateProcessW(
            string applicationName,
            StringBuilder commandLine,
            ref SECURITY_ATTRIBUTES processAttributes,
            ref SECURITY_ATTRIBUTES threadAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool inheritHandles,
            uint creationFlags,
            IntPtr environment,
            string currentDirectory,
            ref STARTUPINFO startupInfo,
            out PROCESS_INFORMATION processInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(IntPtr thread);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TerminateProcess(IntPtr process, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr handle);

        private JobProcess()
        {
        }

        private static Exception LastWin32(string operation)
        {
            return new Win32Exception(Marshal.GetLastWin32Error(), operation);
        }

        private static IntPtr CreateKillOnCloseJob()
        {
            IntPtr job = CreateJobObject(IntPtr.Zero, null);
            if (job == IntPtr.Zero)
            {
                throw LastWin32("CreateJobObject failed");
            }

            JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits =
                new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            limits.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            int size = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.StructureToPtr(limits, buffer, false);
                if (!SetInformationJobObject(job, 9, buffer, (uint)size))
                {
                    Exception error = LastWin32("SetInformationJobObject failed");
                    CloseHandle(job);
                    throw error;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
            return job;
        }

        public static JobProcess Start(
            string applicationPath,
            string commandLine,
            string currentDirectory)
        {
            if (String.IsNullOrWhiteSpace(applicationPath))
            {
                throw new ArgumentNullException("applicationPath");
            }
            if (String.IsNullOrWhiteSpace(commandLine))
            {
                throw new ArgumentNullException("commandLine");
            }

            IntPtr job = IntPtr.Zero;
            PROCESS_INFORMATION processInfo = new PROCESS_INFORMATION();
            SafeFileHandle stdoutRead = null;
            SafeFileHandle stdoutWrite = null;
            SafeFileHandle stderrRead = null;
            SafeFileHandle stderrWrite = null;
            SafeFileHandle stdinRead = null;
            SafeFileHandle stdinWrite = null;
            bool success = false;

            try
            {
                job = CreateKillOnCloseJob();
                SECURITY_ATTRIBUTES inheritable = new SECURITY_ATTRIBUTES();
                inheritable.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
                inheritable.bInheritHandle = 1;

                if (!CreatePipe(out stdoutRead, out stdoutWrite, ref inheritable, 0) ||
                    !CreatePipe(out stderrRead, out stderrWrite, ref inheritable, 0) ||
                    !CreatePipe(out stdinRead, out stdinWrite, ref inheritable, 0))
                {
                    throw LastWin32("CreatePipe failed");
                }
                if (!SetHandleInformation(stdoutRead, HANDLE_FLAG_INHERIT, 0) ||
                    !SetHandleInformation(stderrRead, HANDLE_FLAG_INHERIT, 0) ||
                    !SetHandleInformation(stdinWrite, HANDLE_FLAG_INHERIT, 0))
                {
                    throw LastWin32("SetHandleInformation failed");
                }

                STARTUPINFO startup = new STARTUPINFO();
                startup.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                startup.dwFlags = STARTF_USESTDHANDLES;
                startup.hStdInput = stdinRead.DangerousGetHandle();
                startup.hStdOutput = stdoutWrite.DangerousGetHandle();
                startup.hStdError = stderrWrite.DangerousGetHandle();
                SECURITY_ATTRIBUTES processAttributes = new SECURITY_ATTRIBUTES();
                processAttributes.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
                SECURITY_ATTRIBUTES threadAttributes = new SECURITY_ATTRIBUTES();
                threadAttributes.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));

                StringBuilder mutableCommandLine = new StringBuilder(commandLine);
                if (!CreateProcessW(
                    applicationPath,
                    mutableCommandLine,
                    ref processAttributes,
                    ref threadAttributes,
                    true,
                    CREATE_SUSPENDED | CREATE_NO_WINDOW,
                    IntPtr.Zero,
                    String.IsNullOrWhiteSpace(currentDirectory) ? null : currentDirectory,
                    ref startup,
                    out processInfo))
                {
                    throw LastWin32("CreateProcessW failed");
                }

                // Assignment happens while the primary thread is suspended.
                if (!AssignProcessToJobObject(job, processInfo.hProcess))
                {
                    Exception assignmentError = LastWin32("AssignProcessToJobObject failed");
                    TerminateProcess(processInfo.hProcess, 0xE0010001);
                    throw assignmentError;
                }
                if (ResumeThread(processInfo.hThread) == UInt32.MaxValue)
                {
                    Exception resumeError = LastWin32("ResumeThread failed");
                    TerminateJobObject(job, 0xE0010002);
                    throw resumeError;
                }

                stdoutWrite.Dispose();
                stdoutWrite = null;
                stderrWrite.Dispose();
                stderrWrite = null;
                stdinRead.Dispose();
                stdinRead = null;
                stdinWrite.Dispose();
                stdinWrite = null;
                CloseHandle(processInfo.hThread);
                processInfo.hThread = IntPtr.Zero;

                JobProcess result = new JobProcess();
                result.jobHandle = job;
                job = IntPtr.Zero;
                result.processHandle = processInfo.hProcess;
                processInfo.hProcess = IntPtr.Zero;
                result.ProcessId = checked((int)processInfo.dwProcessId);
                result.StandardOutput = new FileStream(
                    stdoutRead,
                    FileAccess.Read,
                    65536,
                    false);
                stdoutRead = null;
                result.StandardError = new FileStream(
                    stderrRead,
                    FileAccess.Read,
                    65536,
                    false);
                stderrRead = null;
                success = true;
                return result;
            }
            finally
            {
                if (!success)
                {
                    if (processInfo.hThread != IntPtr.Zero)
                    {
                        CloseHandle(processInfo.hThread);
                    }
                    if (processInfo.hProcess != IntPtr.Zero)
                    {
                        TerminateProcess(processInfo.hProcess, 0xE0010003);
                        CloseHandle(processInfo.hProcess);
                    }
                    if (job != IntPtr.Zero)
                    {
                        CloseHandle(job);
                    }
                }
                if (stdoutRead != null) stdoutRead.Dispose();
                if (stdoutWrite != null) stdoutWrite.Dispose();
                if (stderrRead != null) stderrRead.Dispose();
                if (stderrWrite != null) stderrWrite.Dispose();
                if (stdinRead != null) stdinRead.Dispose();
                if (stdinWrite != null) stdinWrite.Dispose();
            }
        }

        private void EnsureOpen()
        {
            if (disposed || jobHandle == IntPtr.Zero || processHandle == IntPtr.Zero)
            {
                throw new ObjectDisposedException("JobProcess");
            }
        }

        public bool ParentHasExited
        {
            get
            {
                EnsureOpen();
                uint wait = WaitForSingleObject(processHandle, 0);
                if (wait == WAIT_OBJECT_0) return true;
                if (wait == WAIT_TIMEOUT) return false;
                throw LastWin32("WaitForSingleObject failed");
            }
        }

        public int ExitCode
        {
            get
            {
                EnsureOpen();
                uint code;
                if (!GetExitCodeProcess(processHandle, out code))
                {
                    throw LastWin32("GetExitCodeProcess failed");
                }
                return unchecked((int)code);
            }
        }

        public uint ActiveProcessCount
        {
            get
            {
                EnsureOpen();
                int size = Marshal.SizeOf(typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
                IntPtr buffer = Marshal.AllocHGlobal(size);
                try
                {
                    uint returned;
                    if (!QueryInformationJobObject(jobHandle, 1, buffer, (uint)size, out returned))
                    {
                        throw LastWin32("QueryInformationJobObject accounting failed");
                    }
                    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting =
                        (JOBOBJECT_BASIC_ACCOUNTING_INFORMATION)Marshal.PtrToStructure(
                            buffer,
                            typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
                    return accounting.ActiveProcesses;
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
        }

        public int[] GetProcessIds()
        {
            EnsureOpen();
            int capacity = 32;
            while (capacity <= 65536)
            {
                int size = checked(8 + (capacity * IntPtr.Size));
                IntPtr buffer = Marshal.AllocHGlobal(size);
                try
                {
                    for (int index = 0; index < size; index++)
                    {
                        Marshal.WriteByte(buffer, index, 0);
                    }
                    uint returned;
                    if (QueryInformationJobObject(jobHandle, 3, buffer, (uint)size, out returned))
                    {
                        uint count = unchecked((uint)Marshal.ReadInt32(buffer, 4));
                        List<int> processIds = new List<int>();
                        for (uint index = 0; index < count; index++)
                        {
                            int offset = checked(8 + ((int)index * IntPtr.Size));
                            long value = IntPtr.Size == 8
                                ? Marshal.ReadInt64(buffer, offset)
                                : Marshal.ReadInt32(buffer, offset);
                            if (value > 0 && value <= Int32.MaxValue)
                            {
                                processIds.Add((int)value);
                            }
                        }
                        return processIds.ToArray();
                    }
                    int error = Marshal.GetLastWin32Error();
                    if (error != ERROR_MORE_DATA)
                    {
                        throw new Win32Exception(error, "QueryInformationJobObject process list failed");
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
                capacity *= 2;
            }
            throw new InvalidOperationException("Job process list exceeded the safety bound.");
        }

        public void Terminate(uint exitCode)
        {
            EnsureOpen();
            if (!TerminateJobObject(jobHandle, exitCode))
            {
                throw LastWin32("TerminateJobObject failed");
            }
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;

            // Closing this handle is itself a final kill guarantee.
            if (jobHandle != IntPtr.Zero)
            {
                CloseHandle(jobHandle);
                jobHandle = IntPtr.Zero;
            }
            if (StandardOutput != null)
            {
                StandardOutput.Dispose();
                StandardOutput = null;
            }
            if (StandardError != null)
            {
                StandardError.Dispose();
                StandardError = null;
            }
            if (processHandle != IntPtr.Zero)
            {
                CloseHandle(processHandle);
                processHandle = IntPtr.Zero;
            }
        }
    }
}
'@
}

function Start-WinIRJobProcess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ApplicationPath,

        [Parameter(Mandatory = $true)]
        [string]$CommandLine,

        [string]$WorkingDirectory = ''
    )

    Initialize-WinIRJobProcessType
    return [WinIRCollector.Native.JobProcess]::Start(
        $ApplicationPath,
        $CommandLine,
        $WorkingDirectory
    )
}

function Stop-WinIRJobProcess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $JobProcess,

        [ValidateRange(100, 30000)]
        [int]$WaitMilliseconds = 5000,

        [uint32]$ExitCode = 3758161921
    )

    $before = @($JobProcess.GetProcessIds())
    $terminationError = ''
    try {
        $JobProcess.Terminate($ExitCode)
    }
    catch {
        $terminationError = $_.Exception.Message
    }

    $deadline = [DateTime]::UtcNow.AddMilliseconds($WaitMilliseconds)
    $active = [uint32]$JobProcess.ActiveProcessCount
    while (($active -gt 0) -and ([DateTime]::UtcNow -lt $deadline)) {
        Start-Sleep -Milliseconds 50
        $active = [uint32]$JobProcess.ActiveProcessCount
    }
    $after = @($JobProcess.GetProcessIds())
    return [PSCustomObject]@{
        Success = ([string]::IsNullOrWhiteSpace($terminationError) -and ($active -eq 0))
        ProcessIdsBeforeTermination = @($before)
        ActiveProcessCountAfterTermination = $active
        ResidualProcessIds = @($after)
        Error = $terminationError
    }
}

function Get-WinIRCheckpointSha256 {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Text
    )

    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($Text)
        return ([BitConverter]::ToString($sha256.ComputeHash($bytes))).Replace('-', '')
    }
    finally {
        $sha256.Dispose()
    }
}

function Write-WinIRAtomicJson {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        $InputObject,

        [ValidateRange(2, 100)]
        [int]$Depth = 30,

        [switch]$Compress
    )

    Initialize-WinIRJobProcessType
    $resolvedPath = [IO.Path]::GetFullPath($Path)
    $parent = Split-Path -Parent $resolvedPath
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        [void][IO.Directory]::CreateDirectory($parent)
    }
    $json = if ($Compress) {
        $InputObject | ConvertTo-Json -Depth $Depth -Compress
    }
    else {
        $InputObject | ConvertTo-Json -Depth $Depth
    }
    $temporaryPath = $resolvedPath + '.tmp-' + [Guid]::NewGuid().ToString('N')
    $encoding = New-Object Text.UTF8Encoding($false)
    $bytes = $encoding.GetBytes($json)
    $stream = $null
    try {
        $stream = New-Object IO.FileStream(
            $temporaryPath,
            [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write,
            [IO.FileShare]::None,
            65536,
            [IO.FileOptions]::WriteThrough
        )
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
        $stream.Dispose()
        $stream = $null
        [WinIRCollector.Native.AtomicFile]::Replace($temporaryPath, $resolvedPath)
    }
    finally {
        if ($null -ne $stream) {
            $stream.Dispose()
        }
        if (Test-Path -LiteralPath $temporaryPath -PathType Leaf) {
            Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
        }
    }
    return [PSCustomObject]@{
        Path = $resolvedPath
        SizeBytes = [int64]$bytes.Length
        SHA256 = Get-WinIRCheckpointSha256 $json
    }
}

function Read-WinIRCheckpoint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [ValidateRange(1024, 134217728)]
        [long]$MaximumBytes = 67108864
    )

    $resolvedPath = [IO.Path]::GetFullPath($Path)
    $item = Get-Item -LiteralPath $resolvedPath -Force -ErrorAction Stop
    if ($item.Length -le 0 -or $item.Length -gt $MaximumBytes) {
        throw "Checkpoint size is outside the accepted boundary: $($item.Length) bytes"
    }
    $json = [IO.File]::ReadAllText(
        $resolvedPath,
        (New-Object Text.UTF8Encoding($false, $true))
    )
    $checkpoint = $json | ConvertFrom-Json -ErrorAction Stop
    if ([string]$checkpoint.schemaVersion -ne '1.0.0') {
        throw "Unsupported checkpoint schemaVersion: $($checkpoint.schemaVersion)"
    }
    if ([string]::IsNullOrWhiteSpace([string]$checkpoint.runId) -or
        [string]::IsNullOrWhiteSpace([string]$checkpoint.configurationHash)) {
        throw 'Checkpoint identity or configuration binding is missing.'
    }
    return $checkpoint
}

function ConvertTo-WinIRCheckpointHashtable {
    param(
        [AllowNull()]
        $InputObject
    )

    $result = @{}
    if ($null -eq $InputObject) {
        return $result
    }
    if ($InputObject -is [Collections.IDictionary]) {
        foreach ($key in $InputObject.Keys) {
            $result[[string]$key] = $InputObject[$key]
        }
        return $result
    }
    foreach ($property in $InputObject.PSObject.Properties) {
        $result[[string]$property.Name] = $property.Value
    }
    return $result
}

function Restore-WinIRCheckpointBoundary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$StagingRoot,

        [Parameter(Mandatory = $true)]
        $Checkpoint,

        [Parameter(Mandatory = $true)]
        [Collections.IDictionary]$WriterPaths,

        [Parameter(Mandatory = $true)]
        [string]$CheckpointPath,

        [Parameter(Mandatory = $true)]
        [string]$MarkerPath
    )

    $resolvedRoot = [IO.Path]::GetFullPath($StagingRoot).TrimEnd('\')
    if (-not (Test-Path -LiteralPath $resolvedRoot -PathType Container)) {
        throw "Resume staging root is missing: $resolvedRoot"
    }
    $rootPrefix = $resolvedRoot + '\'
    $allowed = @{}
    foreach ($fixedPath in @($CheckpointPath, $MarkerPath)) {
        $resolvedFixed = [IO.Path]::GetFullPath($fixedPath)
        if (-not $resolvedFixed.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Checkpoint boundary path escapes staging: $resolvedFixed"
        }
        $allowed[$resolvedFixed.ToLowerInvariant()] = $true
    }
    foreach ($writerPath in $WriterPaths.Values) {
        $resolvedWriter = [IO.Path]::GetFullPath([string]$writerPath)
        if (-not $resolvedWriter.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Writer boundary path escapes staging: $resolvedWriter"
        }
        $allowed[$resolvedWriter.ToLowerInvariant()] = $true
    }

    $stateMaps = ConvertTo-WinIRCheckpointHashtable $Checkpoint.state.maps
    $registered = @{}
    if ($stateMaps.ContainsKey('RegisteredDestinations')) {
        $registered = ConvertTo-WinIRCheckpointHashtable $stateMaps['RegisteredDestinations']
    }
    $verified = 0
    foreach ($record in $registered.Values) {
        $registeredPath = [IO.Path]::GetFullPath([string]$record.FullPath)
        if (-not $registeredPath.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Registered checkpoint file escapes staging: $registeredPath"
        }
        if (-not (Test-Path -LiteralPath $registeredPath -PathType Leaf)) {
            throw "Registered checkpoint file is missing: $registeredPath"
        }
        $registeredItem = Get-Item -LiteralPath $registeredPath -Force
        if ([int64]$registeredItem.Length -ne [int64]$record.SizeBytes) {
            throw "Registered checkpoint file changed size: $registeredPath"
        }
        if (-not [string]::IsNullOrWhiteSpace([string]$record.SHA256)) {
            $actualHash = (Get-FileHash -LiteralPath $registeredPath -Algorithm SHA256).Hash
            if ($actualHash -ne [string]$record.SHA256) {
                throw "Registered checkpoint file changed content: $registeredPath"
            }
        }
        $allowed[$registeredPath.ToLowerInvariant()] = $true
        $verified++
    }

    $offsets = ConvertTo-WinIRCheckpointHashtable $Checkpoint.writerOffsets
    $truncated = New-Object 'System.Collections.Generic.List[string]'
    foreach ($writerName in $WriterPaths.Keys) {
        $writerPath = [IO.Path]::GetFullPath([string]$WriterPaths[$writerName])
        $offset = if ($offsets.ContainsKey([string]$writerName)) {
            [int64]$offsets[[string]$writerName]
        }
        else {
            throw "Checkpoint writer offset is missing: $writerName"
        }
        if (-not (Test-Path -LiteralPath $writerPath -PathType Leaf)) {
            throw "Checkpoint writer is missing: $writerPath"
        }
        $writerLength = [int64](Get-Item -LiteralPath $writerPath -Force).Length
        if ($writerLength -lt $offset) {
            throw "Checkpoint writer is shorter than its committed offset: $writerPath"
        }
        if ($writerLength -gt $offset) {
            $stream = New-Object IO.FileStream(
                $writerPath,
                [IO.FileMode]::Open,
                [IO.FileAccess]::Write,
                [IO.FileShare]::None
            )
            try {
                $stream.SetLength($offset)
                $stream.Flush($true)
            }
            finally {
                $stream.Dispose()
            }
            $truncated.Add($writerPath)
        }
    }

    $removed = New-Object 'System.Collections.Generic.List[string]'
    foreach ($file in @(Get-ChildItem -LiteralPath $resolvedRoot -File -Recurse -Force -ErrorAction Stop)) {
        $resolvedFile = [IO.Path]::GetFullPath($file.FullName)
        if (-not $resolvedFile.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Enumerated resume file escapes staging: $resolvedFile"
        }
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Reparse-point file is not allowed in resume staging: $resolvedFile"
        }
        if (-not $allowed.ContainsKey($resolvedFile.ToLowerInvariant())) {
            Remove-Item -LiteralPath $resolvedFile -Force -ErrorAction Stop
            $removed.Add($resolvedFile)
        }
    }

    return [PSCustomObject]@{
        VerifiedRegisteredFiles = $verified
        TruncatedWriterPaths = $truncated.ToArray()
        RemovedUncommittedPaths = $removed.ToArray()
    }
}

function Remove-WinIROrphanedShadowsFromLedger {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$LedgerPath
    )

    if (-not (Test-Path -LiteralPath $LedgerPath -PathType Leaf)) {
        return @()
    }
    $rows = @(Import-Csv -LiteralPath $LedgerPath -Delimiter "`t" -ErrorAction Stop)
    $activeShadowIds = @{}
    foreach ($row in $rows) {
        $shadowId = ([string]$row.ShadowId).Trim()
        if ($shadowId -notmatch '^\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?$') {
            continue
        }
        if (([string]$row.Action -eq 'Create') -and ([string]$row.Result -eq 'Success')) {
            $activeShadowIds[$shadowId.ToLowerInvariant()] = $shadowId
        }
        elseif (([string]$row.Action -eq 'Delete') -and ([string]$row.Result -eq 'Success')) {
            $activeShadowIds.Remove($shadowId.ToLowerInvariant())
        }
    }

    $results = New-Object 'System.Collections.Generic.List[object]'
    if ($activeShadowIds.Count -eq 0) {
        return $results.ToArray()
    }
    $existing = @(Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction Stop)
    foreach ($shadowId in $activeShadowIds.Values) {
        $shadow = $existing |
            Where-Object { [string]$_.ID -eq [string]$shadowId } |
            Select-Object -First 1
        if ($null -eq $shadow) {
            $results.Add([PSCustomObject]@{
                ShadowId = $shadowId
                Status = 'AlreadyAbsent'
                Message = ''
            })
            continue
        }
        try {
            Remove-CimInstance -InputObject $shadow -ErrorAction Stop
            $results.Add([PSCustomObject]@{
                ShadowId = $shadowId
                Status = 'Removed'
                Message = ''
            })
        }
        catch {
            $results.Add([PSCustomObject]@{
                ShadowId = $shadowId
                Status = 'Failed'
                Message = $_.Exception.Message
            })
        }
    }
    return $results.ToArray()
}
