Set-StrictMode -Version 2.0

function Initialize-WinIRExecutionNativeType {
    if ('WinIRCollector.Native.ProcessSecurity' -as [type]) { return }
    if ($env:OS -ne 'Windows_NT') { throw 'Process security-context collection is only available on Windows.' }
    $source = @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace WinIRCollector.Native
{
    public sealed class ProcessSecurityContext
    {
        public int ProcessId { get; set; }
        public string QueryStatus { get; set; }
        public int Win32Error { get; set; }
        public string ErrorMessage { get; set; }
        public string UserSid { get; set; }
        public string UserName { get; set; }
        public string IntegritySid { get; set; }
        public int IntegrityRid { get; set; }
        public string IntegrityLevel { get; set; }
        public bool Elevated { get; set; }
        public int ElevationType { get; set; }
        public bool IsAppContainer { get; set; }
        public int TokenSessionId { get; set; }
        public bool VirtualizationEnabled { get; set; }
        public bool UiAccess { get; set; }
        public uint ProtectionLevel { get; set; }
        public string ProtectionName { get; set; }
        public ushort ProcessMachine { get; set; }
        public ushort NativeMachine { get; set; }
    }

    public static class ProcessSecurity
    {
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const uint TOKEN_QUERY = 0x0008;

        [StructLayout(LayoutKind.Sequential)]
        private struct SID_AND_ATTRIBUTES { public IntPtr Sid; public uint Attributes; }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_USER { public SID_AND_ATTRIBUTES User; }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_MANDATORY_LABEL { public SID_AND_ATTRIBUTES Label; }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_PROTECTION_LEVEL_INFORMATION { public uint ProtectionLevel; }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inheritHandle, int processId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(IntPtr tokenHandle, int informationClass, IntPtr information, int informationLength, out int returnLength);

        [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "GetProcessInformation")]
        private static extern bool GetProcessInformation(IntPtr processHandle, int informationClass, ref PROCESS_PROTECTION_LEVEL_INFORMATION information, uint informationSize);

        [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "IsWow64Process2")]
        private static extern bool IsWow64Process2(IntPtr processHandle, out ushort processMachine, out ushort nativeMachine);

        private static IntPtr GetTokenBuffer(IntPtr token, int informationClass, out int length)
        {
            length = 0;
            GetTokenInformation(token, informationClass, IntPtr.Zero, 0, out length);
            if (length <= 0) throw new Win32Exception(Marshal.GetLastWin32Error());
            IntPtr buffer = Marshal.AllocHGlobal(length);
            if (!GetTokenInformation(token, informationClass, buffer, length, out length))
            {
                int error = Marshal.GetLastWin32Error();
                Marshal.FreeHGlobal(buffer);
                throw new Win32Exception(error);
            }
            return buffer;
        }

        private static int ReadTokenInt32(IntPtr token, int informationClass)
        {
            int length;
            IntPtr buffer = GetTokenBuffer(token, informationClass, out length);
            try { return Marshal.ReadInt32(buffer); }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        private static int GetIntegrityRid(IntPtr sid)
        {
            int subAuthorityCount = Marshal.ReadByte(sid, 1);
            if (subAuthorityCount <= 0) return 0;
            return Marshal.ReadInt32(sid, 8 + ((subAuthorityCount - 1) * 4));
        }

        private static string IntegrityName(int rid)
        {
            if (rid < 0x1000) return "Untrusted";
            if (rid < 0x2000) return "Low";
            if (rid < 0x3000) return "Medium";
            if (rid < 0x4000) return "High";
            if (rid < 0x5000) return "System";
            return "Protected";
        }

        private static string ProtectionName(uint level)
        {
            switch (level)
            {
                case 0: return "WinTcb-Light";
                case 1: return "Windows";
                case 2: return "Windows-Light";
                case 3: return "Antimalware-Light";
                case 4: return "Lsa-Light";
                case 5: return "WinTcb";
                case 6: return "Codegen-Light";
                case 7: return "Authenticode";
                case 8: return "PPL-App";
                case 0xFFFFFFFE: return "None";
                case 0xFFFFFFFF: return "Same";
                default: return "Unknown-" + level.ToString();
            }
        }

        public static ProcessSecurityContext Query(int processId)
        {
            ProcessSecurityContext result = new ProcessSecurityContext
            {
                ProcessId = processId,
                QueryStatus = "Failed",
                ErrorMessage = "",
                UserSid = "",
                UserName = "",
                IntegritySid = "",
                IntegrityLevel = "Unknown",
                ProtectionName = "Unknown"
            };
            IntPtr process = IntPtr.Zero;
            IntPtr token = IntPtr.Zero;
            try
            {
                process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, processId);
                if (process == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                if (!OpenProcessToken(process, TOKEN_QUERY, out token)) throw new Win32Exception(Marshal.GetLastWin32Error());

                int length;
                IntPtr userBuffer = GetTokenBuffer(token, 1, out length);
                try
                {
                    TOKEN_USER tokenUser = (TOKEN_USER)Marshal.PtrToStructure(userBuffer, typeof(TOKEN_USER));
                    SecurityIdentifier sid = new SecurityIdentifier(tokenUser.User.Sid);
                    result.UserSid = sid.Value;
                    try { result.UserName = sid.Translate(typeof(NTAccount)).Value; }
                    catch { result.UserName = ""; }
                }
                finally { Marshal.FreeHGlobal(userBuffer); }

                IntPtr integrityBuffer = GetTokenBuffer(token, 25, out length);
                try
                {
                    TOKEN_MANDATORY_LABEL label = (TOKEN_MANDATORY_LABEL)Marshal.PtrToStructure(integrityBuffer, typeof(TOKEN_MANDATORY_LABEL));
                    SecurityIdentifier integritySid = new SecurityIdentifier(label.Label.Sid);
                    result.IntegritySid = integritySid.Value;
                    result.IntegrityRid = GetIntegrityRid(label.Label.Sid);
                    result.IntegrityLevel = IntegrityName(result.IntegrityRid);
                }
                finally { Marshal.FreeHGlobal(integrityBuffer); }

                result.ElevationType = ReadTokenInt32(token, 18);
                result.Elevated = ReadTokenInt32(token, 20) != 0;
                result.TokenSessionId = ReadTokenInt32(token, 12);
                result.VirtualizationEnabled = ReadTokenInt32(token, 24) != 0;
                result.UiAccess = ReadTokenInt32(token, 26) != 0;
                result.IsAppContainer = ReadTokenInt32(token, 29) != 0;

                try
                {
                    PROCESS_PROTECTION_LEVEL_INFORMATION protection = new PROCESS_PROTECTION_LEVEL_INFORMATION();
                    if (GetProcessInformation(process, 7, ref protection, (uint)Marshal.SizeOf(typeof(PROCESS_PROTECTION_LEVEL_INFORMATION))))
                    {
                        result.ProtectionLevel = protection.ProtectionLevel;
                        result.ProtectionName = ProtectionName(protection.ProtectionLevel);
                    }
                }
                catch (EntryPointNotFoundException) { result.ProtectionName = "UnsupportedApi"; }

                try
                {
                    ushort processMachine, nativeMachine;
                    if (IsWow64Process2(process, out processMachine, out nativeMachine))
                    {
                        result.ProcessMachine = processMachine;
                        result.NativeMachine = nativeMachine;
                    }
                }
                catch (EntryPointNotFoundException) { }

                result.QueryStatus = "Collected";
                return result;
            }
            catch (Win32Exception ex)
            {
                result.Win32Error = ex.NativeErrorCode;
                result.ErrorMessage = ex.Message;
                return result;
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.GetType().FullName + ": " + ex.Message;
                return result;
            }
            finally
            {
                if (token != IntPtr.Zero) CloseHandle(token);
                if (process != IntPtr.Zero) CloseHandle(process);
            }
        }
    }
}
'@
    Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop
}

function Get-WinIRProcessSecurityContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][int[]]$ProcessId,
        [ValidateRange(1, 16384)][int]$MaximumProcesses = 8192
    )

    Initialize-WinIRExecutionNativeType
    $rows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($id in @($ProcessId | Where-Object { $_ -gt 0 } | Sort-Object -Unique | Select-Object -First $MaximumProcesses)) {
        $rows.Add([WinIRCollector.Native.ProcessSecurity]::Query([int]$id))
    }
    return $rows.ToArray()
}

function Test-WinIRProcessSecurityContextCapability {
    [CmdletBinding()]
    param()

    try {
        $record = @(Get-WinIRProcessSecurityContext -ProcessId $PID -MaximumProcesses 1)[0]
        return [PSCustomObject]@{
            Available = ([string]$record.QueryStatus -eq 'Collected')
            Evidence = if ([string]$record.QueryStatus -eq 'Collected') { "Current process token opened; SID=$($record.UserSid); Integrity=$($record.IntegrityLevel)" } else { "Win32Error=$($record.Win32Error); $($record.ErrorMessage)" }
        }
    }
    catch {
        return [PSCustomObject]@{ Available = $false; Evidence = $_.Exception.Message }
    }
}

function Get-WinIRNamedPipeSnapshot {
    [CmdletBinding()]
    param([ValidateRange(1, 50000)][int]$MaximumPipes = 10000)

    $observedUtc = [DateTime]::UtcNow.ToString('o')
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $count = 0
    foreach ($pipe in @(Get-ChildItem -LiteralPath '\\.\pipe\' -ErrorAction Stop | Sort-Object Name)) {
        $count++
        if ($count -gt $MaximumPipes) { break }
        $rows.Add([PSCustomObject]@{
            SchemaVersion = '1.0.0'
            Name = [string]$pipe.Name
            FullName = [string]$pipe.FullName
            ObservedUtc = $observedUtc
        })
    }
    return $rows.ToArray()
}

Export-ModuleMember -Function @(
    'Initialize-WinIRExecutionNativeType',
    'Get-WinIRProcessSecurityContext',
    'Test-WinIRProcessSecurityContextCapability',
    'Get-WinIRNamedPipeSnapshot'
)
