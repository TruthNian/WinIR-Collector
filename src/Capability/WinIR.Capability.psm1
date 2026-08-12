Set-StrictMode -Version 2.0

function New-WinIRCapabilityRecord {
    param(
        [Parameter(Mandatory = $true)][string]$CapabilityId,
        [Parameter(Mandatory = $true)][ValidateSet('Available', 'Unavailable', 'Unknown')][string]$State,
        [Parameter(Mandatory = $true)][string]$Evidence,
        [string]$Version = ''
    )

    return [PSCustomObject]@{
        SchemaVersion = '1.0.0'
        CapabilityId = $CapabilityId
        State = $State
        Evidence = $Evidence
        Version = $Version
        ObservedUtc = [DateTime]::UtcNow.ToString('o')
    }
}

function Get-WinIRCapabilityState {
    [CmdletBinding()]
    param(
        [object[]]$CapabilityRecords = @(),

        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[a-z][a-z0-9._-]{2,95}$')]
        [string]$CapabilityId
    )

    $matchingRecords = @(
        $CapabilityRecords |
            Where-Object { ([string]$_.CapabilityId) -eq $CapabilityId } |
            Select-Object -Last 1
    )
    if ($matchingRecords.Count -eq 0) {
        return 'Unknown'
    }

    $state = [string]$matchingRecords[0].State
    if ($state -notin @('Available', 'Unavailable', 'Unknown')) {
        return 'Unknown'
    }
    return $state
}

function Test-WinIRSecurityCenterApplicable {
    [CmdletBinding()]
    param(
        [object[]]$CapabilityRecords = @(),

        [Parameter(Mandatory = $true)]
        [ValidateSet('Client', 'Server')]
        [string]$PlatformClass
    )

    $state = Get-WinIRCapabilityState -CapabilityRecords $CapabilityRecords -CapabilityId 'cim.securitycenter'
    return -not (($PlatformClass -eq 'Server') -and ($state -eq 'Unavailable'))
}

function Get-WinIRHostCapabilityMatrix {
    [CmdletBinding()]
    param(
        [string]$System32Path = (Join-Path $env:SystemRoot 'System32')
    )

    $records = New-Object 'System.Collections.Generic.List[object]'
    $records.Add((New-WinIRCapabilityRecord 'windows.admin' $(if ((New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { 'Available' } else { 'Unavailable' }) 'Current token membership in BUILTIN\Administrators'))
    $records.Add((New-WinIRCapabilityRecord 'powershell.5.1' $(if ($PSVersionTable.PSVersion -ge [Version]'5.1') { 'Available' } else { 'Unavailable' }) ([string]$PSVersionTable.PSVersion) ([string]$PSVersionTable.PSVersion)))
    $records.Add((New-WinIRCapabilityRecord 'runtime.dotnet-process' 'Available' ([Diagnostics.Process].Assembly.FullName) ([Environment]::Version.ToString())))
    $records.Add((New-WinIRCapabilityRecord 'filesystem.local' 'Available' 'System.IO local filesystem APIs'))
    $records.Add((New-WinIRCapabilityRecord 'registry.read' $(if (Test-Path -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE') { 'Available' } else { 'Unavailable' }) 'HKLM\SOFTWARE provider read'))

    foreach ($nativeTool in @(
        [PSCustomObject]@{ Id = 'native.netstat'; Name = 'netstat.exe' },
        [PSCustomObject]@{ Id = 'native.wevtutil'; Name = 'wevtutil.exe' },
        [PSCustomObject]@{ Id = 'native.reg'; Name = 'reg.exe' },
        [PSCustomObject]@{ Id = 'native.schtasks'; Name = 'schtasks.exe' },
        [PSCustomObject]@{ Id = 'native.ipconfig'; Name = 'ipconfig.exe' },
        [PSCustomObject]@{ Id = 'native.route'; Name = 'route.exe' },
        [PSCustomObject]@{ Id = 'native.wsl'; Name = 'wsl.exe' }
    )) {
        $path = Join-Path $System32Path $nativeTool.Name
        $state = if (Test-Path -LiteralPath $path -PathType Leaf) { 'Available' } else { 'Unavailable' }
        $version = if ($state -eq 'Available') { [Diagnostics.FileVersionInfo]::GetVersionInfo($path).FileVersion } else { '' }
        $records.Add((New-WinIRCapabilityRecord $nativeTool.Id $state $path $version))
    }

    foreach ($commandDefinition in @(
        [PSCustomObject]@{ Id = 'cmdlet.net-tcp'; Name = 'Get-NetTCPConnection' },
        [PSCustomObject]@{ Id = 'cmdlet.net-udp'; Name = 'Get-NetUDPEndpoint' },
        [PSCustomObject]@{ Id = 'cmdlet.dns-cache'; Name = 'Get-DnsClientCache' },
        [PSCustomObject]@{ Id = 'cmdlet.defender'; Name = 'Get-MpComputerStatus' },
        [PSCustomObject]@{ Id = 'cmdlet.process-mitigation'; Name = 'Get-ProcessMitigation' }
    )) {
        $command = Get-Command -Name $commandDefinition.Name -ErrorAction SilentlyContinue
        $state = if ($null -ne $command) { 'Available' } else { 'Unavailable' }
        $evidence = if ($null -ne $command) { [string]$command.Source } else { $commandDefinition.Name }
        $version = if ($null -ne $command -and $null -ne $command.Version) { [string]$command.Version } else { '' }
        $records.Add((New-WinIRCapabilityRecord $commandDefinition.Id $state $evidence $version))
    }

    $tokenProbeCommand = Get-Command -Name Test-WinIRProcessSecurityContextCapability -ErrorAction SilentlyContinue
    if ($null -ne $tokenProbeCommand) {
        $tokenProbe = Test-WinIRProcessSecurityContextCapability
        $records.Add((New-WinIRCapabilityRecord 'runtime.process-token-query' $(if ($tokenProbe.Available) { 'Available' } else { 'Unavailable' }) ([string]$tokenProbe.Evidence)))
    }
    else {
        $records.Add((New-WinIRCapabilityRecord 'runtime.process-token-query' 'Unavailable' 'Execution-context module is unavailable.'))
    }
    $namedPipeProbeCommand = Get-Command -Name Get-WinIRNamedPipeSnapshot -ErrorAction SilentlyContinue
    if ($null -ne $namedPipeProbeCommand) {
        try {
            $namedPipeProbe = @(Get-WinIRNamedPipeSnapshot -MaximumPipes 1)
            $records.Add((New-WinIRCapabilityRecord 'filesystem.named-pipes' 'Available' ("Named-pipe namespace enumerated; probe rows={0}" -f $namedPipeProbe.Count)))
        }
        catch {
            $records.Add((New-WinIRCapabilityRecord 'filesystem.named-pipes' 'Unavailable' $_.Exception.Message))
        }
    }
    else {
        $records.Add((New-WinIRCapabilityRecord 'filesystem.named-pipes' 'Unavailable' 'Execution-context module is unavailable.'))
    }

    $wslExecutable = Join-Path $System32Path 'wsl.exe'
    $wslRegistryPresent = Test-Path -LiteralPath 'Registry::HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Lxss'
    $records.Add((New-WinIRCapabilityRecord 'feature.wsl' $(if ((Test-Path -LiteralPath $wslExecutable -PathType Leaf) -or $wslRegistryPresent) { 'Available' } else { 'Unavailable' }) ("wsl.exe={0}; HKCU Lxss={1}" -f (Test-Path -LiteralPath $wslExecutable -PathType Leaf), $wslRegistryPresent)))
    $containerEvidence = New-Object 'System.Collections.Generic.List[string]'
    foreach ($containerPath in @(
        (Join-Path $env:ProgramData 'Docker'),
        (Join-Path $env:ProgramData 'containerd'),
        (Join-Path $env:ProgramData 'Microsoft\Windows\Containers')
    )) {
        if (Test-Path -LiteralPath $containerPath -PathType Container) { $containerEvidence.Add($containerPath) }
    }
    foreach ($serviceName in @('docker', 'containerd', 'hns', 'vmcompute')) {
        if ($null -ne (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) { $containerEvidence.Add("Service:$serviceName") }
    }
    $records.Add((New-WinIRCapabilityRecord 'feature.containers' $(if ($containerEvidence.Count -gt 0) { 'Available' } else { 'Unavailable' }) $(if ($containerEvidence.Count -gt 0) { $containerEvidence -join '; ' } else { 'No known Windows/container runtime roots or services detected.' })))

    foreach ($cimDefinition in @(
        [PSCustomObject]@{ Id = 'cim.win32-process'; Namespace = 'root/cimv2'; Class = 'Win32_Process' },
        [PSCustomObject]@{ Id = 'cim.win32-service'; Namespace = 'root/cimv2'; Class = 'Win32_Service' },
        [PSCustomObject]@{ Id = 'cim.win32-operatingsystem'; Namespace = 'root/cimv2'; Class = 'Win32_OperatingSystem' },
        [PSCustomObject]@{ Id = 'cim.wmi-subscription'; Namespace = 'root/subscription'; Class = '__EventFilter' },
        [PSCustomObject]@{ Id = 'cim.securitycenter'; Namespace = 'root/SecurityCenter2'; Class = 'AntiVirusProduct' },
        [PSCustomObject]@{ Id = 'vss.create'; Namespace = 'root/cimv2'; Class = 'Win32_ShadowCopy' }
    )) {
        try {
            $cimClass = Get-CimClass -Namespace $cimDefinition.Namespace -ClassName $cimDefinition.Class -ErrorAction Stop
            $records.Add((New-WinIRCapabilityRecord $cimDefinition.Id 'Available' ("{0}:{1}" -f $cimDefinition.Namespace, $cimClass.CimClassName)))
        }
        catch {
            $records.Add((New-WinIRCapabilityRecord $cimDefinition.Id 'Unavailable' ("{0}:{1}; {2}" -f $cimDefinition.Namespace, $cimDefinition.Class, $_.Exception.Message)))
        }
    }
    $coreCimStates = @(
        $records |
            Where-Object { $_.CapabilityId -in @('cim.win32-process', 'cim.win32-service', 'cim.win32-operatingsystem') } |
            ForEach-Object { $_.State }
    )
    $records.Add((New-WinIRCapabilityRecord 'cim.core' $(if (@($coreCimStates | Where-Object { $_ -ne 'Available' }).Count -eq 0) { 'Available' } else { 'Unavailable' }) 'Win32_Process + Win32_Service + Win32_OperatingSystem'))

    foreach ($eventDefinition in @(
        [PSCustomObject]@{ Id = 'eventlog.powershell'; Name = 'Microsoft-Windows-PowerShell/Operational' },
        [PSCustomObject]@{ Id = 'eventlog.defender'; Name = 'Microsoft-Windows-Windows Defender/Operational' },
        [PSCustomObject]@{ Id = 'eventlog.sysmon'; Name = 'Microsoft-Windows-Sysmon/Operational' }
    )) {
        try {
            $log = Get-WinEvent -ListLog $eventDefinition.Name -ErrorAction Stop
            $records.Add((New-WinIRCapabilityRecord $eventDefinition.Id 'Available' ("Enabled={0}; RecordCount={1}" -f $log.IsEnabled, $log.RecordCount)))
        }
        catch {
            $records.Add((New-WinIRCapabilityRecord $eventDefinition.Id 'Unavailable' $_.Exception.Message))
        }
    }
    return $records.ToArray()
}

function Get-WinIRWindowsSupportDecision {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][int]$BuildNumber,
        [Parameter(Mandatory = $true)][Version]$PowerShellVersion,
        [Parameter(Mandatory = $true)][bool]$Is64BitOperatingSystem,
        [Parameter(Mandatory = $true)][bool]$Is64BitProcess,
        [int]$ProductType = 1,
        [string]$Caption = ''
    )

    $reasons = New-Object 'System.Collections.Generic.List[string]'
    $state = 'Supported'
    if (-not $Is64BitOperatingSystem -or -not $Is64BitProcess) {
        $state = 'Unsupported'
        $reasons.Add('A 64-bit Windows OS and 64-bit collector process are required.')
    }
    if ($PowerShellVersion -lt [Version]'5.1') {
        $state = 'Unsupported'
        $reasons.Add('Windows PowerShell 5.1 or newer is required.')
    }
    if ($BuildNumber -lt 14393) {
        $state = 'Unsupported'
        $reasons.Add('Windows 10 1607 / Windows Server 2016 build 14393 is the minimum supported platform.')
    }
    if ($BuildNumber -eq 0 -and $state -ne 'Unsupported') {
        $state = 'Degraded'
        $reasons.Add('The Windows build could not be established.')
    }
    if ($reasons.Count -eq 0) {
        $reasons.Add('Host meets the current WinIR minimum platform contract; individual capabilities remain independently assessed.')
    }
    return [PSCustomObject]@{
        SchemaVersion = '1.0.0'
        PolicyVersion = 'WinIR-Windows-Support/1.0.0'
        State = $state
        Caption = $Caption
        BuildNumber = $BuildNumber
        ProductType = $ProductType
        PlatformClass = if ($ProductType -eq 1) { 'Client' } else { 'Server' }
        PowerShellVersion = [string]$PowerShellVersion
        Is64BitOperatingSystem = $Is64BitOperatingSystem
        Is64BitProcess = $Is64BitProcess
        Reasons = $reasons.ToArray()
    }
}

Export-ModuleMember -Function @(
    'New-WinIRCapabilityRecord',
    'Get-WinIRCapabilityState',
    'Test-WinIRSecurityCenterApplicable',
    'Get-WinIRHostCapabilityMatrix',
    'Get-WinIRWindowsSupportDecision'
)
