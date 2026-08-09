$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Import-Module (Join-Path $repositoryRoot 'src\Core\WinIR.Core.psm1') -Force
Import-Module (Join-Path $repositoryRoot 'src\Runtime\WinIR.Runtime.psm1') -Force

function New-TestJobCommandLine {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ApplicationPath,

        [string[]]$Arguments = @()
    )

    $encoded = @($Arguments | ForEach-Object { ConvertTo-WinIRProcessArgument $_ }) -join ' '
    $commandLine = ConvertTo-WinIRProcessArgument $ApplicationPath
    if (-not [string]::IsNullOrWhiteSpace($encoded)) {
        $commandLine += ' ' + $encoded
    }
    return $commandLine
}

Describe 'Job Object native-process watchdog' {
    It 'captures redirected output and reaches an empty job on normal exit' {
        $application = Join-Path $env:SystemRoot 'System32\cmd.exe'
        $commandLine = New-TestJobCommandLine $application @('/d', '/c', 'echo WINIR_JOB_OUTPUT')
        $process = Start-WinIRJobProcess `
            -ApplicationPath $application `
            -CommandLine $commandLine `
            -WorkingDirectory (Split-Path -Parent $application)
        $stdout = New-Object IO.MemoryStream
        $stderr = New-Object IO.MemoryStream
        try {
            $stdoutTask = $process.StandardOutput.CopyToAsync($stdout)
            $stderrTask = $process.StandardError.CopyToAsync($stderr)
            $deadline = [DateTime]::UtcNow.AddSeconds(10)
            while (($process.ActiveProcessCount -gt 0) -and ([DateTime]::UtcNow -lt $deadline)) {
                Start-Sleep -Milliseconds 25
            }
            $process.ActiveProcessCount | Should Be 0
            $process.ParentHasExited | Should Be $true
            $process.ExitCode | Should Be 0
            $stdoutTask.Wait(5000) | Should Be $true
            $stderrTask.Wait(5000) | Should Be $true
            $text = [Text.Encoding]::Default.GetString($stdout.ToArray())
            $text | Should Match 'WINIR_JOB_OUTPUT'
        }
        finally {
            $process.Dispose()
            $stdout.Dispose()
            $stderr.Dispose()
        }
    }

    It 'terminates a spawned descendant and reports no residual process IDs' {
        $application = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $childScript = @'
$child = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\ping.exe') -ArgumentList @('-t','127.0.0.1') -WindowStyle Hidden -PassThru
[Console]::Out.WriteLine($child.Id)
Start-Sleep -Seconds 60
'@
        $commandLine = New-TestJobCommandLine $application @(
            '-NoProfile',
            '-NonInteractive',
            '-Command',
            $childScript
        )
        $process = Start-WinIRJobProcess `
            -ApplicationPath $application `
            -CommandLine $commandLine `
            -WorkingDirectory (Split-Path -Parent $application)
        $knownProcessIds = @()
        try {
            $deadline = [DateTime]::UtcNow.AddSeconds(10)
            do {
                Start-Sleep -Milliseconds 50
                $knownProcessIds = @($process.GetProcessIds())
            } while (($knownProcessIds.Count -lt 2) -and ([DateTime]::UtcNow -lt $deadline))

            ($knownProcessIds.Count -ge 2) | Should Be $true
            $termination = Stop-WinIRJobProcess -JobProcess $process -WaitMilliseconds 5000
            $termination.Success | Should Be $true
            $termination.ActiveProcessCountAfterTermination | Should Be 0
            @($termination.ResidualProcessIds).Count | Should Be 0

            Start-Sleep -Milliseconds 200
            $stillAlive = @(
                $knownProcessIds |
                    Where-Object { $null -ne (Get-Process -Id $_ -ErrorAction SilentlyContinue) }
            )
            $stillAlive.Count | Should Be 0
        }
        finally {
            $process.Dispose()
        }
    }
}
