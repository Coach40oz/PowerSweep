# Runs powersweep.ps1 unattended in PowerShell processes of its own, the way an RMM tool or a scheduled task starts it.
# The only tests that see the real command line, the real console host and the real exit code. Scans loopback only.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Shell = (Get-Process -Id $PID).Path
    $script:File = Get-PSWScriptPath -Script full
    # What "& ([scriptblock]::Create((irm <url>)))" does, without the download.
    $script:Block = "& ([scriptblock]::Create([System.IO.File]::ReadAllText('{0}')))" -f $script:File.Replace("'", "''")

    function Invoke-Shell {
        # Starts a shell, gives it Text on standard input and closes that. Kills it after a minute, so a prompt fails the test.
        param([string[]]$Arguments, [string]$Text = '')
        $info = New-Object System.Diagnostics.ProcessStartInfo
        $info.FileName = $script:Shell
        # ArgumentList does not exist in .NET Framework.
        $info.Arguments = @(@('-NoProfile') + $Arguments | ForEach-Object { '"' + $_.Replace('"', '\"') + '"' }) -join ' '
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardInput = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $process = [System.Diagnostics.Process]::Start($info)
        try {
            $output = $process.StandardOutput.ReadToEndAsync()
            $errors = $process.StandardError.ReadToEndAsync()
            if ($Text) { $process.StandardInput.Write($Text) }
            $process.StandardInput.Close()
            $ended = $process.WaitForExit(60000)
            if (-not $ended) { $process.Kill(); $process.WaitForExit() }
            return [pscustomobject]@{ Ended = $ended; ExitCode = $process.ExitCode; Output = $output.Result; Errors = $errors.Result }
        }
        finally { $process.Dispose() }
    }

    function Invoke-Unattended {
        # Form 1: a file. Form 2: the text of the script as a block, in a command.
        param([int]$Form, [string]$Parameters)
        if ($Form -eq 1) { return (Invoke-Shell -Arguments (@('-ExecutionPolicy', 'Bypass', '-File', $script:File) + $Parameters.Split(' '))) }
        return (Invoke-Shell -Arguments '-Command', "$script:Block $Parameters")
    }

    function Assert-PlainOutput {
        param($Run)
        $Run.Ended | Should -BeTrue -Because "it must not wait for anybody. Output: $($Run.Output)"
        $Run.Errors | Should -Not -Match 'Exception|Error'
        # A line that is drawn again starts with a carriage return that no line feed follows.
        $Run.Output | Should -Not -Match "`r(?!`n)|\x1b|Esc stops"
        $Run.Output | Should -Not -Match 'Type a key|\(y/N\)|Enter =|Q quit|Press any key|devices, ports, shares, risks'
    }
}

Describe 'Unattended, start form <Form>' -ForEach @(@{ Form = 1 }, @{ Form = 2 }) {
    BeforeEach {
        $folder = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
    }

    It 'scans, saves and ends with exit code 0' {
        $run = Invoke-Unattended -Form $Form -Parameters "-NoMenu -Range 127.0.0.1-3 -ScanProfile Quick -Json -OutFolder $folder"
        Assert-PlainOutput $run
        $run.ExitCode | Should -Be 0 -Because $run.Output
        $run.Output | Should -Match 'Hosts found: \d of 3 addresses'
        $files = @(Get-ChildItem -LiteralPath $folder)
        $files.Count | Should -Be 1
        $files[0].Name | Should -Match '^PowerSweep_\d{8}_\d{6}\.json$'
        $report = [System.IO.File]::ReadAllText($files[0].FullName) | ConvertFrom-Json
        $report.ScanMetadata.StartIP | Should -Be '127.0.0.1'
        $report.ScanMetadata.EndIP | Should -Be '127.0.0.3'
        $report.ScanMetadata.Completed | Should -BeTrue
        @($report.Hosts | ForEach-Object { $_.IPAddress }) | Should -Contain '127.0.0.1'
    }

    It 'ends with exit code 2 when something changed since the last run, and 0 when nothing did' {
        $listener = New-PSWLoopbackListener
        try {
            $parameters = "-NoMenu -Range 127.0.0.1 -ScanProfile Quick -Ports $($listener.Port) -Compare Latest -AlertOnChange -OutFolder $folder"
            $first = Invoke-Unattended -Form $Form -Parameters $parameters
            $same = Invoke-Unattended -Form $Form -Parameters $parameters
        }
        finally { $listener.Listener.Stop() }
        $changed = Invoke-Unattended -Form $Form -Parameters $parameters
        foreach ($run in $first, $same, $changed) { Assert-PlainOutput $run }
        $first.Output | Should -Match 'Nothing to compare with yet'
        $first.ExitCode | Should -Be 0 -Because $first.Output
        $same.Output | Should -Match '0 new, 0 removed, 0 changed, 1 unchanged'
        $same.ExitCode | Should -Be 0 -Because $same.Output
        $changed.Output | Should -Match "closed $($listener.Port)"
        $changed.ExitCode | Should -Be 2 -Because $changed.Output
        @(Get-ChildItem -LiteralPath $folder).Count | Should -Be 3
    }

    It 'takes a list of ports' {
        $run = Invoke-Unattended -Form $Form -Parameters "-NoMenu -Range 127.0.0.1 -ScanProfile Quick -Ports 9,65000-65001 -TimeoutMs 100 -Json -OutFolder $folder"
        $run.ExitCode | Should -Be 0 -Because $run.Output
        $report = [System.IO.File]::ReadAllText(@(Get-ChildItem -LiteralPath $folder)[0].FullName) | ConvertFrom-Json
        @($report.ScanMetadata.PortsScanned) -join ',' | Should -Be '9,65000,65001'
    }

    It 'ends with exit code 1 and one sentence for a wrong value' {
        $run = Invoke-Unattended -Form $Form -Parameters '-NoMenu -TimeoutMs 7 -Json'
        Assert-PlainOutput $run
        $run.ExitCode | Should -Be 1
        $run.Output.Trim() | Should -BeExactly "-TimeoutMs '7' is not usable: it must be a whole number from 100 to 5000."
    }
}

Describe 'Started with Invoke-Expression in a script that has arguments of its own' {
    It 'opens the menu: those arguments are not for PowerSweep' {
        $wrapper = Join-Path $TestDrive 'caller.ps1'
        Set-Content -LiteralPath $wrapper -Value ("Invoke-Expression ([System.IO.File]::ReadAllText('{0}'))" -f $script:File.Replace("'", "''"))
        $run = Invoke-Shell -Arguments '-ExecutionPolicy', 'Bypass', '-File', $wrapper, 'client-a', '-NoMenu' -Text "Q`n"
        $run.Output | Should -Match 'Type a key'
        $run.Output | Should -Match 'Goodbye'
        $run.ExitCode | Should -Be 0
    }
}

Describe 'The exit code' {
    It 'comes out of an encoded command, too' {
        $command = "[Net.ServicePointManager]::SecurityProtocol = 'Tls12'`n$script:Block -NoMenu -Range x`n"
        $run = Invoke-Shell -Arguments '-EncodedCommand', ([Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($command)))
        $run.ExitCode | Should -Be 1 -Because $run.Output
    }

    It 'does not cut off a script that goes on afterwards' {
        $wrapper = Join-Path $TestDrive 'wrapper.ps1'
        Set-Content -LiteralPath $wrapper -Value "$script:Block -NoMenu -Range x", '"AFTER=$LASTEXITCODE"', 'exit 7'
        $run = Invoke-Shell -Arguments '-ExecutionPolicy', 'Bypass', '-File', $wrapper
        $run.Output | Should -Match 'AFTER=1'
        $run.ExitCode | Should -Be 7
    }

    It 'does not close a session that reads commands: <Name>' -ForEach @(@{ Name = 'a prompt'; Options = @() }, @{ Name = '-Command -'; Options = @('-Command', '-') }) {
        $run = Invoke-Shell -Arguments $Options -Text ("$script:Block -NoMenu -Range x`n" + '"STILL HERE=$($LASTEXITCODE + 1)"' + "`n")
        $run.Output | Should -Match 'STILL HERE=2'
    }

    It 'is 1 where a security policy forbids Full Language mode' {
        $path = $script:File.Replace("'", "''")
        $run = Invoke-Shell -Arguments '-ExecutionPolicy', 'Bypass', '-Command', "`$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'; & '$path' -NoMenu"
        $run.Ended | Should -BeTrue
        ($run.Output + $run.Errors) | Should -Match 'Full Language'
        $run.ExitCode | Should -Be 1
    }
}
