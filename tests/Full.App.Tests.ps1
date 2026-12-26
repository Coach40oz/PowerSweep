# Tests for the full app as a whole: launch, menu, dialogs, scan flow, exports and quit, driven through the virtual console.
# Everything is the real code except the wire functions, the Esc key, the Windows check and the default settings path.
# The simulated network is a /29 whose six addresses all answer, so a complete scan takes well under a second.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')

    # What the overrides below look at. Reset before every test.
    function Reset-AppTest {
        $global:AppTest = @{
            Esc = ''; Windows = $true; NetworkDown = $false; ThrowAfterPings = 0; LaunchError = $false; Output = @(); Errors = @(); ExitCodes = @()
            Titles = New-Object System.Collections.ArrayList; ConfigPath = (Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '/config.json'))
        }
    }
    Reset-AppTest

    $appOverride = Get-PSWFakeNetworkOverride
    $appOverride['Get-PSWNetworkInfo'] = {
        try { [void]$global:AppTest.Titles.Add($Host.UI.RawUI.WindowTitle) } catch { [void]$global:AppTest.Titles.Add('?') }
        if ($global:AppTest.LaunchError) { throw 'simulated launch failure' }
        return $global:PSWFakeNet.NetworkInfo
    }
    $appOverride['Get-PSWPingResult'] = {
        param($Ticket)
        $global:PSWFakeNet.InFlight--
        if (($global:AppTest.ThrowAfterPings -gt 0) -and ($global:PSWFakeNet.PingStarts -gt $global:AppTest.ThrowAfterPings)) { throw 'simulated engine failure' }
        if (@($global:AppTest['Unreachable']) -contains $Ticket.Address) { $Ticket.ErrorText = 'permission denied'; return $null }
        if ($global:AppTest.NetworkDown) { $Ticket.ErrorText = 'the network is down'; return $null }
        if ($Ticket.Tag.Reply) { return [int]$Ticket.Tag.Rtt }
        return $null
    }
    $appOverride['Test-PSWCancelRequested'] = {
        $net = $global:PSWFakeNet
        if ($global:AppTest.Esc -eq 'Sweep') { return ($net.LookupStarts -gt 0) }
        if ($global:AppTest.Esc -eq 'Ports') { return ($net.ConnectStarts -gt 0) }
        if ($global:AppTest.Esc -eq 'Shares') { return ($net.NetViewStarts -gt 0) }
        return ($global:AppTest.Esc -eq 'Start')
    }
    $appOverride['Test-PSWWindows'] = { return $global:AppTest.Windows }
    $appOverride['Get-PSWDefaultConfigPath'] = { return $global:AppTest.ConfigPath }
    # Never the real one here: it may end the process. What it decides is tested in Full.Features and Unattended.
    $appOverride['Exit-PSWRun'] = { param([int]$Code) $global:AppTest.ExitCodes += $Code }
    $appCode = Get-PSWFunctionBlock -Script full -Override $appOverride
    . $appCode

    function New-TestHost {
        # A device that answers at once; every port that is not open refuses the connection.
        param([string]$Name, [int[]]$Open = @(), [string[]]$Shares = @())
        return @{ Rtt = 1; Name = $Name; NameDelayMs = 1; OpenPorts = $Open; RefusedPorts = @(@(Get-PSWScanProfile -Name 'Security').CustomPorts) + @(8000..8010); Shares = $Shares }
    }

    function New-Office {
        return @{
            '192.168.1.9'  = New-TestHost -Name 'gw' -Open 80, 443
            '192.168.1.10' = New-TestHost -Name 'admin-pc'
            '192.168.1.11' = New-TestHost -Name 'srv-files.corp.local' -Open 139, 445 -Shares 'Public', 'Data'
            '192.168.1.12' = New-TestHost -Name 'switch1' -Open 23
            '192.168.1.13' = New-TestHost -Name 'web1' -Open 80, 3389
            '192.168.1.14' = New-TestHost -Name 'phone'
        }
    }

    function Invoke-App {
        # Runs the app with scripted input. Afterwards $global:PSWTest, $global:PSWFakeNet and $global:AppTest tell what happened.
        param([string[]]$Inputs = @(), [int]$Width = 120, [bool]$Interactive = $true, [hashtable]$Hosts = (New-Office), [hashtable]$Neighbors = @{}, $NetworkInfo, [switch]$NoNetwork, [object[]]$Arguments)
        if ($null -eq $NetworkInfo) { $NetworkInfo = New-PSWFakeNetworkInfo -IPAddress '192.168.1.10' -PrefixLength 29 -Gateway '192.168.1.9' }
        $null = New-PSWFakeNetwork -NetworkInfo $NetworkInfo -Hosts $Hosts -Neighbors $Neighbors
        if ($NoNetwork) { $global:PSWFakeNet.NetworkInfo = $null }
        Enable-PSWVirtualConsole -Width $Width -Interactive $Interactive -Inputs $Inputs
        $before = $global:Error.Count
        $global:AppTest.Output = @(Start-PowerSweep $Arguments)
        if ($global:Error.Count -gt $before) { $global:AppTest.Errors = @($global:Error | Select-Object -First ($global:Error.Count - $before)) }
    }

    function Get-Screen { return @(Get-PSWScreenLines | ForEach-Object { $_.TrimEnd() }) }

    function Get-LineCount {
        param([string]$Pattern)
        return @(Get-Screen | Where-Object { $_ -cmatch $Pattern }).Count
    }

    function Get-AfterInput {
        # The lines printed between the Nth answer of the user and the next prompt.
        param([int]$Number)
        $answers = 0
        foreach ($line in @(Get-Screen)) {
            if ($line -match ' <<.*>>$') { $answers++; continue }
            if ($answers -eq $Number) { $line }
        }
    }

    function Get-Outcome {
        # The same without frames, headings and blank lines: what the app had to say.
        param([int]$Number)
        return @(Get-AfterInput $Number | Where-Object { $_ -and ($_ -notmatch '^[\u2500-\u257F]') })
    }

    function Get-BannerCount { return (Get-LineCount -Pattern 'devices, ports, shares, risks +v5\.1$') }
    function Get-ScanCount { return (Get-LineCount -Pattern '^\u2500\u2500 Scanning ') }
    function Get-ReportCount { return (Get-LineCount -Pattern '^Hosts found: ') }

    function Get-FlushedRead {
        # The numbers of the prompts before which waiting key presses were dropped.
        $read = 0; $flushed = $false
        foreach ($entry in $global:PSWTest.Events) {
            if ($entry -eq 'FLUSH') { $flushed = $true }
            elseif ($entry -like 'READ*') { $read++; if ($flushed) { $read }; $flushed = $false }
        }
    }

    function New-ExportFolder {
        $folder = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        [void](New-Item -ItemType Directory -Path $folder)
        return $folder
    }

    function New-BadFolder {
        # A folder nobody can create, not even root: its parent is a file.
        $file = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        Set-Content -LiteralPath $file -Value 'x'
        return (Join-Path $file 'sub')
    }
}

AfterAll { Remove-Variable -Name AppTest -Scope Global -ErrorAction SilentlyContinue }

Describe 'Full app' {
    BeforeEach { Reset-AppTest }

    AfterEach {
        Disable-PSWVirtualConsole
        if ($global:PSWTest) { $global:PSWTest.GuardViolations.Count | Should -Be 0 }
    }

    Context 'launch' {
        It 'shows title, network and menu once, on one screen, without lag, errors or output (<Width> columns)' -ForEach @(@{ Width = 120; Rows = 30 }, @{ Width = 80; Rows = 25 }) {
            Invoke-App -Inputs 'Q' -Width $Width
            Get-BannerCount | Should -Be 1
            # Twice the title would also mean twice its rows of block letters.
            $art = Get-LineCount -Pattern '\u2588'
            $art | Should -BeGreaterThan 2
            $art | Should -BeLessOrEqual 6
            $global:PSWTest.ClearCount | Should -Be 1
            $global:PSWTest.SleepMs | Should -BeLessOrEqual 350
            $global:PSWTest.KeyWaits | Should -Be 0
            $global:AppTest.Output.Count | Should -Be 0
            $global:AppTest.Errors.Count | Should -Be 0
            $global:PSWFakeNet.PingStarts | Should -Be 0
            $screen = @(Get-PSWScreenLines -SinceLastClear)
            $prompt = @($screen | Select-String -SimpleMatch 'Type a key, then Enter')[0].LineNumber
            $prompt | Should -BeLessOrEqual $Rows
            ($screen[0..($prompt - 1)] -join "`n") | Should -Match 'YOUR NETWORK'
            @(Get-Screen)[-1] | Should -Match 'Goodbye'
        }

        It 'shows every key with its current value' {
            Invoke-App -Inputs 'Q'
            $text = Get-PSWScreenText
            foreach ($row in 'S +Start scan +6 addresses, a few seconds \+ the checks below', '1 +Scan profile +Custom', '2 +IP range +192\.168\.1\.9 - 192\.168\.1\.14',
                'N +Local network +192\.168\.1\.8/29 \(in use\)', '3 +Timeout and probes +300 ms, 128 at a time', '4 +Ports to scan +34 default ports', 'T +Open ports +ON', 'H +Shared folders +ON',
                'V +Vulnerabilities +ON', 'E +As CSV +off', 'J +As JSON +off', 'P +To folder +Desktop', 'F +Filter results +after a scan', 'C +Compare scans +after a scan', 'X +Save settings',
                'L +Load settings', 'A +Help and about', 'Q +Quit') { $text | Should -Match "  $row" }
            $global:PSWTest.Prompts[0] | Should -Be 'Type a key, then Enter (S = start scan)'
        }

        It 'drops keys typed during the launch and after a scan, and keeps the ones typed between two dialog prompts' {
            # Old versions answered the next prompts with them, each time with a new banner.
            Invoke-App -Inputs '3', '400', '64', 'S', 'n', 'T', 'xyz', '3', '500', '32', 'Q'
            # 1 first menu prompt, 5 save question, 6 first menu prompt after the scan; nothing in the dialogs (2, 3, 9, 10).
            (@(Get-FlushedRead) -join ',') | Should -Be '1,5,6'
            Get-LineCount -Pattern '^Timeout 500 ms, 32 parallel probes$' | Should -Be 1
        }

        It 'starts without a network, asks for a range first and scans once it has one' {
            Invoke-App -NoNetwork -Inputs 'S', '2', '192.168.1.9-192.168.1.14', 'S', 'n', 'Q'
            $text = Get-PSWScreenText
            $text | Should -Match 'No active IPv4 network was found'
            $text | Should -Match 'S +Start scan +set an IP range first \(2\)'
            $global:PSWTest.Prompts[0] | Should -Be 'Type a key, then Enter'
            @(Get-AfterInput 1) -join '|' | Should -Match '^Set an IP range first[^|]*$'
            Get-ReportCount | Should -Be 1
            $global:AppTest.Errors.Count | Should -Be 0
        }

        It 'explains itself in one sentence when the session is not in Full Language mode' {
            $code = $appCode.ToString() + "`nStart-PowerSweep"
            $initial = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
            $initial.LanguageMode = 'ConstrainedLanguage'
            $shell = [powershell]::Create($initial)
            try {
                $output = @($shell.AddScript($code).Invoke())
                $output.Count | Should -Be 0
                $shell.Streams.Error.Count | Should -Be 0
                @($shell.Streams.Information).Count | Should -Be 1
                "$($shell.Streams.Information[0])" | Should -Match 'needs Full Language mode; this session is ConstrainedLanguage \(a security policy of this PC\)'
            }
            finally { $shell.Dispose() }
        }
    }

    Context 'session around the app' {
        It 'restores the window title after <Way>' -ForEach @(
            @{ Way = 'Q'; Inputs = @('Q'); LaunchError = $false }
            @{ Way = 'end of input'; Inputs = @(); LaunchError = $false }
            @{ Way = 'an exception'; Inputs = @('Q'); LaunchError = $true }
        ) {
            $old = $null
            try { $old = $Host.UI.RawUI.WindowTitle; $Host.UI.RawUI.WindowTitle = 'my own title' } catch { $old = $null }
            if ($null -eq $old) { Set-ItResult -Skipped -Because 'this host has no window title'; return }
            try {
                $global:AppTest.LaunchError = $LaunchError
                if ($LaunchError) { { Invoke-App -Inputs $Inputs } | Should -Throw '*simulated launch failure*' } else { Invoke-App -Inputs $Inputs }
                $global:AppTest.Titles[0] | Should -Be 'PowerSweep v5.1'
                $Host.UI.RawUI.WindowTitle | Should -Be 'my own title'
            }
            finally { $Host.UI.RawUI.WindowTitle = $old }
        }

        It 'leaves variables and preferences of the session alone when started with Invoke-Expression' {
            # Also with preferences that are not the default ones, and with a scan that fails.
            $shell = [powershell]::Create()
            try {
                $result = @($shell.AddScript({
                            param($HelperPath, $Code)
                            . $HelperPath
                            $net = New-PSWFakeNetwork -NetworkInfo (New-PSWFakeNetworkInfo -IPAddress '192.168.1.10' -PrefixLength 30 -Gateway '192.168.1.9') -Hosts @{
                                '192.168.1.9'  = @{ Rtt = 1; Name = 'a' }
                                '192.168.1.10' = @{ Rtt = 1; Name = 'b' } }
                            $global:AppTest = @{ Esc = ''; Windows = $false; NetworkDown = $false; ThrowAfterPings = 2; LaunchError = $false; Titles = New-Object System.Collections.ArrayList; ConfigPath = 'unused' }
                            Set-StrictMode -Off
                            $ErrorActionPreference = 'SilentlyContinue'
                            $ProgressPreference = 'Inquire'
                            foreach ($name in 'state', 'settings', 'key', 'answer', 'range', 'result', 'report', 'scan', 'version', 'prompt', 'width') { Set-Variable -Name $name -Value "my $name" }
                            Enable-PSWVirtualConsole -Width 100 -Inputs 'T', 'S', 'n', 'S', 'E', 'Q'
                            $skip = '^(\?|\^|\$|_|Error|args|input|MyInvocation|PSBoundParameters|Matches|StackTrace|NestedPromptLevel|before|after|leak|skip|name|net|PSWTest|PSWFakeNet|LASTEXITCODE|foreach|switch|PSItem|PWD)$'
                            $before = @(Get-Variable | Where-Object { $_.Name -notmatch $skip } | ForEach-Object { "$($_.Name)=$($_.Value)" })
                            $leak = @(Invoke-Expression ($Code + "`nStart-PowerSweep"))
                            $after = @(Get-Variable | Where-Object { $_.Name -notmatch $skip } | ForEach-Object { "$($_.Name)=$($_.Value)" })
                            [pscustomobject]@{
                                Leak = $leak.Count; Text = (Get-PSWScreenText); Location = "$(Get-Location)"
                                Changed = @(Compare-Object -ReferenceObject $before -DifferenceObject $after | ForEach-Object { $_.InputObject }) -join '; '
                                Undefined = [string]$thisVariableDoesNotExist          # would throw if strict mode had been turned on
                            }
                        }).AddArgument((Join-Path $PSScriptRoot 'TestHelpers.ps1')).AddArgument($appCode.ToString()).Invoke())
                $result.Count | Should -Be 1
                $result[0].Leak | Should -Be 0
                $result[0].Changed | Should -BeNullOrEmpty
                $result[0].Text | Should -Match 'Hosts found: 2 of 2'
                $result[0].Text | Should -Match 'simulated engine failure'
                $result[0].Text | Should -Match 'Goodbye'
            }
            finally { $shell.Dispose() }
        }

        It 'calls exit only in Exit-PSWRun and keeps no state outside its functions' {
            $tokens = $null; $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseInput($appCode.ToString(), [ref]$tokens, [ref]$errors)
            $isFunction = { param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }
            $isExit = { param($n) $n -is [System.Management.Automation.Language.ExitStatementAst] }
            $callers = @($ast.FindAll($isFunction, $false) | Where-Object { @($_.FindAll($isExit, $true)).Count -gt 0 } | ForEach-Object { $_.Name })
            $callers | Should -Be @('Exit-PSWRun')
            @($ast.FindAll($isExit, $true)).Count | Should -Be 1
            @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] -and $n.VariablePath.IsScript }, $true)).Count | Should -Be 0
        }
    }

    Context 'menu' {
        It 'key <Key> does one thing and says so (before a scan)' -ForEach @(
            @{ Key = '1'; More = @('3'); Outcome = '^Profile Security: timeout 1000 ms, 64 parallel probes$' }
            @{ Key = '2'; More = @('10.0.0.0/24'); Outcome = '^Range: 10\.0\.0\.1 - 10\.0\.0\.254 \(254 addresses\)$' }
            @{ Key = '3'; More = @('500', '64'); Outcome = '^Timeout 500 ms, 64 parallel probes$' }
            @{ Key = '4'; More = @('22,80,443'); Outcome = '^Ports: 22, 80, 443 \(3\) - port scan ON$' }
            @{ Key = 'N'; More = @(); Outcome = '^Range: 192\.168\.1\.9 - 192\.168\.1\.14 \(local network\)$' }
            @{ Key = 't'; More = @(); Outcome = '^Open ports off - vulnerabilities are judged from shares only$' }
            @{ Key = 'H'; More = @(); Outcome = '^Shared folders off$' }
            @{ Key = 'V'; More = @(); Outcome = '^Vulnerabilities off$' }
            @{ Key = 'E'; More = @(); Outcome = '^Save every scan as CSV: ON$' }
            @{ Key = 'J'; More = @(); Outcome = '^Save every scan as JSON: ON$' }
            @{ Key = 'P'; More = @('D'); Outcome = '^Export folder: Desktop \(default\)$' }
            @{ Key = 'F'; More = @(); Outcome = '^No scan results yet - press S first$' }
            @{ Key = 'C'; More = @(); Outcome = '^No scan results yet - press S first$' }
            @{ Key = 'X'; More = @(''); Outcome = '^Settings saved: .+' }
            @{ Key = 'L'; More = @(''); Outcome = '^File not found: .+' }
        ) {
            Invoke-App -Inputs (@($Key) + $More + @('Q'))
            $said = @(Get-Outcome (1 + $More.Count))
            ($said -join '') | Should -Match $Outcome
            if ('X', 'L' -notcontains $Key) { $said.Count | Should -Be 1 }
            # Launch and quit read twice: every further prompt belongs to the one dialog.
            $global:PSWTest.Prompts.Count | Should -Be (2 + $More.Count)
            Get-BannerCount | Should -Be 1
            $global:PSWTest.SleepMs | Should -BeLessOrEqual 350
            $global:PSWFakeNet.PingStarts | Should -Be 0
            $global:AppTest.Output.Count | Should -Be 0
        }

        It 'key <Key> does one thing and says so (after a scan)' -ForEach @(
            @{ Key = '1'; More = @('quick'); Outcome = '^Profile Quick: timeout 200 ms, 256 parallel probes$' }
            @{ Key = '2'; More = @(''); Outcome = '^Range unchanged$' }
            @{ Key = '3'; More = @('', ''); Outcome = '^Timeout 300 ms, 128 parallel probes$' }
            @{ Key = '4'; More = @(''); Outcome = '^Ports unchanged$' }
            @{ Key = 'N'; More = @(); Outcome = '\(local network\)$' }
            @{ Key = 'T'; More = @(); Outcome = '^Open ports off' }
            @{ Key = 'H'; More = @(); Outcome = '^Shared folders off$' }
            @{ Key = 'V'; More = @(); Outcome = '^Vulnerabilities off$' }
            @{ Key = 'E'; More = @('n'); Outcome = '^Save every scan as CSV: ON$' }
            @{ Key = 'J'; More = @('n'); Outcome = '^Save every scan as JSON: ON$' }
            @{ Key = 'P'; More = @(''); Outcome = '^Export folder unchanged: Desktop \(default\)$' }
            @{ Key = 'F'; More = @(''); Outcome = '^Filter cancelled$' }
            @{ Key = 'C'; More = @(''); Outcome = '^Comparison cancelled$' }
            @{ Key = 'A'; More = @(); Outcome = '^$' }
            @{ Key = ''; More = @(); Outcome = '^$' }
        ) {
            Invoke-App -Inputs (@('S', 'n', $Key) + $More + @('Q'))
            (@(Get-Outcome (3 + $More.Count)) -join '|') | Should -Match $Outcome
            $global:PSWTest.Prompts.Count | Should -Be (4 + $More.Count)
            Get-BannerCount | Should -Be 1
            Get-ReportCount | Should -Be 1
            $global:PSWTest.ClearCount | Should -Be 1 -Because 'nothing may clear a report away'
            $global:PSWTest.KeyWaits | Should -Be 0
            $global:AppTest.Errors.Count | Should -Be 0
        }

        It 'prints only "Unknown option" for <_>' -ForEach @('help me', 'xyz', 'SS', 'scan', 'yes', '192.168.1.10', '22,80,443', 'C:\Temp\x.csv', '5') {
            Invoke-App -Inputs $_, 'Q'
            @(Get-AfterInput 1) -join '|' | Should -BeExactly "Unknown option '$_'"
            $global:PSWTest.ClearCount | Should -Be 1
            $global:PSWFakeNet.PingStarts | Should -Be 0
            $global:PSWTest.Prompts.Count | Should -Be 2
        }

        It 'quits with <_>' -ForEach @('q', 'QUIT', 'exit') {
            Invoke-App -Inputs $_, 'S'
            $global:PSWTest.Prompts.Count | Should -Be 1
            $global:PSWFakeNet.PingStarts | Should -Be 0
        }

        It 'shows help for <_>, waits for a key and draws the menu again' -ForEach @('a', 'help', '?') {
            Invoke-App -Inputs $_, 'Q'
            $text = @(Get-AfterInput 1) -join "`n"
            $text | Should -Match 'First scan +S, then Enter'
            $text | Should -Match 'PowerSweep v5\.1 by Ulises Paiz, MIT license'
            $global:PSWTest.KeyWaits | Should -Be 1
            $global:PSWTest.ClearCount | Should -Be 2
            Get-BannerCount | Should -Be 1
        }

        It 'only asks again after a blank line at the start, and draws the menu for one after a report' {
            Invoke-App -Inputs '', '', 'S', 'n', '', 'Q'
            @(Get-AfterInput 1).Count | Should -Be 0
            @(Get-AfterInput 2).Count | Should -Be 0
            $menu = @(Get-AfterInput 5) -join "`n"
            $menu | Should -Match 'PowerSweep v5\.1 '
            $menu | Should -Match 'F +Filter results +6 found'
            $menu | Should -Match 'C +Compare scans +to saved JSON'
            Get-BannerCount | Should -Be 1
            # The prompt names S while the menu is the last thing drawn, never below the hint line that names it already.
            $global:PSWTest.Prompts[4] | Should -Be 'Type a key, then Enter'
            $global:PSWTest.Prompts[5] | Should -Be 'Type a key, then Enter (S = start scan)'
        }

        It 'ends at end of input within three reads (<Name>)' -ForEach @(
            @{ Name = 'menu'; Inputs = @() }, @{ Name = 'profile'; Inputs = @('1') }, @{ Name = 'range'; Inputs = @('2') }, @{ Name = 'range end'; Inputs = @('2', '10.0.0.5') }
            @{ Name = 'speed'; Inputs = @('3') }, @{ Name = 'ports'; Inputs = @('4') }, @{ Name = 'folder'; Inputs = @('P') }, @{ Name = 'save'; Inputs = @('X') }, @{ Name = 'load'; Inputs = @('L') }
            @{ Name = 'save question'; Inputs = @('S') }, @{ Name = 'filter'; Inputs = @('S', 'n', 'F') }, @{ Name = 'filter port'; Inputs = @('S', 'n', 'F', '2') }, @{ Name = 'compare'; Inputs = @('S', 'n', 'C') }
            @{ Name = 'E question'; Inputs = @('S', 'n', 'E') }
        ) {
            Invoke-App -Inputs $Inputs
            $global:PSWTest.ReadsAtEof | Should -BeLessOrEqual 3
            @(Get-Screen)[-1] | Should -Match 'Goodbye'
            Test-Path -LiteralPath $global:AppTest.ConfigPath | Should -BeFalse
            if ($Name -eq 'range end') { Get-LineCount -Pattern '^Range unchanged$' | Should -Be 1 }
        }

        It 'ends by itself when a program that is not a person sends blank lines forever' {
            Invoke-App -Interactive $false -Inputs (@('') * 50)
            $global:PSWTest.Prompts.Count | Should -Be 5
            $global:PSWTest.ClearCount | Should -Be 0
        }

        It 'does not end for a person who presses Enter a lot' {
            Invoke-App -Inputs (@('') * 12 + @('Q'))
            $global:PSWTest.Prompts.Count | Should -Be 13
        }

        It 'shows what went wrong when an action fails, and carries on' {
            $global:AppTest.ThrowAfterPings = 1
            Invoke-App -Inputs 'S', 'T', 'Q'
            $text = Get-PSWScreenText
            $text | Should -Match 'ERROR'
            $text | Should -Match 'simulated engine failure'
            $text | Should -Match 'S try again +2 range'
            Get-LineCount -Pattern '^Open ports off' | Should -Be 1
        }
    }

    Context 'dialogs' {
        It '<Name>: explains bad input, asks again and ends with one outcome' -ForEach @(
            @{ Name = 'profile'; Inputs = @('1', '7', 'Full'); Hint = 'enter 1, 2, 3'; Outcome = '^Profile Full: timeout 500 ms' }
            @{ Name = 'profile, three times'; Inputs = @('1', '7', 'x', 'y'); Hint = 'enter 1, 2, 3'; Outcome = '^Profile unchanged: Custom$' }
            @{ Name = 'range'; Inputs = @('2', '300.1.1.1', '10.0.0.1-10.0.0.9'); Hint = 'Use 192\.168\.1\.0/24'; Outcome = '^Range: 10\.0\.0\.1 - 10\.0\.0\.9 \(9 addresses\)$' }
            @{ Name = 'range, three times'; Inputs = @('2', 'a', 'b', 'c'); Hint = 'Use 192\.168\.1\.0/24'; Outcome = '^Range unchanged$' }
            @{ Name = 'speed'; Inputs = @('3', '5', '700', '1'); Hint = 'from 100 to 5000'; Outcome = '^Timeout 700 ms, 1 parallel probe$' }
            @{ Name = 'ports'; Inputs = @('4', '22,,80', '22'); Hint = 'empty entry'; Outcome = '^Ports: 22 \(1\) - port scan ON$' }
            @{ Name = 'ports, three times'; Inputs = @('4', 'x', 'y', '70000'); Hint = 'is not a port'; Outcome = '^Ports unchanged$' }
        ) {
            Invoke-App -Inputs ($Inputs + @('Q'))
            (Get-PSWScreenText) | Should -Match $Hint
            $said = @(Get-Outcome $Inputs.Count)
            # The last bad entry is explained right below the prompt; after that comes exactly one line.
            $said[-1] | Should -Match $Outcome
            Get-LineCount -Pattern $Outcome | Should -Be 1
            Get-BannerCount | Should -Be 1
        }

        It 'scans exactly one address when only a start address is given' {
            Invoke-App -Inputs '2', '10.0.0.5', '', 'Q'
            Get-LineCount -Pattern '^Range: 10\.0\.0\.5 \(1 address\)$' | Should -Be 1
            (Get-PSWScreenText -SinceLastClear) | Should -Match '2 +IP range +10\.0\.0\.5 '
        }

        It 'says so when start and end were swapped' {
            Invoke-App -Inputs '2', '10.0.0.9-10.0.0.1', 'Q'
            (@(Get-Outcome 2) -join ' ') | Should -Match '^Range: 10\.0\.0\.1 - 10\.0\.0\.9 \(9 addresses\)\. .*swapped'
        }

        It 'names the profile Custom as soon as something it decides is changed (<Name>)' -ForEach @(
            @{ Name = 'timeout'; Inputs = @('3', '600', '') ; Expected = 'Custom' }, @{ Name = 'ports'; Inputs = @('4', '80'); Expected = 'Custom' }, @{ Name = 'shares'; Inputs = @('H'); Expected = 'Custom' }
            @{ Name = 'nothing in 3'; Inputs = @('3', '', ''); Expected = 'Full' }, @{ Name = 'export'; Inputs = @('J'); Expected = 'Full' }, @{ Name = 'range'; Inputs = @('2', '10.0.0.0/30'); Expected = 'Full' }
        ) {
            Invoke-App -Inputs (@('1', '2') + $Inputs + @('Q'))
            (Get-PSWScreenText -SinceLastClear) | Should -Match "1 +Scan profile +$Expected "
        }

        It 'goes back to the default ports with D, and turns the port scan on' {
            Invoke-App -Inputs '1', '3', 'T', '4', 'd', 'Q'
            (@(Get-Outcome 5) -join ' ') | Should -Match '^Ports: 20, 21, .*27017 \(34\) - port scan ON$'
            (Get-PSWScreenText -SinceLastClear) | Should -Match '4 +Ports to scan +34 default ports'
        }

        It 'does not fill the screen with a long port list' {
            Invoke-App -Inputs '4', '1-1000', '4', '', 'Q'
            @(Get-Outcome 2).Count | Should -BeLessOrEqual 4
            (@(Get-Outcome 2) -join ' ') | Should -Match '\(1000\) - port scan ON$'
            @(Get-AfterInput 3).Count | Should -BeLessOrEqual 8
        }

        It 'says what the vulnerability check can still do without open ports' {
            Invoke-App -Inputs 'H', 'T', 'V', 'V', 'Q'
            @(Get-Outcome 2)[-1] | Should -Be 'Open ports off - the vulnerability check is skipped, too'
            @(Get-Outcome 4)[-1] | Should -Be 'Vulnerabilities ON - but open ports are off (T)'
            (Get-PSWScreenText -SinceLastClear) | Should -Match 'V +Vulnerabilities +ON \(needs T\)'
        }

        It 'creates an export folder, refuses an impossible one and keeps the old one' {
            $folder = Join-Path $TestDrive 'new reports'
            $bad = New-BadFolder
            Invoke-App -Inputs 'P', "`"$folder`"", 'P', $bad, '', 'Q'
            Test-Path -LiteralPath $folder -PathType Container | Should -BeTrue
            (@(Get-Outcome 2) -join '') | Should -Match '^Export folder: .*new reports$'
            (@(Get-Outcome 4) -join '') | Should -Match '^Cannot use the folder'
            (@(Get-Outcome 5) -join '') | Should -Match '^Export folder unchanged: .*new reports$'
        }

        It 'N finds the network again, shows it and goes back to its range' {
            Invoke-App -Inputs '2', '10.0.0.0/24', 'N', 'Q'
            $screen = Get-PSWScreenText -SinceLastClear
            $screen | Should -Match 'YOUR NETWORK'
            $screen | Should -Match 'Range: 192\.168\.1\.9 - 192\.168\.1\.14'
            @(Get-PSWScreenLines -SinceLastClear).Count | Should -BeLessOrEqual 30
        }

        It 'N without a network keeps the range' {
            Invoke-App -NoNetwork -Inputs '2', '10.0.0.0/24', 'N', 'Q'
            Get-LineCount -Pattern '^No active IPv4 network found - range unchanged$' | Should -Be 1
            (Get-PSWScreenText -SinceLastClear) | Should -Match '2 +IP range +10\.0\.0\.1 - 10\.0\.0\.254'
        }
    }

    Context 'scan flow' {
        It 'scans, reports with the answer last, asks once and shows what is next' {
            Invoke-App -Inputs 'S', 'n', 'Q'
            $lines = @(Get-AfterInput 1)
            $lines[0] | Should -Match 'Scanning 192\.168\.1\.9 - 192\.168\.1\.14 \(6 addresses\)'
            $last = -1
            foreach ($title in 'OPEN PORTS AND SHARES', 'FINDINGS: ', 'HOSTS', 'SUMMARY', '^Hosts found: 6 of 6 addresses in [0-9.]+ s$') {
                $at = -1
                for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -cmatch $title) { $at = $i; break } }
                $at | Should -BeGreaterThan $last -Because "$title comes later"
                $last = $at
            }
            $text = $lines -join "`n"
            $text | Should -Match '192\.168\.1\.11 +srv-files +139 \(NetBIOS\), 445 \(SMB\)'
            $text | Should -Match 'Shares: Public, Data'
            $text | Should -Match '\[High\] Telnet service detected'
            $text | Should -Match 'Router/Gateway'                       # types are worked out again with ports and gateway
            $global:PSWTest.Prompts[1] | Should -Be 'Save these results to CSV? (y/N)'
            @(Get-AfterInput 2) -join '|' | Should -BeExactly 'S scan again  F filter  C compare  E save CSV  J save JSON  Enter menu  Q quit'
            $global:PSWTest.Prompts[2] | Should -Be 'Type a key, then Enter'
            $global:PSWTest.ClearCount | Should -Be 1
            $global:AppTest.Errors.Count | Should -Be 0
            $global:AppTest.Output.Count | Should -Be 0
        }

        It 'keeps the report on the screen whatever comes next' {
            Invoke-App -Inputs 'S', 'n', 'T', 'E', 'n', 'xyz', 'A', 'N', '', 'Q'
            $global:PSWTest.ClearCount | Should -Be 1
            (Get-PSWScreenText -SinceLastClear) | Should -Match 'srv-files\.corp\.local'
            Get-BannerCount | Should -Be 1
            $global:PSWTest.SleepMs | Should -BeLessOrEqual 350
        }

        It 'scans twice for S, S' {
            Invoke-App -Inputs 'S', 'n', 'S', 'n', 'Q'
            Get-ScanCount | Should -Be 2
            Get-ReportCount | Should -Be 2
            $global:PSWFakeNet.PingStarts | Should -Be 12
            Get-BannerCount | Should -Be 1
        }

        It 'skips what is turned off' {
            Invoke-App -Inputs '1', 'Quick', 'S', 'n', 'Q'
            $global:PSWFakeNet.ConnectStarts | Should -Be 0
            $global:PSWFakeNet.NetViewStarts | Should -Be 0
            $text = Get-PSWScreenText
            $text | Should -Match 'Services +ports not scanned'
            $text | Should -Match 'Findings +not assessed \(the check is off\)'
            $text | Should -Not -Match 'FINDINGS:'
        }

        It 'without port data judges shares, and says when there is nothing to judge' {
            Invoke-App -Inputs 'T', 'S', 'n', 'H', 'S', 'n', 'Q'
            $first = @(Get-AfterInput 2) -join "`n"
            $first | Should -Match '\[High\] Open network shares detected - 1 host'
            $first | Should -Match 'not assessed \(port scanning is off\)'
            $second = @(Get-AfterInput 5) -join "`n"
            $second | Should -Match 'Findings +not assessed \(port scanning is off\)'
            $second | Should -Not -Match 'FINDINGS:'
        }

        It 'asks before a scan of more than 10,000 addresses, and No is the default' {
            Invoke-App -Inputs '2', '10.0.0.0/16', 'S', '', 'Q'
            $global:PSWTest.Prompts[3] | Should -Match '^65534 addresses, about .+\. Scan them all\? \(y/N\)$'
            (@(Get-Outcome 4) -join '|') | Should -Be 'Scan cancelled'
            $global:PSWFakeNet.PingStarts | Should -Be 0
            Get-ScanCount | Should -Be 0
        }

        It 'keeps the results of the last scan when a large scan is declined' {
            Invoke-App -Inputs 'S', 'n', '2', '10.0.0.0/16', 'S', 'n', 'F', '4', 'Q'
            Get-ReportCount | Should -Be 2
        }

        It 'says that nobody answered instead of showing an empty table (<Where>)' -ForEach @(
            @{ Where = 'local'; Range = '192.168.1.10-192.168.1.12'; Advice = 'Try a longer timeout or check the range\.' }
            @{ Where = 'elsewhere'; Range = '10.0.0.1-10.0.0.3'; Advice = 'Outside the local network only hosts that answer ping can be found' }
        ) {
            Invoke-App -Hosts @{ '192.168.1.10' = @{ Rtt = 1; Name = 'admin-pc' } } -Inputs '2', $Range, 'S', 'F', 'Q'
            $text = @(Get-AfterInput 3) -join ' '
            $text | Should -Match 'No other devices answered in '
            $text | Should -Match $Advice
            $text | Should -Match 'S try again  2 range  3 timeout  N local network  Enter menu  Q quit'
            $text | Should -Not -MatchExactly 'HOSTS|SUMMARY'
            $global:PSWTest.Prompts.Count | Should -Be 5 -Because 'there is nothing to save'
            (@(Get-Outcome 4) -join '|') | Should -Be 'No scan results yet - press S first'
        }

        It 'shows a report for this PC when that is the one address to scan, and the notes of the engine when nobody answered' {
            Invoke-App -Hosts @{ '192.168.1.10' = (New-TestHost -Name 'admin-pc' -Open 3389) } -Inputs '2', '192.168.1.10', '', 'S', 'n', 'Q'
            Get-LineCount -Pattern '^Hosts found: 1 of 1 addresses' | Should -Be 1
            (Get-PSWScreenText) | Should -Match '3389 \(RDP\)'
            Disable-PSWVirtualConsole
            # A router that answers ARP for every silent address of a larger network.
            $neighbors = @{}
            foreach ($n in 20..40) { $neighbors["192.168.1.$n"] = @{ MAC = 'AA-BB-CC-00-00-01'; State = 'Reachable' } }
            Invoke-App -NetworkInfo (New-PSWFakeNetworkInfo) -Hosts @{} -Neighbors $neighbors -Inputs '2', '192.168.1.20-192.168.1.40', 'S', 'Q'
            Get-LineCount -Pattern '^No other devices answered in ' | Should -Be 1
            Get-LineCount -Pattern '^Note: 21 silent addresses share the MAC' | Should -Be 1
            Get-LineCount -Pattern '^S try again' | Should -Be 1
        }

        It 'says why when no address could be probed' {
            $global:AppTest.NetworkDown = $true
            Invoke-App -Inputs 'S', 'Q'
            Get-LineCount -Pattern '^Could not probe the network: the network is down$' | Should -Be 1
            Get-ReportCount | Should -Be 0
            $global:PSWTest.Prompts.Count | Should -Be 2
        }

        It 'never shows, filters, compares or saves an older scan after one that failed' {
            $folder = New-ExportFolder
            $global:AppTest.ThrowAfterPings = 6
            Invoke-App -Inputs 'P', $folder, 'S', 'n', 'J', 'n', 'S', 'F', 'C', 'E', 'S', 'Q'
            (@(Get-AfterInput 7) -join "`n") | Should -Match 'simulated engine failure'
            (@(Get-AfterInput 7) -join "`n") | Should -Not -Match 'srv-files|SUMMARY'
            (@(Get-Outcome 8) -join '|') | Should -Be 'No scan results yet - press S first'
            (@(Get-Outcome 9) -join '|') | Should -Be 'No scan results yet - press S first'
            (@(Get-Outcome 10) -join '|') | Should -Be 'Save every scan as CSV: ON'
            Get-ReportCount | Should -Be 1
            @(Get-ChildItem -LiteralPath $folder).Count | Should -Be 0
        }

        It 'handles a network with exactly one other device' {
            $folder = New-ExportFolder
            Invoke-App -Hosts @{ '192.168.1.13' = (New-TestHost -Name 'web1' -Open 80) } -Inputs 'P', $folder, 'E', 'J', '2', '192.168.1.13', '', 'S', 'F', '2', '80', 'F', '3', 'web', 'Q'
            Get-LineCount -Pattern '^Hosts found: 1 of 1 addresses' | Should -Be 1
            Get-LineCount -Pattern '^1 of 1 hosts? match port 80 \(HTTP\)$' | Should -Be 1
            Get-LineCount -Pattern "^1 of 1 hosts? match host name 'web'$" | Should -Be 1
            @(Import-Csv -LiteralPath @(Get-ChildItem -LiteralPath $folder -Filter '*.csv')[0].FullName).Count | Should -Be 1
            $json = Get-Content -Raw -LiteralPath @(Get-ChildItem -LiteralPath $folder -Filter '*.json')[0].FullName | ConvertFrom-Json
            $json.ScanMetadata.TotalHosts | Should -Be 1
            @($json.Hosts).Count | Should -Be 1
            $global:AppTest.Errors.Count | Should -Be 0
        }
    }

    Context 'chosen ports' {
        It 'asks every host for shares when port 445 was not among the scanned ones' {
            Invoke-App -Inputs '4', '22,80', 'S', 'n', 'Q'
            $global:PSWFakeNet.NetViewStarts | Should -Be 6
            (Get-PSWScreenText) | Should -Match '\[High\] Open network shares detected - 1 host'
        }

        It 'does not give an all-clear for ports that say nothing about risks, on the screen or in the file' {
            $folder = New-ExportFolder
            Invoke-App -Inputs 'P', $folder, 'H', '4', '22', 'J', 'S', 'Q'
            $text = @(Get-AfterInput 7) -join "`n"
            $text | Should -Match 'Findings +not assessed \(none of the scanned ports belongs to this check\)'
            $text | Should -Not -Match 'FINDINGS:|none on|databases'
            $meta = (Get-Content -Raw -LiteralPath @(Get-ChildItem -LiteralPath $folder)[0].FullName | ConvertFrom-Json).ScanMetadata
            $meta.VulnerabilitiesFound | Should -BeNullOrEmpty
            $meta.VulnerabilityCheck | Should -BeExactly $false
            $meta.ShareScan | Should -BeExactly $false
        }

        It 'writes into the file that shares and risks were checked' {
            $folder = New-ExportFolder
            Invoke-App -Inputs 'P', $folder, 'J', 'S', 'Q'
            $meta = (Get-Content -Raw -LiteralPath @(Get-ChildItem -LiteralPath $folder)[0].FullName | ConvertFrom-Json).ScanMetadata
            $meta.VulnerabilityCheck | Should -BeExactly $true
            $meta.VulnerabilitiesFound | Should -BeGreaterThan 0
            $meta.ShareScan | Should -BeExactly $true
        }
    }

    Context 'scan stopped with Esc' {
        It 'in the sweep: keeps what was found and skips the rest' {
            $global:AppTest.Esc = 'Sweep'
            Invoke-App -Inputs '2', '192.168.1.1-192.168.1.254', '3', '', '6', 'S', 'n', 'C', 'Q'
            $text = @(Get-AfterInput 6) -join "`n"
            $text | Should -Match 'Hosts found: \d+ of \d+ addresses in .* s - stopped early, \d+ not checked'
            $text | Should -Match 'Findings +not assessed \(the scan was stopped early\)'
            $global:PSWFakeNet.ConnectStarts | Should -Be 0
            $global:PSWFakeNet.NetViewStarts | Should -Be 0
            (@(Get-Outcome 8) -join ' ') | Should -Be 'The last scan was stopped early - run a complete scan before comparing.'
        }

        It 'before anything answered: says so, without a report' {
            $global:AppTest.Esc = 'Start'
            Invoke-App -Hosts @{} -Inputs 'S', 'Q'
            Get-LineCount -Pattern '^Stopped after \d of 6 addresses\. No other device had answered yet\.$' | Should -Be 1
            $global:PSWTest.Prompts.Count | Should -Be 2
        }

        It 'in the port scan: says that ports, shares and findings are incomplete' {
            $global:AppTest.Esc = 'Ports'
            Invoke-App -Inputs 'S', 'n', 'C', 'Q'
            $text = @(Get-AfterInput 1) -join "`n"
            $text | Should -Match 'Note: Port scan stopped early - ports, shares and findings are incomplete'
            $text | Should -Match 'Hosts found: 6 of 6 addresses in .* s - stopped early'
            $text | Should -Match 'Findings +not assessed \(the scan was stopped early\)'
            $text | Should -Not -Match 'FINDINGS:'
            $global:PSWFakeNet.NetViewStarts | Should -Be 0
            (@(Get-Outcome 3) -join ' ') | Should -Match '^The last scan was stopped early'
        }

        It 'in the share scan: keeps the ports and their findings' {
            $global:AppTest.Esc = 'Shares'
            $folder = New-ExportFolder
            Invoke-App -Inputs 'P', $folder, 'J', 'S', 'Q'
            $text = @(Get-AfterInput 4) -join "`n"
            $text | Should -Match 'Note: Share scan stopped early - shares are incomplete'
            $text | Should -Match '\[High\] Telnet service detected'
            $text | Should -Match '- stopped early'
            $json = Get-Content -Raw -LiteralPath @(Get-ChildItem -LiteralPath $folder)[0].FullName | ConvertFrom-Json
            $json.ScanMetadata.Completed | Should -BeFalse
        }
    }

    Context 'saving' {
        It 'writes both files after every scan when E and J are on, and does not ask' {
            $folder = New-ExportFolder
            Invoke-App -Inputs 'P', $folder, 'E', 'J', 'S', 'S', 'Q'
            @(Get-ChildItem -LiteralPath $folder -Filter '*.csv').Count | Should -Be 2
            @(Get-ChildItem -LiteralPath $folder -Filter '*.json').Count | Should -Be 2
            @($global:PSWTest.Prompts | Where-Object { $_ -match '^Save' }).Count | Should -Be 0
            $text = @(Get-AfterInput 5) -join ''
            $text | Should -Match 'Saved: .*\.csv'
            $text | Should -Match 'Saved: .*\.json'
            $text | Should -Match 'S scan again  F filter  C compare  Enter menu  Q quit$' -Because 'E and J would turn the exports off'
            $rows = @(Import-Csv -LiteralPath @(Get-ChildItem -LiteralPath $folder -Filter '*.csv')[0].FullName)
            $rows.Count | Should -Be 6
            (@($rows[0].PSObject.Properties | ForEach-Object { $_.Name }) -join ',') | Should -Be 'IPAddress,Hostname,MAC,Status,ResponseTime,OpenPorts,DeviceType,Shares,Vendor'
            $json = Get-Content -Raw -LiteralPath @(Get-ChildItem -LiteralPath $folder -Filter '*.json')[0].FullName | ConvertFrom-Json
            $json.ScanMetadata.StartIP | Should -Be '192.168.1.9'
            $json.ScanMetadata.Completed | Should -BeTrue
            @($json.ScanMetadata.PortsScanned).Count | Should -Be 34
        }

        It 'saves to CSV when the question after a scan is answered with y' {
            $folder = New-ExportFolder
            Invoke-App -Inputs 'P', $folder, 'S', 'y', 'Q'
            @(Get-ChildItem -LiteralPath $folder).Count | Should -Be 1
            (Get-PSWScreenText) | Should -Match '3 +|Saved: '
            (@(Get-AfterInput 4) -join '') | Should -Match '^Saved: .*\.csv'
        }

        It 'turning on <Key> with results offers to save them, without another scan' -ForEach @(@{ Key = 'E'; Extension = '.csv' }, @{ Key = 'J'; Extension = '.json' }) {
            $folder = New-ExportFolder
            Invoke-App -Inputs 'P', $folder, 'S', 'n', $Key, 'y', $Key, $Key, 'n', 'Q'
            $global:PSWTest.Prompts[5] | Should -Be 'Save the last scan (6 hosts) now? (Y/n)'
            $files = @(Get-ChildItem -LiteralPath $folder)
            $files.Count | Should -Be 1
            $files[0].Extension | Should -Be $Extension
            $outcome = @(Get-Outcome 6)
            ($outcome -join '') | Should -Match '^Saved: .*Save every scan as (CSV|JSON): ON$'
            @(Get-Outcome 7) -join '|' | Should -Match 'off$'
            Get-ScanCount | Should -Be 1
        }

        It 'saves with Enter when E is pressed because the hint line offers it' {
            $folder = New-ExportFolder
            Invoke-App -Inputs 'P', $folder, 'S', 'n', 'E', '', 'Q'
            @(Get-ChildItem -LiteralPath $folder -Filter '*.csv').Count | Should -Be 1
        }

        It 'prints the path of a saved file in one piece, however narrow the window' {
            $folder = Join-Path (New-ExportFolder) ('a long folder name ' * 5).Trim()
            Invoke-App -Width 80 -Inputs 'P', $folder, 'J', 'S', 'Q'
            Get-LineCount -Pattern ('^Saved: ' + [regex]::Escape(@(Get-ChildItem -LiteralPath $folder)[0].FullName) + '$') | Should -Be 1
        }

        It 'saves the range that was scanned, not the one entered since' {
            $folder = New-ExportFolder
            Invoke-App -Inputs 'P', $folder, 'S', 'n', '2', '10.0.0.0/24', 'J', 'y', 'Q'
            $json = Get-Content -Raw -LiteralPath @(Get-ChildItem -LiteralPath $folder)[0].FullName | ConvertFrom-Json
            $json.ScanMetadata.EndIP | Should -Be '192.168.1.14'
        }

        It 'asks once for another folder when the chosen one cannot be written (<Name>)' -ForEach @(
            @{ Name = 'a good one'; Second = 'good'; Files = 2 }, @{ Name = 'another bad one'; Second = 'bad'; Files = 0 }, @{ Name = 'skipped'; Second = ''; Files = 0 }
        ) {
            $good = New-ExportFolder
            $bad = New-BadFolder
            $answer = @{ good = $good; bad = (New-BadFolder); '' = '' }[$Second]
            [void](New-Item -ItemType Directory -Path (Split-Path -Parent $global:AppTest.ConfigPath))
            @{ ExportPath = $bad; ExportResults = $true; ExportJSON = $true } | ConvertTo-Json | Set-Content -LiteralPath $global:AppTest.ConfigPath
            Invoke-App -Inputs 'L', '', 'S', $answer, 'P', '', 'Q'
            @($global:PSWTest.Prompts | Where-Object { $_ -eq 'Other folder (Enter = skip)' }).Count | Should -Be 1
            (@(Get-Outcome 3) -join ' ') | Should -Match 'Cannot use the folder'
            @(Get-ChildItem -LiteralPath $good).Count | Should -Be $Files
            $kept = @(Get-Outcome 6) -join ''
            if ($Files -gt 0) { $kept | Should -Match ([regex]::Escape((Split-Path -Leaf $good))) }
            else {
                Get-LineCount -Pattern '^Not saved: CSV, JSON$' | Should -Be 1
                $kept | Should -Match ([regex]::Escape((Split-Path -Leaf (Split-Path -Parent $bad))))
            }
            (Get-PSWScreenText) | Should -Match 'S scan again  F filter'
        }
    }

    Context 'filter and comparison' {
        It 'filters by <Name>' -ForEach @(
            @{ Name = 'port'; Inputs = @('2', '80'); Count = 2; Text = 'port 80 (HTTP)' }
            @{ Name = 'device type'; Inputs = @('1', 'router'); Count = 1; Text = "device type 'router'" }
            @{ Name = 'host name'; Inputs = @('3', 'web'); Count = 1; Text = "host name 'web'" }
            @{ Name = 'a broken pattern'; Inputs = @('3', '[web'); Count = 0; Text = "host name '[web'" }
            @{ Name = 'a port nobody has open'; Inputs = @('2', '8000'); Count = 0; Text = 'port 8000' }
        ) {
            Invoke-App -Inputs (@('S', 'n', 'F') + $Inputs + @('Q'))
            $screen = @(Get-Outcome 5)
            if ($Count -gt 0) { $screen[-2] | Should -Match ('^{0} of 6 hosts match {1}$' -f $Count, [regex]::Escape($Text)) }
            else { ($screen -join '|') | Should -Match ('^No host matches {0} \(6 checked\)\.\|S scan again' -f [regex]::Escape($Text)) }
            $screen[-1] | Should -Match '^S scan again  F filter'
        }

        It 'explains a wrong choice, and shows the whole report again with 4' {
            Invoke-App -Inputs 'S', 'n', 'F', '9', '4', 'Q'
            @(Get-Outcome 4) -join '|' | Should -Be 'Please enter 1, 2, 3 or 4.'
            Get-ReportCount | Should -Be 2
            Get-ScanCount | Should -Be 1
        }

        It 'does not claim that a port is closed everywhere when no port was checked' {
            Invoke-App -Inputs 'T', 'S', 'n', 'F', '2', 'Q'
            (@(Get-Outcome 5) -join ' ') | Should -Match '^The last scan did not check ports'
        }

        It 'compares with a report it saved itself: nothing changed, then a new port and a missing host' {
            $folder = New-ExportFolder
            Invoke-App -Inputs 'P', $folder, 'J', 'S', 'Q'
            $file = @(Get-ChildItem -LiteralPath $folder)[0].FullName
            Disable-PSWVirtualConsole
            Invoke-App -Inputs 'S', 'n', 'C', "`"$file`"", 'Q'
            Get-LineCount -Pattern '^Compared with the saved scan: 0 new, 0 removed, 0 changed, 6 unchanged$' | Should -Be 1
            @(Get-Outcome 4)[-1] | Should -Match '^S scan again'
            Disable-PSWVirtualConsole
            $hosts = New-Office
            $hosts.Remove('192.168.1.14')
            $hosts['192.168.1.10'].OpenPorts = @(3389)
            Invoke-App -Hosts $hosts -Inputs 'S', 'n', 'C', $file, 'Q'
            Get-LineCount -Pattern '^Compared with the saved scan: 0 new, 1 removed, 1 changed, 4 unchanged$' | Should -Be 1
            (Get-PSWScreenText) | Should -Match 'Ports: opened 3389 \(RDP\)'
        }

        It 'does not call a host removed that could not be probed this time, nor new the next time' {
            $folder = New-ExportFolder
            Invoke-App -Inputs 'P', $folder, 'J', 'S', 'Q'
            $file = @(Get-ChildItem -LiteralPath $folder)[0].FullName
            Disable-PSWVirtualConsole
            Reset-AppTest
            $global:AppTest.Unreachable = @('192.168.1.14')
            Invoke-App -Inputs 'P', $folder, 'J', 'S', 'C', $file, 'Q'
            Get-LineCount -Pattern '^Compared with the saved scan: 0 new, 0 removed, 0 changed, 5 unchanged$' | Should -Be 1
            Get-PSWScreenText | Should -Match 'Not compared: 1 host that one of the scans could not probe\.'
            $second = @(Get-ChildItem -LiteralPath $folder | Sort-Object -Property LastWriteTime | Where-Object { $_.FullName -ne $file })[0].FullName
            ([System.IO.File]::ReadAllText($second) | ConvertFrom-Json).ScanMetadata.Unprobed | Should -Be @('192.168.1.14')
            Disable-PSWVirtualConsole
            Reset-AppTest
            Invoke-App -Inputs 'S', 'n', 'C', $second, 'Q'
            Get-LineCount -Pattern '^Compared with the saved scan: 0 new, 0 removed, 0 changed, 5 unchanged$' | Should -Be 1
        }

        It 'offers the newest saved report that is not the scan on the screen, and takes a bare file name' {
            $folder = New-ExportFolder
            Invoke-App -Inputs 'P', $folder, 'J', 'S', 'Q'
            $written = @(Get-ChildItem -LiteralPath $folder)[0]
            Rename-Item -LiteralPath $written.FullName -NewName 'PowerSweep_20260101_080000.json'
            Copy-Item -LiteralPath (Join-Path $folder 'PowerSweep_20260101_080000.json') -Destination (Join-Path $folder 'PowerSweep_20250101_080000.json')
            Disable-PSWVirtualConsole
            Invoke-App -Inputs 'P', $folder, 'J', 'S', 'C', '', 'C', 'PowerSweep_20250101_080000.json', 'C', 'n', 'Q'
            $global:PSWTest.Prompts[5] | Should -Be 'Saved JSON report (Enter = PowerSweep_20260101_080000.json, N = cancel)'
            Get-LineCount -Pattern '^Compared with the saved scan: 0 new, 0 removed, 0 changed, 6 unchanged$' | Should -Be 2
            (@(Get-Outcome 10) -join '|') | Should -Be 'Comparison cancelled'
        }

        It 'compares with a v4.1 report without inventing changes' {
            $file = Join-Path $PSScriptRoot 'data/full-v41-clean-3hosts.json'
            $hosts = @{
                '192.168.1.20'  = New-TestHost -Name 'fs01.corp.local' -Open 139, 445, 3389 -Shares 'Finance', 'Public'
                '192.168.1.3'   = New-TestHost -Name 'switch3' -Open 23
                '192.168.1.100' = New-TestHost -Name 'pc100'
            }
            Invoke-App -NetworkInfo (New-PSWFakeNetworkInfo) -Hosts $hosts -Neighbors @{ '192.168.1.20' = @{ MAC = 'AA-BB-CC-00-00-20'; State = 'Reachable' } } -Inputs '2', '192.168.1.1-192.168.1.110', 'S', 'n', 'C', $file, 'Q'
            # The scanning computer itself is in the range and was not in the old report.
            Get-LineCount -Pattern '^Compared with the saved scan: 1 new, 0 removed, 0 changed, 3 unchanged$' | Should -Be 1
        }

        It 'explains a missing file and one that is no report, and asks again' {
            $wrong = Join-Path $TestDrive 'wrong.json'
            Set-Content -LiteralPath $wrong -Value '{ "a": 1 }'
            Invoke-App -Inputs 'P', (New-ExportFolder), 'S', 'n', 'C', (Join-Path $TestDrive 'nothing.json'), $wrong, '', 'Q'
            (@(Get-Outcome 6) -join '') | Should -Match '^File not found: '
            (@(Get-Outcome 7) -join ' ') | Should -Match 'is not a PowerSweep scan report'
            (@(Get-Outcome 8) -join '|') | Should -Be 'Comparison cancelled'
        }
    }

    Context 'settings file' {
        It 'saves and loads the settings, and names a range that is not the local one' {
            Invoke-App -Inputs '2', '10.0.0.1-10.0.0.254', '3', '700', '32', '4', '22,80', 'X', '', 'Q'
            Disable-PSWVirtualConsole
            Invoke-App -Inputs 'L', '', 'Q'
            ((@(Get-Outcome 2) -join ' ') -replace ' +', ' ') | Should -Match '^Loaded .+\. Range from the file: 10\.0\.0\.1 - 10\.0\.0\.254 \(N = your local network\)$'
            $menu = Get-PSWScreenText -SinceLastClear
            $menu | Should -Match '2 +IP range +10\.0\.0\.1 - 10\.0\.0\.254'
            $menu | Should -Match '3 +Timeout and probes +700 ms, 32 at a time'
            $menu | Should -Match '4 +Ports to scan +2 chosen: 22, 80'
            $menu | Should -Match 'N +Local network .*\(not in use\)'
        }

        It 'asks before it replaces a file that holds something else' {
            $other = Join-Path $TestDrive 'notes.txt'
            Set-Content -LiteralPath $other -Value 'my notes'
            Invoke-App -Inputs 'X', $other, '', 'X', $other, 'y', 'X', $other, 'Q'
            @($global:PSWTest.Prompts | Where-Object { $_ -match 'is not a PowerSweep settings file\. Replace it\? \(y/N\)$' }).Count | Should -Be 2 -Because 'its own file is replaced without a question'
            (@(Get-Outcome 3) -join '') | Should -Be 'Settings not saved'
            (@(Get-Outcome 6) -join '') | Should -Match '^Settings saved: '
            (Get-Content -Raw -LiteralPath $other) | Should -Match 'ThreadCount'
        }

        It 'says where exports go when the loaded file changes that' {
            $folder = New-ExportFolder
            Invoke-App -Inputs 'P', $folder, 'X', '', 'Q'
            Disable-PSWVirtualConsole
            Invoke-App -Width 200 -Inputs 'L', '', 'Q'
            (@(Get-Outcome 2) -join ' ') | Should -Match ('Exports go to: .*' + [regex]::Escape((Split-Path -Leaf $folder)))
        }

        It 'does not point to N when the file holds the local range' {
            Invoke-App -Inputs 'X', '', 'L', '', 'Q'
            ((@(Get-Outcome 4) -join ' ') -replace ' +', ' ') | Should -Match 'Range from the file: 192\.168\.1\.9 - 192\.168\.1\.14$'
        }

        It 'loads what is usable from a damaged file and names the rest' {
            $file = Join-Path $TestDrive 'bad values.json'
            '{ "Timeout": 999999, "ScanPorts": "false", "CustomPorts": [22, 99999], "StartIP": "10.0.0", "EndIP": "x", "ThreadCount": 50 }' | Set-Content -LiteralPath $file
            Invoke-App -Inputs 'L', $file, 'Q'
            $outcome = @(Get-Outcome 2)
            $outcome[0] | Should -Match '^Loaded '
            $text = $outcome -join ' '
            foreach ($name in 'Timeout', 'ScanPorts', 'CustomPorts', 'StartIP') { $text | Should -Match "$name[ :]" }
            $text | Should -Not -Match 'Range from the file'
            $menu = Get-PSWScreenText -SinceLastClear
            $menu | Should -Match '300 ms, 50 at a time'
            $menu | Should -Match '192\.168\.1\.9 - 192\.168\.1\.14'
        }

        It 'explains a wrong path when saving and loading, and asks again' {
            $bad = Join-Path (New-BadFolder) 'config.json'
            $good = Join-Path $TestDrive 'my.json'
            Invoke-App -Inputs 'X', $bad, $good, 'L', (Join-Path $TestDrive 'none.json'), $good, 'Q'
            (@(Get-Outcome 2) -join '') | Should -Match '^Cannot save '
            (@(Get-Outcome 3) -join '') | Should -Match '^Settings saved: .*my\.json$'
            (@(Get-Outcome 5) -join '') | Should -Match '^File not found: '
            (@(Get-Outcome 6) -join '') | Should -Match '^Loaded .*my\.json\.'
        }
    }

    Context 'screens' {
        It 'fit into <_> columns, with straight frames' -ForEach @(60, 80, 100, 120, 200) {
            $file = Join-Path $PSScriptRoot 'data/full-v41-clean-3hosts.json'
            Invoke-App -Width $_ -Inputs '1', '3', '2', '192.168.1.9-192.168.1.14', '3', '1', '300', '', '4', 'd', 'P', '', 'H', 'H', 'N', 'A', 'xyz', 'S', 'n', '', 'F', '2', '80', 'F', '1', 'nothing', 'C', $file, 'L', '', 'A', 'Q'
            $layout = [math]::Min($_ - 1, 110)
            $screen = @(Get-PSWScreenLines)
            foreach ($line in $screen) {
                $text = $line -replace ' <<.*>>$'
                $text.TrimEnd().Length | Should -BeLessOrEqual $layout -Because "'$text' has to fit"
                # Everything between and including two frame characters is a row of a box, a menu or a table.
                if ($text -match '^[\u250C\u2502\u251C\u2514]') { $text.Length | Should -Be $layout; $text | Should -Match '[\u2510\u2502\u2524\u2518]$' }
            }
            Get-BannerCount | Should -BeLessOrEqual 1
            $text = $screen -join "`n"
            foreach ($port in '80 (HTTP)', '443 (HTTPS)', '139 (NetBIOS)', '445 (SMB)', '23 (Telnet)', '3389 (RDP)') { $text | Should -Match ([regex]::Escape($port)) }
        }
    }
}

Describe 'Full app with parameters' {
    BeforeEach { Reset-AppTest; $folder = New-ExportFolder }

    AfterEach {
        Disable-PSWVirtualConsole
        if ($global:PSWTest) { $global:PSWTest.GuardViolations.Count | Should -Be 0 }
    }

    Context 'without -NoMenu' {
        It 'opens the menu as always when there are none' {
            Invoke-App -Inputs 'Q'
            Get-BannerCount | Should -Be 1
            $global:AppTest.ExitCodes.Count | Should -Be 0
            Get-PSWScreenText | Should -Match '300 ms, 128 at a time'
        }

        It 'presets the values of the menu' {
            Invoke-App -Inputs 'Q' -Arguments '-Range', '10.0.0.0/24', '-ScanProfile', 'full', '-Ports', '22,80', '-TimeoutMs', '400', '-Probes', '16', '-OutFolder', $folder, '-Csv', '-Json'
            $screen = Get-PSWScreenText
            $screen | Should -Match '10\.0\.0\.1 - 10\.0\.0\.254'
            $screen | Should -Match 'Scan profile +Custom'
            $screen | Should -Match '2 chosen: 22, 80'
            $screen | Should -Match '400 ms, 16 at a time'
            $screen | Should -Match 'As CSV +ON'
            $screen | Should -Match 'As JSON +ON'
            $screen | Should -Match ('To folder +' + [System.IO.Path]::GetFileName($folder).Substring(0, 12))
            Get-ScanCount | Should -Be 0
            $global:PSWTest.Prompts.Count | Should -Be 1
            $global:AppTest.ExitCodes.Count | Should -Be 0
        }

        It 'keeps the name of a profile that is used as it is' {
            Invoke-App -Inputs 'Q' -Arguments '-ScanProfile', 'quick'
            Get-PSWScreenText | Should -Match 'Scan profile +Quick'
            Get-PSWScreenText | Should -Match '192\.168\.1\.9 - 192\.168\.1\.14'
        }

        It '-Compare saves as JSON and says that key C compares' {
            Invoke-App -Inputs 'Q' -Arguments '-Compare', 'Latest'
            Get-PSWScreenText | Should -Match 'As JSON +ON'
            Get-PSWScreenText | Should -Match 'press C after the scan'
        }

        It 'a wrong value opens no menu' {
            Invoke-App -Arguments '-Range', 'x'
            $global:PSWTest.Prompts.Count | Should -Be 0
            Get-BannerCount | Should -Be 0
            $global:AppTest.ExitCodes | Should -Be @(1)
        }
    }

    Context 'with -NoMenu' {
        It 'scans the local network once, asks nothing, even in a visible window' {
            Invoke-App -Interactive $true -Arguments '-NoMenu'
            $global:AppTest.ExitCodes | Should -Be @(0)
            $global:AppTest.Output.Count | Should -Be 0
            $global:AppTest.Errors.Count | Should -Be 0
            Get-ScanCount | Should -Be 1
            Get-ReportCount | Should -Be 1
            Get-BannerCount | Should -Be 0
            $screen = Get-PSWScreenText
            $screen | Should -Match '192\.168\.1\.9 - 192\.168\.1\.14 \(6 addresses\)'
            $screen | Should -Match 'FINDINGS: '
            $screen | Should -Not -Match 'Q quit|S scan again|Goodbye'
            $global:PSWTest.Prompts.Count | Should -Be 0
            $global:PSWTest.KeyWaits | Should -Be 0
            $global:PSWTest.CarriageReturns | Should -Be 0
            $global:PSWTest.ClearCount | Should -Be 0
            $global:PSWTest.SleepCalls | Should -Be 0
        }

        It 'saves in the formats asked for' {
            Invoke-App -Arguments '-NoMenu', '-Csv', '-Json', '-OutFolder', $folder
            $global:AppTest.ExitCodes | Should -Be @(0)
            @(Get-ChildItem -LiteralPath $folder -Filter '*.csv').Count | Should -Be 1
            @(Get-ChildItem -LiteralPath $folder -Filter '*.json').Count | Should -Be 1
        }

        It 'scans more than 10000 addresses without asking' {
            Mock Invoke-PSWDiscovery { [pscustomobject]@{ Hosts = @(); Scanned = [long]65534; Cancelled = $false; ElapsedMs = [long]1; ProbeErrors = [long]0; LastError = ''; Notes = [string[]]@(); Unprobed = [long[]]@() } }
            Invoke-App -Arguments '-NoMenu', '-Range', '10.0.0.0/16'
            Should -Invoke Invoke-PSWDiscovery -Exactly 1
            $global:PSWTest.Prompts.Count | Should -Be 0
            $global:AppTest.ExitCodes | Should -Be @(0)
        }

        It 'a network where nothing answers is saved and compared, too' {
            Invoke-App -Arguments '-NoMenu', '-Json', '-OutFolder', $folder
            Disable-PSWVirtualConsole
            Reset-AppTest
            Invoke-App -Hosts @{} -NetworkInfo (New-PSWFakeNetworkInfo -IPAddress '10.9.9.9') -Arguments '-NoMenu', '-Range', '192.168.1.9-14', '-Compare', 'Latest', '-AlertOnChange', '-OutFolder', $folder
            $screen = Get-PSWScreenText
            $screen | Should -Match 'No other devices answered'
            $screen | Should -Match '0 new, 6 removed'
            @(Get-ChildItem -LiteralPath $folder -Filter '*.json').Count | Should -Be 2
            $global:AppTest.Errors.Count | Should -Be 0
            $global:AppTest.ExitCodes | Should -Be @(2)
        }

        It 'exit code 1: <Case>' -ForEach @(
            @{ Case = 'no network and no range'; Esc = ''; Down = $false; None = $true; Message = 'No active IPv4 network was found' }
            @{ Case = 'the network is down'; Down = $true; None = $false; Message = 'Could not probe the network' }
        ) {
            $global:AppTest.NetworkDown = $Down
            Invoke-App -NoNetwork:$None -Hosts @{} -Arguments '-NoMenu', '-Json', '-OutFolder', $folder
            Get-PSWScreenText | Should -Match $Message
            $global:AppTest.ExitCodes | Should -Be @(1)
            @(Get-ChildItem -LiteralPath $folder).Count | Should -Be 0
        }

        It 'exit code 1 when the scan breaks off with an error' {
            $global:AppTest.ThrowAfterPings = 1
            Invoke-App -Arguments '-NoMenu'
            Get-PSWScreenText | Should -Match 'The scan failed: simulated engine failure'
            $global:AppTest.ExitCodes | Should -Be @(1)
        }

        It 'exit code 1 when a file cannot be written, without asking for another folder' {
            Mock New-PSWExportFile { throw 'Cannot write x: disk full' }
            Invoke-App -Arguments '-NoMenu', '-Json', '-OutFolder', $folder
            Get-PSWScreenText | Should -Match 'Not saved: JSON'
            $global:PSWTest.Prompts.Count | Should -Be 0
            $global:AppTest.ExitCodes | Should -Be @(1)
        }

        It 'a wrong value gives one sentence with name and value, no scan, exit code 1: -<Name> <Value>' -ForEach @(
            @{ Name = 'Range'; Value = '10.0.0.0/33' }
            @{ Name = 'Range'; Value = '10.0.0' }
            @{ Name = 'Range'; Value = '' }
            @{ Name = 'ScanProfile'; Value = 'Fast' }
            @{ Name = 'Ports'; Value = '22,abc' }
            @{ Name = 'Ports'; Value = '70000' }
            @{ Name = 'TimeoutMs'; Value = '99' }
            @{ Name = 'TimeoutMs'; Value = '5001' }
            @{ Name = 'TimeoutMs'; Value = 'x' }
            @{ Name = 'TimeoutMs'; Value = '-5' }
            @{ Name = 'Probes'; Value = '0' }
            @{ Name = 'Probes'; Value = '513' }
            @{ Name = 'OutFolder'; Value = ' ' }
            @{ Name = 'Compare'; Value = 'none.json' }
        ) {
            Invoke-App -Arguments '-NoMenu', "-$Name", $Value
            $screen = @(Get-Screen | Where-Object { $_ })
            $screen.Count | Should -Be 1
            $screen[0] | Should -Match ('^' + [regex]::Escape("-$Name '$Value' is not usable: ") + '.+')
            $global:PSWFakeNet.PingStarts | Should -Be 0
            $global:PSWTest.Prompts.Count | Should -Be 0
            $global:AppTest.ExitCodes | Should -Be @(1)
        }

        It 'the same for a folder that cannot be created' {
            $bad = New-BadFolder
            Invoke-App -Arguments '-NoMenu', '-OutFolder', $bad
            Get-PSWScreenText | Should -Match ([regex]::Escape("-OutFolder '$bad' is not usable: Cannot use the folder"))
            $global:PSWFakeNet.PingStarts | Should -Be 0
            $global:AppTest.ExitCodes | Should -Be @(1)
        }

        It '-AlertOnChange without -Compare is a mistake' {
            Invoke-App -Arguments '-NoMenu', '-AlertOnChange'
            Get-PSWScreenText | Should -Match '^-AlertOnChange needs -Compare\.'
            $global:AppTest.ExitCodes | Should -Be @(1)
        }
    }

    Context '-Compare' {
        It 'Latest without an earlier report is no error, saves one and says both' {
            Invoke-App -Arguments '-NoMenu', '-Compare', 'latest', '-AlertOnChange', '-OutFolder', $folder
            $screen = Get-PSWScreenText
            $screen | Should -Match '-Compare turns -Json on'
            $screen | Should -Match 'Nothing to compare with yet'
            $screen | Should -Not -Match 'COMPARISON'
            @(Get-ChildItem -LiteralPath $folder -Filter 'PowerSweep_*.json').Count | Should -Be 1
            $global:AppTest.ExitCodes | Should -Be @(0)
        }

        It 'Latest takes the newest earlier report, never its own: <Case>' -ForEach @(
            @{ Case = 'nothing changed'; Change = $false; Alert = $true; Code = 0 }
            @{ Case = 'a change'; Change = $true; Alert = $true; Code = 2 }
            @{ Case = 'a change without -AlertOnChange'; Change = $true; Alert = $false; Code = 0 }
        ) {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'data/full-v41-clean-3hosts.json') -Destination (Join-Path $folder 'PowerSweep_20200101_000000.json')
            Invoke-App -Arguments '-NoMenu', '-Json', '-OutFolder', $folder
            $earlier = @(Get-ChildItem -LiteralPath $folder -Filter '*.json' | Sort-Object Name)[-1].Name
            Disable-PSWVirtualConsole
            Reset-AppTest
            $hosts = New-Office
            if ($Change) { $hosts['192.168.1.10'] = New-TestHost -Name 'admin-pc' -Open 3389 }
            $arguments = @('-NoMenu', '-Compare', 'Latest', '-OutFolder', $folder)
            if ($Alert) { $arguments += '-AlertOnChange' }
            Invoke-App -Hosts $hosts -Arguments $arguments
            $screen = Get-PSWScreenText
            $screen | Should -Match ('Comparing with: .*' + [regex]::Escape($earlier))
            $screen | Should -Match ('0 new, 0 removed, {0} changed' -f [int]$Change)
            $global:AppTest.ExitCodes | Should -Be @($Code)
        }

        It 'an address that could not be probed is no change' {
            Invoke-App -Arguments '-NoMenu', '-Json', '-OutFolder', $folder
            Disable-PSWVirtualConsole
            Reset-AppTest
            $global:AppTest.Unreachable = @('192.168.1.14')
            Invoke-App -Arguments '-NoMenu', '-Compare', 'Latest', '-AlertOnChange', '-OutFolder', $folder
            $screen = Get-PSWScreenText
            $screen | Should -Match '0 new, 0 removed, 0 changed, 5 unchanged'
            $screen | Should -Match 'Not compared: 1 host that one of the scans could not probe\.'
            $global:AppTest.ExitCodes | Should -Be @(0)
        }

        It 'a report without a common address: one line, exit code 1, and this scan is saved' {
            Invoke-App -Arguments '-NoMenu', '-Json', '-OutFolder', $folder
            Disable-PSWVirtualConsole
            Reset-AppTest
            Invoke-App -Hosts @{} -Arguments '-NoMenu', '-Range', '10.0.0.1-6', '-Compare', 'Latest', '-AlertOnChange', '-OutFolder', $folder
            $screen = Get-PSWScreenText
            $screen | Should -Match 'Not compared: the two scans have no address in common'
            $screen | Should -Not -Match 'COMPARISON WITH|Compared with'
            @(Get-ChildItem -LiteralPath $folder -Filter '*.json').Count | Should -Be 2
            $global:AppTest.ExitCodes | Should -Be @(1)
        }

        It 'Latest is never a report that was given another name' {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'data/full-v41-clean-3hosts.json') -Destination (Join-Path $folder 'PowerSweep_baseline.json')
            Invoke-App -Arguments '-NoMenu', '-Compare', 'Latest', '-OutFolder', $folder
            Get-PSWScreenText | Should -Match 'Nothing to compare with yet'
            $global:AppTest.ExitCodes | Should -Be @(0)
        }

        It 'takes a file by its name in the output folder' {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'data/full-v41-clean-3hosts.json') -Destination (Join-Path $folder 'base.json')
            Invoke-App -Arguments '-NoMenu', '-Compare', 'base.json', '-OutFolder', $folder
            Get-PSWScreenText | Should -Match 'COMPARISON WITH THE SAVED SCAN'
            $global:AppTest.ExitCodes | Should -Be @(0)
        }

        It 'a damaged newest report: exit code 1, but this scan is saved' {
            Set-Content -LiteralPath (Join-Path $folder 'PowerSweep_20200101_000000.json') -Value '{ "Hosts": '
            Invoke-App -Arguments '-NoMenu', '-Compare', 'Latest', '-OutFolder', $folder
            Get-PSWScreenText | Should -Match 'Not compared: .* is not valid JSON'
            @(Get-ChildItem -LiteralPath $folder).Count | Should -Be 2
            $global:AppTest.ExitCodes | Should -Be @(1)
        }
    }
}
