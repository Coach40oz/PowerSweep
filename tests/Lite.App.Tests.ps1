# Tests for the lite app as a whole: launch, menu, dialogs, scan and quit, driven through the virtual console.
# Most tests replace the discovery with a recorder, so they check the app only; "with the real engine" runs both together
# on the simulated network. Nothing here sends a packet.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')

    function New-Discovery {
        # What Invoke-PSWDiscovery returns: one record per last octet, answering ping unless Method says otherwise.
        param([int[]]$Number = @(), [string]$Method = 'ICMP', [long]$Scanned = 254, [bool]$Cancelled = $false, [long]$ProbeErrors = 0, [string]$LastError = '', [string[]]$Notes = @())
        $hosts = @(foreach ($n in $Number) {
                [pscustomobject]@{ IPAddress = "192.168.1.$n"; Hostname = "pc$n"; MAC = 'AA-BB-CC-00-00-01'; Status = 'Online'; ResponseTime = '2 ms'; OpenPorts = ''
                    DeviceType = 'PC'; Shares = ''; IPNumber = [long](3232235776 + $n); Ports = [int[]]@(); Method = $Method }
            })
        return [pscustomobject]@{ Hosts = $hosts; Scanned = $Scanned; Cancelled = $Cancelled; ElapsedMs = [long]1500; ProbeErrors = $ProbeErrors; LastError = $LastError; Notes = $Notes }
    }

    function Invoke-LiteApp {
        # Runs the app with scripted input and keeps what a test may ask about in $global:LiteTest and $global:PSWTest.
        #   -Results  what the scans return, in order (a string is thrown); three hosts once they are used up
        param([string[]]$Inputs = @(), [int]$Width = 120, [bool]$Interactive = $true, [object[]]$Results = @(), $NetworkInfo = (New-PSWFakeNetworkInfo),
            [switch]$NoNetwork, [hashtable]$Override = @{}, [switch]$RealEngine, [int]$CancelAfterChecks = 0, [hashtable]$Hosts = @{}, [hashtable]$Neighbors = @{})
        $null = New-PSWFakeNetwork -NetworkInfo $NetworkInfo -Hosts $Hosts -Neighbors $Neighbors
        if ($NoNetwork) { $global:PSWFakeNet.NetworkInfo = $null }
        $global:LiteTest = @{ Scans = New-Object System.Collections.ArrayList; Results = New-Object System.Collections.Queue; Default = (New-Discovery -Number 1, 10, 50); Output = @(); Errors = @() }
        foreach ($item in $Results) { $global:LiteTest.Results.Enqueue($item) }
        $all = Get-PSWFakeNetworkOverride
        if (-not $RealEngine) {
            $all['Invoke-PSWDiscovery'] = {
                param([long]$First, [long]$Last, [int]$TimeoutMs, [int]$MaxConcurrency, $NetworkInfo = $null, [switch]$Quiet)
                $call = @{ First = $First; Last = $Last; TimeoutMs = $TimeoutMs; MaxConcurrency = $MaxConcurrency; NetworkInfo = $NetworkInfo; Quiet = [bool]$Quiet; Clears = $global:PSWTest.ClearCount }
                [void]$global:LiteTest.Scans.Add([pscustomobject]$call)
                if ($global:LiteTest.Results.Count -eq 0) { return $global:LiteTest.Default }
                $next = $global:LiteTest.Results.Dequeue()
                if ($next -is [string]) { throw $next }
                return $next
            }
        }
        foreach ($name in $Override.Keys) { $all[$name] = $Override[$name] }
        . (Get-PSWFunctionBlock -Script lite -Override $all)
        Enable-PSWVirtualConsole -Width $Width -Interactive $Interactive -Inputs $Inputs -CancelAfterChecks $CancelAfterChecks
        $before = $global:Error.Count
        $global:LiteTest.Output = @(Start-PowerSweepLite)
        if ($global:Error.Count -gt $before) { $global:LiteTest.Errors = @($global:Error | Select-Object -First ($global:Error.Count - $before)) }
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

    function Get-BannerCount { return (Get-LineCount -Pattern 'devices, names, MAC addresses +LITE v2\.0') }

    function Get-FlushedRead {
        # The numbers of the prompts before which waiting key presses were dropped.
        $read = 0; $flushed = $false
        foreach ($entry in $global:PSWTest.Events) {
            if ($entry -eq 'FLUSH') { $flushed = $true }
            elseif ($entry -like 'READ*') { $read++; if ($flushed) { $read }; $flushed = $false }
        }
    }
}

AfterAll { Remove-Variable -Name LiteTest, LiteTitle -Scope Global -ErrorAction SilentlyContinue }

Describe 'Lite launch' {
    AfterEach { Disable-PSWVirtualConsole }

    It 'shows title, network and menu once, on one screen, without lag or errors (<Width> columns)' -ForEach @(@{ Width = 120; Rows = 30 }, @{ Width = 80; Rows = 24 }) {
        Invoke-LiteApp -Inputs 'Q' -Width $Width
        Get-BannerCount | Should -Be 1
        # Twice the title would also mean twice its rows of block letters, whatever the text below them says.
        $art = Get-LineCount -Pattern ([string][char]0x2588)
        $art | Should -BeGreaterThan 2
        $art | Should -BeLessOrEqual 6
        $global:PSWTest.ClearCount | Should -Be 1
        $global:PSWTest.SleepMs | Should -BeLessOrEqual 350
        $global:LiteTest.Output.Count | Should -Be 0
        $global:LiteTest.Errors.Count | Should -Be 0
        $global:LiteTest.Scans.Count | Should -Be 0
        $screen = @(Get-PSWScreenLines -SinceLastClear)
        $prompt = @($screen | Select-String -SimpleMatch 'Type a key, then Enter')[0].LineNumber
        $prompt | Should -BeLessOrEqual $Rows
        ($screen[0..($prompt - 1)] -join "`n") | Should -Match 'YOUR NETWORK'
    }

    It 'offers the local network and says what to press first' {
        Invoke-LiteApp -Inputs 'Q'
        $text = Get-PSWScreenText
        $text | Should -Match 'S +Start scan +254 addresses, a few seconds'
        $text | Should -Match 'C +IP range +192\.168\.1\.1 - 192\.168\.1\.254'
        $text | Should -Match 'N +Local network +192\.168\.1\.0/24 \(in use\)'
        $text | Should -Match 'T +Timeout and probes +300 ms, 128 at a time'
        $text | Should -Match 'H +Help and about'
        $text | Should -Match 'Q +Quit'
        $global:PSWTest.Prompts[0] | Should -Be 'Type a key, then Enter (S = start scan)'
        @(Get-Screen)[-1] | Should -Match 'Goodbye'
        $global:PSWTest.KeyWaits | Should -Be 0
    }

    It 'starts without a network, asks for a range first and scans once it has one' {
        Invoke-LiteApp -NoNetwork -Inputs 'S', 'C', '10.0.0.0/30', 'S', 'Q'
        $text = Get-PSWScreenText
        $text | Should -Match 'No active IPv4 network was found'
        $text | Should -Match 'S +Start scan +set an IP range first \(C\)'
        $global:PSWTest.Prompts[0] | Should -Be 'Type a key, then Enter'
        @(Get-AfterInput 1) -join '|' | Should -Match '^Set an IP range first[^|]*$'
        $global:LiteTest.Scans.Count | Should -Be 1
        $global:LiteTest.Scans[0].NetworkInfo | Should -BeNullOrEmpty
        $global:LiteTest.Errors.Count | Should -Be 0
    }

    It 'explains itself in one sentence when the session is not in Full Language mode' {
        $code = (Get-PSWFunctionBlock -Script lite -Override (Get-PSWFakeNetworkOverride)).ToString() + "`nStart-PowerSweepLite"
        $state = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
        $state.LanguageMode = 'ConstrainedLanguage'
        $shell = [powershell]::Create($state)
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

Describe 'Lite early keys' {
    AfterEach { Disable-PSWVirtualConsole }

    # Impatient keys during the launch or a scan must not answer the menu; fast typing inside a dialog must arrive.
    It 'drops what was typed during the launch and during a scan, and nothing else' {
        Invoke-LiteApp -Inputs 'T', '500', '64', 'C', '10.0.0.5', '', 'S', 'T', '', '', 'Q'
        $global:PSWTest.Prompts.Count | Should -Be 11
        @(Get-FlushedRead) -join ' ' | Should -Be '1 8'
    }

    It 'drops what was typed during a scan that failed or found nothing' {
        Invoke-LiteApp -Inputs 'S', 'S', 'xyz', 'Q' -Results @('broken', (New-Discovery))
        @(Get-FlushedRead) -join ' ' | Should -Be '1 2 3'
    }
}

Describe 'Lite menu keys' {
    AfterEach { Disable-PSWVirtualConsole }

    It 'answers <Text> with one line and does nothing else' -ForEach @(
        @('help me', 'xyz', 'SS', 'scan', 'yes', '192.168.1.10', '22,80,443', 'C:\Temp\x.csv', '1', '2', '3', '*', 'S*', '[S]') | ForEach-Object { @{ Text = $_ } }
    ) {
        Invoke-LiteApp -Inputs $Text, 'Q'
        $answer = @(Get-AfterInput 1)
        $answer.Count | Should -Be 1
        $answer[0] | Should -BeExactly "Unknown option '$Text'"
        $global:PSWTest.ClearCount | Should -Be 1
        $global:PSWTest.Prompts.Count | Should -Be 2
        $global:LiteTest.Scans.Count | Should -Be 0
    }

    It 'takes <Text> as Quit' -ForEach @(@{ Text = 'q' }, @{ Text = ' Q ' }, @{ Text = 'quit' }, @{ Text = 'EXIT' }) {
        Invoke-LiteApp -Inputs $Text, 'S'
        $global:PSWTest.Prompts.Count | Should -Be 1
        $global:LiteTest.Scans.Count | Should -Be 0
        Get-LineCount 'Goodbye' | Should -Be 1
    }

    It 'takes <Text> as Help, then brings the menu back' -ForEach @(@{ Text = 'h' }, @{ Text = 'help' }, @{ Text = '?' }) {
        Invoke-LiteApp -Inputs $Text, 'Q'
        Get-LineCount ' HELP ' | Should -Be 1
        Get-LineCount ' ABOUT ' | Should -Be 1
        $global:PSWTest.KeyWaits | Should -Be 1
        $global:PSWTest.ClearCount | Should -Be 2
        Get-PSWScreenText -SinceLastClear | Should -Match 'Start scan'
        Get-BannerCount | Should -Be 1
    }

    It 'runs exactly one action per key and shows the banner only at launch' {
        Invoke-LiteApp -Inputs 's', 'c', '10.0.0.0/29', ' t ', '500', '64', 'n', 'h', '', 'xyz', 'S', 'Q'
        $global:LiteTest.Scans.Count | Should -Be 2
        Get-BannerCount | Should -Be 1
        $global:PSWTest.SleepMs | Should -BeLessOrEqual 350
        $global:PSWTest.Prompts.Count | Should -Be 12
        $global:LiteTest.Output.Count | Should -Be 0
        $global:LiteTest.Errors.Count | Should -Be 0
    }

    It 'only asks again after a blank line, without redrawing' {
        Invoke-LiteApp -Inputs '', '', '', '', '', '', '', 'Q'
        $global:PSWTest.Prompts.Count | Should -Be 8
        $global:PSWTest.ClearCount | Should -Be 1
        foreach ($i in 1..7) { @(Get-AfterInput $i).Count | Should -Be 0 }
    }

    It 'ends when nobody is there and only blank lines arrive' {
        Invoke-LiteApp -Interactive $false -Inputs (@('') * 30)
        $global:PSWTest.Prompts.Count | Should -Be 5
        $global:PSWTest.ClearCount | Should -Be 0
    }

    It 'ends within three reads when the input ends after: <Given>' -ForEach @(
        @{ Given = '(launch)'; Keys = @() }, @{ Given = 'C'; Keys = @('C') }, @{ Given = 'C, address'; Keys = @('C', '10.0.0.5') }, @{ Given = 'T'; Keys = @('T') }
        @{ Given = 'H'; Keys = @('H') }, @{ Given = 'S'; Keys = @('S') }, @{ Given = 'large range, S'; Keys = @('C', '10.0.0.0/8', 'S') }
    ) {
        Invoke-LiteApp -Inputs $Keys
        $global:PSWTest.ReadsAtEof | Should -BeLessOrEqual 3
        Get-LineCount 'Goodbye' | Should -Be 1
    }
}

Describe 'Lite dialogs' {
    AfterEach { Disable-PSWVirtualConsole }

    It 'range: <Given> ends in one line: <Expected>' -ForEach @(
        @{ Given = 'blank'; Keys = @(''); Expected = 'Range unchanged' }
        @{ Given = 'a network'; Keys = @('10.0.0.0/24'); Expected = 'Range: 10.0.0.1 - 10.0.0.254 (254 addresses)' }
        @{ Given = 'from - to'; Keys = @('10.0.0.5 - 10.0.0.6'); Expected = 'Range: 10.0.0.5 - 10.0.0.6 (2 addresses)' }
        @{ Given = 'one address'; Keys = @('10.0.0.5', ''); Expected = 'Range: 10.0.0.5 (1 address)' }
        @{ Given = 'start and end'; Keys = @('10.0.0.5', '10.0.0.9'); Expected = 'Range: 10.0.0.5 - 10.0.0.9 (5 addresses)' }
        @{ Given = 'end before start'; Keys = @('10.0.0.9-10.0.0.5'); Expected = 'Range: 10.0.0.5 - 10.0.0.9 (5 addresses). The start was higher than the end, so they were swapped.' }
        @{ Given = 'a typo, then a network'; Keys = @('10.0.0', '10.0.0.0/30'); Expected = 'Range: 10.0.0.1 - 10.0.0.2 (2 addresses)' }
        @{ Given = 'three typos'; Keys = @('a', '1.2.3', '300.1.1.1'); Expected = 'Range unchanged' }
    ) {
        Invoke-LiteApp -Inputs (@('C') + $Keys + 'Q')
        $after = @(Get-AfterInput (1 + $Keys.Count))
        $after[-1] | Should -BeExactly $Expected
        Get-LineCount '^Range' | Should -Be 1
        # The new screen: header, menu, status; the banner stays away.
        $global:PSWTest.ClearCount | Should -Be 2
        Get-BannerCount | Should -Be 1
        Get-PSWScreenText -SinceLastClear | Should -Match 'PowerSweep LITE v2\.0'
    }

    It 'range: tells what is wrong and names the range that stays' {
        Invoke-LiteApp -Inputs 'C', '10.0.0', '', 'Q'
        $global:PSWTest.Prompts[1] | Should -Match 'Enter = keep 192\.168\.1\.1 - 192\.168\.1\.254'
        Get-PSWScreenText | Should -Match "'10\.0\.0' is not a valid"
        Get-PSWScreenText -SinceLastClear | Should -Match 'IP range +192\.168\.1\.1 - 192\.168\.1\.254'
    }

    It 'range: one typed address never keeps the old end' {
        Invoke-LiteApp -Inputs 'C', '192.168.1.1-192.168.1.254', 'C', '10.0.0.5', '', 'S', 'Q'
        $global:LiteTest.Scans[0].First | Should -Be 167772165
        $global:LiteTest.Scans[0].Last | Should -Be 167772165
        Get-LineCount 'Scanning 10\.0\.0\.5 \(1 address\)' | Should -Be 1
    }

    It 'speed: <Given> ends in one line: <Expected>' -ForEach @(
        @{ Given = 'blank'; Keys = @('', ''); Expected = 'Timeout 300 ms, 128 parallel probes' }
        @{ Given = 'values'; Keys = @('1000', '64'); Expected = 'Timeout 1000 ms, 64 parallel probes' }
        @{ Given = 'the smallest values'; Keys = @('100', '1'); Expected = 'Timeout 100 ms, 1 parallel probe' }
        @{ Given = 'typos, then a value'; Keys = @('abc', '99', '100', '0', '512'); Expected = 'Timeout 100 ms, 512 parallel probes' }
        @{ Given = 'only typos'; Keys = @('1', '2', '3', '513', '-1', 'x'); Expected = 'Timeout 300 ms, 128 parallel probes' }
    ) {
        Invoke-LiteApp -Inputs (@('T') + $Keys + 'S', 'Q')
        @(Get-AfterInput (1 + $Keys.Count))[-1] | Should -BeExactly $Expected
        Get-LineCount '^Timeout \d+ ms, \d+ parallel' | Should -Be 1
        $timeout, $probes = @([regex]::Matches($Expected, '\d+') | ForEach-Object { [int]$_.Value })
        $global:LiteTest.Scans[0].TimeoutMs | Should -Be $timeout
        $global:LiteTest.Scans[0].MaxConcurrency | Should -Be $probes
    }

    It 'local network: looks again, shows it and uses its range' {
        $moved = { if (-not $global:LiteTest.ContainsKey('Moved')) { $global:LiteTest.Moved = $true; return $global:PSWFakeNet.NetworkInfo }; return (New-PSWFakeNetworkInfo -IPAddress '10.1.0.7' -Gateway '10.1.0.1') }
        Invoke-LiteApp -Override @{ 'Get-PSWNetworkInfo' = $moved } -Inputs 'N', 'Q'
        $screen = Get-PSWScreenText -SinceLastClear
        $screen | Should -Match 'YOUR NETWORK'
        $screen | Should -Match 'Local network +10\.1\.0\.0/24 \(in use\)'
        @(Get-AfterInput 1)[-1] | Should -BeExactly 'Range: 10.1.0.1 - 10.1.0.254 (local network)'
    }

    It 'local network: says so when there is none and keeps the range' {
        Invoke-LiteApp -NoNetwork -Inputs 'C', '10.0.0.0/24', 'N', 'S', 'Q'
        @(Get-AfterInput 3)[-1] | Should -BeExactly 'No active IPv4 network found - range unchanged'
        $global:LiteTest.Scans[0].First | Should -Be 167772161
    }
}

Describe 'Lite scan' {
    AfterEach { Disable-PSWVirtualConsole }

    It 'prints the table, the result and what to press next, in this order' {
        Invoke-LiteApp -Inputs 'S', 'Q'
        $after = @(Get-AfterInput 1)
        $after[0] | Should -Match 'Scanning 192\.168\.1\.1 - 192\.168\.1\.254 \(254 addresses\)'
        ($after -join "`n") | Should -Match '192\.168\.1\.10 .*pc10 .*PC .*AA-BB-CC-00-00-01'
        $after[-2] | Should -Match '^Hosts found: 3 of 254 addresses in 1[.,]5 s$'
        $after[-1] | Should -BeExactly 'S scan again  C range  T timeout  Enter menu  Q quit'
        $global:PSWTest.Prompts[1] | Should -Be 'Type a key, then Enter'
        $global:LiteTest.Scans[0].NetworkInfo.IPAddress | Should -Be '192.168.1.50'
        $global:LiteTest.Scans[0].Quiet | Should -BeFalse
    }

    It 'never clears the screen again after a scan' {
        Invoke-LiteApp -Inputs 'S', 'T', '', '', 'C', '10.0.0.0/24', 'N', 'H', 'xyz', '', 'E', 'Q'
        $global:PSWTest.ClearCount | Should -Be $global:LiteTest.Scans[0].Clears
        Get-LineCount '192\.168\.1\.10 .*pc10' | Should -Be 1
        # One line per action, and help without a key wait: nothing is cleared, so nothing has to be waited for.
        @(Get-AfterInput 4) -join '|' | Should -BeExactly 'Timeout 300 ms, 128 parallel probes'
        @(Get-AfterInput 6) -join '|' | Should -BeExactly 'Range: 10.0.0.1 - 10.0.0.254 (254 addresses)'
        $network = @(Get-AfterInput 7)
        $network[0] | Should -Match 'YOUR NETWORK'
        $network[-1] | Should -BeExactly 'Range: 192.168.1.1 - 192.168.1.254 (local network)'
        $global:PSWTest.KeyWaits | Should -Be 0
        @(Get-AfterInput 9) -join '|' | Should -BeExactly "Unknown option 'xyz'"
        # A blank line brings the menu back below the report.
        @(Get-AfterInput 10) -join '|' | Should -Match 'PowerSweep LITE v2\.0.*Start scan'
        $global:PSWTest.Prompts[10] | Should -Be 'Type a key, then Enter (S = start scan)'
        Get-BannerCount | Should -Be 1
    }

    It 'scans again on S' {
        Invoke-LiteApp -Inputs 'S', 'S', 'Q'
        $global:LiteTest.Scans.Count | Should -Be 2
        $global:PSWTest.Prompts.Count | Should -Be 3
    }

    It 'counts one host right' {
        Invoke-LiteApp -Inputs 'S', 'Q' -Results @(New-Discovery -Number 7)
        Get-LineCount 'Hosts found: 1 of 254 addresses' | Should -Be 1
        Get-LineCount '192\.168\.1\.\d+ .*pc\d' | Should -Be 1
    }

    It 'looks at the network again before each scan' {
        $detect = { $global:LiteTest.Detected = 1 + $global:LiteTest['Detected']; return (New-PSWFakeNetworkInfo -IPAddress "192.168.1.$($global:LiteTest.Detected)") }
        Invoke-LiteApp -Override @{ 'Get-PSWNetworkInfo' = $detect } -Inputs 'S', 'S', 'Q'
        @($global:LiteTest.Scans | ForEach-Object { $_.NetworkInfo.IPAddress }) -join ' ' | Should -Be '192.168.1.2 192.168.1.3'
    }

    It 'does not take the answer of this PC for a device on the network' {
        Invoke-LiteApp -RealEngine -Inputs 'S', 'Q' -Hosts @{ '192.168.1.50' = @{ Rtt = 1 } }
        @(Get-AfterInput 1) -join '|' | Should -Match 'No other devices answered in'
        @(Get-AfterInput 1) -join '|' | Should -Not -Match 'Hosts found'
    }

    It 'explains an empty scan: <Given>' -ForEach @(
        @{ Given = 'nobody answered'; Range = ''; Method = 'ICMP'; Number = @(); Expected = 'No other devices answered in 192.168.1.1 - 192.168.1.254.', 'Try a longer timeout or check the range.' }
        @{ Given = 'only this PC'; Range = ''; Method = 'Local'; Number = @(50); Expected = 'No other devices answered in 192.168.1.1 - 192.168.1.254.', 'Try a longer timeout or check the range.' }
        @{ Given = 'another network'; Range = '10.0.0.0/24'; Method = 'ICMP'; Number = @(); Expected = 'No other devices answered in 10.0.0.1 - 10.0.0.254.', 'Outside the local network only hosts that answer ping can be found; a firewall may block it.' }
    ) {
        Invoke-LiteApp -Inputs 'C', $Range, 'S', 'Q' -Results @(New-Discovery -Number $Number -Method $Method)
        $after = @(Get-AfterInput 3)
        $after[1..($after.Count - 2)] -join '|' | Should -BeExactly ($Expected -join '|')
        $after[-1] | Should -BeExactly 'S try again  C range  T timeout  N local network  Enter menu  Q quit'
        $global:PSWTest.ClearCount | Should -Be $global:LiteTest.Scans[0].Clears
    }

    It 'says so when no probe could be sent, and does not show the scan before' {
        Invoke-LiteApp -Inputs 'S', 'S', 'Q' -Results @((New-Discovery -Number 1, 2), (New-Discovery -ProbeErrors 254 -LastError 'the network is down'))
        $after = @(Get-AfterInput 2)
        $after[1] | Should -BeExactly 'Could not probe the network: the network is down'
        $after -join "`n" | Should -Not -Match 'pc1|Hosts found|HOSTS'
    }

    It 'survives a scan that throws, does not show the scan before, and can scan again' {
        Invoke-LiteApp -Inputs 'S', 'S', 'S', 'Q' -Results @((New-Discovery -Number 1, 2), 'no more threads', (New-Discovery -Number 7))
        $after = @(Get-AfterInput 2)
        $after[1] | Should -BeExactly 'The scan failed: no more threads'
        $after[-1] | Should -Match '^S try again'
        $after -join "`n" | Should -Not -Match 'pc1|Hosts found|HOSTS'
        @(Get-AfterInput 3) -join "`n" | Should -Match 'Hosts found: 1 of 254'
        $global:PSWTest.ClearCount | Should -Be 1
    }

    It 'shows an unexpected error in one box and carries on' {
        Invoke-LiteApp -Inputs 'S', 'Q' -Override @{ 'Show-PSWHostTable' = { throw 'the table is broken' } }
        Get-LineCount 'the table is broken' | Should -Be 1
        Get-LineCount 'Goodbye' | Should -Be 1
    }

    It 'asks before it scans more than 10,000 addresses: "<Answer>"' -ForEach @(@{ Answer = ''; Scans = 0 }, @{ Answer = 'n'; Scans = 0 }, @{ Answer = 'y'; Scans = 1 }) {
        Invoke-LiteApp -Inputs 'C', '10.0.0.0/16', 'S', $Answer, 'Q'
        $global:PSWTest.Prompts[3] | Should -Match '65534 addresses.*about .*\(y/N\)'
        $global:LiteTest.Scans.Count | Should -Be $Scans
        if ($Scans -eq 0) { @(Get-AfterInput 4)[-1] | Should -BeExactly 'Scan cancelled' }
    }

    It 'does not ask for 10,000 addresses or fewer' {
        Invoke-LiteApp -Inputs 'C', '10.0.0.1-10.0.39.16', 'S', 'Q'
        $global:PSWTest.Prompts.Count | Should -Be 4
        $global:LiteTest.Scans[0].Last - $global:LiteTest.Scans[0].First | Should -Be 9999
    }

    It 'says that a stopped scan was stopped' {
        Invoke-LiteApp -Inputs 'S', 'S', 'Q' -Results @((New-Discovery -Number 1 -Scanned 40 -Cancelled $true), (New-Discovery -Scanned 40 -Cancelled $true))
        @(Get-AfterInput 1)[-2] | Should -Match '^Hosts found: 1 of 40 addresses in 1[.,]5 s - stopped early, 214 not checked$'
        @(Get-AfterInput 2)[1] | Should -BeExactly 'Stopped after 40 of 254 addresses. No other device had answered yet.'
    }
}

Describe 'Lite and the real engine' {
    AfterEach { Disable-PSWVirtualConsole }

    It 'finds every simulated host and prints them once' {
        $hosts = @{}
        foreach ($n in 1..12) { $hosts["192.168.1.$($n * 2)"] = @{ Rtt = 2; Name = "pc-$n.example.test" } }
        $neighbors = @{ '192.168.1.30' = @{ MAC = 'AA-BB-CC-00-00-1E'; State = 'Reachable' }; '192.168.1.2' = @{ MAC = 'AA-BB-CC-00-00-02'; State = 'Reachable' } }
        Invoke-LiteApp -RealEngine -Hosts $hosts -Neighbors $neighbors -Inputs 'C', '192.168.1.1-192.168.1.60', 'S', 'Q'
        Get-LineCount '^Found 192\.168\.1\.' | Should -Be 14
        Get-LineCount "^$([char]0x2502) 192\.168\.1\." | Should -Be 14
        Get-LineCount '192\.168\.1\.30 .*AA-BB-CC-00-00-1E.*ARP only' | Should -Be 1
        Get-LineCount '192\.168\.1\.50 .*TESTPC.*This PC' | Should -Be 1
        Get-LineCount '^Hosts found: 14 of 60 addresses in \d+[.,]\d s$' | Should -Be 1
        $global:LiteTest.Output.Count | Should -Be 0
        $global:LiteTest.Errors.Count | Should -Be 0
    }

    It 'keeps what was found when Esc is pressed' {
        # One probe at a time and a second for every silent address: the scan cannot be over before Esc is seen.
        $hosts = @{ '192.168.1.1' = @{ Rtt = 1; Name = 'first' } }
        Invoke-LiteApp -RealEngine -Hosts $hosts -Inputs 'T', '1000', '1', 'S', 'Q' -CancelAfterChecks 4
        Get-LineCount '^Hosts found: \d+ of \d+ addresses in .* stopped early, \d+ not checked$' | Should -Be 1
        Get-LineCount "^$([char]0x2502) 192\.168\.1\.1 +$([char]0x2502) first" | Should -Be 1
        Get-LineCount '^S scan again' | Should -Be 1
        $global:PSWFakeNet.InFlight | Should -Be 0
    }

    It 'says so when Esc is pressed before anything was found' {
        Invoke-LiteApp -RealEngine -Inputs 'S', 'Q' -CancelAfterChecks 1
        Get-LineCount '^Stopped after \d+ of 254 addresses\. No other device had answered yet\.$' | Should -Be 1
        Get-LineCount 'HOSTS|Hosts found' | Should -Be 0
        Get-LineCount '^S try again' | Should -Be 1
        $global:PSWFakeNet.InFlight | Should -Be 0
    }
}

Describe 'Lite screens' {
    AfterEach { Disable-PSWVirtualConsole }

    It 'fits every line of every screen into <Width> columns' -ForEach @(@{ Width = 60 }, @{ Width = 80 }, @{ Width = 100 }, @{ Width = 120 }, @{ Width = 200 }) {
        $results = @((New-Discovery -Number 1, 10, 50 -Notes 'Large range: MAC addresses and devices that block ping may be incomplete. Scan it in /24 parts for full detail.'),
            (New-Discovery -ProbeErrors 254 -LastError 'the network is down or the local firewall blocks ping'), (New-Discovery))
        Invoke-LiteApp -Width $Width -Results $results -Inputs 'H', 'N', 'C', 'nonsense', '10.0.0.0/16', 'T', 'x', '', '', ('long ' * 60), 'S', 'n', 'N', 'S', 'S', 'C', '10.0.0.9-10.0.0.5', 'S', '', 'H', 'Q'
        $global:LiteTest.Scans.Count | Should -Be 3
        $layout = [math]::Min($Width - 1, 110)
        # Typed answers and the prompts themselves belong to Read-Host, not to the layout.
        $drawn = @(Get-PSWScreenLines | Where-Object { $_ -notmatch '<<.*>>$' })
        @($drawn | Where-Object { $_.TrimEnd().Length -gt $layout }) -join "`n" | Should -BeNullOrEmpty
        @($global:PSWTest.Prompts | Where-Object { $_.Length -gt $layout }) -join "`n" | Should -BeNullOrEmpty
        # Every row of a frame is as long as the row above it.
        $top = [string][char]0x250C; $bottom = [string][char]0x2514
        $size = 0; $ragged = @()
        foreach ($line in $drawn) {
            if ($line.StartsWith($top)) { $size = $line.Length }
            if (($size -gt 0) -and ($line.Length -ne $size)) { $ragged += $line }
            if ($line.StartsWith($bottom)) { $size = 0 }
        }
        $ragged -join "`n" | Should -BeNullOrEmpty
    }

    It 'redraws the menu within 24 rows at 80 columns' {
        Invoke-LiteApp -Width 80 -Inputs 'N', 'Q'
        @(Get-AfterInput 1).Count | Should -BeLessOrEqual 23
    }
}

Describe 'Lite in the session of the user' {
    AfterEach { Disable-PSWVirtualConsole }

    BeforeAll {
        $canSetTitle = $true
        $oldTitle = ''
        try { $oldTitle = $Host.UI.RawUI.WindowTitle; $Host.UI.RawUI.WindowTitle = 'my window'; $canSetTitle = ($Host.UI.RawUI.WindowTitle -eq 'my window') } catch { $canSetTitle = $false }
    }
    AfterAll { if ($canSetTitle) { $Host.UI.RawUI.WindowTitle = $oldTitle } }

    It 'puts the window title back after <Given>' -ForEach @(
        @{ Given = 'quit'; Keys = @('Q'); Throws = $false }, @{ Given = 'the end of the input'; Keys = @(); Throws = $false }
        @{ Given = 'a failed scan and quit'; Keys = @('S', 'Q'); Throws = $false }, @{ Given = 'an exception'; Keys = @('Q'); Throws = $true }
    ) {
        if (-not $canSetTitle) { Set-ItResult -Skipped -Because 'this host has no window title'; return }
        $Host.UI.RawUI.WindowTitle = 'my window'
        $global:LiteTitle = ''
        $override = @{ 'Show-PSWNetworkInfo' = { param($Info) $global:LiteTitle = $Host.UI.RawUI.WindowTitle } }
        if ($Throws) { $override['Show-PSWNetworkInfo'] = { param($Info) $global:LiteTitle = $Host.UI.RawUI.WindowTitle; throw 'launch failed' } }
        if ($Throws) { { Invoke-LiteApp -Inputs $Keys -Override $override } | Should -Throw 'launch failed' }
        else { Invoke-LiteApp -Inputs $Keys -Override $override -Results @('broken') }
        $global:LiteTitle | Should -Match 'PowerSweep'
        $Host.UI.RawUI.WindowTitle | Should -Be 'my window'
    }

    It 'leaves variables, preferences and the shell itself alone under Invoke-Expression' {
        # A shell of its own, like the one a user pastes "irm ... | iex" into: "exit" would end it before the last line.
        $file = Join-Path $TestDrive 'session.ps1'
        $text = @'
param([string]$Helpers)
. $Helpers
$null = New-PSWFakeNetwork -Hosts @{ '192.168.1.2' = @{ Name = 'pc2' } }
$code = (Get-PSWFunctionBlock -Script lite -Override (Get-PSWFakeNetworkOverride)).ToString() + "`nStart-PowerSweepLite"
Set-StrictMode -Off
$ErrorActionPreference = 'SilentlyContinue'
$state = 'mine'; $settings = 'mine'; $range = 'mine'; $choice = 'mine'; $title = 'mine'; $result = 'mine'; $info = 'mine'
$volatile = '^(\?|\^|\$|_|args|input|Error|Matches|MyInvocation|PSItem|StackTrace|LASTEXITCODE|foreach|switch|PWD|OLDPWD|before|after|output|cwd|encoding|PSCommandPath|PSScriptRoot|PSBoundParameters|PSWFakeNet)$'
function Get-Snapshot { Get-Variable -Scope 1 | Where-Object { $_.Name -notmatch $volatile } | ForEach-Object { '{0}={1}' -f $_.Name, $_.Value } }
$before = @(Get-Snapshot)
$cwd = "$PWD"; $encoding = [Console]::OutputEncoding.CodePage
$output = @(Invoke-Expression $code)
$after = @(Get-Snapshot)
'OUTPUT=' + $output.Count
'CHECKED=' + (@($before) -contains 'state=mine')
'CHANGED=' + (@(Compare-Object $before $after | ForEach-Object { $_.InputObject }) -join ',')
'PLACE=' + (($cwd -eq "$PWD") -and ($encoding -eq [Console]::OutputEncoding.CodePage))
'STRICT=' + $(try { $null = $doesNotExist.Name; 'off' } catch { 'on' })
'STILL HERE'
'@
        [System.IO.File]::WriteAllText($file, $text)
        $shell = (Get-Process -Id $PID).Path
        $lines = @('C', '192.168.1.1-192.168.1.4', 'S', 'T', '', '', 'Q' | & $shell -NoProfile -File $file (Join-Path $PSScriptRoot 'TestHelpers.ps1') | ForEach-Object { "$_" })
        $lines -join "`n" | Should -Match 'Hosts found: 1 of 4 addresses'
        foreach ($expected in 'OUTPUT=0', 'CHECKED=True', 'CHANGED=', 'PLACE=True', 'STRICT=off', 'STILL HERE') { $lines | Should -Contain $expected }
    }

    It 'never calls exit and keeps no state outside its functions' {
        foreach ($definition in @(Get-PSWFunctionDefinition -Script lite)) {
            $tokens = $null; $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseInput($definition.Text, [ref]$tokens, [ref]$errors)
            $bad = @($ast.FindAll({ param($n) ($n -is [System.Management.Automation.Language.ExitStatementAst]) -or
                        (($n -is [System.Management.Automation.Language.VariableExpressionAst]) -and ($n.VariablePath.IsGlobal -or $n.VariablePath.IsScript)) }, $true))
            $bad.Count | Should -Be 0 -Because $definition.Name
        }
    }
}
