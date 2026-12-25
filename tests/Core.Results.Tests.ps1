# Tests for what both scripts print after a scan: host table, result line, "nothing found" messages, hint line.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Get-PSWFunctionBlock -Script core)

    function New-TestRecord {
        param([string]$IP, [string]$Name = 'Unknown', [string]$MAC = 'Unknown', [string]$Type = 'Unknown', [string]$Method = 'ICMP')
        $record = New-PSWHostRecord -IPAddress $IP -ResponseTime '12 ms' -Method $Method
        $record.Hostname = $Name; $record.MAC = $MAC; $record.DeviceType = $Type
        return $record
    }

    function New-TestResult {
        param([object[]]$Hosts = @(), [long]$Scanned = 254, [bool]$Cancelled = $false, [long]$ProbeErrors = 0, [string]$LastError = '', [string[]]$Notes = @())
        return [pscustomobject]@{ Hosts = $Hosts; Scanned = $Scanned; Cancelled = $Cancelled; ElapsedMs = [long]900; ProbeErrors = $ProbeErrors; LastError = $LastError; Notes = $Notes }
    }

    function Get-Row { param([string]$Pattern) return @(Get-PSWScreenLines | Where-Object { $_ -match $Pattern }) }
}

Describe 'Host table' {
    AfterEach { Disable-PSWVirtualConsole }

    It 'has a heading and shows every column in a wide window, without touching the records' {
        Enable-PSWVirtualConsole -Width 100
        $record = New-TestRecord -IP '192.168.1.10' -Name 'srv-dc01.corp.example' -MAC 'AA-BB-CC-00-00-0A' -Type 'Windows Server'
        Show-PSWHostTable -Hosts @($record) | Should -BeNullOrEmpty
        @(Get-PSWScreenLines)[0] | Should -Match ' HOSTS '
        $row = @(Get-Row '192\.168\.1\.10')
        $row.Count | Should -Be 1
        foreach ($text in 'srv-dc01\.corp\.example', 'Windows Server', 'AA-BB-CC-00-00-0A', '12 ms') { $row[0] | Should -Match $text }
        @($record.PSObject.Properties).Count | Should -Be 11
        $record.Hostname | Should -Be 'srv-dc01.corp.example'
    }

    It 'gives up the Response column and the DNS suffix below 90 columns, never the MAC address' {
        Enable-PSWVirtualConsole -Width 80
        Show-PSWHostTable -Hosts @(New-TestRecord -IP '192.168.1.10' -Name 'DESKTOP-7K2M9QX.corp.example' -MAC 'AA-BB-CC-00-00-0A')
        $row = @(Get-Row '192\.168\.1\.10')
        $row[0] | Should -Match 'DESKTOP-7K2M9QX '
        $row[0] | Should -Match 'AA-BB-CC-00-00-0A'
        Get-PSWScreenText | Should -Not -Match 'Response|12 ms|corp'
    }

    It 'shows a dash for an unknown name and MAC, but keeps the device type' {
        Enable-PSWVirtualConsole -Width 100
        Show-PSWHostTable -Hosts @((New-TestRecord -IP '192.168.1.9'), (New-TestRecord -IP '192.168.1.8' -Name 'Unknown-Device'))
        @(Get-Row '192\.168\.1\.9 ')[0] -replace '[^\x20-\x7E]', '|' | Should -Match '192\.168\.1\.9 +\| - +\| Unknown +\| - +\| 12 ms'
        @(Get-Row '192\.168\.1\.8 ')[0] | Should -Match 'Unknown-Device'
    }

    It 'fits the window at <Width> columns' -ForEach @(@{ Width = 60 }, @{ Width = 80 }, @{ Width = 90 }, @{ Width = 91 }, @{ Width = 120 }, @{ Width = 200 }) {
        Enable-PSWVirtualConsole -Width $Width
        Show-PSWHostTable -Hosts @(1..3 | ForEach-Object { New-TestRecord -IP "192.168.111.20$_" -Name ('very-long-name-' * 6) -MAC 'AA-BB-CC-00-00-0A' -Type 'Virtualization Host' })
        $lengths = @(Get-PSWScreenLines | ForEach-Object { $_.Length } | Select-Object -Unique)
        $lengths.Count | Should -Be 1
        $lengths[0] | Should -BeLessThan $Width
    }

    It 'accepts no hosts' {
        Enable-PSWVirtualConsole
        { Show-PSWHostTable -Hosts @() } | Should -Not -Throw
        { Show-PSWHostTable -Hosts $null } | Should -Not -Throw
        @(Get-Row 'no hosts').Count | Should -Be 2
    }
}

Describe 'Scan without a result' {
    BeforeAll { $self = New-TestRecord -IP '192.168.1.50' -Name 'TESTPC' -Method 'Local' }

    It 'reports nothing as soon as one other device was found' {
        $other = New-TestRecord -IP '192.168.1.5'
        foreach ($result in (New-TestResult -Hosts @($self, $other)), (New-TestResult -Hosts @($other) -Cancelled $true -Scanned 9), (New-TestResult -Hosts @($other) -ProbeErrors 254)) {
            @(Get-PSWScanProblem -Result $result -Range 'x' -Total 254 -IsLocal $true).Count | Should -Be 0
        }
    }

    It 'explains an empty result, on the local network and beyond' {
        $local = @(Get-PSWScanProblem -Result (New-TestResult -Hosts @($self)) -Range '192.168.1.1 - 192.168.1.254' -Total 254 -IsLocal $true)
        $local | Should -Be @('No other devices answered in 192.168.1.1 - 192.168.1.254.', 'Try a longer timeout or check the range.')
        $remote = @(Get-PSWScanProblem -Result (New-TestResult) -Range '10.0.0.1 - 10.0.0.254' -Total 254 -IsLocal $false)
        $remote.Count | Should -Be 2
        $remote[1] | Should -Match 'only hosts that answer ping'
    }

    It 'passes the notes of the scan on, they can explain why nothing is listed' {
        $result = New-TestResult
        $result.Notes = @('40 silent addresses share the MAC 00-11-22-33-44-55 (proxy ARP) and are not listed.')
        $lines = @(Get-PSWScanProblem -Result $result -Range 'x' -Total 254 -IsLocal $true)
        $lines.Count | Should -Be 3
        $lines[1] | Should -Be 'Note: 40 silent addresses share the MAC 00-11-22-33-44-55 (proxy ARP) and are not listed.'
    }

    It 'says that the probes failed, also when only this PC could ping itself' {
        $failed = New-TestResult -Hosts @($self) -ProbeErrors 254 -LastError 'the network is down'
        @(Get-PSWScanProblem -Result $failed -Range 'x' -Total 254 -IsLocal $true) | Should -Be @('Could not probe the network: the network is down')
        $failed.ProbeErrors = 253
        @(Get-PSWScanProblem -Result $failed -Range 'x' -Total 254 -IsLocal $true) | Should -Be @('Could not probe the network: the network is down')
        $failed.ProbeErrors = 12
        @(Get-PSWScanProblem -Result $failed -Range 'x' -Total 254 -IsLocal $true)[0] | Should -Match '^No other devices'
    }

    It 'reports on this PC when that is the one address to scan' {
        @(Get-PSWScanProblem -Result (New-TestResult -Hosts @($self) -Scanned 1) -Range 'x' -Total 1 -IsLocal $true).Count | Should -Be 0
        @(Get-PSWScanProblem -Result (New-TestResult -Scanned 1) -Range 'x' -Total 1 -IsLocal $true)[0] | Should -Match '^No other devices'
    }

    It 'does not claim that nobody answered when the scan was stopped' {
        @(Get-PSWScanProblem -Result (New-TestResult -Hosts @($self) -Cancelled $true -Scanned 40) -Range 'x' -Total 254 -IsLocal $true) |
            Should -Be @('Stopped after 40 of 254 addresses. No other device had answered yet.')
        @(Get-PSWScanProblem -Result (New-TestResult -Cancelled $true -Scanned 0) -Range 'x' -Total 254 -IsLocal $true).Count | Should -Be 1
    }
}

Describe 'Result line' {
    BeforeEach { Enable-PSWVirtualConsole -Width 100 }
    AfterEach { Disable-PSWVirtualConsole }

    It 'sums up a complete scan in one line' {
        Show-PSWScanResult -Result (New-TestResult -Hosts @(New-TestRecord -IP '192.168.1.5')) -Total 254 -Seconds 4.24 | Should -BeNullOrEmpty
        $seconds = '{0:0.0}' -f 4.24
        @(Get-PSWScreenLines) | Should -Be @("Hosts found: 1 of 254 addresses in $seconds s")
    }

    It 'prints all notes before it, and what was not checked' {
        $result = New-TestResult -Hosts @(1..12 | ForEach-Object { New-TestRecord -IP "192.168.1.$_" }) -Scanned 96 -Cancelled $true -ProbeErrors 3 -LastError 'no route to that network' -Notes @('from the scan')
        Show-PSWScanResult -Result $result -Total 254 -Seconds 1.3 -Notes @('from the app', '')
        $lines = @(Get-PSWScreenLines)
        $lines[0..2] | Should -Be @('Note: from the scan', 'Note: from the app', 'Note: 3 of 96 addresses could not be probed: no route to that network')
        $lines.Count | Should -Be 4
        $lines[3] | Should -Match '^Hosts found: 12 of 96 addresses in 1.3 s - stopped early, 158 not checked$'
    }

    It 'says only "stopped early" when every address was checked' {
        Show-PSWScanResult -Result (New-TestResult -Cancelled $true) -Total 254 -Seconds 5
        @(Get-PSWScreenLines)[-1] | Should -Match 'stopped early$'
    }
}

Describe 'Hint line and small texts' {
    AfterEach { Disable-PSWVirtualConsole }

    It 'prints all items in one line when they fit' {
        Enable-PSWVirtualConsole -Width 100
        Show-PSWHint -Items 'S scan again', 'Enter menu', 'Q quit' | Should -BeNullOrEmpty
        @(Get-PSWScreenLines) | Should -Be @('S scan again  Enter menu  Q quit')
    }

    It 'wraps between items, so that no key is cut off, at <Width> columns' -ForEach @(@{ Width = 40 }, @{ Width = 60 }, @{ Width = 80 }) {
        Enable-PSWVirtualConsole -Width $Width
        $items = 'S scan again', 'F filter', 'C compare', 'E save CSV', 'J save JSON', 'Enter menu', 'Q quit'
        Show-PSWHint -Items $items
        $lines = @(Get-PSWScreenLines)
        foreach ($line in $lines) { $line.Length | Should -BeLessThan $Width; $line | Should -Not -Match '^ | $' }
        ($lines -join '  ') | Should -BeExactly ($items -join '  ')
    }

    It 'counts <Count> as <Text>' -ForEach @(@{ Count = 0; Text = '0 hosts' }, @{ Count = 1; Text = '1 host' }, @{ Count = 3; Text = '3 hosts' }) {
        Enable-PSWVirtualConsole
        Format-PSWCount -Count $Count -Noun 'host' | Should -BeExactly $Text
    }

    It 'wraps a long report line instead of cutting it' {
        Enable-PSWVirtualConsole -Width 60
        $text = 'Note: ' + (('word ' * 30).Trim())
        Write-PSWReportLine -Text $text
        $lines = @(Get-PSWScreenLines)
        $lines.Count | Should -BeGreaterThan 1
        foreach ($line in $lines) { $line.Length | Should -BeLessThan 60 }
        (($lines | ForEach-Object { $_.Trim() }) -join ' ') | Should -BeExactly $text
    }
}
