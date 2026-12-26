# Tests for the scan engine in the shared core: tickets and pump, the two wire functions every script has, and discovery.
# Discovery runs against the simulated network of TestHelpers.ps1 (real time, no packets) or against loopback.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')

    function Get-EngineBlock {
        # The core with the simulated network, the progress recorder and, last, the overrides of one test.
        param([hashtable]$Override = @{}, [switch]$RealPing)
        $all = @{}
        $fake = Get-PSWFakeNetworkOverride
        foreach ($name in $fake.Keys) {
            if ($RealPing -and ($name -match 'Ping')) { continue }
            $all[$name] = $fake[$name]
        }
        $all['Write-PSWProgress'] = {
            param([string]$Activity, [long]$Done, [long]$Total, [string]$Detail)
            $global:PSWProgress.Add([pscustomobject]@{ At = [System.Diagnostics.Stopwatch]::GetTimestamp() / [System.Diagnostics.Stopwatch]::Frequency; Activity = $Activity; Done = $Done; Total = $Total; Detail = $Detail })
        }
        foreach ($name in $Override.Keys) { $all[$name] = $Override[$name] }
        return (Get-PSWFunctionBlock -Script core -Override $all)
    }

    function Invoke-TestScan {
        # Runs one discovery in the virtual console; the result, the printed lines and the pool minimum are kept for the test.
        param([string]$First = '192.168.1.1', [string]$Last = '192.168.1.254', [int]$TimeoutMs = 300, [int]$Probes = 128, [int]$Cancel = 0, [switch]$NoInfo, [switch]$Quiet)
        $global:PSWProgress = New-Object 'System.Collections.Generic.List[object]'
        Enable-PSWVirtualConsole -CancelAfterChecks $Cancel
        try {
            $info = $null
            if (-not $NoInfo) { $info = $global:PSWFakeNet.NetworkInfo }
            return (Invoke-PSWDiscovery -First (ConvertTo-PSWIPNumber -Address $First) -Last (ConvertTo-PSWIPNumber -Address $Last) -TimeoutMs $TimeoutMs -MaxConcurrency $Probes -NetworkInfo $info -Quiet:$Quiet)
        }
        finally { Disable-PSWVirtualConsole }
    }

    function New-LiveHost {
        # Host table for New-PSWFakeNetwork: 192.168.1.<number> answers in 2 ms, with a name unless -Nameless.
        param([int[]]$Number, [switch]$Nameless)
        $table = @{}
        foreach ($n in $Number) {
            $table["192.168.1.$n"] = @{ Rtt = 2 }
            if (-not $Nameless) { $table["192.168.1.$n"].Name = "pc$n" }
        }
        return $table
    }

    function Get-WorkerMinimum {
        $worker = 0; $io = 0
        [System.Threading.ThreadPool]::GetMinThreads([ref]$worker, [ref]$io)
        return "$worker/$io"
    }

    function Get-FoundLine { return @($global:PSWTest.Lines | Where-Object { $_ -like 'Found *' } | ForEach-Object { $_.TrimEnd() }) }

    function Get-ProgressGap {
        # Longest time in seconds during which the progress line did not change.
        $gap = 0.0; $text = ''; $since = $null
        foreach ($p in $global:PSWProgress) {
            $new = '{0}|{1}|{2}|{3}' -f $p.Activity, $p.Done, $p.Total, $p.Detail
            if (($null -eq $since) -or ($new -ne $text)) { $since = $p.At; $text = $new }
            $gap = [math]::Max($gap, $p.At - $since)
        }
        return $gap
    }
}

AfterAll {
    Remove-Variable -Name PSWProgress, PSWPumps, PSWStreams, PSWProbeStart, PSWThrowAfter -Scope Global -ErrorAction SilentlyContinue
}

Describe 'Tickets and pump' {
    BeforeAll { . (Get-EngineBlock) }

    It 'returns a finished ticket even when its deadline passed while this thread was busy' {
        $pump = New-PSWPump -MaxConcurrency 4
        Add-PSWTicket -Pump $pump -Ticket (New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay(5)) -Address 'a' -DeadlineMs 20)
        [System.Threading.Thread]::Sleep(80)
        $ready = @(Receive-PSWTicket -Pump $pump -WaitMs 0)
        $ready.Count | Should -Be 1
        $ready[0].TimedOut | Should -BeFalse
        $pump.InFlight.Count | Should -Be 0
    }

    It 'expires a ticket after its deadline, and one without a deadline never' {
        $pump = New-PSWPump -MaxConcurrency 4
        Add-PSWTicket -Pump $pump -Ticket (New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay(-1)) -Address 'late' -DeadlineMs 20)
        Add-PSWTicket -Pump $pump -Ticket (New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay(-1)) -Address 'patient')
        [System.Threading.Thread]::Sleep(40)
        $ready = @(Receive-PSWTicket -Pump $pump)
        @($ready | ForEach-Object { $_.Address }) | Should -Be @('late')
        $ready[0].TimedOut | Should -BeTrue
        $pump.InFlight.Count | Should -Be 1
    }

    It 'starts the clock of a ticket when it is added' {
        $pump = New-PSWPump -MaxConcurrency 4
        [System.Threading.Thread]::Sleep(30)
        $ticket = New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay(-1)) -Address 'a' -DeadlineMs 60000
        $ticket.StartedMs | Should -Be 0
        Add-PSWTicket -Pump $pump -Ticket $ticket
        $ticket.StartedMs | Should -BeGreaterThan 20
    }

    It 'hands a ticket whose start failed back at the next Receive' {
        $pump = New-PSWPump -MaxConcurrency 4
        Add-PSWTicket -Pump $pump -Ticket (New-PSWTicket -Address 'a' -ErrorText 'no such thing')
        $ready = @(Receive-PSWTicket -Pump $pump)
        $ready.Count | Should -Be 1
        $ready[0].TimedOut | Should -BeFalse
        $ready[0].ErrorText | Should -Be 'no such thing'
    }

    It 'closes every resource in flight when the pump is stopped' {
        $pump = New-PSWPump -MaxConcurrency 4
        $streams = @(1..3 | ForEach-Object { New-Object System.IO.MemoryStream })
        foreach ($s in $streams) { Add-PSWTicket -Pump $pump -Ticket (New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay(-1)) -Resource $s) }
        Stop-PSWPump -Pump $pump
        $pump.InFlight.Count | Should -Be 0
        @($streams | Where-Object { $_.CanRead }).Count | Should -Be 0
    }

    It 'kills a child process that is still running, and can be closed twice' {
        $process = New-Object System.Diagnostics.Process
        $process.StartInfo.FileName = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        $process.StartInfo.Arguments = '-NoProfile -Command "[System.Threading.Thread]::Sleep(60000)"'
        $process.StartInfo.UseShellExecute = $false
        [void]$process.Start()
        $child = [System.Diagnostics.Process]::GetProcessById($process.Id)
        $ticket = New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay(-1)) -Resource $process
        Close-PSWTicket -Ticket $ticket
        $child.WaitForExit(10000) | Should -BeTrue
        $ticket.Resource | Should -BeNullOrEmpty
        { Close-PSWTicket -Ticket $ticket } | Should -Not -Throw
    }

    It 'survives a resource that cannot be released' {
        $bad = [pscustomobject]@{ HasExited = $false }
        $bad | Add-Member -MemberType ScriptMethod -Name Kill -Value { throw 'access denied' }
        $bad | Add-Member -MemberType ScriptMethod -Name Dispose -Value { throw 'broken' }
        { Close-PSWTicket -Ticket (New-PSWTicket -Resource $bad) } | Should -Not -Throw
    }
}

Describe 'Ping and reverse lookup' {
    BeforeAll { . (Get-PSWFunctionBlock -Script core) }

    It 'reads ping status <Status> as <Meaning>' -ForEach @(
        @{ Status = 0; Meaning = 'a reply'; Ms = 7; ErrorText = '' }
        @{ Status = 11003; Meaning = 'no reply'; Ms = $null; ErrorText = '' }
        @{ Status = 11004; Meaning = 'no reply'; Ms = $null; ErrorText = '' }
        @{ Status = 11005; Meaning = 'no reply'; Ms = $null; ErrorText = '' }
        @{ Status = 11010; Meaning = 'no reply'; Ms = $null; ErrorText = '' }
        @{ Status = 11013; Meaning = 'no reply'; Ms = $null; ErrorText = '' }
        @{ Status = 11040; Meaning = 'no reply'; Ms = $null; ErrorText = '' }
        @{ Status = 11041; Meaning = 'no reply'; Ms = $null; ErrorText = '' }
        @{ Status = 11002; Meaning = 'a failed probe'; Ms = $null; ErrorText = 'no route' }
        @{ Status = 11012; Meaning = 'a failed probe'; Ms = $null; ErrorText = 'no route' }
        @{ Status = 11050; Meaning = 'a failed probe'; Ms = $null; ErrorText = 'firewall' }
        @{ Status = 11032; Meaning = 'a failed probe'; Ms = $null; ErrorText = '11032' }
    ) {
        $reply = [pscustomobject]@{ Status = $Status; RoundtripTime = [long]7; Address = [System.Net.IPAddress]::Parse('127.0.0.1') }
        $ticket = New-PSWTicket -Task ([System.Threading.Tasks.Task]::FromResult($reply)) -Address '127.0.0.1'
        Get-PSWPingResult -Ticket $ticket | Should -Be $Ms
        if ($ErrorText) { $ticket.ErrorText | Should -Match $ErrorText } else { $ticket.ErrorText | Should -BeExactly '' }
    }

    It 'takes a reply <Case> as <Meaning>' -ForEach @(
        @{ Case = 'from the address itself'; From = '192.168.1.255'; Meaning = 'a reply'; Ms = 7 }
        @{ Case = 'from another host (ping to a broadcast address)'; From = '192.168.1.7'; Meaning = 'no answer'; Ms = $null }
        @{ Case = 'without a sender'; From = ''; Meaning = 'a reply'; Ms = 7 }
    ) {
        $reply = [pscustomobject]@{ Status = 0; RoundtripTime = [long]7; Address = $null }
        if ($From) { $reply.Address = [System.Net.IPAddress]::Parse($From) }
        $ticket = New-PSWTicket -Task ([System.Threading.Tasks.Task]::FromResult($reply)) -Address '192.168.1.255'
        Get-PSWPingResult -Ticket $ticket | Should -Be $Ms
        $ticket.ErrorText | Should -BeExactly ''
    }

    It 'treats an expired ping as no reply and a faulted one as a failed probe' {
        $expired = New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay(-1)) -Address '127.0.0.1'
        $expired.TimedOut = $true
        Get-PSWPingResult -Ticket $expired | Should -BeNullOrEmpty
        $expired.ErrorText | Should -BeExactly ''

        $source = New-Object 'System.Threading.Tasks.TaskCompletionSource[object]'
        $source.SetException((New-Object System.InvalidOperationException 'adapter is gone'))
        $faulted = New-PSWTicket -Task $source.Task -Address '127.0.0.1'
        Get-PSWPingResult -Ticket $faulted | Should -BeNullOrEmpty
        $faulted.ErrorText | Should -Match 'adapter is gone'
    }

    It 'pings loopback and releases the ping object' {
        $pump = New-PSWPump -MaxConcurrency 1
        Add-PSWTicket -Pump $pump -Ticket (Start-PSWPing -Address '127.0.0.1' -TimeoutMs 2000)
        $ready = @()
        while ($ready.Count -eq 0) { $ready = @(Receive-PSWTicket -Pump $pump) }
        $ms = Get-PSWPingResult -Ticket $ready[0]
        $ms | Should -BeOfType [int]
        $ready[0].Resource | Should -BeNullOrEmpty
    }

    It 'returns a ticket instead of throwing when a ping cannot be started' {
        $ticket = Start-PSWPing -Address '127.0.0.1' -TimeoutMs -5
        $ticket.Task | Should -BeNullOrEmpty
        $ticket.ErrorText | Should -Not -BeNullOrEmpty
        Get-PSWPingResult -Ticket $ticket | Should -BeNullOrEmpty
        $ticket.ErrorText | Should -Not -BeNullOrEmpty
    }

    It 'gives ping tickets 200 ms more than the timeout' {
        $ticket = Start-PSWPing -Address '127.0.0.1' -TimeoutMs 300
        $ticket.DeadlineMs | Should -Be 500
        Close-PSWTicket -Ticket $ticket
    }

    It 'looks up 127.0.0.1 without throwing' {
        $pump = New-PSWPump -MaxConcurrency 1
        Add-PSWTicket -Pump $pump -Ticket (Start-PSWReverseLookup -Address '127.0.0.1' -DeadlineMs 5000)
        $ready = @()
        while ($ready.Count -eq 0) { $ready = @(Receive-PSWTicket -Pump $pump) }
        $name = Get-PSWReverseLookupResult -Ticket $ready[0]
        $name | Should -BeOfType [string]
        $name | Should -Not -Be '127.0.0.1'
    }

    It 'gives an empty name for an echoed address, a failed and an expired lookup' {
        $echo = [System.Threading.Tasks.Task]::FromResult([pscustomobject]@{ HostName = '10.0.0.9' })
        Get-PSWReverseLookupResult -Ticket (New-PSWTicket -Task $echo -Address '10.0.0.9') | Should -BeExactly ''
        $real = [System.Threading.Tasks.Task]::FromResult([pscustomobject]@{ HostName = 'nas.lan' })
        Get-PSWReverseLookupResult -Ticket (New-PSWTicket -Task $real -Address '10.0.0.9') | Should -BeExactly 'nas.lan'
        $source = New-Object 'System.Threading.Tasks.TaskCompletionSource[object]'
        $source.SetException((New-Object System.InvalidOperationException 'no such host'))
        Get-PSWReverseLookupResult -Ticket (New-PSWTicket -Task $source.Task -Address '10.0.0.9') | Should -BeExactly ''
        Get-PSWReverseLookupResult -Ticket (New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay(-1)) -Address '10.0.0.9') | Should -BeExactly ''
    }
}

Describe 'Discovery of an office network (/24, 30 live hosts)' {
    BeforeAll {
        . (Get-EngineBlock -Override @{ 'Get-PSWNeighborTable' = {
                    # Like Windows: while an entry is being resolved again it has no MAC.
                    $global:PSWFakeNet.NeighborReads++
                    $table = @{ '192.168.1.5' = [pscustomobject]@{ MAC = 'AA-BB-CC-00-00-05'; State = 'Reachable' } }
                    $table['192.168.1.10'] = [pscustomobject]@{ MAC = 'AA-BB-CC-00-00-10'; State = 'Stale' }
                    if ($global:PSWFakeNet.NeighborReads -gt 1) { $table['192.168.1.10'] = [pscustomobject]@{ MAC = ''; State = 'Incomplete' } }
                    return $table
                } })
        $live = New-LiveHost -Number (1..30 | ForEach-Object { $_ * 5 })          # 192.168.1.50 is this PC
        $net = New-PSWFakeNetwork -Hosts $live
        $minimum = Get-WorkerMinimum
        $result = Invoke-TestScan
        $minimumAfter = Get-WorkerMinimum
        $lines = Get-FoundLine
        $progress = $global:PSWProgress.ToArray()
        $gap = Get-ProgressGap
    }

    It 'finds exactly the 30 hosts, each once, in address order, in less than 6 seconds' {
        @($result.Hosts | ForEach-Object { $_.IPAddress }) | Should -Be @(1..30 | ForEach-Object { '192.168.1.{0}' -f ($_ * 5) })
        $result.Scanned | Should -Be 254
        $result.Cancelled | Should -BeFalse
        $result.ProbeErrors | Should -Be 0
        $result.ElapsedMs | Should -BeLessThan 6000
        $net.MaxInFlight | Should -BeLessOrEqual 128
        $net.InFlight | Should -Be 0
    }

    It 'returns only the documented properties, in order and typed' {
        @($result.PSObject.Properties | ForEach-Object { $_.Name }) | Should -Be @('Hosts', 'Scanned', 'Cancelled', 'ElapsedMs', 'ProbeErrors', 'LastError', 'Notes', 'Unprobed')
        , $result.Unprobed | Should -BeOfType [long[]]
        $result.Unprobed.Count | Should -Be 0
        $record = $result.Hosts[0]
        @($record.PSObject.Properties | ForEach-Object { $_.Name }) | Should -Be @('IPAddress', 'Hostname', 'MAC', 'Status', 'ResponseTime', 'OpenPorts', 'DeviceType', 'Shares', 'IPNumber', 'Ports', 'Method')
        $record.Hostname | Should -Be 'pc5'
        $record.MAC | Should -Be 'AA-BB-CC-00-00-05'
        $record.Status | Should -Be 'Online'
        $record.ResponseTime | Should -Be '2 ms'
        $record.Method | Should -Be 'ICMP'
        $record.IPNumber | Should -BeOfType [long]
        , $record.Ports | Should -BeOfType [int[]]
        $result.Hosts[1].MAC | Should -Be 'AA-BB-CC-00-00-10' -Because 'a MAC seen in one sample is not lost when a later sample has none'
        $result.Hosts[2].MAC | Should -Be 'Unknown'
    }

    It 'knows the name and MAC of the PC it runs on' {
        $self = @($result.Hosts | Where-Object { $_.IPAddress -eq '192.168.1.50' })
        $self.Count | Should -Be 1
        $self[0].Hostname | Should -Be 'TESTPC'
        $self[0].MAC | Should -Be '02-00-00-00-00-01'
        $self[0].ResponseTime | Should -Match ' ms$'
        $self[0].Method | Should -Be 'Local' -Because 'its own answer to a ping says nothing about the network'
    }

    It 'prints one Found line per host' {
        $lines.Count | Should -Be 30
        @($lines | Select-Object -Unique).Count | Should -Be 30
        # On a very busy test machine the name can come more than a second later: then the line is printed without it.
        @($lines | Where-Object { $_ -match '^Found 192\.168\.1\.5      2 ms(      pc5)?$' }).Count | Should -Be 1
    }

    It 'shows progress that moves every second, never exceeds its total and ends each phase at 100%' {
        $gap | Should -BeLessThan 1.6
        $progress[0].At - $progress[$progress.Count - 1].At | Should -BeLessThan 0
        @($progress | Where-Object { ($_.Done -gt $_.Total) -or ($_.Done -lt 0) }).Count | Should -Be 0
        foreach ($group in @($progress | Group-Object -Property Activity)) { $last = $group.Group[$group.Count - 1]; $last.Done | Should -Be $last.Total }
        @($progress | ForEach-Object { $_.Activity } | Select-Object -Unique)[0..1] | Should -Be @('Finding hosts', 'Checking silent addresses')
    }

    It 'restores the thread-pool minimum' { $minimumAfter | Should -Be $minimum }

    It 'prints nothing at all with -Quiet' {
        [void](New-PSWFakeNetwork -Hosts (New-LiveHost -Number 5))
        $quiet = Invoke-TestScan -Last '192.168.1.9' -Quiet
        @($quiet.Hosts).Count | Should -Be 1
        $global:PSWTest.Lines.Count | Should -Be 0
        $global:PSWProgress.Count | Should -Be 0
    }
}

Describe 'Hosts that are hard to find' {
    BeforeAll { . (Get-EngineBlock) }

    It 'pings a silent address a second time, not before Windows has repeated its ARP request' {
        . (Get-EngineBlock -Override @{ 'ConvertFrom-PSWIPNumber' = {
                    param([long]$Number)
                    $address = '192.168.1.{0}' -f ($Number % 256)
                    if ($address -eq '192.168.1.9') { [void]$global:PSWProbeStart.Add([System.Diagnostics.Stopwatch]::GetTimestamp() / [System.Diagnostics.Stopwatch]::Frequency) }
                    return $address
                } })
        $global:PSWProbeStart = New-Object System.Collections.ArrayList
        [void](New-PSWFakeNetwork -Hosts @{ '192.168.1.9' = @{ AnswerOnAttempt = 2; Rtt = 3; Name = 'phone' } })
        $result = Invoke-TestScan -Last '192.168.1.20'
        @($result.Hosts | ForEach-Object { '{0} {1} {2}' -f $_.IPAddress, $_.Hostname, $_.Method }) | Should -Be @('192.168.1.9 phone ICMP')
        $global:PSWProbeStart.Count | Should -Be 2
        $global:PSWProbeStart[1] - $global:PSWProbeStart[0] | Should -BeGreaterThan 0.98
    }

    It 'pings each address of a range above 4096 only once' {
        $net = New-PSWFakeNetwork
        $result = Invoke-TestScan -First '10.0.0.0' -Last '10.0.16.0' -TimeoutMs 20 -Probes 512 -NoInfo
        $result.Scanned | Should -Be 4097
        $net.PingStarts | Should -Be 4097
        $net.NeighborReads | Should -Be 0
    }

    It 'lists silent devices the OS has verified, and only those' {
        $mac = 'AA-BB-CC-00-00-{0:X2}'
        [void](New-PSWFakeNetwork -Neighbors @{
                '192.168.1.20' = @{ MAC = ($mac -f 20); State = 'Reachable' }
                '192.168.1.21' = @{ MAC = ($mac -f 21); State = @('Delay', 'Probe', 'Probe', 'Reachable') }
                '192.168.1.22' = @{ MAC = ($mac -f 22); State = 'Stale' }
                '192.168.1.23' = @{ MAC = ($mac -f 23); State = 'Permanent' }
                '192.168.1.24' = @{ MAC = ($mac -f 24); State = @('Reachable', 'Stale') }
                '192.168.1.26' = @{ MAC = ($mac -f 26); State = @('Incomplete', 'Incomplete', 'Reachable') }
                '192.168.1.27' = @{ MAC = ($mac -f 27); State = 'Unknown' }
                '192.168.9.9'  = @{ MAC = ($mac -f 99); State = 'Reachable' }
            })
        $result = Invoke-TestScan
        @($result.Hosts | Where-Object { $_.Method -eq 'ARP' } | ForEach-Object { $_.IPAddress }) | Should -Be @('192.168.1.20', '192.168.1.21', '192.168.1.24', '192.168.1.26')
        @($result.Hosts | Where-Object { $_.Method -eq 'ARP' } | ForEach-Object { $_.ResponseTime } | Select-Object -Unique) | Should -Be @('ARP only')
        @($result.Hosts | Where-Object { $_.IPAddress -eq '192.168.1.24' })[0].MAC | Should -Be 'AA-BB-CC-00-00-18'
        @(Get-FoundLine) | Should -Contain 'Found 192.168.1.20     ARP only'
    }

    It 'keeps the first pass, names and ARP checks short when an address stays <State>' -ForEach @(
        @{ State = 'Incomplete'; From = 3500; To = 5500 }
        @{ State = 'Probe'; From = 6500; To = 8500 }
    ) {
        # The lookup takes as long as the wait: only when both overlap the scan ends in time.
        [void](New-PSWFakeNetwork -Hosts @{ '192.168.1.5' = @{ Rtt = 1; Name = 'slow'; NameDelayMs = 2900 } } -Neighbors @{ '192.168.1.30' = @{ MAC = ''; State = $State } })
        $result = Invoke-TestScan -Last '192.168.1.40'
        $result.ElapsedMs | Should -BeGreaterThan $From
        $result.ElapsedMs | Should -BeLessThan $To
        @($result.Hosts | ForEach-Object { $_.Hostname }) | Should -Be @('slow')
        Get-ProgressGap | Should -BeLessThan 1.6
        @($global:PSWProgress | ForEach-Object { $_.Activity }) | Should -Contain 'Checking 1 quiet devices'
    }

    It 'looks up the name of a verified device while others are still being checked' {
        # One device is verified at once and its lookup takes 2.5 s; another address stays undecided until 3.5 s.
        [void](New-PSWFakeNetwork -Hosts @{ '192.168.1.20' = @{ Ping = $false; Name = 'tablet'; NameDelayMs = 2500 } } -Neighbors @{
                '192.168.1.20' = @{ MAC = 'AA-BB-CC-00-00-14'; State = 'Reachable' }
                '192.168.1.30' = @{ MAC = ''; State = 'Incomplete' }
            })
        $result = Invoke-TestScan -Last '192.168.1.40'
        @($result.Hosts | ForEach-Object { '{0} {1}' -f $_.Hostname, $_.Method }) | Should -Be @('tablet ARP')
        $result.ElapsedMs | Should -BeLessThan 5500
        @(Get-FoundLine).Count | Should -Be 1
    }

    It 'does not list addresses a router answers ARP for' {
        $table = @{ '192.168.1.200' = @{ MAC = 'AA-BB-CC-00-00-02'; State = 'Reachable' } }
        foreach ($n in 60..68) { $table["192.168.1.$n"] = @{ MAC = 'AA-BB-CC-00-00-01'; State = 'Reachable' } }
        [void](New-PSWFakeNetwork -Hosts (New-LiveHost -Number 1) -Neighbors $table)
        $result = Invoke-TestScan
        @($result.Hosts | ForEach-Object { $_.IPAddress }) | Should -Be @('192.168.1.1', '192.168.1.50', '192.168.1.200')
        ($result.Notes -join ' ') | Should -Match '9 silent addresses share the MAC AA-BB-CC-00-00-01'
    }

    It 'lists this PC, on every local network in the range, even when it does not answer' {
        $info = New-PSWFakeNetworkInfo
        $info.LocalNetworks = @($info.LocalNetworks) + @([pscustomobject]@{ IPAddress = '192.168.1.130'; MacAddress = ''; First = [long]3232235905; Last = [long]3232236030 })
        [void](New-PSWFakeNetwork -NetworkInfo $info)
        $result = Invoke-TestScan
        @($result.Hosts | ForEach-Object { '{0} {1} {2} {3} {4}' -f $_.IPAddress, $_.Hostname, $_.MAC, $_.ResponseTime, $_.Method }) |
            Should -Be @('192.168.1.50 TESTPC 02-00-00-00-00-01 This PC Local', '192.168.1.130 TESTPC Unknown This PC Local')
    }

    It 'returns an array for exactly one host and for none' {
        [void](New-PSWFakeNetwork -Hosts (New-LiveHost -Number 7))
        $one = Invoke-TestScan -First '192.168.1.7' -Last '192.168.1.7' -NoInfo
        , $one.Hosts | Should -BeOfType [array]
        $one.Hosts.Length | Should -Be 1
        $none = Invoke-TestScan -First '192.168.1.8' -Last '192.168.1.8' -NoInfo
        , $none.Hosts | Should -BeOfType [array]
        $none.Hosts.Length | Should -Be 0
        $none.Scanned | Should -Be 1
    }

    It 'samples the neighbor table during a sweep larger than a /24, because Windows forgets idle entries' {
        # Every address is Reachable in the one sample after it was pinged and gone from the next, like a trimmed cache.
        . (Get-EngineBlock -Override @{ 'Get-PSWNeighborTable' = {
                    $net = $global:PSWFakeNet
                    $net.NeighborReads++
                    $table = @{}
                    foreach ($ip in @($net.PingAttempts.Keys)) { if ($ip -match '\.77$') { $table[$ip] = [pscustomobject]@{ MAC = 'AA-BB-CC-00-{0:X2}-77' -f [int]$ip.Split('.')[2]; State = 'Reachable' }; $net.PingAttempts.Remove($ip) } }
                    return $table
                } })
        $net = New-PSWFakeNetwork -NetworkInfo (New-PSWFakeNetworkInfo -IPAddress '10.1.0.9' -PrefixLength 22)
        $result = Invoke-TestScan -First '10.1.0.1' -Last '10.1.3.254' -TimeoutMs 100
        @($result.Hosts | Where-Object { $_.Method -eq 'ARP' } | ForEach-Object { $_.MAC }) | Should -Be @('AA-BB-CC-00-00-77', 'AA-BB-CC-00-01-77', 'AA-BB-CC-00-02-77', 'AA-BB-CC-00-03-77')
        $net.NeighborReads | Should -BeGreaterThan 5
        ($result.Notes -join ' ') | Should -Match '/24 parts'
    }

    It 'leaves the neighbor table alone for a remote range' {
        $net = New-PSWFakeNetwork -Hosts @{ '10.9.0.3' = @{ Rtt = 9; Name = 'remote' } }
        $result = Invoke-TestScan -First '10.9.0.1' -Last '10.9.0.9'
        @($result.Hosts | ForEach-Object { $_.Hostname }) | Should -Be @('remote')
        $net.NeighborReads | Should -Be 0
        $result.Notes.Count | Should -Be 0
    }
}

Describe 'Name lookups' {
    BeforeAll { . (Get-EngineBlock) }

    It 'finds all 300 live hosts when no lookup ever ends, with at most 128 lookups unfinished' {
        # An abandoned lookup keeps blocking a pool thread; too many of them would starve the ping replies.
        $hosts = @{}
        foreach ($n in 0..299) { $hosts['10.1.{0}.{1}' -f [math]::Floor($n / 200), ($n % 200 + 1)] = @{ Rtt = 1 } }
        $net = New-PSWFakeNetwork -Hosts $hosts
        $result = Invoke-TestScan -First '10.1.0.1' -Last '10.1.1.254' -NoInfo
        $result.Hosts.Length | Should -Be 300
        $net.LookupStarts | Should -Be 128
        $result.ElapsedMs | Should -BeLessThan 26000
        ($result.Notes -join ' ') | Should -Match '172 host names were not looked up'
        @(Get-FoundLine).Count | Should -Be 300
        Get-ProgressGap | Should -BeLessThan 1.6
    }

    It 'draws the progress line again as soon as a Found line has replaced it' {
        . (Get-EngineBlock -Override @{ 'Write-PSWStatus' = {
                    param([string]$Text, [string]$Color)
                    $global:PSWProgress.Add([pscustomobject]@{ At = [System.Diagnostics.Stopwatch]::GetTimestamp() / [System.Diagnostics.Stopwatch]::Frequency; Activity = 'Found'; Done = 0; Total = 0; Detail = $Text })
                } })
        $late = 0; $found = 0; $since = $null
        $live = @{}
        foreach ($n in 1..12) { $live["192.168.1.$n"] = @{ Rtt = 2; Name = "pc$n"; NameDelayMs = 70 * $n } }
        [void](New-PSWFakeNetwork -Hosts $live)
        [void](Invoke-TestScan -NoInfo)
        foreach ($entry in $global:PSWProgress) {
            if ($entry.Activity -eq 'Found') { $found++; if ($null -eq $since) { $since = $entry.At }; continue }
            if (($null -ne $since) -and (($entry.At - $since) -gt 0.04)) { $late++ }
            $since = $null
        }
        $found | Should -Be 12
        $late | Should -BeLessOrEqual 2 -Because 'a line drawn only ten times a second would be missing for up to 100 ms each time'
    }

    It 'prints a host with its name when the lookup is quick' {
        [void](New-PSWFakeNetwork -Hosts @{ '192.168.1.3' = @{ Rtt = 2; Name = 'pc3.example.net' } })
        [void](Invoke-TestScan -Last '192.168.1.5' -NoInfo)
        @(Get-FoundLine) | Should -Be @('Found 192.168.1.3      2 ms      pc3.example.net')
    }

    It 'prints a host after one second when its lookup is slow, and does not print it again' {
        [void](New-PSWFakeNetwork -Hosts @{ '192.168.1.3' = @{ Rtt = 2; Name = 'slowname'; NameDelayMs = 2000 } })
        $result = Invoke-TestScan -Last '192.168.1.5' -NoInfo
        @(Get-FoundLine) | Should -Be @('Found 192.168.1.3      2 ms')
        $result.Hosts[0].Hostname | Should -Be 'slowname'
    }
}

Describe 'Failures, Esc and errors' {
    BeforeAll {
        # Every ping holds a stream, so the test can see whether each one was released; New-PSWPump is watched as well.
        $watched = @{
            'New-PSWPump'   = {
                param([int]$MaxConcurrency)
                $pump = [pscustomobject]@{ InFlight = New-Object System.Collections.ArrayList; Max = $MaxConcurrency; Clock = [System.Diagnostics.Stopwatch]::StartNew() }
                [void]$global:PSWPumps.Add($pump)
                return $pump
            }
            'Start-PSWPing' = {
                param([string]$Address, [int]$TimeoutMs)
                $net = $global:PSWFakeNet
                $net.PingStarts++
                if (($global:PSWThrowAfter -gt 0) -and ($net.PingStarts -ge $global:PSWThrowAfter)) { throw 'broken inside the loop' }
                $stream = New-Object System.IO.MemoryStream
                [void]$global:PSWStreams.Add($stream)
                $live = $net.Hosts.ContainsKey($Address)
                $delay = $TimeoutMs
                if ($live) { $delay = 1 }
                New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay($delay)) -Address $Address -Resource $stream -Tag $live
            }
            'Get-PSWPingResult' = {
                param($Ticket)
                Close-PSWTicket -Ticket $Ticket
                if ($Ticket.Tag) { return [int]1 }
                return $null
            }
        }
        function Assert-EverythingReleased {
            @($global:PSWPumps | Where-Object { $_.InFlight.Count -gt 0 }).Count | Should -Be 0
            $global:PSWPumps.Count | Should -Be 2
            @($global:PSWStreams | Where-Object { $_.CanRead }).Count | Should -Be 0
            Get-WorkerMinimum | Should -Be $minimum
        }
    }

    BeforeEach {
        $global:PSWPumps = New-Object System.Collections.ArrayList
        $global:PSWStreams = New-Object System.Collections.ArrayList
        $global:PSWThrowAfter = 0
        $minimum = Get-WorkerMinimum
    }

    It 'stops at Esc during the first pass, keeps what was found and skips everything after it' {
        . (Get-EngineBlock -Override $watched)
        $net = New-PSWFakeNetwork -Hosts (New-LiveHost -Number 1, 2, 3 -Nameless)
        $result = Invoke-TestScan -Probes 16 -Cancel 4
        $result.Cancelled | Should -BeTrue
        $result.Scanned | Should -BeLessThan 200
        $result.Scanned | Should -Be $net.PingStarts -Because 'pings in flight are allowed to finish'
        @($result.Hosts | ForEach-Object { $_.IPAddress }) | Should -Be @('192.168.1.1', '192.168.1.2', '192.168.1.3', '192.168.1.50')
        $result.ElapsedMs | Should -BeLessThan 3000
        @(Get-FoundLine).Count | Should -Be 4
        Assert-EverythingReleased
    }

    It 'still looks up the MAC addresses of what was found when Esc comes before the first look' {
        . (Get-EngineBlock -Override $watched)
        $neighbors = @{}
        foreach ($n in 1..3) { $neighbors["192.168.1.$n"] = @{ MAC = "AA-BB-CC-00-00-0$n"; State = 'Reachable' } }
        $net = New-PSWFakeNetwork -Hosts (New-LiveHost -Number 1, 2, 3 -Nameless) -Neighbors $neighbors
        $result = Invoke-TestScan -Last '192.168.10.254' -Probes 16 -Cancel 3
        $result.Cancelled | Should -BeTrue
        $net.NeighborReads | Should -BeGreaterThan 0
        @($result.Hosts | Where-Object { $_.Method -eq 'ICMP' } | ForEach-Object { $_.MAC }) | Should -Be @('AA-BB-CC-00-00-01', 'AA-BB-CC-00-00-02', 'AA-BB-CC-00-00-03')
        Assert-EverythingReleased
    }

    It 'says so when only arp could be read, which cannot show devices that block ping' {
        . (Get-EngineBlock -Override $watched)
        [void](New-PSWFakeNetwork -Hosts (New-LiveHost -Number 1) -Neighbors @{ '192.168.1.1' = @{ MAC = 'AA-BB-CC-00-00-01'; State = 'Unknown' } })
        $result = Invoke-TestScan -Last '192.168.1.8'
        @($result.Notes | Where-Object { $_ -match 'block ping' }).Count | Should -Be 1
        [void](New-PSWFakeNetwork -Hosts (New-LiveHost -Number 1) -Neighbors @{ '192.168.1.1' = @{ MAC = 'AA-BB-CC-00-00-01'; State = 'Stale' } })
        @((Invoke-TestScan -Last '192.168.1.8').Notes).Count | Should -Be 0
    }

    It 'stops at Esc while silent addresses are pinged again' {
        . (Get-EngineBlock -Override $watched)
        $net = New-PSWFakeNetwork
        $result = Invoke-TestScan -Last '192.168.1.40' -Probes 4 -TimeoutMs 200 -Cancel 26
        $result.Cancelled | Should -BeTrue
        $result.Scanned | Should -Be 40
        $net.PingStarts | Should -BeGreaterThan 40
        $net.PingStarts | Should -BeLessThan 80
        Assert-EverythingReleased
    }

    It 'stops at Esc while it waits for names or quiet devices' {
        . (Get-EngineBlock -Override $watched)
        [void](New-PSWFakeNetwork -Hosts (New-LiveHost -Number 1, 2 -Nameless) -Neighbors @{ '192.168.1.9' = @{ MAC = 'AA-BB-CC-00-00-09'; State = 'Reachable' }; '192.168.1.10' = @{ MAC = ''; State = 'Probe' } })
        $result = Invoke-TestScan -Last '192.168.1.20' -Cancel 18
        $result.Cancelled | Should -BeTrue
        $result.ElapsedMs | Should -BeLessThan 4000
        @($result.Hosts | ForEach-Object { '{0} {1}' -f $_.IPAddress, $_.Method }) | Should -Be @('192.168.1.1 ICMP', '192.168.1.2 ICMP', '192.168.1.9 ARP')
        Assert-EverythingReleased
    }

    It 'lets an error inside the loop reach the caller, with everything released' {
        . (Get-EngineBlock -Override $watched)
        [void](New-PSWFakeNetwork -Hosts (New-LiveHost -Number 1, 2 -Nameless))
        $global:PSWThrowAfter = 60
        $result = 'nothing returned'
        { $result = Invoke-TestScan } | Should -Throw '*broken inside the loop*'
        $result | Should -Be 'nothing returned'
        $global:PSWStreams.Count | Should -Be 59
        Assert-EverythingReleased
    }

    It 'does not pass a broken scan off as a complete one when nobody around it catches the error' {
        # With try/finally alone PowerShell leaves the loop at an error and carries on after it, but only when there is
        # no try block further out. Pester has one, so this runs in a session of its own.
        $block = Get-EngineBlock -Override @{ 'Start-PSWPing' = {
                param([string]$Address, [int]$TimeoutMs)
                $global:PSWFakeNet.PingStarts++
                if ($global:PSWFakeNet.PingStarts -ge 60) { [void][int]::Parse('broken inside the loop') }
                New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay(1)) -Address $Address -Tag @{ Reply = $true; Rtt = 1 }
            } }
        $session = [powershell]::Create()
        try {
            [void]$session.AddScript({
                    param($Helpers, $Text)
                    . $Helpers
                    . ([scriptblock]::Create($Text))
                    [void](New-PSWFakeNetwork)
                    Invoke-PSWDiscovery -First 3232235777 -Last 3232236030 -TimeoutMs 300 -MaxConcurrency 128 -Quiet
                }.ToString()).AddArgument((Join-Path $PSScriptRoot 'TestHelpers.ps1')).AddArgument($block.ToString())
            $output = @()
            $message = ''
            try { $output = @($session.Invoke()) } catch { $message = "$_" }
            $output.Count | Should -Be 0
            $message | Should -Match 'Parse'
        }
        finally { $session.Dispose() }
    }

    It 'counts every address once when no probe can be sent, and says why' {
        . (Get-EngineBlock -Override @{
                'Start-PSWPing'     = { param([string]$Address, [int]$TimeoutMs) New-PSWTicket -Address $Address -ErrorText 'network is unreachable' }
                'Get-PSWPingResult' = { param($Ticket) return $null }
            })
        [void](New-PSWFakeNetwork)
        $result = Invoke-TestScan
        @($result.Hosts | ForEach-Object { $_.Method }) | Should -Be @('Local')
        $result.Scanned | Should -Be 254
        $result.ProbeErrors | Should -Be 254
        $result.LastError | Should -Be 'network is unreachable'
        $result.Unprobed.Count | Should -Be 253 -Because 'this PC was found all the same'
        $result.Unprobed | Should -Not -Contain (ConvertTo-PSWIPNumber -Address '192.168.1.50')
        Get-WorkerMinimum | Should -Be $minimum
    }

    It 'does not count an address as failed when its second ping or the neighbor table settles it' {
        # .1 fails once, then answers; .2 fails once, then times out; .3 always fails but the OS has verified it; .4 always fails.
        . (Get-EngineBlock -Override @{
                'Start-PSWPing'     = {
                    param([string]$Address, [int]$TimeoutMs)
                    $seen = $global:PSWFakeNet.PingAttempts
                    $second = $seen.ContainsKey($Address)
                    $seen[$Address] = 1
                    if ($second -and ($Address -match '\.[12]$')) { return (New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay(5)) -Address $Address -Tag ($Address -match '\.1$')) }
                    return (New-PSWTicket -Address $Address -ErrorText 'no buffer space')
                }
                'Get-PSWPingResult' = { param($Ticket) if ($Ticket.Tag) { return 5 }; return $null }
            })
        [void](New-PSWFakeNetwork -Neighbors @{ '192.168.1.3' = @{ MAC = 'AA-BB-CC-00-00-03'; State = 'Reachable' } })
        $result = Invoke-TestScan -Last '192.168.1.4'
        @($result.Hosts | ForEach-Object { '{0} {1}' -f $_.IPAddress, $_.Method }) | Should -Be @('192.168.1.1 ICMP', '192.168.1.3 ARP')
        $result.ProbeErrors | Should -Be 1
        $result.Unprobed | Should -Be @(ConvertTo-PSWIPNumber -Address '192.168.1.4')
    }
}

Describe 'Loopback' {
    It 'finds 127.0.0.1 to 127.0.0.32 with real pings and leaves no files behind' {
        . (Get-EngineBlock -RealPing)
        [void](New-PSWFakeNetwork)
        $folder = Join-Path $TestDrive 'cwd'
        [void](New-Item -ItemType Directory -Path $folder)
        Push-Location -LiteralPath $folder
        try { $result = Invoke-TestScan -First '127.0.0.1' -Last '127.0.0.32' -TimeoutMs 1000 -NoInfo } finally { Pop-Location }
        $result.Hosts.Length | Should -Be 32
        @($result.Hosts | ForEach-Object { $_.IPNumber } | Sort-Object -Unique).Count | Should -Be 32
        @(Get-ChildItem -LiteralPath $folder -Force).Count | Should -Be 0
        $global:PSWTest.GuardViolations.Count | Should -Be 0
    }
}

Describe 'Large ranges' {
    It 'needs no more memory, and no more time per address, for 20,480 addresses than for 5,120' {
        . (Get-EngineBlock -Override @{
                'Start-PSWPing'     = { param([string]$Address, [int]$TimeoutMs) New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay(0)) -Address $Address }
                'Get-PSWPingResult' = { param($Ticket) return $null }
            })
        [void](New-PSWFakeNetwork)
        [void](Invoke-TestScan -First '10.0.0.0' -Last '10.0.20.0' -NoInfo -Quiet)                 # warm up
        $memory = [System.GC]::GetTotalMemory($true)
        $small = Invoke-TestScan -First '10.0.0.0' -Last '10.0.19.255' -NoInfo -Quiet
        $large = Invoke-TestScan -First '10.0.0.0' -Last '10.0.79.255' -NoInfo -Quiet
        $grown = ([System.GC]::GetTotalMemory($true) - $memory) / 1MB
        $large.Scanned | Should -Be 20480
        $grown | Should -BeLessThan 4
        ($large.ElapsedMs / $large.Scanned) | Should -BeLessThan (3 * $small.ElapsedMs / $small.Scanned)
    }

    It 'shows rate and remaining time as <Text>' -ForEach @(
        @{ Done = 100; Total = 1000; ElapsedMs = 900; Text = '' }
        @{ Done = 0; Total = 1000; ElapsedMs = 3000; Text = '' }
        @{ Done = 420; Total = 27720; ElapsedMs = 1000; Text = ', 420/s, ETA 1:05' }
        @{ Done = 1000; Total = 2000; ElapsedMs = 2000; Text = ', 500/s, ETA 0:02' }
        @{ Done = 400; Total = 16777214; ElapsedMs = 1000; Text = ', 400/s, ETA 11:39:03' }
        @{ Done = 1; Total = 100001; ElapsedMs = 1000; Text = ', 1/s, ETA 27:46:40' }
    ) {
        . (Get-EngineBlock)
        Format-PSWSweepRate -Done $Done -Total $Total -ElapsedMs $ElapsedMs | Should -BeExactly $Text
    }
}

Describe 'Estimate' {
    BeforeAll { . (Get-PSWFunctionBlock -Script core) }
    It 'estimates <Count> addresses at <TimeoutMs> ms with <Probes> probes as <Text>' -ForEach @(
        @{ Count = 254; TimeoutMs = 300; Probes = 128; Text = 'a few seconds' }
        @{ Count = 4096; TimeoutMs = 300; Probes = 128; Text = 'about 25 seconds' }
        @{ Count = 65534; TimeoutMs = 300; Probes = 128; Text = 'about 3 minutes' }
        @{ Count = 16384; TimeoutMs = 300; Probes = 128; Text = 'about 45 seconds' }
        @{ Count = 16777214; TimeoutMs = 300; Probes = 128; Text = 'about 11 hours' }
        @{ Count = 1; TimeoutMs = 300; Probes = 512; Text = 'a few seconds' }
        @{ Count = 6; TimeoutMs = 1000; Probes = 128; Text = 'a few seconds' }         # exactly 5 seconds
        @{ Count = 6; TimeoutMs = 1100; Probes = 128; Text = 'about 10 seconds' }      # just above
    ) {
        Get-PSWScanEstimate -Count $Count -TimeoutMs $TimeoutMs -MaxConcurrency $Probes | Should -BeExactly $Text
    }
}
