# Tests for the feature functions of powersweep.ps1: ports, port and share scan, findings, reports, export, import,
# compare, filter and settings files. No menu here (see Full.App.Tests.ps1). Traffic: loopback only.

BeforeAll {
    Set-StrictMode -Version Latest
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Get-PSWFunctionBlock -Script full)

    $script:DataDir = Join-Path $PSScriptRoot 'data'
    $script:CleanFile = Join-Path $script:DataDir 'full-v41-clean-3hosts.json'
    $script:PollutedFile = Join-Path $script:DataDir 'full-v41-polluted-1host.json'

    function New-TestHost {
        # A host record as the scan leaves it.
        param([string]$IP, [int[]]$Ports = @(), [string]$Name = 'Unknown', [string]$MAC = 'Unknown', [string]$Shares = '', [string]$Type = 'Unknown')
        $record = New-PSWHostRecord -IPAddress $IP -ResponseTime '2 ms' -Method 'ICMP'
        $record.Hostname = $Name
        $record.MAC = $MAC
        $record.Shares = $Shares
        $record.DeviceType = $Type
        $record.Ports = [int[]]@($Ports)
        $record.OpenPorts = (@($Ports | ForEach-Object { '{0} ({1})' -f $_, (Get-PSWServiceName -Port $_) }) -join ', ')
        return $record
    }

    function New-TestReport {
        # What Import-PSWScanReport returns and what the app keeps as the last scan.
        param($Hosts = @(), [string]$StartIP = '', [string]$EndIP = '', [bool]$PortScan = $true, [int[]]$PortsScanned = @(), $ShareScan = $true)
        return [pscustomobject]@{ Hosts = @($Hosts); StartIP = $StartIP; EndIP = $EndIP; PortScan = $PortScan; PortsScanned = [int[]]@($PortsScanned); ShareScan = $ShareScan; Completed = $true; Unprobed = [long[]]@() }
    }

    function New-TestSettings {
        return @{
            StartIP = '192.168.1.1'; EndIP = '192.168.1.254'; Timeout = 300; ThreadCount = 128; ScanPorts = $true; DiscoverShares = $true
            VulnerabilityScan = $true; ExportResults = $false; ExportJSON = $false; ExportPath = ''; CustomPorts = @(); ScanProfile = 'Custom'
        }
    }

    function New-TestFolder {
        $path = Join-Path ([System.IO.Path]::GetTempPath()) ('psw-' + [guid]::NewGuid().ToString('N'))
        [void][System.IO.Directory]::CreateDirectory($path)
        return $path
    }

    function Assert-PSWScreenWidth {
        # Every line drawn so far stays inside the layout.
        $limit = Get-PSWLayoutWidth
        foreach ($line in @(Get-PSWScreenLines)) { $line.Length | Should -BeLessOrEqual $limit -Because $line }
    }
}

Describe 'Ports and profiles' {
    It 'has the 34 documented default ports as integers' {
        $ports = @(Get-PSWDefaultPort)
        ($ports -join ',') | Should -Be '20,21,22,23,25,53,80,88,110,123,135,139,143,389,443,445,465,587,636,993,995,1433,1434,1521,3306,3389,5432,5900,5985,6379,8080,8443,9100,27017'
        $ports | ForEach-Object { $_ | Should -BeOfType [int] }
    }

    It 'checks every risk rule with the default ports' {
        # A new rule whose port is missing from the default list would leave every default scan incomplete.
        @(Get-PSWUncheckedPort -PortsScanned @(Get-PSWDefaultPort)) -join ', ' | Should -BeNullOrEmpty
    }

    It 'profile <Name>: <Timeout> ms, <Probes> probes, <PortCount> own ports' -ForEach @(
        @{ Name = 'Quick'; Timeout = 200; Probes = 256; Features = $false; PortCount = 0 }
        @{ Name = 'Full'; Timeout = 500; Probes = 128; Features = $true; PortCount = 0 }
        @{ Name = 'Security'; Timeout = 1000; Probes = 64; Features = $true; PortCount = 35 }
    ) {
        $p = Get-PSWScanProfile -Name $Name
        $p.Name | Should -Be $Name
        $p.Description | Should -Not -BeNullOrEmpty
        $p.Description.Length | Should -BeLessOrEqual 40 -Because 'a profile has to fit on one line of the dialog in an 80-column window'
        $p.Timeout | Should -Be $Timeout
        $p.ThreadCount | Should -Be $Probes
        foreach ($key in 'ScanPorts', 'DiscoverShares', 'VulnerabilityScan') { $p[$key] | Should -Be $Features }
        @($p.CustomPorts).Count | Should -Be $PortCount
    }

    It 'the Security profile adds to the default ports and every port has a service name' {
        $security = @((Get-PSWScanProfile -Name 'Security').CustomPorts)
        foreach ($port in @(Get-PSWDefaultPort) + @(1521, 5432, 5985, 5986, 6379, 27017)) { $security | Should -Contain $port }
        foreach ($port in $security) { Get-PSWServiceName -Port $port | Should -Not -Be 'Unknown' }
        @($security | Sort-Object -Unique).Count | Should -Be $security.Count -Because 'no port is scanned twice'
        Get-PSWServiceName -Port 80 | Should -Be 'HTTP'
        Get-PSWServiceName -Port 12345 | Should -Be 'Unknown'
    }

    It 'uses the custom ports, or the defaults when there are none' {
        @(Get-PSWEffectivePort -Settings @{ CustomPorts = @() }).Count | Should -Be 34
        @(Get-PSWEffectivePort -Settings @{ CustomPorts = $null }).Count | Should -Be 34
        $one = @(Get-PSWEffectivePort -Settings @{ CustomPorts = @([long]8080) })
        $one | Should -Be @(8080)
        $one[0] | Should -BeOfType [int]
    }

    It 'accepts <Text>' -ForEach @(
        @{ Text = '22,80,443'; Expected = '22,80,443' }
        @{ Text = ' 443, 80  22 '; Expected = '22,80,443' }
        @{ Text = '80,80,080'; Expected = '80' }
        @{ Text = '8000-8003,22'; Expected = '22,8000,8001,8002,8003' }
        @{ Text = '8000 - 8002'; Expected = '8000,8001,8002' }
        @{ Text = '1,65535'; Expected = '1,65535' }
        @{ Text = '1-1024'; Expected = ((1..1024) -join ',') }
    ) {
        $result = ConvertTo-PSWPortList -Text $Text
        $result.IsValid | Should -BeTrue
        $result.Error | Should -Be ''
        ($result.Ports -is [int[]]) | Should -BeTrue
        ($result.Ports -join ',') | Should -Be $Expected
    }

    It 'rejects <Text> as a whole and says why' -ForEach @(
        @{ Text = '' }, @{ Text = '   ' }, @{ Text = '22,,80' }, @{ Text = '0' }, @{ Text = '22,70000' }, @{ Text = '-1' }, @{ Text = '3.7' }
        @{ Text = '1e3' }, @{ Text = '0x50' }, @{ Text = '80;443' }, @{ Text = 'http' }, @{ Text = '8010-8000' }, @{ Text = '1-1025' }
        @{ Text = '1-65535' }, @{ Text = '99999999999999999999' }, @{ Text = '10-20-30' }
    ) {
        $result = ConvertTo-PSWPortList -Text $Text
        $result.IsValid | Should -BeFalse
        $result.Error | Should -Not -BeNullOrEmpty
        @($result.Ports).Count | Should -Be 0
    }
}

Describe 'Port scan against real loopback listeners' {
    BeforeAll {
        $script:Listeners = @((New-PSWLoopbackListener), (New-PSWLoopbackListener), (New-PSWLoopbackListener))
        $script:Open = @($script:Listeners | ForEach-Object { $_.Port } | Sort-Object)
        $script:Closed = Get-PSWClosedLoopbackPort
    }
    AfterAll { foreach ($l in $script:Listeners) { $l.Listener.Stop() } }

    It 'reports the open ports of each host in ascending order, and not the closed one' {
        $hosts = @(1..32 | ForEach-Object { New-TestHost -IP "127.0.0.$_" })
        $ports = @($script:Open[2], $script:Closed, $script:Open[0], $script:Open[1])
        Invoke-PSWPortScan -Hosts $hosts -Ports $ports -TimeoutMs 1000 -MaxConcurrency 128 | Should -BeExactly $false
        # The listeners are bound to 127.0.0.1 only: every other loopback address refuses.
        ($hosts[0].Ports -join ',') | Should -Be ($script:Open -join ',')
        ($hosts[0].Ports -is [int[]]) | Should -BeTrue
        $hosts[0].OpenPorts | Should -Be (@($script:Open | ForEach-Object { "$_ ($(Get-PSWServiceName -Port $_))" }) -join ', ')
        foreach ($h in $hosts[1..31]) {
            $h.OpenPorts | Should -Be ''
            @($h.Ports).Count | Should -Be 0
        }
    }

    It 'keeps worker threads free while name lookups of the discovery still hang' {
        $gate = New-Object System.Threading.ManualResetEvent $false
        $hang = [System.Delegate]::CreateDelegate([System.Func[bool]], $gate, 'WaitOne')
        $workers = 0; $io = 0
        [System.Threading.ThreadPool]::GetMinThreads([ref]$workers, [ref]$io)
        $script:Spare = $null
        function Test-PSWCancelRequested {
            $minimum = 0; $free = 0; $max = 0; $unused = 0
            [System.Threading.ThreadPool]::GetMinThreads([ref]$minimum, [ref]$unused)
            [System.Threading.ThreadPool]::GetMaxThreads([ref]$max, [ref]$unused)
            [System.Threading.ThreadPool]::GetAvailableThreads([ref]$free, [ref]$unused)
            if ($null -eq $script:Spare) { $script:Spare = $minimum - ($max - $free) }
            return $false
        }
        $single = New-TestHost -IP '127.0.0.1'
        try {
            [void][System.Threading.ThreadPool]::SetMinThreads(60, $io)
            foreach ($i in 1..50) { [void][System.Threading.Tasks.Task[bool]]::Factory.StartNew($hang) }
            Start-Sleep -Milliseconds 300
            [void][System.Threading.ThreadPool]::SetMinThreads($workers, $io)
            [void](Invoke-PSWPortScan -Hosts $single -Ports $script:Open -TimeoutMs 1000 -MaxConcurrency 128)
        }
        finally { [void]$gate.Set(); [void][System.Threading.ThreadPool]::SetMinThreads($workers, $io) }
        $script:Spare | Should -BeGreaterThan 15
        ($single.Ports -join ',') | Should -Be ($script:Open -join ',')
    }

    It 'gives the worker threads back' {
        $before = 0; $after = 0; $io = 0
        [System.Threading.ThreadPool]::GetMinThreads([ref]$before, [ref]$io)
        [void](Invoke-PSWPortScan -Hosts (New-TestHost -IP '127.0.0.1') -Ports $script:Open -TimeoutMs 1000 -MaxConcurrency 128)
        [System.Threading.ThreadPool]::GetMinThreads([ref]$after, [ref]$io)
        $after | Should -Be $before
    }

    It 'works for a single host and a single port' {
        $single = New-TestHost -IP '127.0.0.1'
        Invoke-PSWPortScan -Hosts $single -Ports $script:Open[1] -TimeoutMs 1000 -MaxConcurrency 16 | Should -BeFalse
        ($single.Ports -join ',') | Should -Be "$($script:Open[1])"
    }

    It 'does nothing without hosts or ports' {
        Invoke-PSWPortScan -Hosts $null -Ports @(80) -TimeoutMs 300 -MaxConcurrency 128 | Should -BeExactly $false
        Invoke-PSWPortScan -Hosts @() -Ports @(80) -TimeoutMs 300 -MaxConcurrency 128 | Should -BeExactly $false
        Invoke-PSWPortScan -Hosts @(New-TestHost -IP '127.0.0.1') -Ports @() -TimeoutMs 300 -MaxConcurrency 128 | Should -BeExactly $false
    }
}

Describe 'Port scan on a simulated network' {
    BeforeAll {
        $override = Get-PSWFakeNetworkOverride
        # The progress line is wiped at the end, so its calls are recorded instead of drawn.
        $override['Write-PSWProgress'] = { param([string]$Activity, [long]$Done, [long]$Total, [string]$Detail) $global:PSWTest.Events.Add("$Activity $Done/$Total $Detail") }
        . (Get-PSWFunctionBlock -Script full -Override $override)
    }
    AfterEach { Disable-PSWVirtualConsole }

    It 'finds every open port among refused and filtered ones and stays within <Cap> connects' -ForEach @(
        @{ Probes = 1; Cap = 32 }, @{ Probes = 512; Cap = 256 }
    ) {
        Enable-PSWVirtualConsole
        $net = @{}
        $hosts = @()
        foreach ($i in 1..40) {
            $net["10.0.0.$i"] = @{ OpenPorts = @(80, (1000 + $i)); RefusedPorts = @(22) }
            $hosts += New-TestHost -IP "10.0.0.$i"
        }
        $fake = New-PSWFakeNetwork -Hosts $net
        $ports = @(22, 80) + @(1001..1040 | Where-Object { ($_ % 4) -eq 0 })
        Invoke-PSWPortScan -Hosts $hosts -Ports $ports -TimeoutMs 200 -MaxConcurrency $Probes | Should -BeFalse
        foreach ($i in 1..40) {
            $expected = '80'
            if ($i % 4 -eq 0) { $expected = "80,$(1000 + $i)" }
            ($hosts[$i - 1].Ports -join ',') | Should -Be $expected
        }
        $hosts[3].OpenPorts | Should -Be '80 (HTTP), 1004 (Unknown)'
        $fake.ConnectStarts | Should -Be (40 * 12 + 390) -Because 'each of the 390 connects without any answer gets a second try'
        $fake.MaxInFlight | Should -BeLessOrEqual $Cap
        $fake.InFlight | Should -Be 0
        $global:PSWTest.Events[$global:PSWTest.Events.Count - 1] | Should -Match '^Scanning ports 480/480 50 open, \d+ s$'
    }

    It 'tries a port once more, with more time, when the first connect got no answer at all' {
        # A lost packet or a slow link must not turn an open port into a closed one.
        Enable-PSWVirtualConsole
        $lossy = $override.Clone()
        $lossy['Start-PSWTcpConnect'] = {
            param([string]$Address, [int]$Port, [int]$DeadlineMs)
            $global:PSWTries += @("$Port/$DeadlineMs")
            $delay = -1
            if (($Port -eq 22) -or (($Port -eq 3389) -and (@($global:PSWTries | Where-Object { $_ -like '3389/*' }).Count -eq 2))) { $delay = 2 }
            New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay($delay)) -DeadlineMs $DeadlineMs -Address $Address -Port $Port -Tag ($Port -eq 3389)
        }
        $lossy['Get-PSWTcpConnectResult'] = { param($Ticket) return ((-not $Ticket.TimedOut) -and $Ticket.Tag) }
        . (Get-PSWFunctionBlock -Script full -Override $lossy)
        $global:PSWTries = @()
        try {
            $target = New-TestHost -IP '10.0.0.1'
            Invoke-PSWPortScan -Hosts @($target) -Ports @(22, 80, 3389) -TimeoutMs 200 -MaxConcurrency 128 | Should -BeFalse
            ($target.Ports -join ',') | Should -Be '3389'
            @($global:PSWTries | Sort-Object) | Should -Be @('22/200', '3389/1000', '3389/200', '80/1000', '80/200')
            $global:PSWTest.Events[$global:PSWTest.Events.Count - 1] | Should -Match '^Scanning ports 3/3 1 open'
        }
        finally { Remove-Variable -Name PSWTries -Scope Global }
    }

    It 'never has more than 8 connects to one host in flight' {
        Enable-PSWVirtualConsole
        $fake = New-PSWFakeNetwork -Hosts @{ '10.0.0.1' = @{ OpenPorts = @(30) } }
        $target = New-TestHost -IP '10.0.0.1'
        Invoke-PSWPortScan -Hosts @($target) -Ports @(1..30) -TimeoutMs 200 -MaxConcurrency 128 | Should -BeFalse
        $fake.MaxInFlight | Should -Be 8
        ($target.Ports -join ',') | Should -Be '30'
    }

    It 'Esc stops it at once, returns $true and keeps what was found' {
        Enable-PSWVirtualConsole -CancelAfterChecks 3
        $fake = New-PSWFakeNetwork -Hosts @{ '10.0.0.1' = @{ OpenPorts = @(1) } }
        $target = New-TestHost -IP '10.0.0.1'
        Invoke-PSWPortScan -Hosts @($target) -Ports @(1..1000) -TimeoutMs 200 -MaxConcurrency 128 | Should -BeExactly $true
        $fake.ConnectStarts | Should -BeLessThan 200
        $target.OpenPorts | Should -Be '1 (Unknown)'
    }
}

Describe 'Port scan clean-up' {
    BeforeAll {
        . (Get-PSWFunctionBlock -Script full -Override @{
            'Start-PSWTcpConnect' = {
                param([string]$Address, [int]$Port, [int]$DeadlineMs)
                $ticket = New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay(-1)) -Address $Address -Port $Port -DeadlineMs $DeadlineMs -Resource (New-Object System.IO.MemoryStream)
                $global:PSWOpened += @([pscustomobject]@{ Ticket = $ticket; Stream = $ticket.Resource })
                return $ticket
            }
            'Get-PSWTcpConnectResult' = {
                param($Ticket)
                Close-PSWTicket -Ticket $Ticket
                if ($global:PSWFailAfter -gt 0) { $global:PSWFailAfter--; if ($global:PSWFailAfter -eq 0) { throw 'connect result failed' } }
                return $false
            }
        })
    }
    BeforeEach { $global:PSWOpened = @(); $global:PSWFailAfter = 0 }
    AfterEach { Disable-PSWVirtualConsole }
    AfterAll { Remove-Variable -Name PSWOpened, PSWFailAfter -Scope Global -ErrorAction SilentlyContinue }

    It 'closes every socket when <Case>' -ForEach @(
        @{ Case = 'all connects run into the deadline'; Cancel = 0; FailAfter = 0 }
        @{ Case = 'Esc is pressed'; Cancel = 2; FailAfter = 0 }
        @{ Case = 'an error is thrown inside the loop'; Cancel = 0; FailAfter = 5 }
    ) {
        Enable-PSWVirtualConsole -CancelAfterChecks $Cancel
        $global:PSWFailAfter = $FailAfter
        $hosts = @(1..5 | ForEach-Object { New-TestHost -IP "127.0.0.$_" })
        $scan = { Invoke-PSWPortScan -Hosts $hosts -Ports @(1..12) -TimeoutMs 200 -MaxConcurrency 64 }
        if ($FailAfter) { $scan | Should -Throw '*connect result failed*' }
        else { & $scan | Should -Be ($Cancel -gt 0) }
        $global:PSWOpened.Count | Should -BeGreaterThan 0
        @($global:PSWOpened | Where-Object { ($null -ne $_.Ticket.Resource) -or $_.Stream.CanRead }).Count | Should -Be 0
    }
}

Describe 'TCP connect' {
    It 'gives its socket back whether the port is open or closed' {
        $listener = New-PSWLoopbackListener
        try {
            foreach ($case in @(@{ Port = $listener.Port; Open = $true }, @{ Port = (Get-PSWClosedLoopbackPort); Open = $false })) {
                $ticket = Start-PSWTcpConnect -Address '127.0.0.1' -Port $case.Port -DeadlineMs 2000
                $socket = $ticket.Resource
                $socket | Should -Not -BeNullOrEmpty
                $pump = New-PSWPump -MaxConcurrency 1
                Add-PSWTicket -Pump $pump -Ticket $ticket
                $done = @()
                while ($done.Count -eq 0) { $done = @(Receive-PSWTicket -Pump $pump) }
                Get-PSWTcpConnectResult -Ticket $done[0] | Should -BeExactly $case.Open
                $ticket.Resource | Should -BeNullOrEmpty
                { $socket.GetStream() } | Should -Throw
            }
        }
        finally { $listener.Listener.Stop() }
    }

    It 'that cannot be started is a closed port, not an error' {
        $ticket = Start-PSWTcpConnect -Address '127.0.0.1' -Port 70000 -DeadlineMs 200
        $ticket.Task | Should -BeNullOrEmpty
        $ticket.ErrorText | Should -Not -BeNullOrEmpty
        $ticket.Resource | Should -BeNullOrEmpty
        Get-PSWTcpConnectResult -Ticket $ticket | Should -BeExactly $false
    }
}

Describe 'net view output' {
    BeforeAll {
        $script:Rule = '-' * 79
        $script:EnglishView = @(
            'Shared resources at 192.168.1.20', '', 'File server', '', 'Share name    Type   Used as  Comment', '', $script:Rule
            'ADMIN$        Disk            Remote Admin', 'C$            Disk            Default share', 'HP LaserJet   Print           Front  office'
            'IPC$          IPC             Remote IPC', 'My Documents  Disk            Files of  everyone', 'Public        Disk', 'Scans         Disk   S:'
            'The command completed successfully.', ''
        )
    }

    It 'lists the shares: names with spaces kept, printers and hidden shares left out' {
        @(ConvertFrom-PSWNetViewText -Lines $script:EnglishView) | Should -Be @('My Documents', 'Public', 'Scans')
    }

    It 'does not depend on English headings' {
        $lines = @('Freigegebene Ressourcen auf 192.168.1.20', '', 'Freigabename  Typ     Verwendet als  Kommentar', '', $script:Rule, 'Buchhaltung   Platte', 'Der Befehl wurde erfolgreich beendet.', '')
        @(ConvertFrom-PSWNetViewText -Lines $lines) | Should -Be @('Buchhaltung')
    }

    It 'returns nothing for <Case>' -ForEach @(
        @{ Case = 'an empty server'; Lines = @('There are no entries in the list.', '') }
        @{ Case = 'access denied'; Lines = @('System error 5 has occurred.', '', 'Access is denied.', '') }
        @{ Case = 'no output'; Lines = @('') }
        @{ Case = 'nothing at all'; Lines = @() }
        @{ Case = '$null'; Lines = $null }
        @{ Case = 'a table without rows'; Lines = @('Share name  Type  Used as  Comment', '', '-----------', 'The command completed successfully.') }
    ) {
        @(ConvertFrom-PSWNetViewText -Lines $Lines).Count | Should -Be 0
    }

    It 'the result of a finished command is parsed, whatever the line endings' {
        foreach ($newline in "`r`n", "`n") {
            $ticket = New-PSWTicket -Task ([System.Threading.Tasks.Task]::FromResult([string]($script:EnglishView -join $newline))) -Address '127.0.0.1'
            @(Get-PSWNetViewResult -Ticket $ticket) | Should -Be @('My Documents', 'Public', 'Scans')
        }
    }

    It 'never throws when the command cannot start or times out' {
        $failed = New-PSWTicket -Address '127.0.0.1' -ErrorText 'not found'
        @(Get-PSWNetViewResult -Ticket $failed).Count | Should -Be 0
        $late = New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay(-1)) -Address '127.0.0.1' -Resource (New-Object System.IO.MemoryStream)
        $late.TimedOut = $true
        @(Get-PSWNetViewResult -Ticket $late).Count | Should -Be 0
        $late.Resource | Should -BeNullOrEmpty
    }

    It 'keeps the error text of the command off the screen' {
        # "System error 5 has occurred." once per refusing server, in the middle of the progress line.
        (Get-Command Start-PSWNetViewUnguarded).Definition | Should -Match 'RedirectStandardError = \$true'
    }

    It 'the real command is cleaned up (Windows) or reports why it cannot start (elsewhere)' {
        $ticket = Start-PSWNetView -Address '127.0.0.1' -DeadlineMs 15000
        if (Test-PSWWindows) {
            $process = $ticket.Resource
            $process | Should -Not -BeNullOrEmpty
            [void]$ticket.Task.Wait(15000)
            foreach ($name in @(Get-PSWNetViewResult -Ticket $ticket)) { $name | Should -Not -Match '\$$' }
            { $process.Id } | Should -Throw
        }
        else {
            $ticket.Task | Should -BeNullOrEmpty
            $ticket.ErrorText | Should -Not -BeNullOrEmpty
        }
        $ticket.Resource | Should -BeNullOrEmpty
    }
}

Describe 'Share scan' {
    BeforeAll {
        $override = Get-PSWFakeNetworkOverride
        $override['Test-PSWWindows'] = { return $global:PSWOnWindows }
        $override['Write-PSWProgress'] = { param([string]$Activity, [long]$Done, [long]$Total, [string]$Detail) $global:PSWTest.Events.Add("$Activity $Done/$Total $Detail") }
        . (Get-PSWFunctionBlock -Script full -Override $override)
        function Get-MinThread {
            $workers = 0; $io = 0
            [System.Threading.ThreadPool]::GetMinThreads([ref]$workers, [ref]$io)
            return "$workers/$io"
        }
    }
    BeforeEach {
        $global:PSWOnWindows = $true
        $script:Fake = New-PSWFakeNetwork -Hosts @{ '10.0.0.1' = @{ Shares = @('Public', 'My Documents') }; '10.0.0.2' = @{ Shares = @('Data') }; '10.0.0.3' = @{} }
        $script:Targets = @((New-TestHost -IP '10.0.0.1' -Ports 445), (New-TestHost -IP '10.0.0.2' -Ports 80), (New-TestHost -IP '10.0.0.3' -Ports 139))
        $script:MinBefore = Get-MinThread
    }
    AfterEach {
        Disable-PSWVirtualConsole
        Get-MinThread | Should -Be $script:MinBefore
    }
    AfterAll { Remove-Variable -Name PSWOnWindows -Scope Global -ErrorAction SilentlyContinue }

    It 'asks only hosts with 445 or 139 open when ports were scanned' {
        Enable-PSWVirtualConsole
        Invoke-PSWShareScan -Hosts $script:Targets -PortsWereScanned $true | Should -BeExactly $false
        $script:Fake.NetViewStarts | Should -Be 2
        @($script:Targets | ForEach-Object { $_.Shares }) | Should -Be @('Public, My Documents', '', '')
        $global:PSWTest.Events[$global:PSWTest.Events.Count - 1] | Should -Match '^Reading shares 2/2 \d+ s$'
    }

    It 'asks every host when ports were not scanned' {
        Enable-PSWVirtualConsole
        Invoke-PSWShareScan -Hosts $script:Targets -PortsWereScanned $false | Should -BeExactly $false
        $script:Fake.NetViewStarts | Should -Be 3
        $script:Targets[1].Shares | Should -Be 'Data'
    }

    It 'Esc stops it and returns $true' {
        Enable-PSWVirtualConsole -CancelAfterChecks 1
        $many = @(1..50 | ForEach-Object { New-TestHost -IP "10.0.1.$_" })
        Invoke-PSWShareScan -Hosts $many -PortsWereScanned $false | Should -BeExactly $true
        $script:Fake.NetViewStarts | Should -BeLessOrEqual 16
    }

    It 'does nothing outside Windows, and nothing without hosts' {
        Invoke-PSWShareScan -Hosts $null -PortsWereScanned $false | Should -BeExactly $false
        $global:PSWOnWindows = $false
        Invoke-PSWShareScan -Hosts $script:Targets -PortsWereScanned $false | Should -BeExactly $false
        $script:Fake.NetViewStarts | Should -Be 0
    }
}

Describe 'Findings' {
    BeforeAll {
        function Get-TestFinding {
            # Findings of one host with these open ports.
            param([int[]]$Ports = @(), [int[]]$Scanned = @((Get-PSWScanProfile -Name 'Security').CustomPorts), [string]$Shares = '')
            $result = @(Get-PSWVulnerability -Hosts @(New-TestHost -IP '192.168.1.9' -Ports $Ports -Shares $Shares) -PortsScanned $Scanned)
            foreach ($entry in $result) { $entry.Vulnerabilities }
        }
    }

    It 'port <Port> -> <Severity> <Type>' -ForEach @(
        @{ Port = 21; Severity = 'Medium'; Type = 'Insecure Protocol' }
        @{ Port = 23; Severity = 'High'; Type = 'Insecure Protocol' }
        @{ Port = 80; Severity = 'Medium'; Type = 'Insecure Protocol' }
        @{ Port = 3389; Severity = 'Medium'; Type = 'Remote Access' }
        @{ Port = 5900; Severity = 'Medium'; Type = 'Remote Access' }
        @{ Port = 5985; Severity = 'Medium'; Type = 'Remote Access' }
        @{ Port = 445; Severity = 'Low'; Type = 'File Sharing' }
        @{ Port = 1433; Severity = 'High'; Type = 'Database Exposure' }
        @{ Port = 1521; Severity = 'High'; Type = 'Database Exposure' }
        @{ Port = 3306; Severity = 'High'; Type = 'Database Exposure' }
        @{ Port = 5432; Severity = 'High'; Type = 'Database Exposure' }
        @{ Port = 6379; Severity = 'High'; Type = 'Database Exposure' }
        @{ Port = 27017; Severity = 'High'; Type = 'Database Exposure' }
        @{ Port = 8080; Severity = 'Medium'; Type = 'Web Application' }
        @{ Port = 9100; Severity = 'Low'; Type = 'Printer Access' }
    ) {
        $found = @(Get-TestFinding -Ports $Port)
        $found.Count | Should -Be 1
        $found[0].Severity | Should -Be $Severity
        $found[0].Type | Should -Be $Type
        foreach ($name in 'Description', 'Recommendation', 'References') { $found[0].$name | Should -Not -BeNullOrEmpty }
    }

    It 'an ordinary Windows PC or domain controller gets one low finding that claims nothing unchecked' {
        $found = @(Get-TestFinding -Ports 53, 88, 135, 139, 389, 443, 445, 636)
        $found.Count | Should -Be 1
        $found[0].Severity | Should -Be 'Low'
        ($found[0] | ConvertTo-Json) | Should -Not -Match 'MS17|CVE'
        @(Get-TestFinding -Ports 53, 88, 135, 139, 389, 443).Count | Should -Be 0
    }

    It 'reports HTTP without HTTPS only when 443 was checked and is closed' {
        @(Get-TestFinding -Ports 80 -Scanned @(80, 443)).Count | Should -Be 1
        @(Get-TestFinding -Ports 80 -Scanned @(80)).Count | Should -Be 0
        @(Get-TestFinding -Ports 80, 443 -Scanned @(80, 443)).Count | Should -Be 0
    }

    It 'reports open shares with or without port 445' {
        $only = @(Get-TestFinding -Ports 139 -Shares 'Public')
        $only.Count | Should -Be 1
        $only[0].Severity | Should -Be 'High'
        $only[0].Description | Should -Match 'Public'
        @(Get-TestFinding -Scanned @() -Shares 'Public').Count | Should -Be 1
        @(Get-TestFinding -Ports 445 -Shares 'Public').Count | Should -Be 2
    }

    It 'reports three or more high-risk services once more' {
        @(Get-TestFinding -Ports 21, 23 | Where-Object { $_.Type -eq 'Multiple Exposures' }).Count | Should -Be 0
        $multi = @(Get-TestFinding -Ports 21, 23, 3389 | Where-Object { $_.Type -eq 'Multiple Exposures' })
        $multi.Count | Should -Be 1
        $multi[0].Description | Should -Match '21, 23, 3389$'
    }

    It 'lists only hosts with findings and accepts nothing' {
        $result = @(Get-PSWVulnerability -Hosts @((New-TestHost -IP '192.168.1.1' -Ports 443), (New-TestHost -IP '192.168.1.2' -Ports 23 -Name 'sw1' -Type 'Switch')) -PortsScanned @(23, 443))
        $result.Count | Should -Be 1
        (@($result[0].PSObject.Properties | ForEach-Object { $_.Name }) -join ',') | Should -Be 'IPAddress,Hostname,DeviceType,Vulnerabilities'
        $result[0].IPAddress | Should -Be '192.168.1.2'
        $result[0].Hostname | Should -Be 'sw1'
        @(Get-PSWVulnerability -Hosts $null -PortsScanned $null).Count | Should -Be 0
        @(Get-PSWVulnerability -Hosts @() -PortsScanned @()).Count | Should -Be 0
    }
}

Describe 'Vulnerability report' {
    BeforeEach { Enable-PSWVirtualConsole -Width 100 }
    AfterEach { Disable-PSWVirtualConsole }

    It 'counts findings and hosts on its first line and groups by finding, worst first' {
        $scanned = @((Get-PSWScanProfile -Name 'Security').CustomPorts)
        $hosts = @(1..20 | ForEach-Object { New-TestHost -IP "192.168.1.$_" -Ports 445 -Name "pc$_" })
        $hosts += New-TestHost -IP '192.168.1.30' -Ports 23, 1433 -Name 'sql1'
        $hosts += New-TestHost -IP '192.168.1.31' -Ports 3306, 6379, 3389, 9100
        $hosts += New-TestHost -IP '192.168.1.32' -Ports 443
        $found = @(Get-PSWVulnerability -Hosts $hosts -PortsScanned $scanned)
        Show-PSWVulnerabilityReport -Vulnerabilities $found -HostCount $hosts.Count -PortsScanned $scanned | Should -BeNullOrEmpty
        $text = Get-PSWScreenText
        $text | Should -Match 'FINDINGS: 4 high, 1 medium, 21 low on 22 of 23 hosts'
        $text | Should -Match '\[Low\] .*445.* - 20 hosts'
        $text | Should -Match '\[High\] Telnet service detected .* - 1 host\b'
        foreach ($i in 1..20) { $text | Should -Match "192\.168\.1\.$i \(pc$i\)" }
        $text.LastIndexOf('[High]') | Should -BeLessThan $text.IndexOf('[Medium]')
        $text.LastIndexOf('[Medium]') | Should -BeLessThan $text.IndexOf('[Low]')
        $flat = $text -replace '\s+', ' '
        foreach ($recommendation in @($found | ForEach-Object { $_.Vulnerabilities } | ForEach-Object { $_.Recommendation } | Sort-Object -Unique)) {
            [regex]::Matches($flat, [regex]::Escape($recommendation)).Count | Should -Be 1 -Because $recommendation
        }
        $text | Should -Not -Match 'NIST|PCI DSS'
        Assert-PSWScreenWidth
    }

    It 'keeps findings that differ only in their details together' {
        $hosts = @((New-TestHost -IP '192.168.1.5' -Shares 'Public, Data'), (New-TestHost -IP '192.168.1.6' -Shares 'Scans' -Name 'nas.corp.local'))
        Show-PSWVulnerabilityReport -Vulnerabilities @(Get-PSWVulnerability -Hosts $hosts -PortsScanned @(445)) -HostCount 2 -PortsScanned @(445)
        $text = Get-PSWScreenText
        $text | Should -Match '\[High\] Open network shares detected - 2 hosts'
        $text | Should -Match '192\.168\.1\.5: Public, Data'
        $text | Should -Match '192\.168\.1\.6 \(nas\): Scans'
        [regex]::Matches($text, 'Review and secure shared folders').Count | Should -Be 1
    }

    It 'does not claim safety when ports were not scanned' {
        Show-PSWVulnerabilityReport -Vulnerabilities $null -HostCount 5 -PortsScanned @()
        (Get-PSWScreenText) | Should -Match 'not assessed \(port scanning is off\)'
        (Get-PSWScreenText) | Should -Match 'FINDINGS: not assessed'
        (Get-PSWScreenText) | Should -Not -Match 'FINDINGS: (none|0)'
    }

    It 'does not report the shares every domain controller has' {
        $hosts = @((New-TestHost -IP '192.168.1.5' -Shares 'NETLOGON, SYSVOL'), (New-TestHost -IP '192.168.1.6' -Shares 'NETLOGON, Public, SYSVOL'))
        $found = @(Get-PSWVulnerability -Hosts $hosts -PortsScanned @())
        @($found | ForEach-Object { $_.IPAddress }) | Should -Be @('192.168.1.6')
        @($found[0].Vulnerabilities)[0].Description | Should -BeExactly 'Open network shares detected: Public'
    }

    It 'still shows share findings when ports were not scanned' {
        $found = @(Get-PSWVulnerability -Hosts @(New-TestHost -IP '192.168.1.5' -Shares 'Public') -PortsScanned @())
        Show-PSWVulnerabilityReport -Vulnerabilities $found -HostCount 1 -PortsScanned @()
        $text = Get-PSWScreenText
        $text | Should -Match 'FINDINGS: 1 high, 0 medium, 0 low on 1 of 1 host\b'
        $text | Should -Match 'not assessed \(port scanning is off\)'
    }

    It 'says so when nothing was found, and how much was checked' {
        $all = @((Get-PSWScanProfile -Name 'Security').CustomPorts)
        Show-PSWVulnerabilityReport -Vulnerabilities @() -HostCount 4 -PortsScanned $all
        (Get-PSWScreenText) | Should -Match 'FINDINGS: none on 4 hosts'
        (Get-PSWScreenText) | Should -Not -Match 'not checked'
        Show-PSWVulnerabilityReport -Vulnerabilities @() -HostCount 4 -PortsScanned @(Get-PSWDefaultPort)
        (Get-PSWScreenText) | Should -Not -Match 'not checked'
        Show-PSWVulnerabilityReport -Vulnerabilities @() -HostCount 4 -PortsScanned 21, 23, 80, 443, 445, 3389
        (Get-PSWScreenText) | Should -Match '5 of 15 port checks done, not checked: 1433, 1521, 3306, 5432, 5900, 5985, 6379, 8080, 9100, 27017'
    }

    It 'gives no all-clear when none of the scanned ports belongs to the check (<Ports>)' -ForEach @(@{ Ports = @(22, 443) }, @{ Ports = @(80) }) {
        # Port 80 is judged together with 443, so 80 alone says nothing.
        Get-PSWNotAssessedReason -PortsScanned $Ports | Should -Be 'none of the scanned ports belongs to this check'
        Show-PSWVulnerabilityReport -Vulnerabilities @() -HostCount 4 -PortsScanned $Ports
        Show-PSWScanSummary -Hosts @(New-TestHost -IP '192.168.1.1' -Ports 22) -PortsScanned $Ports -Vulnerabilities @() -NotAssessed ''
        $text = Get-PSWScreenText
        $text | Should -Match 'FINDINGS: not assessed'
        $text | Should -Match 'Findings  not assessed \(none of the scanned ports'
        $text | Should -Not -Match 'none on|databases'
    }

    It 'the count reads <Expected>' -ForEach @(
        @{ Ports = @(); Expected = 'none on 1 host' }
        @{ Ports = @(445); Expected = '0 high, 0 medium, 1 low on 1 of 1 host' }
        @{ Ports = @(23, 3389, 445); Expected = '1 high, 1 medium, 1 low on 1 of 1 host' }
    ) {
        $found = @(Get-PSWVulnerability -Hosts @(New-TestHost -IP '192.168.1.5' -Ports $Ports) -PortsScanned @(23, 445, 3389))
        Format-PSWFindingCount -Vulnerabilities $found -HostCount 1 | Should -BeExactly $Expected
    }
}

Describe 'Summary and service list' {
    AfterEach { Disable-PSWVirtualConsole }

    It 'counts hosts, not ports, at width <Width>' -ForEach @(@{ Width = 60 }, @{ Width = 80 }, @{ Width = 100 }, @{ Width = 200 }) {
        Enable-PSWVirtualConsole -Width $Width
        $hosts = @(
            (New-TestHost -IP '192.168.1.1' -Ports 80, 443, 22, 23 -Type 'Router/Gateway' -Name 'gw.corp.local')
            (New-TestHost -IP '192.168.1.2' -Ports 80, 1433, 3306, 3389 -Type 'Windows Server' -Shares 'Data, Public')
            (New-TestHost -IP '192.168.1.3' -Ports 80 -Type 'Windows PC')
            (New-TestHost -IP '192.168.1.4' -Type 'Windows PC')
        )
        $scanned = @(Get-PSWDefaultPort)
        $found = @(Get-PSWVulnerability -Hosts $hosts -PortsScanned $scanned)
        Show-PSWScanSummary -Hosts $hosts -PortsScanned $scanned -Vulnerabilities $found -NotAssessed '' | Should -BeNullOrEmpty
        $text = Get-PSWScreenText
        $text | Should -Match 'SUMMARY \(number of hosts\)'
        $flat = $text -replace '\s+', ' '
        foreach ($part in 'Devices Windows PC: 2, Router/Gateway: 1, Windows Server: 1', 'Services HTTP (80): 3, SSH (22): 1', 'any open port: 3, FTP/Telnet: 1, remote access: 2, databases: 1, shares: 1',
            ('Findings ' + (Format-PSWFindingCount -Vulnerabilities $found -HostCount 4))) { $flat | Should -Match ([regex]::Escape($part)) }
        # The high findings again, one line each, with the short name or the address.
        @([regex]::Matches($text, '(?m)^\[High\] ')).Count | Should -Be 5
        $text | Should -Match '(?m)^\[High\]    Telnet service detected \(port 23\) - 1 host: gw'
        $text | Should -Not -Match '\[(Medium|Low)\]'
        Assert-PSWScreenWidth
    }

    It 'repeats at most five high findings and says how many more there are' {
        Enable-PSWVirtualConsole
        $all = @(23, 1433, 1521, 3306, 5432, 6379, 27017)
        $hosts = @(New-TestHost -IP '192.168.1.1' -Ports $all)
        Show-PSWScanSummary -Hosts $hosts -PortsScanned $all -Vulnerabilities @(Get-PSWVulnerability -Hosts $hosts -PortsScanned $all) -NotAssessed ''
        $text = Get-PSWScreenText
        @([regex]::Matches($text, '(?m)^\[High\] ')).Count | Should -Be 5
        $text | Should -Match '3 more under FINDINGS'
    }

    It 'says why there was no check instead of counting zero' {
        Enable-PSWVirtualConsole
        Show-PSWScanSummary -Hosts @(New-TestHost -IP '192.168.1.1' -Shares 'Data') -PortsScanned @() -Vulnerabilities $null -NotAssessed 'the scan was stopped early'
        $text = Get-PSWScreenText
        $text | Should -Match 'Unknown: 1\b'
        $text | Should -Match 'Services  ports not scanned, shares: 1'
        $text | Should -Match 'Findings  not assessed \(the scan was stopped early\)'
        $text | Should -Not -Match 'databases|any open port'
    }

    It 'never claims "none" when no port was checked and nobody gave a reason' {
        Enable-PSWVirtualConsole
        Show-PSWScanSummary -Hosts @(New-TestHost -IP '192.168.1.1') -PortsScanned @() -Vulnerabilities @() -NotAssessed ''
        (Get-PSWScreenText) | Should -Match 'Findings  not assessed \(port scanning is off\)'
    }

    It 'counts only services that were looked for, and says how many checks were done' {
        Enable-PSWVirtualConsole
        Show-PSWScanSummary -Hosts @(New-TestHost -IP '192.168.1.1' -Ports 23) -PortsScanned @(22, 23) -Vulnerabilities @() -NotAssessed ''
        $text = Get-PSWScreenText
        $text | Should -Match 'FTP/Telnet: 1, remote access: 0'
        $text | Should -Not -Match 'databases'
        $text | Should -Match 'Findings  none on 1 host, 1 of 15 port checks done'
    }

    It 'does not print a shares count of 0, which can also mean that nobody looked' {
        Enable-PSWVirtualConsole
        Show-PSWScanSummary -Hosts @(New-TestHost -IP '192.168.1.1' -Ports 80) -PortsScanned @(80) -Vulnerabilities @() -NotAssessed ''
        (Get-PSWScreenText) | Should -Not -Match 'shares'
    }

    It 'works without any host' {
        Enable-PSWVirtualConsole
        foreach ($none in $null, @()) {
            { Show-PSWScanSummary -Hosts $none -PortsScanned @(80) -Vulnerabilities $none -NotAssessed '' } | Should -Not -Throw
            { Show-PSWServiceList -Hosts $none } | Should -Not -Throw
        }
        $text = Get-PSWScreenText
        $text | Should -Match 'any open port: 0'
        $text | Should -Match 'None found\.'
    }

    It 'prints every port and share of every host at width <Width>' -ForEach @(@{ Width = 60 }, @{ Width = 80 }, @{ Width = 120 }) {
        Enable-PSWVirtualConsole -Width $Width
        $ports = @((Get-PSWScanProfile -Name 'Security').CustomPorts)
        $shares = @(1..12 | ForEach-Object { "Department share $_" }) + ('x' * 80)
        $hosts = @(
            (New-TestHost -IP '192.168.1.10' -Ports $ports -Name 'SRV-DC01.corp.local' -Shares ($shares -join ', '))
            (New-TestHost -IP '192.168.1.11' -Ports 445)
            (New-TestHost -IP '192.168.1.12')
            (New-TestHost -IP '192.168.1.13')
            (New-TestHost -IP '192.168.1.14' -Shares 'OnlyShare' -Name 'reception-frontdesk-workstation-01')
        )
        Show-PSWServiceList -Hosts $hosts | Should -BeNullOrEmpty
        $text = Get-PSWScreenText
        $flat = $text -replace '\s+', ' '
        $text | Should -Match 'OPEN PORTS AND SHARES'
        $text | Should -Match '(?m)^192\.168\.1\.10     SRV-DC01 +20 \(FTP Data\),'
        foreach ($port in $ports) { $text | Should -Match ([regex]::Escape(('{0} ({1})' -f $port, (Get-PSWServiceName -Port $port)))) }
        foreach ($share in $shares[0..11]) { $flat | Should -Match "$share\b" }
        ($text -replace '[^x]', '').Length | Should -BeGreaterOrEqual 80
        $text | Should -Match '(?m)^192\.168\.1\.11     - +445 \(SMB\)'
        $text | Should -Match '(?m)^192\.168\.1\.14     reception\S+ +Shares: OnlyShare'
        $text | Should -Match '2 hosts: no open ports or shares found'
        Assert-PSWScreenWidth
    }
}

Describe 'Whole report and filter result' {
    BeforeAll {
        $script:Hosts = @(
            (New-TestHost -IP '192.168.1.1' -Ports 23, 80 -Name 'gw')
            (New-TestHost -IP '192.168.1.2' -Ports 445 -Shares 'Data')
            (New-TestHost -IP '192.168.1.3')
        )
        function New-TestResult {
            # What Invoke-PSWDiscovery returns.
            param($Hosts, [bool]$Cancelled = $false, [long]$Scanned = 254)
            return [pscustomobject]@{ Hosts = @($Hosts); Scanned = $Scanned; Cancelled = $Cancelled; ElapsedMs = [long]900; ProbeErrors = [long]0; LastError = ''; Notes = [string[]]@() }
        }
        function Get-Order {
            # Position of each text on the screen; -1 when missing.
            param([string[]]$Texts)
            $screen = Get-PSWScreenText
            foreach ($text in $Texts) { $screen.IndexOf($text) }
        }
    }
    AfterEach { Disable-PSWVirtualConsole }

    It 'ends with what is looked at first: ports, findings, hosts, summary, result line' {
        Enable-PSWVirtualConsole
        $found = @(Get-PSWVulnerability -Hosts $script:Hosts -PortsScanned @(23, 80, 443, 445))
        Show-PSWReport -Result (New-TestResult $script:Hosts) -Total 254 -Seconds 9.4 -PortsScanned @(23, 80, 443, 445) -Vulnerabilities $found -NotAssessed '' -Notes 'Something limits this.' | Should -BeNullOrEmpty
        $order = @(Get-Order 'OPEN PORTS AND SHARES', 'FINDINGS: ', 'IP Address', 'SUMMARY', 'Note: Something limits this.', 'Hosts found: 3 of 254 addresses in ')
        $order | Should -Not -Contain -1
        ($order -join ',') | Should -Be (@($order | Sort-Object) -join ',')
        Assert-PSWScreenWidth
    }

    It 'leaves out empty sections: no ports or shares, no check' {
        Enable-PSWVirtualConsole
        Show-PSWReport -Result (New-TestResult $script:Hosts[2] $true 40) -Total 254 -Seconds 1 -PortsScanned @() -Vulnerabilities $null -NotAssessed 'the scan was stopped early'
        $text = Get-PSWScreenText
        $text | Should -Not -Match 'OPEN PORTS|FINDINGS:'
        $text | Should -Match 'not assessed \(the scan was stopped early\)'
        $text | Should -Match 'stopped early, 214 not checked'
    }

    It 'a filter shows ports and table of the matches, then how many matched' {
        Enable-PSWVirtualConsole
        Show-PSWFilterResult -Hosts @($script:Hosts[0]) -Total 3 -Condition 'port 80 (HTTP)' | Should -BeNullOrEmpty
        $order = @(Get-Order 'OPEN PORTS AND SHARES', 'IP Address', '1 of 3 hosts match port 80 (HTTP)')
        $order | Should -Not -Contain -1
        ($order -join ',') | Should -Be (@($order | Sort-Object) -join ',')
        (Get-PSWScreenText) | Should -Not -Match '192\.168\.1\.[23]\b'
    }

    It 'a filter without a match says so in one line' {
        foreach ($none in $null, @()) {
            Enable-PSWVirtualConsole
            Show-PSWFilterResult -Hosts $none -Total 3 -Condition "host name 'x'"
            @(Get-PSWScreenLines) | Should -Be @("No host matches host name 'x' (3 checked).")
        }
    }
}

Describe 'Export' {
    BeforeAll {
        $script:Header = '"IPAddress","Hostname","MAC","Status","ResponseTime","OpenPorts","DeviceType","Shares","Vendor"'
        $script:Hosts = @(
            (New-TestHost -IP '192.168.1.100')
            (New-TestHost -IP '192.168.1.20' -Name 'fs01' -Ports 139, 445 -Shares 'Data, Public' -MAC 'AA-BB-CC-00-00-20')
            (New-TestHost -IP '192.168.1.3' -Ports 23)
        )
    }
    BeforeEach { $script:Folder = New-TestFolder }
    AfterEach { Remove-Item -LiteralPath $script:Folder -Recurse -Force -ErrorAction SilentlyContinue }

    It 'writes a CSV with the 9 columns, one row per host, in address order' {
        $file = Export-PSWCsv -Hosts $script:Hosts -Folder $script:Folder
        [System.IO.Path]::GetDirectoryName($file) | Should -Be $script:Folder
        [System.IO.Path]::GetFileName($file) | Should -Match '^PowerSweep_\d{8}_\d{6}\.csv$'
        $bytes = [System.IO.File]::ReadAllBytes($file)
        ($bytes[0..2] -join ',') | Should -Be '239,187,191'
        $lines = @(Get-Content -LiteralPath $file)
        $lines[0] | Should -BeExactly $script:Header
        $lines.Count | Should -Be 4
        @(Import-Csv -LiteralPath $file | ForEach-Object { $_.IPAddress }) | Should -Be @('192.168.1.3', '192.168.1.20', '192.168.1.100')
        $lines[2] | Should -BeExactly '"192.168.1.20","fs01","AA-BB-CC-00-00-20","Online","2 ms","139 (NetBIOS), 445 (SMB)","Unknown","Data, Public",""'
    }

    It 'a CSV of <Count> host(s) has <Count> row(s) under the header' -ForEach @(@{ Count = 0 }, @{ Count = 1 }) {
        $file = Export-PSWCsv -Hosts @($script:Hosts | Select-Object -First $Count) -Folder $script:Folder
        $lines = @(Get-Content -LiteralPath $file)
        $lines[0] | Should -BeExactly $script:Header
        $lines.Count | Should -Be (1 + $Count)
    }

    It 'neutralises names a spreadsheet would run as a formula, in the CSV only' {
        $evil = @(
            (New-TestHost -IP '10.0.0.1' -Name '=cmd|x' -Shares '+share')
            (New-TestHost -IP '10.0.0.2' -Name '-1' -Shares '@home')
            (New-TestHost -IP '10.0.0.3' -Name 'a=b' -Shares 'x, =y')
        )
        $rows = @(Import-Csv -LiteralPath (Export-PSWCsv -Hosts $evil -Folder $script:Folder))
        @($rows | ForEach-Object { $_.Hostname }) | Should -Be @("'=cmd|x", "'-1", 'a=b')
        @($rows | ForEach-Object { $_.Shares }) | Should -Be @("'+share", "'@home", 'x, =y')
        $evil[0].Hostname | Should -Be '=cmd|x'
    }

    It 'keeps names in other alphabets intact in both formats' {
        $name = 'P' + [char]0xFA + 'blico'
        $target = @(New-TestHost -IP '10.0.0.1' -Shares $name)
        @(Import-Csv -LiteralPath (Export-PSWCsv -Hosts $target -Folder $script:Folder) -Encoding UTF8)[0].Shares | Should -Be $name
        $json = Export-PSWJson -Hosts $target -Vulnerabilities @() -Settings (New-TestSettings) -PortsScanned @() -Folder $script:Folder
        (Import-PSWScanReport -Path $json).Hosts[0].Shares | Should -Be $name
        [System.IO.File]::ReadAllBytes($json)[0] | Should -Be 123 -Because 'JSON is written without a byte order mark'
    }

    It 'never overwrites a file, even within one second' {
        $files = @(1..5 | ForEach-Object { Export-PSWCsv -Hosts $script:Hosts -Folder $script:Folder })
        @($files | Sort-Object -Unique).Count | Should -Be 5
        @(Get-ChildItem -LiteralPath $script:Folder).Count | Should -Be 5
    }

    It 'JSON keeps its arrays with <Count> element(s)' -ForEach @(@{ Count = 0 }, @{ Count = 1 }, @{ Count = 2 }) {
        $hosts = @(1..2 | ForEach-Object { New-TestHost -IP "192.168.1.$_" -Ports 23 } | Select-Object -First $Count)
        $ports = @(23, 443 | Select-Object -First $Count)
        $found = @(Get-PSWVulnerability -Hosts $hosts -PortsScanned $ports)
        $file = Export-PSWJson -Hosts $hosts -Vulnerabilities $found -Settings (New-TestSettings) -PortsScanned $ports -Folder $script:Folder
        [System.IO.Path]::GetFileName($file) | Should -Match '^PowerSweep_\d{8}_\d{6}\.json$'
        $raw = [System.IO.File]::ReadAllText($file)
        $raw | Should -Not -Match '"(value|Count)"\s*:' -Because 'Windows PowerShell 5.1 writes wrapped arrays that way'
        foreach ($name in 'Hosts', 'Vulnerabilities', 'PortsScanned') { $raw | Should -Match ('"{0}":\s*\[' -f $name) }
        [regex]::Matches($raw, '"Vulnerabilities":\s*\[').Count | Should -Be ($Count + 1)
        $json = $raw | ConvertFrom-Json
        @($json.Hosts).Count | Should -Be $Count
        $json.ScanMetadata.TotalHosts | Should -Be $Count
        $json.ScanMetadata.VulnerabilitiesFound | Should -Be $Count
        @($json.ScanMetadata.PortsScanned).Count | Should -Be $Count
        $json.ScanMetadata.PortScan | Should -Be ($Count -gt 0)
    }

    It 'JSON has the v4.1 envelope plus the scan parameters' {
        $file = Export-PSWJson -Hosts $script:Hosts -Vulnerabilities $null -Settings (New-TestSettings) -PortsScanned @(23) -Folder $script:Folder
        $raw = [System.IO.File]::ReadAllText($file)
        $raw | Should -Match '"ScanDate":\s*"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d"'
        $json = $raw | ConvertFrom-Json
        (@($json.PSObject.Properties | ForEach-Object { $_.Name }) -join ',') | Should -Be 'ScanMetadata,Hosts,Vulnerabilities'
        (@($json.Hosts[0].PSObject.Properties | ForEach-Object { $_.Name }) -join ',') | Should -Be 'IPAddress,Hostname,MAC,Status,ResponseTime,OpenPorts,DeviceType,Shares,Vendor'
        $meta = $json.ScanMetadata
        $meta.Tool | Should -Be 'PowerSweep'
        $meta.Version | Should -Be '5.1'
        $meta.StartIP | Should -Be '192.168.1.1'
        $meta.EndIP | Should -Be '192.168.1.254'
        $meta.Completed | Should -BeTrue
        $stopped = Export-PSWJson -Hosts $script:Hosts -Vulnerabilities $null -Settings (New-TestSettings) -PortsScanned @(23) -Folder $script:Folder -Completed $false
        (Import-PSWScanReport -Path $stopped).Completed | Should -BeExactly $false
    }

    It 'JSON says what was checked, and has no number where nothing was judged' {
        $common = @{ Hosts = $script:Hosts; Vulnerabilities = @(); Settings = (New-TestSettings); PortsScanned = @(23); Folder = $script:Folder }
        $file = Export-PSWJson @common -VulnerabilityCheck $false -ShareScan $false
        [System.IO.File]::ReadAllText($file) | Should -Match '"VulnerabilitiesFound":\s*null'
        $meta = ([System.IO.File]::ReadAllText($file) | ConvertFrom-Json).ScanMetadata
        $meta.VulnerabilityCheck | Should -BeExactly $false
        $meta.ShareScan | Should -BeExactly $false
        (Import-PSWScanReport -Path $file).ShareScan | Should -BeExactly $false
        $file = Export-PSWJson @common -VulnerabilityCheck $true -ShareScan $true
        ([System.IO.File]::ReadAllText($file) | ConvertFrom-Json).ScanMetadata.VulnerabilitiesFound | Should -BeExactly 0
        (Import-PSWScanReport -Path $file).ShareScan | Should -BeExactly $true
        (Import-PSWScanReport -Path $script:CleanFile).ShareScan | Should -BeNullOrEmpty -Because 'v4.1 did not write it'
        @((Import-PSWScanReport -Path $script:CleanFile).Unprobed).Count | Should -Be 0 -Because 'v4.1 did not write it'
    }

    It 'JSON keeps the addresses that could not be probed: <Count>' -ForEach @(@{ Count = 0 }, @{ Count = 1 }, @{ Count = 3 }) {
        $numbers = [long[]]@(@(3232235786, 3232235787, 3232235790) | Select-Object -First $Count)
        $file = Export-PSWJson -Hosts @() -Vulnerabilities @() -Settings (New-TestSettings) -PortsScanned @() -Folder $script:Folder -Unprobed $numbers
        $raw = [System.IO.File]::ReadAllText($file)
        $raw | Should -Match '"Unprobed":\s*\['
        @(($raw | ConvertFrom-Json).ScanMetadata.Unprobed) | Should -Be @(@('192.168.1.10', '192.168.1.11', '192.168.1.14') | Select-Object -First $Count)
        $saved = Import-PSWScanReport -Path $file
        , $saved.Unprobed | Should -BeOfType [long[]]
        $saved.Unprobed | Should -Be $numbers
    }

    It 'JSON of 254 hosts stays below 200 KB' {
        $ports = @(22, 80, 135, 139, 443, 445, 3389)
        $many = @(1..254 | ForEach-Object { New-TestHost -IP "192.168.1.$_" -Ports $ports -Name "workstation-$_.corp.local" })
        $file = Export-PSWJson -Hosts $many -Vulnerabilities @() -Settings (New-TestSettings) -PortsScanned $ports -Folder $script:Folder
        (Get-Item -LiteralPath $file).Length | Should -BeLessThan 200KB
    }

    It 'resolves folders from the PowerShell location and creates them' {
        Push-Location -LiteralPath $script:Folder
        try {
            $expected = Join-Path (Get-Location).ProviderPath 'out'
            Resolve-PSWExportFolder -Path 'out' | Should -Be $expected
            Test-Path -LiteralPath $expected -PathType Container | Should -BeTrue
            Resolve-PSWExportFolder -Path '"out"' | Should -Be $expected
            Resolve-PSWExportFolder -Path (Join-Path 'out' 'results.csv') | Should -Be $expected
            Resolve-PSWExportFolder -Path 'scan.json' | Should -Be (Get-Location).ProviderPath
        }
        finally { Pop-Location }
    }

    It 'uses the Desktop, then Documents, then the temp folder when no path is set, never the current location' {
        $expected = @([System.Environment]::GetFolderPath('Desktop'), [System.Environment]::GetFolderPath('MyDocuments'), [System.IO.Path]::GetTempPath()) |
            Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
        foreach ($none in '', '  ', $null) { Resolve-PSWExportFolder -Path $none | Should -Be $expected }
    }

    It 'throws a message with the reason when the folder is impossible' {
        $blocker = Join-Path $script:Folder 'file'
        [System.IO.File]::WriteAllText($blocker, 'x')
        { Resolve-PSWExportFolder -Path (Join-Path $blocker 'sub') } | Should -Throw '*Cannot use the folder*sub*'
        { Export-PSWCsv -Hosts $script:Hosts -Folder (Join-Path $blocker 'sub') } | Should -Throw '*Cannot use the folder*'
        { Export-PSWJson -Hosts $script:Hosts -Vulnerabilities @() -Settings (New-TestSettings) -PortsScanned @() -Folder 'nodrive:\x' } | Should -Throw '*Cannot use the folder*'
    }
}

Describe 'Get-PSWNewestReport' {
    BeforeEach { $script:Folder = New-TestFolder }
    AfterEach { Remove-Item -LiteralPath $script:Folder -Recurse -Force -ErrorAction SilentlyContinue }

    It 'takes <Expected> from: <Names>' -ForEach @(
        @{ Expected = 'PowerSweep_20260102_080000.json'; Names = 'PowerSweep_20260101_090000.json', 'PowerSweep_20260102_080000.json', 'PowerSweep_baseline.json' }
        @{ Expected = 'PowerSweep_20260101_090000.json'; Names = 'PowerSweep_20260101_090000.json', 'PowerSweep_20260102_080000_old.json', 'PowerSweep_20260102_080000 - Copy.json', 'PowerSweep_99999999.json' }
        @{ Expected = 'PowerSweep_20260101_090000_2.json'; Names = 'PowerSweep_20260101_090000.json', 'PowerSweep_20260101_090000_2.json' }
        @{ Expected = 'PowerSweep_20260101_090000_10.json'; Names = 'PowerSweep_20260101_090000.json', 'PowerSweep_20260101_090000_2.json', 'PowerSweep_20260101_090000_10.json', 'PowerSweep_20260101_090000_9.json' }
        @{ Expected = ''; Names = 'PowerSweep_baseline.json', 'other.json' }
    ) {
        foreach ($name in $Names) { Set-Content -LiteralPath (Join-Path $script:Folder $name) -Value '{}' }
        $found = Get-PSWNewestReport -Folder $script:Folder
        if ($Expected) { [System.IO.Path]::GetFileName($found) | Should -BeExactly $Expected } else { $found | Should -BeExactly '' }
    }

    It 'knows the names that an export gives, also when a name is taken' {
        $files = @(1..11 | ForEach-Object { Export-PSWJson -Hosts @() -Vulnerabilities @() -Settings (New-TestSettings) -PortsScanned @() -Folder $script:Folder })
        Get-PSWNewestReport -Folder $script:Folder | Should -Be $files[-1]
        Get-PSWNewestReport -Folder $script:Folder -Except $files[-1] | Should -Be $files[-2]
    }
}

Describe 'Import' {
    BeforeEach { $script:Folder = New-TestFolder }
    AfterEach { Remove-Item -LiteralPath $script:Folder -Recurse -Force -ErrorAction SilentlyContinue }

    It 'reads a v4.1 report' {
        $report = Import-PSWScanReport -Path $script:CleanFile
        @($report.Hosts | ForEach-Object { $_.IPAddress }) | Should -Be @('192.168.1.3', '192.168.1.20', '192.168.1.100')
        $server = $report.Hosts[1]
        ($server.Ports -join ',') | Should -Be '139,445,3389'
        ($server.Ports -is [int[]]) | Should -BeTrue
        $server.OpenPorts | Should -Be '139 (NetBIOS), 445 (SMB), 3389 (RDP)'
        $server.Shares | Should -Be 'Finance, Public'
        $server.MAC | Should -Be 'AA-BB-CC-00-00-20'
        ($report.StartIP + $report.EndIP) | Should -Be ''
        $report.PortScan | Should -BeExactly $true
        @($report.PortsScanned).Count | Should -Be 0
        $new = New-PSWHostRecord -IPAddress '1.1.1.1' -ResponseTime '1 ms' -Method 'ICMP'
        (@($server.PSObject.Properties | ForEach-Object { $_.Name }) -join ',') | Should -Be (@($new.PSObject.Properties | ForEach-Object { $_.Name }) -join ',')
    }

    It 'drops the junk entries of a v4.1 report' {
        $report = Import-PSWScanReport -Path $script:PollutedFile
        @($report.Hosts).Count | Should -Be 1
        $report.Hosts[0].IPAddress | Should -Be '127.0.0.1'
        $report.Hosts[0].Hostname | Should -Be 'localhost'
        $report.PortScan | Should -BeExactly $false
    }

    It 'reads back what the export wrote, with <Count> host(s)' -ForEach @(@{ Count = 0 }, @{ Count = 1 }, @{ Count = 3 }) {
        $all = @(
            (New-TestHost -IP '192.168.1.9' -Ports 80, 443 -Name 'web' -MAC 'AA-BB-CC-00-00-09' -Shares 'a b, c')
            (New-TestHost -IP '192.168.1.10')
            (New-TestHost -IP '192.168.1.11' -Ports 8080)
        )
        $hosts = @($all | Select-Object -First $Count)
        $file = Export-PSWJson -Hosts $hosts -Vulnerabilities @() -Settings (New-TestSettings) -PortsScanned @(80, 443, 8080) -Folder $script:Folder
        $report = Import-PSWScanReport -Path "`"$file`""
        @($report.Hosts).Count | Should -Be $Count
        for ($i = 0; $i -lt $Count; $i++) {
            foreach ($name in 'IPAddress', 'Hostname', 'MAC', 'Status', 'ResponseTime', 'OpenPorts', 'DeviceType', 'Shares', 'IPNumber') { $report.Hosts[$i].$name | Should -Be $hosts[$i].$name }
            ($report.Hosts[$i].Ports -join ',') | Should -Be ($hosts[$i].Ports -join ',')
        }
        $report.StartIP | Should -Be '192.168.1.1'
        $report.EndIP | Should -Be '192.168.1.254'
        ($report.PortsScanned -join ',') | Should -Be '80,443,8080'
        ($report.PortsScanned -is [int[]]) | Should -BeTrue
        $report.PortScan | Should -BeTrue
        $report.Completed | Should -BeTrue
    }

    It 'a wrong file gives one friendly sentence: <Case>' -ForEach @(
        @{ Case = 'missing'; Content = $null; Message = '*not found*' }
        @{ Case = 'not JSON'; Content = 'IPAddress,Hostname'; Message = '*not valid JSON*' }
        @{ Case = 'empty'; Content = ''; Message = '*not a PowerSweep scan report*' }
        @{ Case = 'a settings file'; Content = '{"Timeout": 300}'; Message = '*not a PowerSweep scan report*' }
        @{ Case = 'a list'; Content = '[1, 2]'; Message = '*not a PowerSweep scan report*' }
        @{ Case = 'the word null'; Content = 'null'; Message = '*not a PowerSweep scan report*' }
    ) {
        $file = Join-Path $script:Folder 'report.json'
        if ($null -ne $Content) { [System.IO.File]::WriteAllText($file, $Content) }
        { Import-PSWScanReport -Path $file } | Should -Throw $Message
    }

    It 'survives odd entries: no hosts, null, wrong types' {
        $file = Join-Path $script:Folder 'odd.json'
        [System.IO.File]::WriteAllText($file, '{"Hosts": null}')
        @((Import-PSWScanReport -Path $file).Hosts).Count | Should -Be 0
        [System.IO.File]::WriteAllText($file, '{"ScanMetadata": null, "Hosts": [null, 5, "x", {"IPAddress": "999.1.1.1"}, {"IPAddress": "10.0.0.2", "OpenPorts": null, "MAC": "?"}, {"IPAddress": "10.0.0.2", "Hostname": "last"}]}')
        $report = Import-PSWScanReport -Path $file
        @($report.Hosts).Count | Should -Be 1
        $report.Hosts[0].Hostname | Should -Be 'last'
        $report.Hosts[0].MAC | Should -Be 'Unknown'
    }

    It 'accepts any spelling of the scan date: <Date>' -ForEach @(@{ Date = '2026-12-25 08:23:39' }, @{ Date = '2026-12-25T08:23:39Z' }, @{ Date = '' }) {
        # PowerShell 7 turns ISO strings into [datetime] while reading.
        $file = Join-Path $script:Folder 'date.json'
        [System.IO.File]::WriteAllText($file, ('{"ScanMetadata": {"ScanDate": "' + $Date + '", "StartIP": "10.0.0.1", "EndIP": "10.0.0.9"}, "Hosts": [{"IPAddress": "10.0.0.2"}]}'))
        $report = Import-PSWScanReport -Path $file
        $report.EndIP | Should -Be '10.0.0.9'
        @($report.Hosts).Count | Should -Be 1
    }
}

Describe 'Compare' {
    AfterEach { Disable-PSWVirtualConsole }

    It 'finds no change between a v4.1 report and the same network today' {
        $saved = Import-PSWScanReport -Path $script:CleanFile
        $today = New-TestReport -StartIP '192.168.1.1' -EndIP '192.168.1.254' -PortsScanned @(Get-PSWDefaultPort) -Hosts @(
            (New-TestHost -IP '192.168.1.3' -Ports 23 -Type 'Switch')
            (New-TestHost -IP '192.168.1.20' -Ports 139, 445, 3389 -Name 'FS01' -MAC 'aa-bb-cc-00-00-20' -Shares 'Public, Finance' -Type 'Windows Server')
            (New-TestHost -IP '192.168.1.100' -Name 'printer' -MAC 'AA-BB-CC-00-00-99')
        )
        $result = Compare-PSWScan -Previous $saved -Current $today
        foreach ($name in 'NewHosts', 'RemovedHosts', 'ChangedHosts', 'MacChanges') { @($result.$name).Count | Should -Be 0 -Because $name }
        $result.UnchangedCount | Should -Be 3
        $result.OutsideRangeCount | Should -Be 0
    }

    It 'compares the polluted v4.1 report without error' {
        $result = Compare-PSWScan -Previous (Import-PSWScanReport -Path $script:PollutedFile) -Current (New-TestReport -Hosts @((New-TestHost -IP '127.0.0.1' -Name 'localhost'), (New-TestHost -IP '127.0.0.2')))
        @($result.NewHosts | ForEach-Object { $_.IPAddress }) | Should -Be @('127.0.0.2')
        @($result.RemovedHosts).Count | Should -Be 0
        @($result.ChangedHosts).Count | Should -Be 0
    }

    It 'reports a port opened on a host that had none, and a closed one' {
        $before = New-TestReport -PortsScanned @(80, 3389) -Hosts @((New-TestHost -IP '10.0.0.1'), (New-TestHost -IP '10.0.0.2' -Ports 80))
        $after = New-TestReport -PortsScanned @(80, 3389) -Hosts @((New-TestHost -IP '10.0.0.1' -Ports 3389), (New-TestHost -IP '10.0.0.2' -Ports 3389))
        $result = Compare-PSWScan -Previous $before -Current $after
        @($result.ChangedHosts).Count | Should -Be 2
        $result.ChangedHosts[0].Changes | Should -Be @('Ports: opened 3389 (RDP)')
        $result.ChangedHosts[1].Changes | Should -Be @('Ports: opened 3389 (RDP); closed 80 (HTTP)')
        @($result.Notes).Count | Should -Be 0
    }

    It 'compares only ports that both scans checked, and says so' {
        $before = New-TestReport -PortsScanned @(22, 80) -Hosts @(New-TestHost -IP '10.0.0.1' -Ports 22)
        $after = New-TestReport -PortsScanned @(80, 5985) -Hosts @(New-TestHost -IP '10.0.0.1' -Ports 5985)
        $result = Compare-PSWScan -Previous $before -Current $after
        @($result.ChangedHosts).Count | Should -Be 0
        @($result.Notes).Count | Should -Be 1
    }

    It 'does not compare ports when one scan had none' {
        $before = New-TestReport -PortScan $false -Hosts @(New-TestHost -IP '10.0.0.1')
        $after = New-TestReport -PortsScanned @(80) -Hosts @(New-TestHost -IP '10.0.0.1' -Ports 80)
        $result = Compare-PSWScan -Previous $before -Current $after
        @($result.ChangedHosts).Count | Should -Be 0
        ($result.Notes -join ' ') | Should -Match 'port'
    }

    It 'reports a different name or share list, and ignores unknown values' {
        $before = New-TestReport -Hosts @(
            (New-TestHost -IP '10.0.0.1' -MAC 'AA-BB-CC-00-00-01' -Name 'old' -Shares 'a, b')
            (New-TestHost -IP '10.0.0.2' -MAC 'AA-BB-CC-00-00-02' -Name 'pc2')
            (New-TestHost -IP '10.0.0.3' -Name 'pc3.corp.local')
        )
        $after = New-TestReport -Hosts @(
            (New-TestHost -IP '10.0.0.1' -MAC 'AA-BB-CC-00-00-11' -Name 'new' -Shares 'b, c')
            (New-TestHost -IP '10.0.0.2')
            (New-TestHost -IP '10.0.0.3' -Name 'PC3')
        )
        $result = Compare-PSWScan -Previous $before -Current $after
        @($result.ChangedHosts).Count | Should -Be 1
        $result.ChangedHosts[0].IPAddress | Should -Be '10.0.0.1'
        $result.ChangedHosts[0].Changes | Should -Be @('Hostname: old -> new', 'Shares: added c; removed a', 'Different device? MAC was AA-BB-CC-00-00-01, now AA-BB-CC-00-00-11')
        @($result.MacChanges).Count | Should -Be 0 -Because 'the host is already listed as changed'
        $result.UnchangedCount | Should -Be 2
    }

    It 'reports shares that appeared or are gone when both scans looked for them' {
        $before = New-TestReport -PortsScanned @(445) -Hosts @((New-TestHost -IP '10.0.0.1'), (New-TestHost -IP '10.0.0.2' -Shares 'Old'))
        $after = New-TestReport -PortsScanned @(445) -Hosts @((New-TestHost -IP '10.0.0.1' -Shares 'Payroll'), (New-TestHost -IP '10.0.0.2'))
        $result = Compare-PSWScan -Previous $before -Current $after
        @($result.ChangedHosts | ForEach-Object { $_.Changes }) | Should -Be @('Shares: added Payroll', 'Shares: removed Old')
        @($result.Notes).Count | Should -Be 0
    }

    It 'does not compare shares when a scan <Case>, and says so' -ForEach @(@{ Case = 'did not look for them'; Flag = $false }, @{ Case = 'does not say whether it looked'; Flag = $null }) {
        $before = New-TestReport -ShareScan $Flag -PortsScanned @(445) -Hosts @(New-TestHost -IP '10.0.0.1')
        $after = New-TestReport -PortsScanned @(445) -Hosts @(New-TestHost -IP '10.0.0.1' -Shares 'Payroll')
        $result = Compare-PSWScan -Previous $before -Current $after
        @($result.ChangedHosts).Count | Should -Be 0
        @($result.Notes).Count | Should -Be 1
        $result.Notes[0] | Should -Match '[Ss]hares'
    }

    It 'a different MAC alone is listed on its own and is not a changed host' {
        $before = New-TestReport -Hosts @((New-TestHost -IP '10.0.0.1' -MAC 'AA-BB-CC-00-00-01' -Name 'phone'), (New-TestHost -IP '10.0.0.2' -MAC 'AA-BB-CC-00-00-02'))
        $after = New-TestReport -Hosts @((New-TestHost -IP '10.0.0.1' -MAC 'AA-BB-CC-00-00-11' -Name 'phone'), (New-TestHost -IP '10.0.0.2'))
        $result = Compare-PSWScan -Previous $before -Current $after
        @($result.ChangedHosts).Count | Should -Be 0
        @($result.MacChanges).Count | Should -Be 1
        $change = $result.MacChanges[0]
        ('{0}|{1}|{2}|{3}' -f $change.IPAddress, $change.Hostname, $change.Old, $change.New) | Should -Be '10.0.0.1|phone|AA-BB-CC-00-00-01|AA-BB-CC-00-00-11'
        Enable-PSWVirtualConsole
        Show-PSWComparison -Comparison $result
        $text = Get-PSWScreenText
        $text | Should -Match ' 0 changed'
        $text | Should -Match '(?m)^\[Other MAC\] 10\.0\.0\.1 \(phone\): AA-BB-CC-00-00-01 -> AA-BB-CC-00-00-11'
    }

    It 'a host outside the other range is neither new nor removed' {
        $before = New-TestReport -StartIP '10.0.0.1' -EndIP '10.0.0.100' -Hosts @((New-TestHost -IP '10.0.0.5'), (New-TestHost -IP '10.0.0.90'))
        $after = New-TestReport -StartIP '10.0.0.1' -EndIP '10.0.0.200' -Hosts @(New-TestHost -IP '10.0.0.150')
        $grown = Compare-PSWScan -Previous $before -Current $after
        @($grown.NewHosts).Count | Should -Be 0
        @($grown.RemovedHosts | ForEach-Object { $_.IPAddress }) | Should -Be @('10.0.0.5', '10.0.0.90')
        $grown.OutsideRangeCount | Should -Be 1
        $shrunk = Compare-PSWScan -Previous $after -Current $before
        @($shrunk.RemovedHosts).Count | Should -Be 0
        @($shrunk.NewHosts).Count | Should -Be 2
        $shrunk.OutsideRangeCount | Should -Be 1
    }

    It 'leaves out an address that the <Side> scan could not probe, and says so' -ForEach @(@{ Side = 'saved' }, @{ Side = 'current' }) {
        # .1 is in both; .2 and .3 only in the scan that could probe them; .9 could not be probed and nobody ever saw it.
        $less = New-TestReport -StartIP '10.0.0.1' -EndIP '10.0.0.99' -PortsScanned @(80) -Hosts @(New-TestHost -IP '10.0.0.1')
        $more = New-TestReport -StartIP '10.0.0.1' -EndIP '10.0.0.99' -PortsScanned @(80) -Hosts @((New-TestHost -IP '10.0.0.1'), (New-TestHost -IP '10.0.0.2'), (New-TestHost -IP '10.0.0.3'))
        $less.Unprobed = [long[]]@(167772162, 167772169)
        $scans = @{ Previous = $more; Current = $less }
        if ($Side -eq 'saved') { $scans = @{ Previous = $less; Current = $more } }
        $result = Compare-PSWScan @scans
        $lists = @{ saved = @($result.NewHosts); current = @($result.RemovedHosts) }
        @($lists[$Side] | ForEach-Object { $_.IPAddress }) | Should -Be @('10.0.0.3')
        (@($result.NewHosts).Count + @($result.RemovedHosts).Count) | Should -Be 1
        $result.UnchangedCount | Should -Be 1
        $result.OutsideRangeCount | Should -Be 0
        @($result.Notes) | Should -Be @('Not compared: 1 host that one of the scans could not probe.')
    }

    It 'knows whether two ranges have an address in common: <A> and <B>' -ForEach @(
        @{ A = '10.0.0.1-10.0.0.3'; B = '10.0.0.11-10.0.0.13'; Expected = $false }
        @{ A = '10.0.0.11-10.0.0.13'; B = '10.0.0.1-10.0.0.3'; Expected = $false }
        @{ A = '10.0.0.1-10.0.0.3'; B = '10.0.0.3-10.0.0.9'; Expected = $true }
        @{ A = '10.0.0.5-10.0.0.5'; B = '10.0.0.1-10.0.0.9'; Expected = $true }
        @{ A = '-'; B = '10.0.0.1-10.0.0.9'; Expected = $true }          # a report that does not say what it covered
    ) {
        $scans = @(foreach ($range in $A, $B) { New-TestReport -StartIP $range.Split('-')[0] -EndIP $range.Split('-')[1] })
        Test-PSWCommonRange -Previous $scans[0] -Current $scans[1] | Should -BeExactly $Expected
    }

    It 'compares with a scan that does not know which addresses it could not probe' {
        $before = New-TestReport -PortsScanned @(80) -Hosts @(New-TestHost -IP '10.0.0.1') | Select-Object -Property * -ExcludeProperty Unprobed
        $result = Compare-PSWScan -Previous $before -Current (New-TestReport -PortsScanned @(80))
        @($result.RemovedHosts).Count | Should -Be 1
        @($result.Notes).Count | Should -Be 0
    }

    It 'warns when the <Side> scan was stopped early' -ForEach @(@{ Side = 'saved' }, @{ Side = 'current' }) {
        $before = New-TestReport -PortsScanned @(80)
        $after = New-TestReport -PortsScanned @(80)
        if ($Side -eq 'saved') { $before.Completed = $false } else { $after.Completed = $false }
        $notes = @((Compare-PSWScan -Previous $before -Current $after).Notes)
        $notes.Count | Should -Be 1
        $notes[0] | Should -Match "The $Side scan was stopped early"
    }

    It 'handles empty scans' {
        $result = Compare-PSWScan -Previous (New-TestReport) -Current (New-TestReport)
        $result.UnchangedCount | Should -Be 0
        (@($result.NewHosts).Count + @($result.RemovedHosts).Count) | Should -Be 0
    }

    It 'the screen lists every new, removed and changed host at width <Width>' -ForEach @(@{ Width = 60 }, @{ Width = 120 }) {
        Enable-PSWVirtualConsole -Width $Width
        $before = New-TestReport -StartIP '10.0.0.1' -EndIP '10.0.0.99' -PortsScanned @(80) -Hosts (@(1..20 | ForEach-Object { New-TestHost -IP "10.0.0.$_" }) + @(New-TestHost -IP '10.0.0.50' -Name 'gone'))
        $after = New-TestReport -StartIP '10.0.0.1' -EndIP '10.0.0.200' -PortsScanned @(80, 443) -Hosts (@(1..20 | ForEach-Object { New-TestHost -IP "10.0.0.$_" -Ports 80 }) + @((New-TestHost -IP '10.0.0.60' -Name 'fresh'), (New-TestHost -IP '10.0.0.150')))
        Show-PSWComparison -Comparison (Compare-PSWScan -Previous $before -Current $after) | Should -BeNullOrEmpty
        $text = Get-PSWScreenText
        ($text -replace '\s+', ' ') | Should -Match '1 new, 1 removed, 20 changed, 0 unchanged'
        $text | Should -Match '(?m)^\[New\] 10\.0\.0\.60 \(fresh\)'
        $text | Should -Match '(?m)^\[Removed\] 10\.0\.0\.50 \(gone\)'
        foreach ($i in 1..20) { $text | Should -Match "(?m)^\[Changed\] 10\.0\.0\.$i\s" }
        # The numbers are the last thing on the screen.
        (@(Get-PSWScreenLines)[-2..-1] -join ' ') | Should -Match 'Compared with the saved scan: 1 new, .* 0 unchanged\s*$'
        [regex]::Matches($text, 'opened 80 \(HTTP\)').Count | Should -Be 20
        ($text -replace '\W+', ' ') | Should -Match '1 host outside'
        Assert-PSWScreenWidth
    }

    It 'the screen says when nothing changed' {
        Enable-PSWVirtualConsole
        Show-PSWComparison -Comparison (Compare-PSWScan -Previous (New-TestReport -Hosts @(New-TestHost -IP '10.0.0.1')) -Current (New-TestReport -Hosts @(New-TestHost -IP '10.0.0.1')))
        (Get-PSWScreenText) | Should -Match '0 new, 0 removed, 0 changed, 1 unchanged'
    }
}

Describe 'Filter' {
    BeforeAll {
        $script:Hosts = @(
            (New-TestHost -IP '10.0.0.1' -Ports 80, 443 -Name 'web1' -Type 'Web Server')
            (New-TestHost -IP '10.0.0.2' -Ports 8080 -Name 'web2' -Type 'Linux Server')
            (New-TestHost -IP '10.0.0.3' -Name 'pc[1' -Type 'Windows PC')
        )
        function Get-Address { param($Hosts) return (@($Hosts | Where-Object { $_ } | ForEach-Object { $_.IPAddress }) -join ',') }
    }

    It 'filters by type, port and name, alone or combined' {
        Get-Address (Select-PSWHost -Hosts $script:Hosts) | Should -Be '10.0.0.1,10.0.0.2,10.0.0.3'
        Get-Address (Select-PSWHost -Hosts $script:Hosts -DeviceType 'server') | Should -Be '10.0.0.1,10.0.0.2'
        Get-Address (Select-PSWHost -Hosts $script:Hosts -Port 80) | Should -Be '10.0.0.1'
        Get-Address (Select-PSWHost -Hosts $script:Hosts -Hostname '^web\d$') | Should -Be '10.0.0.1,10.0.0.2'
        Get-Address (Select-PSWHost -Hosts $script:Hosts -DeviceType 'Linux' -Port 80) | Should -Be ''
    }

    It 'takes an invalid pattern literally' {
        Get-Address (Select-PSWHost -Hosts $script:Hosts -Hostname 'pc[') | Should -Be '10.0.0.3'
        Get-Address (Select-PSWHost -Hosts $script:Hosts -DeviceType '(') | Should -Be ''
    }

    It 'accepts nothing' {
        @(Select-PSWHost -Hosts $null -Port 80).Count | Should -Be 0
        @(Select-PSWHost -Hosts @() -Hostname 'x').Count | Should -Be 0
    }
}

Describe 'Settings file' {
    BeforeEach { $script:Folder = New-TestFolder; $script:File = Join-Path $script:Folder 'config.json' }
    AfterEach { Remove-Item -LiteralPath $script:Folder -Recurse -Force -ErrorAction SilentlyContinue }

    It 'keeps values and types over save and load, ports: <Text>' -ForEach @(@{ Text = '' }, @{ Text = '8080' }, @{ Text = '22,3306,8080' }) {
        $settings = New-TestSettings
        $settings.CustomPorts = @($Text -split ',' | Where-Object { $_ } | ForEach-Object { [int]$_ })
        $settings.ExportPath = $script:Folder
        $settings.Timeout = 750
        $settings.ExportJSON = $true
        $settings['LastScan'] = @(New-TestHost -IP '10.0.0.1')
        $path = Join-Path (Join-Path $script:Folder 'new') 'my config.json'
        Save-PSWConfig -Settings $settings -Path $path | Should -BeNullOrEmpty
        [System.IO.File]::ReadAllText($path) | Should -Not -Match 'LastScan'
        $loaded = Read-PSWConfig -Path $path
        @($loaded.Warnings).Count | Should -Be 0
        $loaded.Settings | Should -BeOfType [hashtable]
        foreach ($key in 'StartIP', 'EndIP', 'Timeout', 'ThreadCount', 'ScanPorts', 'DiscoverShares', 'VulnerabilityScan', 'ExportResults', 'ExportJSON', 'ExportPath', 'ScanProfile') {
            $loaded.Settings[$key] | Should -BeExactly $settings[$key] -Because $key
            $loaded.Settings[$key].GetType() | Should -Be $settings[$key].GetType() -Because $key
        }
        ($loaded.Settings.CustomPorts -is [int[]]) | Should -BeTrue
        ($loaded.Settings.CustomPorts -join ',') | Should -Be $Text
        $loaded.Settings.ContainsKey('LastScan') | Should -BeFalse
        # The service names must survive: PowerShell 7 reads JSON numbers as [long].
        foreach ($port in $loaded.Settings.CustomPorts) { Get-PSWServiceName -Port $port | Should -Not -Be 'Unknown' }
    }

    It 'reads a v4.1 file without complaint: file name becomes its folder, transient keys are dropped, a stale profile name becomes Custom' {
        $old = @{ StartIP = '10.1.1.1'; EndIP = '10.1.1.50'; Timeout = 500; ThreadCount = 50; ScanPorts = $true; DiscoverShares = $true; VulnerabilityScan = $true
            ExportPath = (Join-Path $script:Folder 'NetworkScan_20260101_120000.csv'); ScanProfile = 'Full'; ScanRange = 'x'; LastScanResults = $null; CustomPorts = @(22, 80) }
        [System.IO.File]::WriteAllText($script:File, (ConvertTo-Json -InputObject $old))
        $loaded = Read-PSWConfig -Path $script:File
        $loaded.Settings.StartIP | Should -Be '10.1.1.1'
        $loaded.Settings.EndIP | Should -Be '10.1.1.50'
        $loaded.Settings.ExportPath | Should -Be $script:Folder
        $loaded.Settings.ScanProfile | Should -Be 'Custom'
        foreach ($key in 'ScanRange', 'LastScanResults', 'ExportJSON') { $loaded.Settings.ContainsKey($key) | Should -BeFalse -Because $key }
        @($loaded.Warnings).Count | Should -Be 0
    }

    It 'keeps the name of an unmodified profile' {
        foreach ($name in 'Quick', 'Full', 'Security') {
            $settings = New-TestSettings
            $chosen = Get-PSWScanProfile -Name $name
            foreach ($key in @($chosen.Keys)) { if ($settings.ContainsKey($key)) { $settings[$key] = $chosen[$key] } }
            $settings.ScanProfile = $name
            Save-PSWConfig -Settings $settings -Path $script:File
            (Read-PSWConfig -Path $script:File).Settings.ScanProfile | Should -Be $name
        }
    }

    It 'replaces values that are out of range or of the wrong type by the default, naming each of them' {
        [System.IO.File]::WriteAllText($script:File, '{"StartIP": "10.0.0.1", "EndIP": "10.0.0.300", "Timeout": 50, "ThreadCount": 5000, "ScanPorts": "false", "DiscoverShares": false, "CustomPorts": "80,99999", "ExportJSON": 1, "ScanProfile": "Turbo"}')
        $loaded = Read-PSWConfig -Path $script:File
        $loaded.Settings.Timeout | Should -Be 300
        $loaded.Settings.ThreadCount | Should -Be 128
        $loaded.Settings.ScanPorts | Should -BeExactly $true
        $loaded.Settings.DiscoverShares | Should -BeExactly $false
        $loaded.Settings.ExportJSON | Should -BeExactly $false
        @($loaded.Settings.CustomPorts).Count | Should -Be 0
        $loaded.Settings.ScanProfile | Should -Be 'Custom'
        $loaded.Settings.ContainsKey('StartIP') | Should -BeFalse
        $loaded.Settings.ContainsKey('EndIP') | Should -BeFalse
        foreach ($word in 'EndIP', 'Timeout', 'ThreadCount', 'ScanPorts', 'ExportJSON', 'CustomPorts') { @($loaded.Warnings | Where-Object { $_ -match $word }).Count | Should -Be 1 -Because $word }
        ($loaded.Warnings -join ' ') | Should -Not -Match 'DiscoverShares'
    }

    It 'accepts a single port that is not in a list' {
        [System.IO.File]::WriteAllText($script:File, '{"CustomPorts": 443}')
        $loaded = Read-PSWConfig -Path $script:File
        ($loaded.Settings.CustomPorts -is [int[]]) | Should -BeTrue
        ($loaded.Settings.CustomPorts -join ',') | Should -Be '443'
        @($loaded.Warnings).Count | Should -Be 0
    }

    It 'takes only full four-part addresses: <Address>' -ForEach @(@{ Address = '1' }, @{ Address = '10.1' }, @{ Address = '010.0.0.1' }, @{ Address = '0x0A.0.0.1' }) {
        [System.IO.File]::WriteAllText($script:File, ('{"StartIP": "' + $Address + '", "EndIP": "10.0.0.9", "Timeout": 400}'))
        $loaded = Read-PSWConfig -Path $script:File
        $loaded.Settings.ContainsKey('StartIP') | Should -BeFalse
        $loaded.Settings.Timeout | Should -Be 400
        @($loaded.Warnings).Count | Should -Be 1
    }

    It 'a wrong file gives one friendly sentence: <Case>' -ForEach @(
        @{ Case = 'missing'; Content = $null; Message = '*not found*' }
        @{ Case = 'not JSON'; Content = '{"Timeout": '; Message = '*not valid JSON*' }
        @{ Case = 'a scan report'; Content = '{"ScanMetadata": {}, "Hosts": []}'; Message = '*not a PowerSweep settings file*' }
    ) {
        if ($null -ne $Content) { [System.IO.File]::WriteAllText($script:File, $Content) }
        { Read-PSWConfig -Path $script:File } | Should -Throw $Message
    }

    It 'says why the settings cannot be saved' {
        [System.IO.File]::WriteAllText($script:File, 'x')
        { Save-PSWConfig -Settings (New-TestSettings) -Path (Join-Path $script:File 'sub.json') } | Should -Throw '*Cannot save*'
    }

    It 'the default path is .powersweep/config.json in the home folder' {
        Get-PSWDefaultConfigPath | Should -Match '^.+[\\/]\.powersweep[\\/]config\.json$'
        [System.IO.Path]::IsPathRooted((Get-PSWDefaultConfigPath)) | Should -BeTrue
    }
}

Describe 'ConvertFrom-PSWArgument' {
    It 'reads names in any case, values, lists, colons and switches' {
        $result = ConvertFrom-PSWArgument -Arguments '-nomenu', '-RANGE', '10.0.0.1-10.0.0.9', '-Ports', @(22, '8000-8010'), '-TimeoutMs', 400, '-OutFolder:C:\My Scans', '-Json:', $true, '-Csv:$false', '-Compare:', 'Latest'
        $result.Error | Should -BeNullOrEmpty
        $result.Values.Count | Should -Be 8
        $result.Values.NoMenu | Should -BeTrue
        $result.Values.Range | Should -BeExactly '10.0.0.1-10.0.0.9'
        $result.Values.Ports | Should -BeExactly '22,8000-8010'
        $result.Values.TimeoutMs | Should -BeExactly '400'
        $result.Values.OutFolder | Should -BeExactly 'C:\My Scans'
        $result.Values.Json | Should -BeTrue
        $result.Values.Csv | Should -BeFalse
        $result.Values.Compare | Should -BeExactly 'Latest'
    }

    It 'takes nothing at all: <Case>' -ForEach @(@{ Case = 'null'; Value = $null }, @{ Case = 'an empty list'; Value = @() }) {
        $result = ConvertFrom-PSWArgument -Arguments $Value
        $result.Error | Should -BeNullOrEmpty
        $result.Values.Count | Should -Be 0
    }

    It 'takes a real boolean after a switch as its value, and nothing else' {
        $result = ConvertFrom-PSWArgument -Arguments '-NoMenu', $true, '-Json', $false, '-Csv', '-AlertOnChange'
        $result.Error | Should -BeNullOrEmpty
        $result.Values.NoMenu | Should -BeExactly $true
        $result.Values.Json | Should -BeExactly $false
        $result.Values.Csv | Should -BeExactly $true
        $result.Values.AlertOnChange | Should -BeExactly $true
        (ConvertFrom-PSWArgument -Arguments '-Json', 'False').Error | Should -BeLike "'False' does not belong to a parameter."
        (ConvertFrom-PSWArgument -Arguments '-Json', $false, $true).Error | Should -BeLike "'True' does not belong to a parameter."
    }

    It 'understands the long dash of a word processor' {
        (ConvertFrom-PSWArgument -Arguments ([string][char]0x2013 + 'NoMenu')).Values.NoMenu | Should -BeTrue
    }

    It 'says what is wrong: <Text>' -ForEach @(
        @{ Text = '-NoMenuu'; Message = "'-NoMenuu' is not a parameter*-NoMenu*" }
        @{ Text = '-Range'; Message = '-Range needs a value.' }
        @{ Text = '-Range|-Json'; Message = '-Range needs a value.' }
        @{ Text = '10.0.0.1'; Message = "'10.0.0.1' does not belong to a parameter." }
        @{ Text = '-Ports|22|80'; Message = "'80' does not belong to a parameter." }
        @{ Text = '-Json|-json'; Message = '-Json was given twice.' }
        @{ Text = '-Json:maybe'; Message = "-Json 'maybe' is not usable*" }
        @{ Text = '-Range10.0.0.1'; Message = "'-Range10.0.0.1' is not a parameter*" }
    ) {
        (ConvertFrom-PSWArgument -Arguments $Text.Split('|')).Error | Should -BeLike $Message
    }
}

Describe 'Test-PSWOneCommandProcess' {
    It '<Expected> for: powershell <Line>' -ForEach @(
        @{ Expected = $true; Line = '-NoProfile -ExecutionPolicy Bypass -File powersweep.ps1 -NoMenu' }
        @{ Expected = $true; Line = '-ep bypass -f powersweep.ps1 -NoExit' }          # that -NoExit belongs to the script
        @{ Expected = $true; Line = '-NoProfile -Command iex' }
        @{ Expected = $true; Line = '-w hidden -c iex' }
        @{ Expected = $true; Line = '/NonInteractive /c iex' }
        @{ Expected = $true; Line = '-EncodedCommand aQBlAHgA' }
        @{ Expected = $true; Line = '-enc aQBlAHgA -NoProfile' }
        @{ Expected = $true; Line = 'powersweep.ps1 -NoMenu' }
        @{ Expected = $false; Line = '' }
        @{ Expected = $false; Line = '-NoLogo -NoProfile' }
        @{ Expected = $false; Line = '-ExecutionPolicy Bypass' }
        @{ Expected = $false; Line = '-NonInteractive' }
        @{ Expected = $false; Line = '-NoExit -File powersweep.ps1' }
        @{ Expected = $false; Line = '-noe -c iex' }
        @{ Expected = $false; Line = '-enc aQBlAHgA -NoExit' }
        @{ Expected = $false; Line = '-Command -' }
        @{ Expected = $false; Line = '-File -' }
        @{ Expected = $false; Line = '-' }
        @{ Expected = $false; Line = '-WorkingDirectory C:\Scans' }
    ) {
        Test-PSWOneCommandProcess -ProcessArguments (@('powershell.exe') + @($Line -split ' ' -ne '')) | Should -Be $Expected
    }

    It 'a process without any arguments is a prompt' {
        Test-PSWOneCommandProcess -ProcessArguments @() | Should -BeFalse
    }
}

Describe 'Exit-PSWRun' {
    It 'only sets LASTEXITCODE when a caller has more to do, as this test has' {
        $global:LASTEXITCODE = 0
        Exit-PSWRun -Code 2
        $global:LASTEXITCODE | Should -Be 2
        $global:LASTEXITCODE = 0
    }
}
