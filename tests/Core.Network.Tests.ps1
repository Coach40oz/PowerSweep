# IPv4 math, local network detection, neighbor (ARP) table and device types (the network part of the shared core).
# No test here sends traffic or depends on the adapters of the machine it runs on.
# tests/data/subnets.csv: reference values from Python's ipaddress module.
# tests/data/device-types.csv: 193 development and 135 holdout cases. Accept = labels that are right for the device,
# Weak = labels that are true but say little.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:DataFolder = Join-Path $PSScriptRoot 'data'

    # The box itself belongs to the console part. Here only its content matters.
    $script:Override = @{
        'Write-PSWBox'     = { param($Title, $Lines, $BorderColor, $TitleColor, $TextColor, [switch]$Center) $global:PSWTestBox = @{ Title = $Title; Lines = @($Lines) } }
        'Test-PSWWindows'  = { return $true }
        'Get-PSWLayoutWidth' = { return [math]::Max(39, [math]::Min((Get-PSWConsoleWidth) - 1, 110)) }
        'Format-PSWText'   = { param([string]$Text, [int]$Width) if ($Text.Length -gt $Width) { return $Text.Substring(0, $Width - 2) + '..' }; return $Text.PadRight($Width) }
    }
    . (Get-PSWFunctionBlock -Script core -Override $script:Override)

    function New-TestCandidate {
        param([string]$Name, [string]$Type, [string]$IPAddress, [int]$PrefixLength, [string]$Gateway = '', [string]$MacAddress = '00-11-22-33-44-55')
        [pscustomobject]@{
            Name = $Name; Description = "$Name adapter"; Type = $Type; IPAddress = $IPAddress; PrefixLength = $PrefixLength
            Gateway = $Gateway; DnsServers = @('9.9.9.9', '1.1.1.1'); MacAddress = $MacAddress
        }
    }
}

AfterAll {
    Remove-Variable -Name PSWTestBox, PSWTestNeighbors, PSWTestArp -Scope Global -ErrorAction SilentlyContinue
}

Describe 'IPv4 numbers' {
    It 'converts <Text> to <Number> and back' -ForEach @(
        @{ Text = '0.0.0.0'; Number = 0 }
        @{ Text = '1.2.3.4'; Number = 16909060 }
        @{ Text = '127.255.255.255'; Number = 2147483647 }
        @{ Text = '128.0.0.0'; Number = 2147483648 }
        @{ Text = '192.168.1.1'; Number = 3232235777 }
        @{ Text = '255.255.255.255'; Number = 4294967295 }
    ) {
        $result = ConvertTo-PSWIPNumber -Address $Text
        $result | Should -BeOfType [long]
        $result | Should -Be $Number
        ConvertFrom-PSWIPNumber -Number $Number | Should -BeExactly $Text
    }

    It 'ignores spaces and line ends around the address' {
        ConvertTo-PSWIPNumber -Address "  192.168.1.1`t`r`n" | Should -Be 3232235777
    }

    It 'rejects <_>' -ForEach @(
        '1', '192.168.1', '192.168.1.1.1', '192.168.1.256', '256.1.1.1', '1234.1.1.1', '192.168.001.010', '010.1.1.1', '192.168.1.00', '0x7f.0.0.1',
        '3232235777', '192.168.1.1/24', '192.168.1.1-50', '192.168.1.1:80', '192.168.1.1.', '192..1.1', '192.168. 1.1', '-1.2.3.4', '+1.2.3.4',
        '1.2.3.1e0', '192,168,1,1', '::1', '::ffff:192.168.1.1', 'fe80::1', 'router.local', '99999999999.1.1.1'
    ) {
        ConvertTo-PSWIPNumber -Address $_ | Should -BeNullOrEmpty
    }

    It 'rejects nothing, blanks, digits of other scripts and hidden characters' {
        foreach ($text in $null, '', '   ', ("192.168.1.{0}" -f [char]0x0663), "192.168.1.1$([char]0)", "192.168.1.1`n2") {
            ConvertTo-PSWIPNumber -Address $text | Should -BeNullOrEmpty
        }
    }
}

Describe 'Get-PSWSubnet' {
    It 'matches all reference values' {
        $cases = @(Import-Csv -LiteralPath (Join-Path $script:DataFolder 'subnets.csv'))
        $cases.Count | Should -BeGreaterThan 250
        @($cases | Group-Object PrefixLength).Count | Should -Be 33
        $bad = foreach ($c in $cases) {
            $s = Get-PSWSubnet -Address $c.Address -PrefixLength $c.PrefixLength
            $got = $s.PrefixLength, $s.Mask, $s.Network, $s.Broadcast, $s.FirstHost, $s.LastHost, $s.HostCount -join ' '
            $want = $c.PrefixLength, $c.Mask, $c.Network, $c.Broadcast, $c.FirstHost, $c.LastHost, $c.HostCount -join ' '
            if ($got -cne $want) { "$($c.Address)/$($c.PrefixLength): $got" }
        }
        $bad | Should -BeNullOrEmpty
    }

    It 'treats both addresses of a /31 and the address of a /32 as hosts' {
        $pair = Get-PSWSubnet -Address '10.99.0.5' -PrefixLength 31
        "$($pair.FirstHost) $($pair.LastHost) $($pair.HostCount)" | Should -BeExactly '10.99.0.4 10.99.0.5 2'
        $single = Get-PSWSubnet -Address '10.200.0.17' -PrefixLength 32
        "$($single.FirstHost) $($single.LastHost) $($single.HostCount)" | Should -BeExactly '10.200.0.17 10.200.0.17 1'
        $single.HostCount | Should -BeOfType [long]
    }

    It 'has no answer for text that is not an address' {
        Get-PSWSubnet -Address '192.168.1' -PrefixLength 24 | Should -BeNullOrEmpty
    }
}

Describe 'Resolve-PSWScanRange' {
    It 'reads "<Start>" "<End>" as <First> - <Last> (<Count>)' -ForEach @(
        @{ Start = '192.168.1.1'; End = '192.168.1.254'; First = '192.168.1.1'; Last = '192.168.1.254'; Count = 254 }
        @{ Start = ' 10.0.0.1 '; End = "10.0.0.9`t"; First = '10.0.0.1'; Last = '10.0.0.9'; Count = 9 }
        @{ Start = '10.0.0.5'; End = ''; First = '10.0.0.5'; Last = '10.0.0.5'; Count = 1 }
        @{ Start = '10.0.0.5-10.0.0.9'; End = ''; First = '10.0.0.5'; Last = '10.0.0.9'; Count = 5 }
        @{ Start = ' 10.0.0.5 - 10.0.0.9 '; End = ''; First = '10.0.0.5'; Last = '10.0.0.9'; Count = 5 }
        @{ Start = '192.168.1.0/24'; End = ''; First = '192.168.1.1'; Last = '192.168.1.254'; Count = 254 }
        @{ Start = '192.168.1.77 / 24'; End = ''; First = '192.168.1.1'; Last = '192.168.1.254'; Count = 254 }
        @{ Start = '10.0.0.4/31'; End = ''; First = '10.0.0.4'; Last = '10.0.0.5'; Count = 2 }
        @{ Start = '10.0.0.4/32'; End = ''; First = '10.0.0.4'; Last = '10.0.0.4'; Count = 1 }
        @{ Start = '0.0.0.0'; End = '255.255.255.255'; First = '0.0.0.0'; Last = '255.255.255.255'; Count = 4294967296 }
    ) {
        $r = Resolve-PSWScanRange -Start $Start -End $End
        $r.IsValid | Should -BeTrue
        $r.Error | Should -BeExactly ''
        $r.Note | Should -BeExactly ''
        "$($r.StartIP) $($r.EndIP) $($r.Count)" | Should -BeExactly "$First $Last $Count"
        $r.First | Should -Be (ConvertTo-PSWIPNumber -Address $First)
        $r.Last | Should -Be (ConvertTo-PSWIPNumber -Address $Last)
        $r.Count | Should -BeOfType [long]
    }

    It 'completes an end that is only the last number: <Start> <End>' -ForEach @(
        @{ Start = '192.168.1.10-50'; End = '' }, @{ Start = '192.168.1.10 - 50'; End = '' }, @{ Start = '192.168.1.10'; End = '50' }
    ) {
        $r = Resolve-PSWScanRange -Start $Start -End $End
        "$($r.StartIP) $($r.EndIP) $($r.Count)" | Should -BeExactly '192.168.1.10 192.168.1.50 41'
    }

    It 'swaps a reversed range and says so' {
        foreach ($r in @((Resolve-PSWScanRange -Start '10.0.0.9' -End '10.0.0.5'), (Resolve-PSWScanRange -Start '10.0.0.9-10.0.0.5'))) {
            $r.IsValid | Should -BeTrue
            "$($r.StartIP) $($r.EndIP) $($r.Count)" | Should -BeExactly '10.0.0.5 10.0.0.9 5'
            $r.Note | Should -Match 'swapped'
        }
    }

    It 'rejects "<Start>" "<End>" with one sentence naming <Named>' -ForEach @(
        @{ Start = 'abc'; End = '192.168.1.20'; Named = 'abc' }
        @{ Start = '192.168.1.1'; End = '192.168.1'; Named = '192.168.1' }
        @{ Start = '192.168.1'; End = ''; Named = '192.168.1' }
        @{ Start = '192.168.1.0/33'; End = ''; Named = '192.168.1.0/33' }
        @{ Start = '192.168.1.0/'; End = ''; Named = '192.168.1.0/' }
        @{ Start = '192.168.1/24'; End = ''; Named = '192.168.1/24' }
        @{ Start = '192.168.1.0/255.255.255.0'; End = ''; Named = '192.168.1.0/255.255.255.0' }
        @{ Start = '192.168.1.0/24'; End = '192.168.1.20'; Named = '192.168.1.0/24' }
        @{ Start = '192.168.1.1-500'; End = ''; Named = '192.168.1.500' }
        @{ Start = '50-192.168.1.1'; End = ''; Named = '50' }
        @{ Start = '192.168.1.1-'; End = ''; Named = '192.168.1.1-' }
        @{ Start = '10.0.0.1-10.0.0.5-10.0.0.9'; End = ''; Named = '10.0.0.5-10.0.0.9' }
        @{ Start = 'my-server'; End = ''; Named = 'my' }
    ) {
        $r = Resolve-PSWScanRange -Start $Start -End $End
        $r.IsValid | Should -BeFalse
        $r.Error | Should -Match ([regex]::Escape("'$Named'"))
        $r.Error | Should -Match '^[^\r\n]+\.$'
        "$($r.StartIP)|$($r.EndIP)|$($r.Count)" | Should -BeExactly '||0'
    }

    It 'survives missing input' {
        foreach ($r in @((Resolve-PSWScanRange -Start $null), (Resolve-PSWScanRange -Start '' -End ''), (Resolve-PSWScanRange -Start '' -End '10.0.0.1'))) {
            $r.IsValid | Should -BeFalse
            $r.Error | Should -Not -BeNullOrEmpty
        }
    }
}

Describe 'Select-PSWInterface' {
    It 'returns nothing without candidates' {
        @(Select-PSWInterface -Candidates $null).Count | Should -Be 0
        @(Select-PSWInterface -Candidates @() -PreferredAddress '10.0.0.1').Count | Should -Be 0
    }

    It 'prefers <Best>: <Because>' -ForEach @(
        @{ Because = 'a point-to-point VPN owns the default route'; Best = 'Wi-Fi'; Route = '10.200.0.17'
            List = @(@('Corp VPN', 'Ppp', '10.200.0.17', 32, ''), @('Wi-Fi', 'Wireless80211', '192.168.1.50', 24, '192.168.1.1')) }
        @{ Because = 'a tunnel with a /24 owns the default route'; Best = 'Ethernet'; Route = '10.8.0.2'
            List = @(@('wg0', '53', '10.8.0.2', 24, ''), @('Ethernet', 'Ethernet', '192.168.1.50', 24, '192.168.1.1')) }
        @{ Because = 'the VPN adapter pretends to be Ethernet but has no gateway'; Best = 'Ethernet'; Route = '10.8.0.6'
            List = @(@('OpenVPN TAP', 'Ethernet', '10.8.0.6', 24, ''), @('Ethernet', 'Ethernet', '192.168.1.50', 24, '192.168.1.1')) }
        @{ Because = 'a full-tunnel VPN looks like an Ethernet card with a gateway'; Best = 'Wi-Fi'; Route = '10.9.0.6'
            List = @(@('Cisco AnyConnect Virtual Miniport Adapter', 'Ethernet', '10.9.0.6', 20, '10.9.0.1'), @('Wi-Fi', 'Wireless80211', '192.168.1.50', 24, '192.168.1.1')) }
        @{ Because = 'the VPN is the only network'; Best = 'PANGP Virtual Ethernet Adapter'; Route = '10.9.0.6'
            List = @(@('Bluetooth', 'Ethernet', '169.254.3.4', 16, ''), @('PANGP Virtual Ethernet Adapter', 'Ethernet', '10.9.0.6', 20, '10.9.0.1')) }
        @{ Because = 'virtual switches have no gateway'; Best = 'Ethernet'; Route = '10.20.30.40'
            List = @(@('vEthernet', 'Ethernet', '172.29.0.1', 20, ''), @('Host-Only', 'Ethernet', '192.168.56.1', 24, ''), @('Ethernet', 'Ethernet', '10.20.30.40', 16, '10.20.0.1')) }
        @{ Because = 'the default route breaks a tie'; Best = 'Ethernet'; Route = '192.168.1.50'
            List = @(@('Wi-Fi', 'Wireless80211', '192.168.1.60', 24, '192.168.1.1'), @('Ethernet', 'Ethernet', '192.168.1.50', 24, '192.168.1.1')) }
        @{ Because = 'without a route ties keep their order'; Best = 'Wi-Fi'; Route = ''
            List = @(@('Wi-Fi', 'Wireless80211', '192.168.1.60', 24, '192.168.1.1'), @('Ethernet', 'Ethernet', '192.168.1.50', 24, '192.168.1.1')) }
        @{ Because = 'a self-assigned address loses even to a VPN'; Best = 'Corp VPN'; Route = ''
            List = @(@('Ethernet', 'Ethernet', '169.254.10.20', 16, ''), @('Corp VPN', 'Ppp', '10.200.0.17', 32, '')) }
        @{ Because = 'the VPN adapter pretends to be Ethernet and has everything but a network'; Best = 'Ethernet'; Route = '10.8.0.6'
            List = @(@('Tunnel', 'Ethernet', '10.8.0.6', 32, '10.8.0.1'), @('Ethernet', 'Ethernet', '192.168.1.50', 24, '')) }
        @{ Because = 'it is the only one, although it has no gateway'; Best = 'Ethernet'; Route = ''
            List = @(, @('Ethernet', 'Ethernet', '192.168.50.10', 24, '')) }
    ) {
        $candidates = @(foreach ($c in $List) { New-TestCandidate $c[0] $c[1] $c[2] $c[3] $c[4] })
        $sorted = @(Select-PSWInterface -Candidates $candidates -PreferredAddress $Route)
        $sorted.Count | Should -Be $candidates.Count
        $sorted[0].Name | Should -BeExactly $Best
        ($sorted[0].PSObject.Properties.Name -join ',') | Should -BeExactly ($candidates[0].PSObject.Properties.Name -join ',')
    }
}

Describe 'Get-PSWNetworkInfo' {
    BeforeAll {
        # The route lookup must not decide a test on the machine that runs it.
        function Get-PSWPreferredSourceAddress { return '' }
    }

    It 'has the property list the other tests rely on' {
        function Get-PSWInterfaceCandidate { New-TestCandidate 'Ethernet' 'Ethernet' '192.168.1.50' 24 '192.168.1.1' }
        $info = Get-PSWNetworkInfo
        $fake = New-PSWFakeNetworkInfo
        ($info.PSObject.Properties.Name -join ',') | Should -BeExactly ($fake.PSObject.Properties.Name -join ',')
        ($info.LocalNetworks[0].PSObject.Properties.Name -join ',') | Should -BeExactly ($fake.LocalNetworks[0].PSObject.Properties.Name -join ',')
        foreach ($name in 'IPAddress', 'PrefixLength', 'SubnetMask', 'Gateway', 'Network', 'Broadcast', 'FirstIP', 'LastIP', 'HostCount') {
            $info.$name | Should -Be $fake.$name -Because $name
        }
        $info.InterfaceName | Should -BeExactly 'Ethernet'
        $info.InterfaceDescription | Should -BeExactly 'Ethernet adapter'
        ($info.DnsServers -join ',') | Should -BeExactly '9.9.9.9,1.1.1.1'
        $info.ComputerName | Should -BeExactly ([Environment]::MachineName)
        , $info.OtherNetworks | Should -BeOfType [array]
        $info.OtherNetworks.Count | Should -Be 0
    }

    It 'is nothing without an active interface' {
        function Get-PSWInterfaceCandidate { }
        Get-PSWNetworkInfo | Should -BeNullOrEmpty
    }

    It 'describes every network of a multi-homed machine' {
        function Get-PSWInterfaceCandidate {
            New-TestCandidate 'OpenVPN' '53' '10.8.0.6' 24 '' ''
            New-TestCandidate 'Ethernet' 'Ethernet' '192.168.1.50' 24 '192.168.1.1' '00-00-00-00-00-05'
            New-TestCandidate 'Ethernet' 'Ethernet' '10.10.10.5' 16 '192.168.1.1' '00-00-00-00-00-05'
            New-TestCandidate 'Corp VPN' 'Ppp' '10.200.0.17' 32
        }
        $info = Get-PSWNetworkInfo
        $info.IPAddress | Should -BeExactly '192.168.1.50'
        ($info.OtherNetworks -join '; ') | Should -BeExactly '10.10.10.5/16 (Ethernet); 10.8.0.6/24 (OpenVPN); 10.200.0.17/32 (Corp VPN)'
        $info.LocalNetworks.Count | Should -Be 4
        $vpn = @($info.LocalNetworks | Where-Object { $_.IPAddress -eq '10.8.0.6' })[0]
        $vpn.MacAddress | Should -BeExactly ''
        $vpn.First | Should -BeOfType [long]
        "$(ConvertFrom-PSWIPNumber $vpn.First) $(ConvertFrom-PSWIPNumber $vpn.Last)" | Should -BeExactly '10.8.0.1 10.8.0.254'
    }

    It 'uses the default route to choose between two equal adapters' {
        function Get-PSWPreferredSourceAddress { return '192.168.1.50' }
        function Get-PSWInterfaceCandidate {
            New-TestCandidate 'Wi-Fi' 'Wireless80211' '192.168.1.60' 24 '192.168.1.1'
            New-TestCandidate 'Ethernet' 'Ethernet' '192.168.1.50' 24 '192.168.1.1'
        }
        (Get-PSWNetworkInfo).InterfaceName | Should -BeExactly 'Ethernet'
    }

    It 'gives <First> - <Last> for <IP>/<Prefix> without a gateway' -ForEach @(
        @{ IP = '192.168.50.10'; Prefix = 24; First = '192.168.50.1'; Last = '192.168.50.254'; Count = 254 }
        @{ IP = '169.254.10.20'; Prefix = 16; First = '169.254.0.1'; Last = '169.254.255.254'; Count = 65534 }
        @{ IP = '10.99.0.5'; Prefix = 31; First = '10.99.0.4'; Last = '10.99.0.5'; Count = 2 }
        @{ IP = '10.200.0.17'; Prefix = 32; First = '10.200.0.17'; Last = '10.200.0.17'; Count = 1 }
    ) {
        $candidate = New-TestCandidate 'Only' 'Ethernet' $IP $Prefix
        function Get-PSWInterfaceCandidate { $candidate }
        $info = Get-PSWNetworkInfo
        "$($info.FirstIP) $($info.LastIP) $($info.HostCount)" | Should -BeExactly "$First $Last $Count"
        $info.Gateway | Should -BeExactly ''
    }
}

Describe 'Live detection (contract only, whatever this machine has)' {
    It 'returns well-formed candidates and never throws' {
        foreach ($c in @(Get-PSWInterfaceCandidate)) {
            ($c.PSObject.Properties.Name -join ',') | Should -BeExactly 'Name,Description,Type,IPAddress,PrefixLength,Gateway,DnsServers,MacAddress'
            ConvertTo-PSWIPNumber -Address $c.IPAddress | Should -Not -BeNullOrEmpty
            $c.IPAddress | Should -Not -Match '^127\.'
            $c.PrefixLength | Should -BeIn (1..32)
            $c.Gateway | Should -BeOfType [string]
            $c.MacAddress | Should -Match '^$|^([0-9A-F]{2}-){5}[0-9A-F]{2}$'
            , $c.DnsServers | Should -BeOfType [array]
        }
        $address = Get-PSWPreferredSourceAddress
        $address | Should -BeOfType [string]
        $address | Should -Match '^$|^(\d+\.){3}\d+$'
    }
}

Describe 'Show-PSWNetworkInfo' {
    BeforeEach { $global:PSWTestBox = $null }
    AfterEach { Disable-PSWVirtualConsole }

    It 'shows address, adapter and other networks in at most three lines that fit a wide window (<Width>)' -ForEach @(@{ Width = 100 }, @{ Width = 120 }, @{ Width = 200 }) {
        Enable-PSWVirtualConsole -Width $Width
        $info = New-PSWFakeNetworkInfo -OtherNetworks '10.8.0.6/24 (OpenVPN)', '172.29.0.1/20 (vEthernet (Default Switch))', '10.200.0.17/32 (A connection with a very long name)'
        $info.InterfaceDescription = 'Intel(R) Ethernet Connection (17) I219-LM with an unusually long driver description text'
        $output = @(Show-PSWNetworkInfo -Info $info)
        $output.Count | Should -Be 0
        $global:PSWTestBox.Title | Should -BeExactly 'YOUR NETWORK'
        $global:PSWTestBox.Lines.Count | Should -Be 3
        foreach ($line in $global:PSWTestBox.Lines) { $line.Length | Should -BeLessOrEqual ([math]::Min($Width - 1, 110) - 4) }
        $text = $global:PSWTestBox.Lines -join "`n"
        foreach ($part in '192.168.1.50/24 (255.255.255.0)', 'Gateway 192.168.1.1', 'DNS 192.168.1.1', 'TESTPC', 'Ethernet', '02-00-00-00-00-01', '10.8.0.6/24 (OpenVPN)') {
            $text | Should -Match ([regex]::Escape($part))
        }
        $text | Should -Not -Match '192\.168\.1\.254' -Because 'the range stands in the menu below'
    }

    It 'needs one line when the window is narrow (<Width>)' -ForEach @(@{ Width = 60 }, @{ Width = 80 }, @{ Width = 99 }) {
        Enable-PSWVirtualConsole -Width $Width
        $info = New-PSWFakeNetworkInfo -IPAddress '192.168.100.150' -PrefixLength 16 -Gateway '192.168.100.254' -OtherNetworks '10.8.0.6/24 (OpenVPN)'
        $info.DnsServers = '192.168.100.253', '192.168.100.252', '192.168.100.251'
        Show-PSWNetworkInfo -Info $info
        $global:PSWTestBox.Lines.Count | Should -Be 1
        $global:PSWTestBox.Lines[0] | Should -Match '192\.168\.100\.150/16.*Gateway 192\.168\.100\.254'
        $global:PSWTestBox.Lines[0].Length | Should -BeLessOrEqual ($Width - 5)
    }

    It 'says so when there is no gateway, and leaves out an unknown DNS server and MAC address' {
        Enable-PSWVirtualConsole -Width 120
        $info = New-PSWFakeNetworkInfo -IPAddress '10.200.0.17' -PrefixLength 32 -Gateway ''
        $info.MacAddress = ''
        $info.DnsServers = @()
        Show-PSWNetworkInfo -Info $info
        $global:PSWTestBox.Lines.Count | Should -Be 2
        $text = $global:PSWTestBox.Lines -join "`n"
        $text | Should -Match 'Gateway none'
        $text | Should -Not -Match 'DNS|MAC'
    }

    It 'asks for a range when no network was found' {
        Enable-PSWVirtualConsole -Width 100
        Show-PSWNetworkInfo -Info $null
        $global:PSWTestBox.Title | Should -BeExactly 'YOUR NETWORK'
        ($global:PSWTestBox.Lines -join ' ') | Should -Match 'No active IPv4 network.*range'
    }
}

Describe 'Get-PSWScanMenuItem' {
    BeforeAll {
        function New-TestSetting { param([string]$StartIP, [string]$EndIP) @{ StartIP = $StartIP; EndIP = $EndIP; Timeout = 300; ThreadCount = 128 } }
    }

    It 'shows <Case>' -ForEach @(
        @{ Case = 'the local network as the range'; Start = '192.168.1.1'; End = '192.168.1.254'; Count = 254; Size = '254 addresses'; Range = '192.168.1.1 - 192.168.1.254'; Use = 'in use' }
        @{ Case = 'another range'; Start = '10.0.0.10'; End = '10.0.0.50'; Count = 41; Size = '41 addresses'; Range = '10.0.0.10 - 10.0.0.50'; Use = 'not in use' }
        @{ Case = 'a part of the local network'; Start = '192.168.1.1'; End = '192.168.1.100'; Count = 100; Size = '100 addresses'; Range = '192.168.1.1 - 192.168.1.100'; Use = 'not in use' }
        @{ Case = 'one address'; Start = '192.168.1.20'; End = '192.168.1.20'; Count = 1; Size = '1 address'; Range = '192.168.1.20'; Use = 'not in use' }
        @{ Case = 'a /8'; Start = '10.0.0.1'; End = '10.255.255.254'; Count = 16777214; Size = '16777214 addresses'; Range = '10.0.0.1 - 10.255.255.254'; Use = 'not in use' }
        @{ Case = 'the range as it will be scanned when a file has it reversed'; Start = '192.168.1.254'; End = '192.168.1.1'; Count = 254; Size = '254 addresses'; Range = '192.168.1.1 - 192.168.1.254'; Use = 'in use' }
    ) {
        $items = Get-PSWScanMenuItem -Settings (New-TestSetting $Start $End) -NetworkInfo (New-PSWFakeNetworkInfo) -RangeKey '2' -SpeedKey '3'
        $items | Should -BeOfType [hashtable]
        (@($items.Keys | Sort-Object) -join ' ') | Should -BeExactly 'Network Range Speed Start'
        $estimate = Get-PSWScanEstimate -Count $Count -TimeoutMs 300 -MaxConcurrency 128
        $items.Start | Should -BeExactly "S|Start scan|$Size, $estimate"
        $items.Range | Should -BeExactly "2|IP range|$Range"
        $items.Network | Should -BeExactly "N|Local network|192.168.1.0/24 ($Use)"
        $items.Speed | Should -BeExactly '3|Timeout and probes|300 ms, 128 at a time'
    }

    It 'says what to do first without a range, with the keys of the app that asks' {
        $items = Get-PSWScanMenuItem -Settings (New-TestSetting '' '') -NetworkInfo (New-PSWFakeNetworkInfo) -RangeKey 'C' -SpeedKey 'T'
        $items.Start | Should -BeExactly 'S|Start scan|set an IP range first (C)'
        $items.Range | Should -BeExactly 'C|IP range|not set'
        $items.Network | Should -BeExactly 'N|Local network|192.168.1.0/24 (not in use)'
        $items.Speed | Should -BeExactly 'T|Timeout and probes|300 ms, 128 at a time'
    }

    It 'works without a local network' {
        $items = Get-PSWScanMenuItem -Settings (New-TestSetting '' '') -NetworkInfo $null -RangeKey '2' -SpeedKey '3'
        $items.Network | Should -BeExactly 'N|Local network|none found (N looks again)'
        $items.Start | Should -BeExactly 'S|Start scan|set an IP range first (2)'
        $items = Get-PSWScanMenuItem -Settings (New-TestSetting '10.0.0.1' '10.0.0.9') -NetworkInfo $null -RangeKey '2' -SpeedKey '3'
        $items.Start | Should -BeExactly 'S|Start scan|9 addresses, a few seconds'
        $items.Network | Should -BeExactly 'N|Local network|none found (N looks again)'
    }

    It 'knows that a machine with a /32 scans one address' {
        $info = New-PSWFakeNetworkInfo -IPAddress '10.200.0.17' -PrefixLength 32 -Gateway ''
        $items = Get-PSWScanMenuItem -Settings (New-TestSetting $info.FirstIP $info.LastIP) -NetworkInfo $info -RangeKey '2' -SpeedKey '3'
        $items.Range | Should -BeExactly '2|IP range|10.200.0.17'
        $items.Network | Should -BeExactly 'N|Local network|10.200.0.17/32 (in use)'
    }
}

Describe 'ConvertTo-PSWMacAddress' {
    It 'turns "<Text>" into "<Expected>"' -ForEach @(
        @{ Text = 'a0-63-91-aa-bb-cc'; Expected = 'A0-63-91-AA-BB-CC' }
        @{ Text = 'A0:63:91:AA:BB:CC'; Expected = 'A0-63-91-AA-BB-CC' }
        @{ Text = 'a063.91aa.bbcc'; Expected = 'A0-63-91-AA-BB-CC' }
        @{ Text = ' A06391AABBCC '; Expected = 'A0-63-91-AA-BB-CC' }
        @{ Text = '02-00-00-00-00-01'; Expected = '02-00-00-00-00-01' }
        @{ Text = '00-00-00-00-00-00'; Expected = '' }
        @{ Text = 'ff-ff-ff-ff-ff-ff'; Expected = '' }
        @{ Text = '01-00-5e-00-00-16'; Expected = '' }
        @{ Text = '33-33-00-00-00-01'; Expected = '' }
        @{ Text = 'A0-63-91-AA-BB'; Expected = '' }
        @{ Text = '00-00-00-00-00-00-00-E0'; Expected = '' }
        @{ Text = 'A0-63-91-AA-BB-CG'; Expected = '' }
        @{ Text = 'Unknown'; Expected = '' }
        @{ Text = ''; Expected = '' }
        @{ Text = $null; Expected = '' }
    ) {
        ConvertTo-PSWMacAddress -Text $Text | Should -BeExactly $Expected
    }
}

Describe 'ConvertFrom-PSWArpText' {
    It 'reads the <Language> layout' -ForEach @(
        @{ Language = 'English'; Lines = @('', 'Interface: 192.168.1.50 --- 0xb', '  Internet Address      Physical Address      Type'
                '  192.168.1.1           a0-63-91-aa-bb-01     dynamic', '  192.168.1.10          a0-63-91-aa-bb-10     dynamic   '
                '  192.168.1.255         ff-ff-ff-ff-ff-ff     static', '  224.0.0.22            01-00-5e-00-00-16     static'
                '', 'Interface: 10.8.0.6 --- 0x11', '  Internet Address      Physical Address      Type', '  10.8.0.1              a0-63-91-aa-bb-02     dynamic') }
        @{ Language = 'German'; Lines = @('', 'Schnittstelle: 192.168.1.50 --- 0xb', '  Internetadresse       Physische Adresse     Typ'
                '  192.168.1.1           a0-63-91-aa-bb-01     dynamisch', '  192.168.1.10          a0-63-91-aa-bb-10     dynamisch '
                '  192.168.1.255         ff-ff-ff-ff-ff-ff     statisch ', '', 'Schnittstelle: 10.8.0.6 --- 0x11'
                '  10.8.0.1              a0-63-91-aa-bb-02     dynamisch') }
        @{ Language = 'French'; Lines = @('', 'Interface : 192.168.1.50 --- 0xb', '  Adresse Internet      Adresse physique      Type'
                '  192.168.1.1           a0-63-91-aa-bb-01     dynamique ', '  192.168.1.10          a0-63-91-aa-bb-10     dynamique '
                '  239.255.255.250       01-00-5e-7f-ff-fa     statique  ', '', 'Interface : 10.8.0.6 --- 0x11'
                '  10.8.0.1              a0-63-91-aa-bb-02     dynamique ') }
    ) {
        $rows = @(ConvertFrom-PSWArpText -Lines $Lines)
        (($rows | ForEach-Object { "$($_.IPAddress)=$($_.MAC)" }) -join ' ') |
            Should -BeExactly '192.168.1.1=A0-63-91-AA-BB-01 192.168.1.10=A0-63-91-AA-BB-10 10.8.0.1=A0-63-91-AA-BB-02'
        ($rows[0].PSObject.Properties.Name -join ',') | Should -BeExactly 'IPAddress,MAC,State'
        $rows[0].State | Should -BeExactly 'Unknown'
    }

    It 'ignores everything that is not an entry' {
        @(ConvertFrom-PSWArpText -Lines 'No ARP Entries Found.', $null, '', 'x 192.168.1.1 a0-63-91-aa-bb-01 dynamic', '  192.168.1.1  00-00-00-00-00-00  invalid',
                '  192.168.1.1', '  192.168.1.999  a0-63-91-aa-bb-01  dynamic', '  192.168.1.1  a0-63-91-aa-bb-01-02-03  dynamic').Count | Should -Be 0
        @(ConvertFrom-PSWArpText -Lines $null).Count | Should -Be 0
        @(ConvertFrom-PSWArpText -Lines @()).Count | Should -Be 0
    }
}

Describe 'Get-PSWNeighborTable' {
    BeforeAll {
        if (-not ('PSWTest.NeighborState' -as [type])) {
            Add-Type -TypeDefinition 'namespace PSWTest { public enum NeighborState : byte { Unreachable, Incomplete, Probe, Delay, Stale, Reachable, Permanent } }'
        }
        function Get-NetNeighbor { [CmdletBinding()] param($AddressFamily) $global:PSWTestNeighbors | ForEach-Object { [pscustomobject]$_ } }
        function arp { $global:PSWTestArp.Calls++; $global:PSWTestArp.Arguments = "$args"; $global:PSWTestArp.Lines }
    }
    BeforeEach {
        $global:PSWTestNeighbors = @()
        $global:PSWTestArp = @{ Calls = 0; Arguments = ''; Lines = @('Interface: 192.168.1.50 --- 0xb', '  192.168.1.10          a0-63-91-aa-bb-10     dynamic') }
    }

    It 'keeps the exact address, the MAC and the state (an enum on Windows) as text' {
        $global:PSWTestNeighbors = @(
            @{ IPAddress = '192.168.1.10'; LinkLayerAddress = 'A0-63-91-AA-BB-10'; State = [PSWTest.NeighborState]::Reachable }
            @{ IPAddress = '192.168.1.100'; LinkLayerAddress = 'a06391aabb64'; State = [PSWTest.NeighborState]::Stale }
        )
        $table = Get-PSWNeighborTable
        $table | Should -BeOfType [hashtable]
        $table.Count | Should -Be 2
        $table.ContainsKey('192.168.1.1') | Should -BeFalse
        $table['192.168.1.10'].State | Should -BeOfType [string]
        $table['192.168.1.10'].State | Should -BeExactly 'Reachable'
        $table['192.168.1.100'].MAC | Should -BeExactly 'A0-63-91-AA-BB-64'
        ($table['192.168.1.10'].PSObject.Properties.Name -join ',') | Should -BeExactly 'MAC,State'
        $global:PSWTestArp.Calls | Should -Be 0
    }

    It 'keeps the <Best> row when an address is listed as <States>' -ForEach @(
        @{ States = 'Stale', 'Reachable'; Best = 'Reachable' }
        @{ States = 'Reachable', 'Stale', 'Permanent'; Best = 'Reachable' }
        @{ States = 'Delay', 'Probe'; Best = 'Probe' }
        @{ States = 'Probe', 'Permanent'; Best = 'Permanent' }
        @{ States = 'Incomplete', 'Delay'; Best = 'Delay' }
        @{ States = 'Unreachable', 'Stale'; Best = 'Stale' }
    ) {
        $n = 0
        $global:PSWTestNeighbors = @(foreach ($state in $States) { $n++; @{ IPAddress = '10.0.0.9'; LinkLayerAddress = "00-00-00-00-00-0$n"; State = $state } })
        $table = Get-PSWNeighborTable
        $table.Count | Should -Be 1
        $table['10.0.0.9'].State | Should -BeExactly $Best
        $table['10.0.0.9'].MAC | Should -BeExactly "00-00-00-00-00-0$([array]::IndexOf($States, $Best) + 1)"
    }

    It 'keeps Incomplete rows without a MAC and drops all other rows without a usable one' {
        $global:PSWTestNeighbors = @(
            @{ IPAddress = '10.0.0.1'; LinkLayerAddress = '00-00-00-00-00-00'; State = 'Incomplete' }
            @{ IPAddress = '10.0.0.2'; LinkLayerAddress = $null; State = 'Incomplete' }
            @{ IPAddress = '10.0.0.3'; LinkLayerAddress = '00-00-00-00-00-00'; State = 'Unreachable' }
            @{ IPAddress = '10.0.0.4'; LinkLayerAddress = ''; State = 'Permanent' }
            @{ IPAddress = '10.0.0.255'; LinkLayerAddress = 'FF-FF-FF-FF-FF-FF'; State = 'Permanent' }
            @{ IPAddress = '224.0.0.22'; LinkLayerAddress = '01-00-5E-00-00-16'; State = 'Permanent' }
        )
        $table = Get-PSWNeighborTable
        (@($table.Keys | Sort-Object) -join ' ') | Should -BeExactly '10.0.0.1 10.0.0.2'
        $table['10.0.0.1'].MAC | Should -BeExactly ''
        $table['10.0.0.1'].State | Should -BeExactly 'Incomplete'
    }

    It 'reports an empty neighbor cache as an empty table' {
        $output = @(Get-PSWNeighborTable 2>&1)
        $output.Count | Should -Be 1
        $output[0].Count | Should -Be 0
    }

    It 'falls back to arp without an error record when Get-NetNeighbor <Kind>' -ForEach @(
        @{ Kind = 'reports a non-terminating error'; Body = { [CmdletBinding()] param($AddressFamily) Write-Error 'WMI is broken' } }
        @{ Kind = 'is a plain function that reports an error'; Body = { Write-Error 'WMI is broken' } }
        @{ Kind = 'throws'; Body = { throw 'WMI is broken' } }
        @{ Kind = 'fails halfway'; Body = { [pscustomobject]@{ IPAddress = '1.1.1.1'; LinkLayerAddress = '00-00-00-00-00-01'; State = 'Reachable' }; Write-Error 'WMI is broken' } }
        @{ Kind = 'does not exist'; Body = { Get-PSWTestCommandThatDoesNotExist } }
    ) {
        Set-Item -Path function:Get-NetNeighbor -Value $Body
        $output = @(Get-PSWNeighborTable 2>&1)
        $output.Count | Should -Be 1 -Because 'an error record would be printed in red over the progress line'
        $table = $output[0]
        $global:PSWTestArp.Calls | Should -Be 1
        $global:PSWTestArp.Arguments | Should -BeExactly '-a'
        (@($table.Keys) -join ' ') | Should -BeExactly '192.168.1.10'
        $table['192.168.1.10'].MAC | Should -BeExactly 'A0-63-91-AA-BB-10'
        $table['192.168.1.10'].State | Should -BeExactly 'Unknown'
    }

    It 'returns an empty table when arp fails as well' {
        function Get-NetNeighbor { throw 'no' }
        function arp { Write-Error 'arp: access denied' }
        $output = @(Get-PSWNeighborTable 2>&1)
        $output.Count | Should -Be 1
        $output[0].Count | Should -Be 0
        function arp { throw 'not found' }
        $output = @(Get-PSWNeighborTable 2>&1)
        $output.Count | Should -Be 1
        $output[0].Count | Should -Be 0
    }

    It 'runs nothing when not on Windows' {
        function Test-PSWWindows { return $false }
        function Get-NetNeighbor { throw 'must not be called' }
        $table = Get-PSWNeighborTable
        $table | Should -BeOfType [hashtable]
        $table.Count | Should -Be 0
        $global:PSWTestArp.Calls | Should -Be 0
    }
}

Describe 'Get-PSWDeviceType' {
    BeforeAll {
        $script:DeviceCases = @(Import-Csv -LiteralPath (Join-Path $script:DataFolder 'device-types.csv'))
        $script:DefaultPorts = 20, 21, 22, 23, 25, 53, 80, 88, 110, 123, 135, 139, 143, 389, 443, 445, 465, 587, 636, 993, 995, 1433, 1434, 1521, 3306, 3389, 5432, 5900, 5985, 6379, 8080, 8443, 9100, 27017

        function Get-CaseLabel {
            # The label for one line of device-types.csv. -Seen: which of its open ports the scan would have found.
            param($Case, [string]$Seen)
            $ports = @($Case.Ports.Split(' ') | Where-Object { $_ } | ForEach-Object { [int]$_ })
            if ($Seen -eq 'default ports') { $ports = @($ports | Where-Object { $script:DefaultPorts -contains $_ }) }
            if ($Seen -eq 'no ports') { $ports = @() }
            $address = '192.168.1.50'
            if ($Case.IsGateway -eq '1') { $address = '192.168.1.1' }
            Get-PSWDeviceType -IPAddress $address -Hostname $Case.Hostname -Ports $ports -Gateway '192.168.1.1'
        }
    }

    It 'names the <Set> devices: at least <Right> right, at most <Wrong> wrong with <Seen>' -ForEach @(
        @{ Set = 'corpus'; Seen = 'default ports'; Right = 192; Wrong = 0; Total = 193 }
        @{ Set = 'corpus'; Seen = 'no ports'; Right = 132; Wrong = 0; Total = 193 }
        @{ Set = 'corpus'; Seen = 'all ports'; Right = 193; Wrong = 0; Total = 193 }
        @{ Set = 'holdout'; Seen = 'default ports'; Right = 124; Wrong = 0; Total = 135 }
        @{ Set = 'holdout'; Seen = 'no ports'; Right = 83; Wrong = 1; Total = 135 }
        @{ Set = 'holdout'; Seen = 'all ports'; Right = 124; Wrong = 0; Total = 135 }
    ) {
        $cases = @($script:DeviceCases | Where-Object { $_.Set -eq $Set })
        $cases.Count | Should -Be $Total
        $rightCount = 0
        $wrongCases = @(foreach ($case in $cases) {
                $label = Get-CaseLabel -Case $case -Seen $Seen
                if ($label -match $case.Accept) { $rightCount++ }
                elseif ($label -notmatch $case.Weak) { "$($case.Id) $($case.Hostname) [$($case.Ports)]: $label instead of $($case.Expected)" }
            })
        $wrongCases.Count | Should -BeLessOrEqual $Wrong -Because ($wrongCases -join '; ')
        $rightCount | Should -BeGreaterOrEqual $Right
    }

    It 'uses only the 25 documented labels, all short enough for the table column' {
        $known = 'Router/Gateway', 'Network Device', 'Printer', 'Camera', 'NAS', 'VoIP Phone', 'Media Device', 'IoT Device', 'iOS Mobile', 'Android Mobile', 'Mobile Device', 'macOS',
            'Directory Server', 'Windows Server', 'Linux Server', 'Server', 'Mail Server', 'Database Server', 'File Server', 'Windows PC', 'PC', 'Windows', 'Linux', 'Web Device', 'Unknown'
        $labels = @(foreach ($case in $script:DeviceCases) { foreach ($seen in 'default ports', 'no ports', 'all ports') { Get-CaseLabel -Case $case -Seen $seen } }) | Sort-Object -Unique
        @($labels).Count | Should -BeGreaterThan 20
        @($labels | Where-Object { ($known -cnotcontains $_) -or ($_.Length -gt 17) }) | Should -BeNullOrEmpty
    }

    It 'gives <Label> the same type whatever the DNS suffix' -ForEach @(
        @{ Label = 'RECEPTION-01'; Ports = 135, 139, 445 }, @{ Label = 'FRONTDESK'; Ports = @() }, @{ Label = 'HP-LaserJet-M404'; Ports = 80, 443, 9100 }
        @{ Label = 'DESKTOP-7F3K2LQ'; Ports = @() }, @{ Label = 'DC01'; Ports = 53, 88, 135, 389, 445, 636 }, @{ Label = 'Johns-iPhone'; Ports = @() }
    ) {
        $bare = Get-PSWDeviceType -IPAddress '10.0.0.5' -Hostname $Label -Ports $Ports -Gateway '10.0.0.1'
        foreach ($suffix in 'lan', 'home.arpa', 'fios-router.home', 'mshome.net', 'ad.contoso.com', 'wifi.school.edu', 'printshop.local', 'mediagroup.com', 'tv-studio.example.com.') {
            Get-PSWDeviceType -IPAddress '10.0.0.5' -Hostname "$Label.$suffix" -Ports $Ports -Gateway '10.0.0.1' | Should -BeExactly $bare
        }
    }

    It 'never mistakes a random Windows default name for something else' {
        $random = New-Object System.Random 4242
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
        $bad = foreach ($i in 1..600) {
            $prefix, $length, $expected = @(@('LAPTOP-', 8, 'Windows PC'), @('DESKTOP-', 7, 'Windows PC'), @('WIN-', 11, 'Windows Server'))[$i % 3]
            $name = $prefix + (-join (1..$length | ForEach-Object { $alphabet[$random.Next($alphabet.Length)] }))
            $label = Get-PSWDeviceType -IPAddress '10.0.0.5' -Hostname $name -Gateway '10.0.0.1'
            if ($label -cne $expected) { "$name=$label" }
        }
        $bad | Should -BeNullOrEmpty
    }

    It 'takes "server" for a part of the name, but not in observer or preserver' {
        foreach ($name in 'fileserver', 'web-server2', 'coreserver', 'mailsrv') { Get-PSWDeviceType -IPAddress '10.0.0.5' -Hostname $name -Gateway '10.0.0.1' | Should -Match 'Server' }
        foreach ($name in 'observer01', 'preserver') { Get-PSWDeviceType -IPAddress '10.0.0.5' -Hostname $name -Gateway '10.0.0.1' | Should -BeExactly 'Unknown' }
    }

    It 'does not depend on the culture (Turkish has a different lower-case i)' {
        $saved = [System.Threading.Thread]::CurrentThread.CurrentCulture
        try {
            [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo('tr-TR')
            $labels = @('PRINTER-01', 'WIFI-EXT', 'IPAD', 'MIKROTIK' | ForEach-Object { Get-PSWDeviceType -IPAddress '10.0.0.5' -Hostname $_ -Gateway '10.0.0.1' })
        }
        finally { [System.Threading.Thread]::CurrentThread.CurrentCulture = $saved }
        ($labels -join ',') | Should -BeExactly 'Printer,Network Device,iOS Mobile,Network Device'
    }

    It 'knows the gateway by its address only' {
        Get-PSWDeviceType -IPAddress '192.168.1.1' -Hostname 'LAPTOP-9QH4T2RV' -Ports 135, 445 -Gateway '192.168.1.1' | Should -BeExactly 'Router/Gateway'
        Get-PSWDeviceType -IPAddress '192.168.1.10' -Hostname 'Unknown' -Ports @() -Gateway '192.168.1.1' | Should -BeExactly 'Unknown'
        Get-PSWDeviceType -IPAddress '192.168.1.10' -Hostname 'Unknown' -Gateway '' | Should -BeExactly 'Unknown'
    }

    It 'learns nothing from a name that is only an address' {
        foreach ($name in '10.0.0.5', 'fe80::ad:1', 'dhcp-10-1-20-45', '') {
            Get-PSWDeviceType -IPAddress '10.0.0.5' -Hostname $name -Ports $null -Gateway '10.0.0.1' | Should -BeExactly 'Unknown'
        }
    }
}

Describe 'Get-PSWDeviceTypeColor' {
    It '<Type> is <Color>' -ForEach @(
        @{ Type = 'Router/Gateway'; Color = 'Magenta' }, @{ Type = 'Network Device'; Color = 'Magenta' }
        @{ Type = 'Windows Server'; Color = 'Red' }, @{ Type = 'Linux Server'; Color = 'Red' }, @{ Type = 'NAS'; Color = 'Red' }
        @{ Type = 'Windows PC'; Color = 'Cyan' }, @{ Type = 'Linux'; Color = 'Yellow' }, @{ Type = 'Printer'; Color = 'DarkYellow' }
        @{ Type = 'Camera'; Color = 'DarkCyan' }, @{ Type = 'Web Device'; Color = 'Green' }
        @{ Type = 'macOS'; Color = 'White' }, @{ Type = 'Unknown'; Color = 'White' }, @{ Type = ''; Color = 'White' }
    ) {
        $result = @(Get-PSWDeviceTypeColor -DeviceType $Type)
        $result.Count | Should -Be 1
        $result[0] | Should -BeExactly $Color
        { [System.ConsoleColor]$result[0] } | Should -Not -Throw
    }
}

Describe 'Range text' {
    It 'writes the range in force the way it can be typed' {
        Get-PSWRangeText -Settings @{ StartIP = '10.0.0.1'; EndIP = '10.0.0.254' } | Should -Be '10.0.0.1 - 10.0.0.254'
        Get-PSWRangeText -Settings @{ StartIP = '10.0.0.1'; EndIP = '10.0.0.254' } -WithCount | Should -Be '10.0.0.1 - 10.0.0.254 (254 addresses)'
        Get-PSWRangeText -Settings @{ StartIP = '10.0.0.5'; EndIP = '10.0.0.5' } | Should -Be '10.0.0.5'
        Get-PSWRangeText -Settings @{ StartIP = '10.0.0.5'; EndIP = '10.0.0.5' } -WithCount | Should -Be '10.0.0.5 (1 address)'
    }
    It 'takes a resolved range as well as the settings' {
        Get-PSWRangeText -Settings (Resolve-PSWScanRange -Start '10.0.0.9' -End '10.0.0.5') -WithCount | Should -Be '10.0.0.5 - 10.0.0.9 (5 addresses)'
    }
    It 'is empty when no range is set' {
        Get-PSWRangeText -Settings @{ StartIP = ''; EndIP = '' } -WithCount | Should -Be ''
    }
}
