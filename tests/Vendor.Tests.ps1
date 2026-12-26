# Tests for the vendor names: the embedded table, the lookup, where the name is shown, the device type, and the generator.
# tests/data/vendor-samples.csv (prefix, expected name, organisation) and oui-sample.csv (some rows of the IEEE list) were
# taken from the list by a script. An empty name means: this organisation is left out on purpose.

BeforeDiscovery {
    $script:TypeCases = @(
        @{ Type = 'Printer'; Names = 'Brother', 'Canon', 'Kyocera', 'Lexmark', 'Ricoh', 'Xerox', 'Konica Minolta' }
        @{ Type = 'Camera'; Names = 'Axis', 'Hikvision', 'Dahua', 'Reolink', 'Hanwha', 'i-PRO' }
        @{ Type = 'VoIP Phone'; Names = 'Yealink', 'Snom', 'Poly', 'Fanvil', 'Mitel' }
        @{ Type = 'NAS'; Names = 'Synology', 'QNAP' }
        @{ Type = 'Network Device'; Names = 'Fortinet', 'SonicWall', 'MikroTik', 'Netgear', 'Ruckus', 'Zyxel', 'Palo Alto' }
        @{ Type = 'Media Device'; Names = 'Sonos', 'Roku' }
        @{ Type = 'IoT Device'; Names = 'Espressif', 'Philips Hue', 'Shelly', 'Tuya' }
    )
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Get-PSWFunctionBlock -Script full)
    $script:Samples = @(Import-Csv -LiteralPath (Join-Path $PSScriptRoot 'data/vendor-samples.csv'))
    $script:Generator = Join-Path $global:PSWTestRepoRoot 'tools/Update-VendorTable.ps1'
    $script:FullText = [System.IO.File]::ReadAllText((Get-PSWScriptPath -Script full))
    $script:Table = @{}
    $null = Get-PSWVendorName -MAC '00-00-00-00-00-01' -Table $script:Table

    function ConvertTo-TestMac { param([string]$Prefix) return ($Prefix -replace '(..)', '$1-') + '12-34-56' }

    function New-TestHost {
        param([string]$IP, [string]$Name = 'Unknown', [string]$MAC = 'Unknown', [int[]]$Ports = @(), $Vendor)
        $record = New-PSWHostRecord -IPAddress $IP -ResponseTime '2 ms' -Method 'ICMP'
        $record.Hostname = $Name; $record.MAC = $MAC; $record.Ports = $Ports
        $record.OpenPorts = Format-PSWPortText -Ports $Ports
        if ($null -ne $Vendor) { Add-Member -InputObject $record -NotePropertyName Vendor -NotePropertyValue $Vendor }
        return $record
    }

    function Get-VendorEntry {
        # Vendor name -> its numbers, as written in a script file.
        param([string]$Text)
        $body = [regex]::Match($Text, "(?s)function Get-PSWVendorText \{.*?return @'\n(.*?)\n'@").Groups[1].Value
        $result = @{}
        foreach ($entry in ($body -replace '\n', '').Split(';')) { $name, $data = $entry.Split('='); $result[$name] = $data }
        return $result
    }
}

Describe 'The embedded table' {
    It 'decodes to thousands of prefixes of 6 hex digits, none of them set by software or multicast' {
        $script:Table.Count | Should -BeGreaterThan 10000
        @($script:Table.Keys | Where-Object { ($_ -isnot [int]) -or ($_ -lt 0) -or ($_ -gt 0xFFFFFF) }).Count | Should -Be 0
        @($script:Table.Keys | Where-Object { ($_ -shr 16) -band 3 }).Count | Should -Be 0
    }

    It 'lists no prefix twice' {
        # Each uppercase letter ends one number, so there are as many numbers as prefixes.
        $total = 0
        $entries = Get-VendorEntry -Text $script:FullText
        foreach ($name in $entries.Keys) { $total += [regex]::Matches($entries[$name], '[A-Z]').Count }
        $total | Should -Be $script:Table.Count
        $script:FullText | Should -Match "IEEE MA-L list of \d{4}-\d\d-\d\d: $total of \d+ prefixes, $($entries.Count) names\."
    }

    It 'has names of at most 14 plain characters' {
        $names = @($script:Table.Values | Sort-Object -Unique)
        $names.Count | Should -BeGreaterThan 200
        @($names | Where-Object { $_ -cnotmatch '^[!-~](?:[ -~]{0,12}[!-~])?$' }) -join ', ' | Should -BeNullOrEmpty
    }

    It 'adds less than 50 KB, in lines of at most 200 characters' {
        $start = $script:FullText.IndexOf('# VENDOR TABLE START')
        $end = $script:FullText.IndexOf('# VENDOR TABLE END')
        $block = $script:FullText.Substring($start, $end - $start)
        $block.Length | Should -BeLessThan 50000
        ($block.Split("`n") | Measure-Object -Property Length -Maximum).Maximum | Should -BeLessOrEqual 200
    }

    It 'is not in the Lite script' {
        [System.IO.File]::ReadAllText((Get-PSWScriptPath -Script lite)) | Should -Not -Match 'VENDOR TABLE|PSWVendor'
    }
}

Describe 'Get-PSWVendorName' {
    It 'names the vendor of every sample from the IEEE list' {
        $named = @($script:Samples | Where-Object { $_.Vendor })
        $named.Count | Should -BeGreaterOrEqual 40
        $wrong = @(foreach ($sample in $named) {
                $name = Get-PSWVendorName -MAC (ConvertTo-TestMac $sample.Prefix) -Table $script:Table
                if ($name -cne $sample.Vendor) { "$($sample.Prefix) $($sample.Organisation): '$name' instead of '$($sample.Vendor)'" }
            })
        $wrong -join "`n" | Should -BeNullOrEmpty
    }

    It 'names nothing for organisations that are left out' {
        $left = @($script:Samples | Where-Object { -not $_.Vendor })
        $left.Count | Should -BeGreaterOrEqual 5
        foreach ($sample in $left) { Get-PSWVendorName -MAC (ConvertTo-TestMac $sample.Prefix) -Table $script:Table | Should -BeExactly '' -Because $sample.Organisation }
    }

    It 'calls an address set by software private: <MAC>' -ForEach @(
        @{ MAC = '02-11-22-33-44-55' }, @{ MAC = 'D6-11-22-33-44-55' }, @{ MAC = 'fa:11:22:33:44:55' }, @{ MAC = '7E11.2233.4455' }
    ) {
        Get-PSWVendorName -MAC $MAC -Table $script:Table | Should -BeExactly 'Private MAC'
    }

    It 'returns nothing without the address of one device: <MAC>' -ForEach @(
        @{ MAC = '' }, @{ MAC = '-' }, @{ MAC = 'Unknown' }, @{ MAC = $null }, @{ MAC = '00-11-22' }, @{ MAC = 'FF-FF-FF-FF-FF-FF' }, @{ MAC = '01-00-5E-00-00-FB' }
    ) {
        Get-PSWVendorName -MAC $MAC -Table $script:Table | Should -BeExactly ''
    }

    It 'takes lower case and other separators' {
        $sample = @($script:Samples | Where-Object { $_.Vendor -eq 'Synology' })[0]
        $mac = ConvertTo-TestMac $sample.Prefix
        foreach ($text in $mac.ToLowerInvariant(), ($mac -replace '-', ':'), ($mac -replace '-', ''), (($mac -replace '-', '').ToLowerInvariant() -replace '(....)(?!$)', '$1.')) {
            Get-PSWVendorName -MAC $text -Table $script:Table | Should -BeExactly 'Synology' -Because $text
        }
    }

    It 'reads the table only when an address needs it' {
        $table = @{}
        foreach ($mac in 'Unknown', '', '02-11-22-33-44-55') { $null = Get-PSWVendorName -MAC $mac -Table $table }
        $table.Count | Should -Be 0
        $null = Get-PSWVendorName -MAC (ConvertTo-TestMac $script:Samples[0].Prefix) -Table $table
        $table.Count | Should -Be $script:Table.Count
    }
}

Describe 'Host table with vendor names' {
    BeforeAll {
        $script:Office = @(
            (New-TestHost -IP '192.168.111.201' -Name 'nas' -MAC '90-09-D0-12-34-56' -Vendor 'Synology')
            (New-TestHost -IP '192.168.111.202' -Name ('very-long-name-' * 6) -MAC 'D6-11-22-33-44-55' -Vendor 'Private MAC')
            (New-TestHost -IP '192.168.111.203' -Name 'reception-pc.corp.example.com' -MAC 'AA-BB-CC-00-00-0A' -Vendor 'Allied Telesis')
            (New-TestHost -IP '192.168.111.204' -Vendor '')
        )
    }
    AfterEach { Disable-PSWVirtualConsole }

    It 'fits the window at <Width> columns, with and without names' -ForEach @(@{ Width = 60 }, @{ Width = 80 }, @{ Width = 100 }, @{ Width = 101 }, @{ Width = 120 }, @{ Width = 200 }) {
        foreach ($hosts in $script:Office, @($script:Office | ForEach-Object { New-TestHost -IP $_.IPAddress -Name $_.Hostname -MAC $_.MAC })) {
            Enable-PSWVirtualConsole -Width $Width
            Show-PSWHostTable -Hosts $hosts
            $lengths = @(Get-PSWScreenLines | ForEach-Object { $_.Length } | Select-Object -Unique)
            $lengths.Count | Should -Be 1
            $lengths[0] | Should -BeLessThan $Width
        }
    }

    It 'shows the names in full at 120 columns next to all other columns, a dash where there is none' {
        Enable-PSWVirtualConsole -Width 120
        Show-PSWHostTable -Hosts $script:Office
        $lines = @(Get-PSWScreenLines | ForEach-Object { $_ -replace '[^\x20-\x7E]', '|' })
        @($lines | Where-Object { $_ -match 'IP Address +\| Hostname +\| Device Type +\| MAC Address +\| Vendor +\| Response' }).Count | Should -Be 1
        foreach ($name in 'Synology', 'Private MAC', 'Allied Telesis') { @($lines | Where-Object { $_ -match "\| $name *\| 2 ms" }).Count | Should -Be 1 -Because $name }
        @($lines | Where-Object { $_ -match '\.204 *\| - +\| Unknown +\| - +\| - +\| 2 ms' }).Count | Should -Be 1
        @($lines | Where-Object { $_ -match '\| reception-pc +\|' }).Count | Should -Be 1 -Because 'a DNS suffix that does not fit is left out'
    }

    It 'shows the same table as before at <Width> columns, where the names do not fit' -ForEach @(@{ Width = 60 }, @{ Width = 80 }, @{ Width = 100 }) {
        Enable-PSWVirtualConsole -Width $Width
        Show-PSWHostTable -Hosts $script:Office
        $with = Get-PSWScreenText
        Enable-PSWVirtualConsole -Width $Width
        Show-PSWHostTable -Hosts @($script:Office | ForEach-Object { New-TestHost -IP $_.IPAddress -Name $_.Hostname -MAC $_.MAC })
        Get-PSWScreenText | Should -BeExactly $with
    }

    It 'cuts a very long name as before when no host has a vendor' {
        Enable-PSWVirtualConsole -Width 120
        Show-PSWHostTable -Hosts @(New-TestHost -IP '192.168.1.1' -Name ('host.' + ('a-long-suffix.' * 9) + 'example'))
        Get-PSWScreenText | Should -Match 'host\.a-long-suffix\.a-long'
    }

    It 'has no Vendor column when no host has a name, as in the Lite script' {
        foreach ($hosts in @(New-TestHost -IP '192.168.1.1' -Name 'a.corp.example'), @(New-TestHost -IP '192.168.1.1' -Name 'a.corp.example' -Vendor '')) {
            Enable-PSWVirtualConsole -Width 120
            Show-PSWHostTable -Hosts $hosts
            Get-PSWScreenText | Should -Not -Match 'Vendor'
            Get-PSWScreenText | Should -Match 'a\.corp\.example'
        }
    }
}

Describe 'Device type from the vendor' {
    It '<Type> for makers of nothing else, when nothing else is known' -ForEach $script:TypeCases {
        foreach ($name in $Names) {
            Get-PSWDeviceType -IPAddress '10.0.0.5' -Hostname 'Unknown' -Vendor $name | Should -Be $Type -Because $name
            Get-PSWDeviceType -IPAddress '10.0.0.5' -Hostname 'Unknown' | Should -Be 'Unknown'
        }
    }

    It 'never decides for makers of many kinds of devices, private or unnamed addresses' {
        foreach ($name in 'HP', 'HPE', 'Apple', 'Samsung', 'Dell', 'Cisco', 'Microsoft', 'Lenovo', 'Intel', 'Ubiquiti', 'Epson', 'TP-Link', 'D-Link', 'Panasonic', 'Private MAC', '') {
            Get-PSWDeviceType -IPAddress '10.0.0.5' -Hostname 'Unknown' -Vendor $name | Should -Be 'Unknown' -Because $name
        }
    }

    It 'changes no answer that name, ports or gateway gave' {
        $kinds = @($script:Table.Values | Sort-Object -Unique)
        $cases = @(
            @{ Hostname = 'fs01'; Ports = @(445) }, @{ Hostname = 'Unknown'; Ports = @(80) }, @{ Hostname = 'Unknown'; Ports = @(22) }
            @{ Hostname = 'lobby-cam2'; Ports = @() }, @{ Hostname = 'Unknown'; Ports = @(9100) }, @{ Hostname = 'Unknown'; Ports = @(3389) }, @{ Hostname = 'Unknown'; Gateway = '10.0.0.5' }
        )
        foreach ($case in $cases) {
            $expected = Get-PSWDeviceType -IPAddress '10.0.0.5' @case
            $expected | Should -Not -Be 'Unknown'
            @($kinds | Where-Object { (Get-PSWDeviceType -IPAddress '10.0.0.5' -Vendor $_ @case) -ne $expected }).Count | Should -Be 0
        }
    }

    It 'only uses names that are in the table' {
        # A name that is spelled differently here and in tools/vendor-names.txt would never match.
        $code = (Get-Command Get-PSWDeviceType).Definition
        $lists = [regex]::Match($code, '(?s)switch -Regex \(\$Vendor\)(.*)').Groups[1].Value
        $used = @([regex]::Matches($lists, "'\^\(\?:(.+?)\)\$'") | ForEach-Object { $_.Groups[1].Value.Split('|') })
        $used.Count | Should -BeGreaterThan 40
        $known = @($script:Table.Values | Sort-Object -Unique)
        @($used | Where-Object { $known -cnotcontains $_ }) -join ', ' | Should -BeNullOrEmpty
        @($used | Group-Object | Where-Object { $_.Count -gt 1 }).Count | Should -Be 0
    }
}

Describe 'Reports with and without vendor names' {
    BeforeAll {
        $script:Settings = @{ StartIP = '192.168.1.1'; EndIP = '192.168.1.254' }
        function Save-TestReport { param($Hosts) return (Export-PSWJson -Hosts $Hosts -Vulnerabilities @() -Settings $script:Settings -PortsScanned @(80, 443) -Folder $TestDrive -ShareScan $true) }
        function Get-ChangeCount { param($Old, $New) $c = Compare-PSWScan -Previous $Old -Current $New; return (@($c.NewHosts).Count + @($c.RemovedHosts).Count + @($c.ChangedHosts).Count) }
    }

    It 'exports the name as the last column of CSV and JSON, empty when there is none' {
        $hosts = @((New-TestHost -IP '192.168.1.5' -Vendor 'Synology'), (New-TestHost -IP '192.168.1.6'))
        $rows = @(Import-Csv -LiteralPath (Export-PSWCsv -Hosts $hosts -Folder $TestDrive))
        @($rows[0].PSObject.Properties)[-1].Name | Should -Be 'Vendor'
        @($rows | ForEach-Object { $_.Vendor }) | Should -Be @('Synology', '')
        $json = [System.IO.File]::ReadAllText((Save-TestReport -Hosts $hosts)) | ConvertFrom-Json
        @($json.Hosts[0].PSObject.Properties)[-1].Name | Should -Be 'Vendor'
        $json.Hosts[0].Vendor | Should -BeExactly 'Synology'
        $json.Hosts[1].Vendor | Should -BeExactly ''
    }

    It 'reads the name back, and reports without it as before' {
        $hosts = @((New-TestHost -IP '192.168.1.5' -Vendor 'Synology'), (New-TestHost -IP '192.168.1.6'))
        (Import-PSWScanReport -Path (Save-TestReport -Hosts $hosts)).Hosts[0].Vendor | Should -BeExactly 'Synology'
        $old = Import-PSWScanReport -Path (Join-Path $PSScriptRoot 'data/full-v41-clean-3hosts.json')
        @($old.Hosts).Count | Should -Be 3
        $file = Save-TestReport -Hosts $old.Hosts
        @([System.IO.File]::ReadAllText($file) | ConvertFrom-Json).Hosts[0].Vendor | Should -BeExactly ''
    }

    It 'finds no change when only one of two reports has names' {
        $list = @(@{ IP = '192.168.1.5'; MAC = '90-09-D0-12-34-56'; Name = 'nas'; Ports = @(80) }, @{ IP = '192.168.1.6'; MAC = '24-9A-D8-12-34-56' })
        $without = @($list | ForEach-Object { New-TestHost @_ })
        $with = @($list | ForEach-Object { New-TestHost @_ -Vendor 'Synology' })
        $with[1].DeviceType = 'VoIP Phone'                   # the vendor can also have decided the type
        $newFile = Import-PSWScanReport -Path (Save-TestReport -Hosts $with)
        # A report as version 5.0 wrote it: without the field.
        $path = Save-TestReport -Hosts $without
        $json = [System.IO.File]::ReadAllText($path) | ConvertFrom-Json
        foreach ($entry in $json.Hosts) { $entry.PSObject.Properties.Remove('Vendor') }
        [System.IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $json -Depth 6))
        [System.IO.File]::ReadAllText($path) | Should -Not -Match 'Vendor"'
        $oldFile = Import-PSWScanReport -Path $path
        Get-ChangeCount -Old $oldFile -New $newFile | Should -Be 0
        Get-ChangeCount -Old $newFile -New $oldFile | Should -Be 0
        $newFile.Hosts[0].Ports = [int[]]@(443)
        Get-ChangeCount -Old $oldFile -New $newFile | Should -Be 1 -Because 'a real change is still found'
    }
}

Describe 'A scan of the simulated network' {
    BeforeAll {
        $override = Get-PSWFakeNetworkOverride
        $override['Test-PSWWindows'] = { return $true }
        $override['Get-PSWDefaultConfigPath'] = { return (Join-Path $TestDrive 'no-config.json') }
        . (Get-PSWFunctionBlock -Script full -Override $override)

        function Invoke-TestScan {
            param([string[]]$Inputs)
            $hosts = @{}
            foreach ($n in 9..12) { $hosts["192.168.1.$n"] = @{ Rtt = 1; Name = ''; NameDelayMs = 1; OpenPorts = @(); RefusedPorts = @(1..10000); Shares = @() } }
            $hosts['192.168.1.12'].OpenPorts = @(80)
            $neighbors = @{
                '192.168.1.9'  = @{ MAC = '90-09-D0-12-34-56'; State = 'Reachable' }           # Synology
                '192.168.1.11' = @{ MAC = 'DA-11-22-33-44-55'; State = 'Reachable' }
                '192.168.1.12' = @{ MAC = '24-9A-D8-12-34-56'; State = 'Reachable' }           # Yealink
            }
            $null = New-PSWFakeNetwork -NetworkInfo (New-PSWFakeNetworkInfo -IPAddress '192.168.1.10' -PrefixLength 29 -Gateway '192.168.1.14') -Hosts $hosts -Neighbors $neighbors
            Enable-PSWVirtualConsole -Width 120 -Inputs $Inputs
            Start-PowerSweep
        }
    }
    AfterEach { Disable-PSWVirtualConsole }

    It 'shows, uses and saves the vendor names' {
        Invoke-TestScan -Inputs 'P', "$TestDrive", 'J', 'S', 'Q'
        $lines = @(Get-PSWScreenLines | ForEach-Object { $_ -replace '[^\x20-\x7E]', '|' })
        @($lines | Where-Object { $_ -match '192\.168\.1\.9 .*\| NAS +\| 90-09-D0-12-34-56 *\| Synology ' }).Count | Should -Be 1
        @($lines | Where-Object { $_ -match '192\.168\.1\.11 .*\| Unknown +\| DA-11-22-33-44-55 *\| Private MAC ' }).Count | Should -Be 1
        @($lines | Where-Object { $_ -match '192\.168\.1\.12 .*\| Web Device +\| 24-9A-D8-12-34-56 *\| Yealink ' }).Count | Should -Be 1 -Because 'the open port already gave a type'
        $file = @(Get-ChildItem -LiteralPath $TestDrive -Filter 'PowerSweep_*.json' | Sort-Object LastWriteTimeUtc)[-1].FullName
        $saved = ([System.IO.File]::ReadAllText($file) | ConvertFrom-Json).Hosts
        @($saved | Where-Object { $_.IPAddress -eq '192.168.1.9' })[0].Vendor | Should -BeExactly 'Synology'
        @($saved | Where-Object { $_.IPAddress -eq '192.168.1.9' })[0].DeviceType | Should -BeExactly 'NAS'
    }
}

Describe 'tools/Update-VendorTable.ps1' {
    BeforeAll {
        $script:Sample = Join-Path $PSScriptRoot 'data/oui-sample.csv'
        function Invoke-Generator {
            # Runs the generator on a copy of the script and returns the new text of the copy.
            param([hashtable]$More = @{}, [string]$Copy = (Join-Path $TestDrive 'copy.ps1'))
            if (-not (Test-Path -LiteralPath $Copy)) { [System.IO.File]::WriteAllText($Copy, $script:FullText) }
            $all = @{ RegistryFile = $script:Sample; RegistryDate = '2026-01-02'; ScriptFile = $Copy; WarningAction = 'SilentlyContinue' }
            foreach ($key in $More.Keys) { $all[$key] = $More[$key] }
            $null = & $script:Generator @all
            return [System.IO.File]::ReadAllText($Copy)
        }
    }
    BeforeEach { Remove-Item -Path (Join-Path $TestDrive '*.ps1') -ErrorAction SilentlyContinue }

    It 'writes exactly the entries of the committed table for the vendors of the sample list' {
        $committed = Get-VendorEntry -Text $script:FullText
        $made = Get-VendorEntry -Text (Invoke-Generator)
        $made.Count | Should -Be 10
        foreach ($name in $made.Keys) { $made[$name] | Should -BeExactly $committed[$name] -Because $name }
    }

    It 'changes nothing outside the two markers, and gives the same bytes every time' {
        $pattern = '(?s)# VENDOR TABLE START.*?# VENDOR TABLE END'
        $first = Invoke-Generator
        $first.Contains("`r") | Should -BeFalse
        $first -match '2026-01-02: \d+ of \d+ prefixes, 10 names' | Should -BeTrue
        [regex]::Replace($first, $pattern, '') | Should -BeExactly ([regex]::Replace($script:FullText, $pattern, ''))
        Invoke-Generator | Should -BeExactly $first
        $bytes = [System.IO.File]::ReadAllBytes((Join-Path $TestDrive 'copy.ps1'))
        @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
    }

    It 'leaves out prefixes set by software and prefixes with two owners' {
        . ([scriptblock]::Create([regex]::Match((Invoke-Generator), '(?s)function Get-PSWVendorText \{.*?\n\}').Value))
        $table = @{}
        $null = Get-PSWVendorName -MAC '00-00-00-00-00-01' -Table $table
        $seen = @{}
        foreach ($row in @(Import-Csv -LiteralPath $script:Sample -Encoding UTF8)) { $seen[$row.Assignment] += 1 }
        $twice = @($seen.Keys | Where-Object { $seen[$_] -gt 1 })
        $local = @($seen.Keys | Where-Object { $_ -match '^.[26AE]' })
        $twice.Count | Should -BeGreaterThan 0
        $local.Count | Should -BeGreaterThan 0
        foreach ($prefix in $twice + $local) { $table.ContainsKey([System.Convert]::ToInt32($prefix, 16)) | Should -BeFalse -Because $prefix }
    }

    It 'refuses a names file with <Case>' -ForEach @(
        @{ Case = 'a name that is too long'; Text = 'FifteenLetters1 = Synology*' }
        @{ Case = 'an organisation under two names'; Text = "One = Synology*`nTwo = Synology Incorporated" }
        @{ Case = 'a line without organisations'; Text = 'Synology' }
        @{ Case = 'a name listed twice'; Text = "Synology = Synology*`nSynology = Sonos*" }
    ) {
        $names = Join-Path $TestDrive 'names.txt'
        [System.IO.File]::WriteAllText($names, $Text)
        { Invoke-Generator -More @{ NamesFile = $names } } | Should -Throw
        [System.IO.File]::ReadAllText((Join-Path $TestDrive 'copy.ps1')) | Should -BeExactly $script:FullText
    }

    It 'refuses a file that is not the list, and a script without the markers' {
        { Invoke-Generator -More @{ RegistryDate = 'today' } } | Should -Throw
        { & $script:Generator -RegistryFile (Join-Path $PSScriptRoot 'data/subnets.csv') -ScriptFile (Join-Path $TestDrive 'copy.ps1') } | Should -Throw '*not the IEEE list*'
        $bare = Join-Path $TestDrive 'bare.ps1'
        [System.IO.File]::WriteAllText($bare, "'nothing'`n")
        { Invoke-Generator -Copy $bare } | Should -Throw '*marker*'
    }

    It 'is plain ASCII with LF and passes the compatibility analyzer, and so is its names file' {
        foreach ($file in $script:Generator, (Join-Path $global:PSWTestRepoRoot 'tools/vendor-names.txt')) {
            $text = [System.IO.File]::ReadAllText($file)
            $text -cmatch '[^\n\x20-\x7E]' | Should -BeFalse -Because $file
        }
        if (-not (Get-Module -ListAvailable -Name PSScriptAnalyzer)) { Set-ItResult -Skipped -Because 'PSScriptAnalyzer is not installed'; return }
        $issues = @(Invoke-ScriptAnalyzer -Path $script:Generator -Settings (Join-Path $PSScriptRoot 'PSScriptAnalyzerSettings.Compat.psd1'))
        ($issues | ForEach-Object { 'line {0}: {1}' -f $_.Line, $_.Message }) -join "`n" | Should -BeNullOrEmpty
    }
}
