# Console layer of the shared core: glyphs, text shaping, renderers, prompts, path resolution.
# Everything is drawn on the virtual console of TestHelpers.ps1; the five real console seams run in a child process.

BeforeDiscovery {
    $script:Widths = @(40, 60, 80, 100, 120, 200 | ForEach-Object { @{ Width = $_ } })
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Get-PSWFunctionBlock -Script core -Override @{
            # Stand-in with the contract of the real one: enough to steer Read-PSWRange.
            'Resolve-PSWScanRange' = {
                param([string]$Start, [string]$End)
                $global:PSWTest.Events.Add("RESOLVE[$Start][$End]")
                $bad = @($Start, $End | Where-Object { $_ -match 'bad' })
                $result = [pscustomobject]@{ IsValid = $true; Error = ''; Note = ''; StartIP = $Start; EndIP = $Start; First = [long]1; Last = [long]1; Count = [long]1 }
                if ($bad.Count -gt 0) { $result.IsValid = $false; $result.Error = "'$($bad[0])' is not an IPv4 address." }
                if ($End) { $result.EndIP = $End }
                return $result
            }
        })

    function Get-LineLength { @(Get-PSWScreenLines | ForEach-Object { $_.Length } | Sort-Object -Unique) }
    $glyph = Get-PSWGlyph
}

Describe 'Text shaping' {
    It 'builds every glyph as one character that exists in the OEM code pages' {
        $names = 'H', 'V', 'TL', 'TR', 'BL', 'BR', 'LT', 'RT', 'TT', 'BT', 'X', 'DH', 'DV', 'DTL', 'DTR', 'DBL', 'DBR', 'Block', 'Fill', 'Empty', 'Upper', 'Lower'
        $codes = 0x2500, 0x2502, 0x250C, 0x2510, 0x2514, 0x2518, 0x251C, 0x2524, 0x252C, 0x2534, 0x253C, 0x2550, 0x2551, 0x2554, 0x2557, 0x255A, 0x255D, 0x2588, 0x25A0, 0x2591, 0x2580, 0x2584
        $glyph.Count | Should -Be $names.Count
        for ($i = 0; $i -lt $names.Count; $i++) {
            $glyph[$names[$i]] | Should -BeOfType [string]
            $glyph[$names[$i]] | Should -BeExactly ([string][char]$codes[$i]) -Because $names[$i]
        }
    }

    It 'formats <Text> to <Width> (<Align>) as <Expected>' -ForEach @(
        @{ Text = 'abc'; Width = 6; Align = 'Left'; Expected = 'abc   ' }
        @{ Text = 'abc'; Width = 6; Align = 'Right'; Expected = '   abc' }
        @{ Text = 'abc'; Width = 6; Align = 'Center'; Expected = ' abc  ' }
        @{ Text = 'abcdef'; Width = 6; Align = 'Left'; Expected = 'abcdef' }
        @{ Text = 'abcdefg'; Width = 6; Align = 'Left'; Expected = 'abcd..' }
        @{ Text = 'abcdefg'; Width = 3; Align = 'Left'; Expected = 'a..' }
        @{ Text = 'abcdefg'; Width = 2; Align = 'Left'; Expected = 'ab' }
        @{ Text = 'abcdefg'; Width = 0; Align = 'Left'; Expected = '' }
        @{ Text = ''; Width = 3; Align = 'Left'; Expected = '   ' }
        @{ Text = $null; Width = 3; Align = 'Center'; Expected = '   ' }
        @{ Text = "a`tb`r`nc$([char]27)"; Width = 8; Align = 'Left'; Expected = 'a b  c  ' }
    ) {
        Format-PSWText -Text $Text -Width $Width -Align $Align | Should -BeExactly $Expected
    }

    It 'wraps at words and indents continuation lines by two' {
        $lines = @(Split-PSWText -Text 'alpha beta gamma' -Width 10)
        ($lines -join '|') | Should -BeExactly 'alpha beta|  gamma'
        $lines = @(Split-PSWText -Text '  alpha beta gamma' -Width 12)
        ($lines -join '|') | Should -BeExactly '  alpha beta|    gamma'
    }

    It 'keeps the inner spacing of a line that fits' {
        @(Split-PSWText -Text '  Ports:   80' -Width 20) | Should -BeExactly '  Ports:   80'
    }

    It 'returns one empty string for <Name>' -ForEach @(
        @{ Name = 'null'; Text = $null }, @{ Name = 'empty'; Text = '' }, @{ Name = 'long blank text'; Text = ' ' * 50 }
    ) {
        $lines = @(Split-PSWText -Text $Text -Width 10)
        $lines.Count | Should -Be 1
        $lines[0] | Should -BeExactly ''
    }

    It 'never exceeds the width and never loses a character of a long word (width <Width>)' -ForEach @(
        @{ Width = 1 }, @{ Width = 2 }, @{ Width = 5 }, @{ Width = 17 }, @{ Width = 80 }
    ) {
        $word = -join (1..300 | ForEach-Object { [char](97 + $_ % 26) })
        foreach ($text in @($word, "    see $word now", ('ab ' * 90))) {
            $lines = @(Split-PSWText -Text $text -Width $Width)
            @($lines | Where-Object { $_.Length -gt $Width }).Count | Should -Be 0
            (($lines -join '') -replace ' ') | Should -BeExactly ($text -replace ' ')
        }
    }
}

Describe 'Layout at width <Width>' -ForEach $script:Widths {
    BeforeEach {
        Enable-PSWVirtualConsole -Width $Width
        $layout = [math]::Min($Width - 1, 110)
        $long = 'x' * 260
    }
    AfterEach { Disable-PSWVirtualConsole }

    It 'uses the window minus one column, at most 110' {
        Get-PSWLayoutWidth | Should -Be $layout
    }

    It 'draws boxes with rows of equal length for any content' {
        $bodies = @(@(), @(''), @($null), @('one'), @('a', '', $null, 'b'), @($long), @(('word ' * 60), "  tab`tand`r`nbreak"))
        foreach ($body in $bodies) {
            foreach ($title in @('', $null, 'TITLE', $long)) {
                Enable-PSWVirtualConsole -Width $Width
                @(Write-PSWBox -Title $title -Lines $body).Count | Should -Be 0
                Get-LineLength | Should -Be $layout
                Enable-PSWVirtualConsole -Width $Width
                Write-PSWBox -Title $title -Lines $body -Center
                Get-LineLength | Should -Be $layout
            }
        }
        Enable-PSWVirtualConsole -Width $Width
        Write-PSWBox -Title 'T' -Lines $null
        @(Get-PSWScreenLines).Count | Should -Be 2
    }

    It 'draws tables with rows of equal length, as wide as the layout' {
        $columns = @(
            @{ Name = 'IP Address'; Property = 'IP'; Width = 15 }
            @{ Name = 'Hostname'; Property = 'Name'; Flex = $true }
            @{ Name = 'Device Type'; Property = 'Type'; Width = 17; ColorProperty = 'Color' }
            @{ Name = 'MAC'; Property = 'MAC'; Width = 17; Color = 'Gray' }
            @{ Name = 'Response'; Property = 'Ms'; Width = 9; Align = 'Right' }
        )
        $rows = @(
            [pscustomobject]@{ IP = '192.168.1.10'; Name = $long; Type = 'Router'; MAC = 'AA-BB-CC-DD-EE-FF'; Ms = '12 ms'; Color = 'Magenta' }
            [pscustomobject]@{ IP = $null; Name = ''; Type = "a`r`nb"; Color = 'NoSuchColor' }
            [pscustomobject]@{ Other = 1 }
        )
        foreach ($set in @($rows, @($rows[0]), @(), $null, @($null))) {
            Enable-PSWVirtualConsole -Width $Width
            @(Write-PSWTable -Columns $columns -Rows $set).Count | Should -Be 0
            Get-LineLength | Should -Be $layout
        }
    }

    It 'keeps banner, header, status, progress and prompts inside the layout' {
        Show-PSWBanner -Version 'v5.0' -Tagline 'Network discovery'
        Show-PSWBanner -Version 'v5.0' -Tagline $long
        Show-PSWHeader -Text 'PowerSweep v5.0'
        Show-PSWHeader -Text $long
        Write-PSWStatus -Text $long
        [void](Read-PSWLine -Prompt ('Ports, e.g. 22,80,443 or 8000-8010 (Enter = keep, D = default 34)'))
        Write-PSWProgress -Activity 'Finding hosts' -Done 5 -Total 254 -Detail $long
        foreach ($line in @(Get-PSWScreenLines)) { ($line -replace ' <<EOF>>$').Length | Should -BeLessOrEqual $layout }
    }

    It 'draws menus with rows of equal length for any content' {
        $one = @{ Title = 'SCAN'; Items = 'S|Start scan|254 addresses', "2|IP range|$long", '3|Timeout|' }
        $two = @{ Title = ''; Items = 'Q|Quit' }
        $odd = @{ Title = $long; Items = "$long|$long|$long", '', "A|tab`there|a`r`nb", 'X|pipe|a|b' }
        $sets = @(
            @{ Groups = @(, @($one)) }, @{ Groups = @($one) }, @{ Groups = @(, @($one, $two)) }, @{ Groups = @(, @($two, $odd)) }
            @{ Groups = @(@($one), @($two, $one), @($odd), @($odd, $two), @($two, $two)) }
        )
        foreach ($set in $sets) {
            Enable-PSWVirtualConsole -Width $Width
            @(Write-PSWMenu -Groups $set.Groups).Count | Should -Be 0
            Get-LineLength | Should -Be $layout
        }
    }
}

Describe 'Menu' {
    BeforeAll {
        # Two groups: one panel, then two side by side with a different number of items.
        $groups = @(
            @(@{ Title = 'SCAN'; Items = 'S|Start scan|254 addresses', '4|Ports to scan|34 default ports' }),
            @(@{ Title = 'ALSO LOOK FOR'; Items = 'T|Open ports|ON', 'H|Shared folders|off' }, @{ Title = 'SAVE EVERY SCAN'; Items = 'E|As CSV|off', 'J|As JSON|ON', 'P|To folder|Desktop' })
        )
        $rowOf = { param($Text) @(Get-PSWScreenLines | Where-Object { $_.Contains($Text) }) }
    }
    AfterEach { Disable-PSWVirtualConsole }

    It 'shows every key with its label and value, and both panels of a group side by side' {
        Enable-PSWVirtualConsole -Width 80
        Write-PSWMenu -Groups $groups
        @(Get-PSWScreenLines).Count | Should -Be 8
        @(& $rowOf 'SCAN ')[0] | Should -Match "^$($glyph.TL).* SCAN .*$($glyph.TR)$"
        @(& $rowOf '34 default')[0] | Should -Match '^.  4  Ports to scan      34 default ports +.$'
        @(& $rowOf 'ALSO LOOK')[0] | Should -Match "^$($glyph.LT).* ALSO LOOK FOR .*$($glyph.TT).* SAVE EVERY SCAN .*$($glyph.RT)$"
        @(& $rowOf 'Shared folders')[0] | Should -Match 'H  Shared folders +off .*J  As JSON +ON '
        @(& $rowOf 'To folder')[0] | Should -Match "^$($glyph.V) +$($glyph.V)  P  To folder +Desktop"
        @(Get-PSWScreenLines)[-1] | Should -Match "^$($glyph.BL).*$($glyph.BT).*$($glyph.BR)$"
    }

    It 'puts the panels below each other in a narrow window' {
        foreach ($narrow in 40, 60, 70) {
            Enable-PSWVirtualConsole -Width $narrow
            Write-PSWMenu -Groups $groups
            @(Get-PSWScreenLines).Count | Should -Be 11
            foreach ($text in 'SCAN', 'ALSO LOOK FOR', 'SAVE EVERY SCAN', 'Desktop') { @(& $rowOf " $text ").Count | Should -BeGreaterThan 0 -Because "$text at $narrow" }
            @(& $rowOf 'Shared folders')[0] | Should -Not -Match 'JSON'
        }
    }

    It 'cuts a value that is too long with two dots' {
        Enable-PSWVirtualConsole -Width 80
        Write-PSWMenu -Groups @(, @(@{ Title = 'SCAN'; Items = ('4|Ports to scan|' + ('80, ' * 50)) }))
        @(& $rowOf 'Ports to scan')[0] | Should -Match "\.\. $($glyph.V)$"
    }

    It 'colours ON, and only ON, in green' {
        $calls = New-Object System.Collections.ArrayList
        function Write-Host { param([Parameter(Position = 0)]$Object, $ForegroundColor, [switch]$NoNewline) [void]$calls.Add(("$Object".Trim() + '=' + $ForegroundColor)) }
        Enable-PSWVirtualConsole -Width 80
        Write-PSWMenu -Groups $groups
        @($calls | Where-Object { $_ -like '*=Green' } | Sort-Object -Unique) | Should -Be 'ON=Green'
        $calls | Should -Contain 'off=Gray'
        $calls | Should -Contain 'T=Yellow'
    }
}

Describe 'Box and table content' {
    BeforeEach { Enable-PSWVirtualConsole -Width 80 }
    AfterEach { Disable-PSWVirtualConsole }

    It 'puts the title into the top border and wraps the body instead of cutting it' {
        Write-PSWBox -Title 'SETTINGS' -Lines @(('Path: ' + ('C:\folder name ' * 10)), '', 'end')
        $lines = @(Get-PSWScreenLines)
        $lines[0] | Should -Match ('^' + $glyph.TL + '.* SETTINGS .*' + $glyph.TR + '$')
        $lines[-1] | Should -BeExactly ($glyph.BL + $glyph.H * 77 + $glyph.BR)
        ([regex]::Matches((Get-PSWScreenText), 'folder')).Count | Should -Be 10
        $lines[-3].Trim($glyph.V, ' ') | Should -BeExactly ''
    }

    It 'draws one line per row and names the columns' {
        $rows = @(1..3 | ForEach-Object { [pscustomobject]@{ A = "a$_"; B = $_ } })
        Write-PSWTable -Columns @{ Name = 'First'; Property = 'A'; Flex = $true }, @{ Name = 'Second'; Property = 'B'; Width = 8; Align = 'Right' } -Rows $rows
        $lines = @(Get-PSWScreenLines)
        $lines.Count | Should -Be 7
        $lines[1] | Should -Match 'First.*Second'
        $lines[3] | Should -Match "a1 .* 1$($glyph.V)$"
    }

    It 'handles one row, and says so when there is none' {
        $columns = @{ Name = 'First'; Property = 'A'; Flex = $true }
        Write-PSWTable -Columns $columns -Rows ([pscustomobject]@{ A = 'solo' })
        Get-PSWScreenText | Should -Match 'solo'
        Get-PSWScreenText | Should -Not -Match '\(none\)'
        Write-PSWTable -Columns $columns -Rows @()
        Get-PSWScreenText | Should -Match '\(none\)'
        Write-PSWTable -Columns $columns -Rows @() -EmptyText 'nothing here'
        Get-PSWScreenText | Should -Match 'nothing here'
    }

    It 'drops columns from the right when the window is too narrow, and gives flex columns the rest' {
        $columns = @(
            @{ Name = 'AAA'; Property = 'A'; Width = 15 }, @{ Name = 'BBB'; Property = 'B'; Flex = $true }
            @{ Name = 'CCC'; Property = 'C'; Width = 17 }, @{ Name = 'DDD'; Property = 'D'; Width = 17 }, @{ Name = 'EEE'; Property = 'E'; Width = 9 }
        )
        Write-PSWTable -Columns $columns -Rows @()      # 58 fixed + 11 frame + 10 for the flex column = 79
        @(Get-PSWScreenLines)[1] | Should -Match 'AAA.*BBB.*CCC.*DDD.*EEE'
        Enable-PSWVirtualConsole -Width 79
        Write-PSWTable -Columns $columns -Rows @()
        @(Get-PSWScreenLines)[1] | Should -Match 'AAA.*BBB.*CCC.*DDD'
        @(Get-PSWScreenLines)[1] | Should -Not -Match 'EEE'
    }

    It 'has a row width of the text widths + 2 per column + 1 when nothing is flexible' {
        Write-PSWTable -Columns @{ Name = 'A'; Property = 'A'; Width = 5 }, @{ Name = 'B'; Property = 'B'; Width = 7 } -Rows ([pscustomobject]@{ A = 1; B = 2 })
        Get-LineLength | Should -Be 17
    }

    It 'colours a cell from its row, keeps going when the colour is unknown, and joins array values' {
        $calls = New-Object System.Collections.ArrayList
        function Write-Host {
            param([Parameter(Position = 0)]$Object, [System.ConsoleColor]$ForegroundColor = 'Black', [switch]$NoNewline)
            [void]$calls.Add([pscustomobject]@{ Text = "$Object"; Color = "$ForegroundColor"; End = -not $NoNewline })
        }
        $rows = @([pscustomobject]@{ A = 'router'; C = 'Magenta' }, [pscustomobject]@{ A = 'odd'; C = 'Pinkish' }, [pscustomobject]@{ A = @(1, 2) })
        Write-PSWTable -Columns @{ Name = 'A'; Property = 'A'; Width = 10; ColorProperty = 'C' } -Rows $rows
        @($calls | Where-Object { $_.Text -match 'router' })[0].Color | Should -Be 'Magenta'
        @($calls | Where-Object { $_.Text -match 'odd' }).Count | Should -Be 1
        @($calls | Where-Object { $_.Text -match '1 2' }).Count | Should -Be 1
    }
}

Describe 'Banner' {
    BeforeEach { Enable-PSWVirtualConsole -Width 100 }
    AfterEach { Disable-PSWVirtualConsole }

    It 'draws exactly the block letters of v4.1' {
        Show-PSWBanner -Version 'v5.0' -Tagline 'Tag'
        $lines = @(Get-PSWScreenLines)
        $lines.Count | Should -Be 7
        # The six art rows joined with LF, without the left margin and trailing blanks, hashed (this file must stay ASCII).
        $margin = $lines[0].Length - $lines[0].TrimStart().Length
        $art = (@($lines[0..5] | ForEach-Object { $_.Substring($margin).TrimEnd() }) -join "`n")
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $hash = [System.BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($art))) -replace '-'
        $sha.Dispose()
        $hash | Should -Be 'CD56A1C692168C1C6BF666565B3D863BD25060A13A071356E8E3B6FE8AD6846B'
        $lines[6].Trim() | Should -BeExactly 'Tag  v5.0'
    }

    It 'draws a <Rows>-row title at width <Width>' -ForEach @(
        @{ Width = 87; Rows = 6 }, @{ Width = 86; Rows = 3 }, @{ Width = 80; Rows = 3 }, @{ Width = 76; Rows = 3 }, @{ Width = 75; Rows = 1 }, @{ Width = 40; Rows = 1 }
    ) {
        Enable-PSWVirtualConsole -Width $Width
        Show-PSWBanner -Version 'v5.0' -Tagline 'Tag' -Animate
        $lines = @(Get-PSWScreenLines)
        $lines.Count | Should -Be ($Rows + 1)
        foreach ($line in $lines) { $line.Length | Should -BeLessThan $Width }
        if ($Rows -eq 3) { ($lines[0..2] -join '') -replace "[ $($glyph.Block)$($glyph.Upper)$($glyph.Lower)]" | Should -BeExactly '' }
        if ($Rows -eq 1) { $lines[0].Trim() | Should -BeExactly 'PowerSweep' }
        $lines[-1].Trim() | Should -BeExactly 'Tag  v5.0'
        $global:PSWTest.SleepMs | Should -BeLessOrEqual 350
    }

    It 'splits the title into two words by colour (width <Width>)' -ForEach @(@{ Width = 100 }, @{ Width = 80 }, @{ Width = 60 }) {
        $calls = New-Object System.Collections.ArrayList
        function Write-Host { param([Parameter(Position = 0)]$Object, $ForegroundColor, [switch]$NoNewline) [void]$calls.Add([pscustomobject]@{ Text = "$Object"; Color = "$ForegroundColor" }) }
        Enable-PSWVirtualConsole -Width $Width
        Show-PSWBanner -Version 'v5.0' -Tagline 'Tag'
        $title = @($calls | Select-Object -First ($calls.Count - 1))
        @($title | ForEach-Object { $_.Color } | Sort-Object -Unique) | Should -Be @('Cyan', 'White')
        if ($Width -eq 60) { ($title | ForEach-Object { $_.Text.Trim() }) | Should -Be @('Power', 'Sweep') }
    }

    It 'pauses at most 300 ms, only when asked to and interactive' {
        Show-PSWBanner -Version 'v' -Tagline 't'
        $global:PSWTest.SleepMs | Should -Be 0
        Show-PSWBanner -Version 'v' -Tagline 't' -Animate
        $global:PSWTest.SleepMs | Should -Be 300
        Enable-PSWVirtualConsole -Width 100 -Interactive $false
        Show-PSWBanner -Version 'v' -Tagline 't' -Animate
        $global:PSWTest.SleepMs | Should -Be 0
        @(Get-PSWScreenLines).Count | Should -Be 7
    }

    It 'has a one-line header for redraws' {
        Show-PSWHeader -Text 'PowerSweep v5.0'
        @(Get-PSWScreenLines).Count | Should -Be 1
        Get-PSWScreenText | Should -Match ' PowerSweep v5\.0 '
    }

    It 'clears the screen only when interactive' {
        Clear-PSWScreen
        $global:PSWTest.ClearCount | Should -Be 1
        $global:PSWTest.Interactive = $false
        Clear-PSWScreen
        $global:PSWTest.ClearCount | Should -Be 1
    }
}

Describe 'Progress and status' {
    BeforeEach { Enable-PSWVirtualConsole -Width 80 }
    AfterEach { Disable-PSWVirtualConsole }

    It 'draws one line in place with a single write' {
        $calls = New-Object System.Collections.ArrayList
        function Write-Host { param([Parameter(Position = 0)]$Object, $ForegroundColor, [switch]$NoNewline) [void]$calls.Add(@("$Object", [bool]$NoNewline)) }
        Write-PSWProgress -Activity 'Finding hosts' -Done 127 -Total 254 -Detail '3 found'
        $calls.Count | Should -Be 1
        $calls[0][1] | Should -BeTrue
        $calls[0][0].Length | Should -Be 80
        $calls[0][0][0] | Should -Be "`r"
        $calls[0][0] | Should -Match 'Finding hosts .* 50% \(127/254\), Esc stops  3 found'
    }

    It 'shortens the bar before the text' {
        Write-PSWProgress -Activity 'Finding hosts' -Done 1 -Total 2
        $wide = ([regex]::Matches((Get-PSWScreenText), $glyph.Fill)).Count
        Write-PSWProgress -Activity 'Finding hosts' -Done 1 -Total 2 -Detail '12 found, 240/s, ETA 1:02'
        $narrow = ([regex]::Matches((Get-PSWScreenText), $glyph.Fill)).Count
        $narrow | Should -BeLessThan $wide
        $narrow | Should -BeGreaterThan 0
        Get-PSWScreenText | Should -Match 'ETA 1:02'
    }

    It 'shows <Expected> for <Done> of <Total>' -ForEach @(
        @{ Done = 0; Total = 254; Expected = '0% (0/254)' }, @{ Done = 253; Total = 254; Expected = '99% (253/254)' }
        @{ Done = 29; Total = 100; Expected = '29% (29/100)' }
        @{ Done = 254; Total = 254; Expected = '100% (254/254)' }, @{ Done = 300; Total = 254; Expected = '100% (254/254)' }
        @{ Done = -1; Total = 254; Expected = '0% (0/254)' }, @{ Done = 0; Total = 0; Expected = '100% (0/0)' }
        @{ Done = 2147483648; Total = 4294967296; Expected = '50% (2147483648/4294967296)' }
    ) {
        Write-PSWProgress -Activity 'Work' -Done $Done -Total $Total
        Get-PSWScreenText | Should -Match (' ' + [regex]::Escape($Expected))
    }

    It 'leaves nothing behind when a status line, a clear or a shorter progress line follows' {
        Write-PSWProgress -Activity 'A very long activity name' -Done 9 -Total 10 -Detail 'many details here'
        Write-PSWProgress -Activity 'B' -Done 1 -Total 10
        Get-PSWScreenText | Should -Not -Match 'activity|details'
        Write-PSWStatus -Text 'Found 192.168.1.10' -Color Green
        @(Get-PSWScreenLines).Count | Should -Be 1
        @(Get-PSWScreenLines)[0].TrimEnd() | Should -BeExactly 'Found 192.168.1.10'
        Write-PSWProgress -Activity 'C' -Done 2 -Total 10
        @(Clear-PSWProgress).Count | Should -Be 0
        $global:PSWTest.Cursor | Should -Be 0
        Write-PSWStatus -Text ''
        (Get-PSWScreenText).Trim() | Should -BeExactly 'Found 192.168.1.10'
    }

    It 'prints status lines but no progress when not interactive' {
        $global:PSWTest.Interactive = $false
        Write-PSWProgress -Activity 'Work' -Done 1 -Total 2
        Clear-PSWProgress
        @(Get-PSWScreenLines).Count | Should -Be 0
        $global:PSWTest.CarriageReturns | Should -Be 0
        Write-PSWStatus -Text 'plain'
        Get-PSWScreenText | Should -BeExactly 'plain'
        $global:PSWTest.CarriageReturns | Should -Be 0
    }

    It 'survives a console that refuses to write' {
        function Write-Host { throw 'The handle is invalid.' }
        {
            Write-PSWProgress -Activity 'a' -Done 1 -Total 2
            Write-PSWStatus -Text 'a'
            Write-PSWBox -Title 'a' -Lines 'b'
            Write-PSWTable -Columns @{ Name = 'A'; Property = 'A'; Width = 5 } -Rows @()
            Show-PSWBanner -Version 'v' -Tagline 't'
            Show-PSWHeader -Text 'a'
        } | Should -Not -Throw
    }
}

Describe 'Prompts' {
    AfterEach { Disable-PSWVirtualConsole }

    It 'returns the trimmed answer and leaves type-ahead alone' {
        # Dropping keys here would eat the start of what a fast typist enters between two prompts of one dialog.
        Enable-PSWVirtualConsole -Inputs '  hello ', ''
        Read-PSWLine -Prompt 'First' | Should -BeExactly 'hello'
        Read-PSWLine -Prompt 'Second' | Should -BeExactly ''
        ($global:PSWTest.Events -join ' ') | Should -BeExactly 'READ[First] READ[Second]'
    }

    It 'returns $null at end of input and when the host cannot prompt' {
        Enable-PSWVirtualConsole
        Read-PSWLine -Prompt 'x' | Should -BeNullOrEmpty
        $null -eq (Read-PSWLine -Prompt 'x') | Should -BeTrue
        function Read-Host { throw 'PowerShell is in NonInteractive mode.' }
        $null -eq (Read-PSWLine -Prompt 'x') | Should -BeTrue
        function Read-Host { [CmdletBinding()] param($Prompt) Write-Error 'NonInteractive mode' }
        $null -eq (Read-PSWLine -Prompt 'x') | Should -BeTrue
    }

    It 'answers <Expected> for <Inputs> with default <Default>' -ForEach @(
        @{ Inputs = @('y'); Default = $false; Expected = $true; Reads = 1 }, @{ Inputs = @('YES'); Default = $false; Expected = $true; Reads = 1 }
        @{ Inputs = @('n'); Default = $true; Expected = $false; Reads = 1 }, @{ Inputs = @('No'); Default = $true; Expected = $false; Reads = 1 }
        @{ Inputs = @(''); Default = $true; Expected = $true; Reads = 1 }, @{ Inputs = @(''); Default = $false; Expected = $false; Reads = 1 }
        @{ Inputs = @(); Default = $true; Expected = $true; Reads = 1 }
        @{ Inputs = @('yep', 'maybe', 'y'); Default = $false; Expected = $true; Reads = 3 }
        @{ Inputs = @('a', 'b', 'c', 'y'); Default = $false; Expected = $false; Reads = 3 }
    ) {
        Enable-PSWVirtualConsole -Inputs $Inputs
        $answer = Read-PSWYesNo -Prompt 'Go on?' -Default $Default
        $answer | Should -BeOfType [bool]
        $answer | Should -Be $Expected
        $global:PSWTest.Prompts.Count | Should -Be $Reads
    }

    It 'is not answered by a key that was pressed before the question' {
        function Clear-PSWKeyBuffer { $global:PSWTest.Inputs.Clear() }     # everything queued so far was typed ahead
        Enable-PSWVirtualConsole -Inputs 'y'
        Read-PSWYesNo -Prompt 'Scan 65,534 addresses?' | Should -BeFalse
    }

    It 'drops type-ahead only before the first of its questions' {
        Enable-PSWVirtualConsole -Inputs 'what', 'y'
        Read-PSWYesNo -Prompt 'Go?' | Should -BeTrue
        ($global:PSWTest.Events -join ' ') | Should -BeExactly 'FLUSH READ[Go? (y/N)] READ[Go? (y/N)]'
    }

    It 'shows the yes/no default exactly once' {
        Enable-PSWVirtualConsole
        [void](Read-PSWYesNo -Prompt 'Save?')
        [void](Read-PSWYesNo -Prompt 'Save?' -Default $true)
        [void](Read-PSWYesNo -Prompt 'Save? (y/N)')
        ($global:PSWTest.Prompts -join '|') | Should -BeExactly 'Save? (y/N)|Save? (Y/n)|Save? (y/N)'
    }

    It 'reads <Expected> from <Inputs>' -ForEach @(
        @{ Inputs = @('500'); Expected = 500; Reads = 1; Hints = 0 }, @{ Inputs = @('100'); Expected = 100; Reads = 1; Hints = 0 }
        @{ Inputs = @('5000'); Expected = 5000; Reads = 1; Hints = 0 }, @{ Inputs = @(''); Expected = 300; Reads = 1; Hints = 0 }
        @{ Inputs = @(); Expected = 300; Reads = 1; Hints = 0 }, @{ Inputs = @('99', '5001', '200'); Expected = 200; Reads = 3; Hints = 2 }
        @{ Inputs = @('abc', '1.5', '99999999999', '200'); Expected = 300; Reads = 3; Hints = 3 }, @{ Inputs = @('abc', ''); Expected = 300; Reads = 2; Hints = 1 }
    ) {
        Enable-PSWVirtualConsole -Inputs $Inputs
        $value = Read-PSWInteger -Prompt 'Timeout in ms' -Current 300 -Min 100 -Max 5000
        $value | Should -BeOfType [int]
        $value | Should -Be $Expected
        $global:PSWTest.Prompts.Count | Should -Be $Reads
        $global:PSWTest.Prompts[0] | Should -Match '300'
        @(Get-PSWScreenLines | Where-Object { $_ -match '^[^<]*100[^<]*5000' }).Count | Should -Be $Hints
    }
}

Describe 'Range entry' {
    AfterEach { Disable-PSWVirtualConsole }

    It 'keeps the current range on <Name>' -ForEach @(
        @{ Name = 'a blank line'; Inputs = @(''); Reads = 1 }, @{ Name = 'end of input'; Inputs = @(); Reads = 1 }
        @{ Name = 'end of input at the second question'; Inputs = @('10.0.0.5'); Reads = 2 }
        @{ Name = 'three invalid answers'; Inputs = @('bad1', 'bad2', 'bad/3', '10.0.0.0/24'); Reads = 3 }
    ) {
        Enable-PSWVirtualConsole -Inputs $Inputs
        $null -eq (Read-PSWRange -Current '192.168.1.1 - 192.168.1.254') | Should -BeTrue
        $global:PSWTest.Prompts.Count | Should -Be $Reads
        $global:PSWTest.Prompts[0] | Should -BeExactly 'Start IP, CIDR or range (Enter = keep 192.168.1.1 - 192.168.1.254)'
    }

    It 'takes <Text> as it is, without a second question' -ForEach @(@{ Text = '10.0.0.0/24' }, @{ Text = '10.0.0.1 - 10.0.0.9' }) {
        Enable-PSWVirtualConsole -Inputs $Text
        (Read-PSWRange -Current 'x').StartIP | Should -BeExactly $Text
        $global:PSWTest.Prompts.Count | Should -Be 1
    }

    It 'means that one address when the end is left blank, never the old end' {
        Enable-PSWVirtualConsole -Inputs '10.0.0.5', ''
        $range = Read-PSWRange -Current '192.168.1.1 - 192.168.1.254'
        $range.EndIP | Should -BeExactly '10.0.0.5'
        $global:PSWTest.Prompts[1] | Should -BeExactly 'End IP (Enter = only 10.0.0.5)'
    }

    It 'combines start and end' {
        Enable-PSWVirtualConsole -Inputs '10.0.0.5', '10.0.0.9'
        $range = Read-PSWRange -Current ''
        "$($range.StartIP) $($range.EndIP)" | Should -BeExactly '10.0.0.5 10.0.0.9'
    }

    It 'gets both addresses complete when they were typed ahead' {
        function Clear-PSWKeyBuffer { $global:PSWTest.Inputs.Clear() }
        Enable-PSWVirtualConsole -Inputs '192.168.1.10', '192.168.1.20'
        $range = Read-PSWRange -Current ''
        "$($range.StartIP) $($range.EndIP)" | Should -BeExactly '192.168.1.10 192.168.1.20'
    }

    It 'explains a bad start or end and asks again' {
        Enable-PSWVirtualConsole -Inputs 'bad', '10.0.0.5', 'badend', '10.0.0.0/24'
        (Read-PSWRange -Current '').StartIP | Should -BeExactly '10.0.0.0/24'
        $text = Get-PSWScreenText
        $text | Should -Match "'bad' is not an IPv4 address"
        $text | Should -Match "'badend' is not an IPv4 address"
        $text | Should -Match 'Use 192\.168\.1\.0/24, 192\.168\.1\.10-192\.168\.1\.50 or a single address\.'
    }
}

Describe 'Path resolution' {
    BeforeAll {
        $env:PSW_TEST_FOLDER = 'from-env'
        Push-Location -LiteralPath $TestDrive
        $here = (Get-Location).ProviderPath
    }
    AfterAll { Pop-Location; Remove-Item -LiteralPath Env:\PSW_TEST_FOLDER }

    It 'resolves <Path> against the PowerShell location' -ForEach @(
        @{ Path = 'out.csv'; Expected = 'out.csv' }, @{ Path = '  out.csv  '; Expected = 'out.csv' }
        @{ Path = '"my folder"'; Expected = 'my folder' }, @{ Path = "'my folder'"; Expected = 'my folder' }
        @{ Path = '%PSW_TEST_FOLDER%'; Expected = 'from-env' }, @{ Path = 'a[1].json'; Expected = 'a[1].json' }
        @{ Path = './x/../y'; Expected = 'y' }
    ) {
        Resolve-PSWPath -Path $Path | Should -BeExactly (Join-Path $here $Expected)
    }

    It 'expands ~ and leaves absolute paths alone' {
        Resolve-PSWPath -Path '~' | Should -BeExactly $HOME
        Resolve-PSWPath -Path '~/scans' | Should -BeExactly (Join-Path $HOME 'scans')
        Resolve-PSWPath -Path '~\scans' | Should -BeExactly (Join-Path $HOME 'scans')
        Resolve-PSWPath -Path (Join-Path $here 'z') | Should -BeExactly (Join-Path $here 'z')
        Resolve-PSWPath -Path 'a~b' | Should -BeExactly (Join-Path $here 'a~b')
    }
}

Describe 'Real console seams without a console' {
    BeforeAll {
        # A child process with redirected input and output: the situation of an RMM agent or a scheduled task.
        $file = Join-Path $TestDrive 'seams.ps1'
        $code = (Get-PSWFunctionBlock -Script core -NoSeams).ToString() + @'

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
'WIDTH=' + (Get-PSWConsoleWidth)
'LAYOUT=' + (Get-PSWLayoutWidth)
'INTERACTIVE=' + (Test-PSWInteractive)
'CANCEL=' + (Test-PSWCancelRequested)
'LEAKS=' + @(@(Clear-PSWKeyBuffer) + @(Wait-PSWKey) + @(Clear-PSWScreen) + @(Write-PSWProgress -Activity 'BAR' -Done 1 -Total 2) + @(Clear-PSWProgress)).Count
'WINDOWS=' + (Test-PSWWindows)
'LINE=' + (Read-PSWLine -Prompt 'ask')
'EOF=' + ($null -eq (Read-PSWLine -Prompt 'ask'))
'END'
'@
        [System.IO.File]::WriteAllText($file, $code)
        $exe = (Get-Process -Id $PID).Path
        $output = @('typed line' | & $exe -NoProfile -ExecutionPolicy Bypass -File $file)
        $text = $output -join "`n"
    }

    It 'runs to the end without an error' { $text | Should -Match '(?m)^END' }
    It 'reports a usable width' {
        [int][regex]::Match($text, 'WIDTH=(\d+)').Groups[1].Value | Should -BeIn (40..300)
        [int][regex]::Match($text, 'LAYOUT=(\d+)').Groups[1].Value | Should -BeIn (39..110)
    }
    It 'is not interactive and never reports Esc' {
        $text | Should -Match 'INTERACTIVE=False'
        $text | Should -Match 'CANCEL=False'
    }
    It 'waits for no key and prints no prompt, progress or carriage return' {
        $text | Should -Match 'LEAKS=0'
        $text | Should -Not -Match 'Press any key|BAR'
        $text | Should -Not -Match "`r"
    }
    It 'reads piped lines, then end of input' {
        $text | Should -Match 'LINE=typed line'
        $text | Should -Match 'EOF=True'
    }
    It 'knows whether it runs on Windows' {
        $text | Should -Match ('WINDOWS=' + ([System.IO.Path]::DirectorySeparatorChar -eq '\'))
    }
}
