<#
.SYNOPSIS
    PowerSweep Lite 2.1 - quick look at what is on the network.
.DESCRIPTION
    Finds the devices on an IPv4 range and shows name, MAC address and device type. No port scan,
    no exports: use powersweep.ps1 for those. Works from a menu, runs as a normal user, needs no
    modules.

    Run it without saving a file:
        irm https://raw.githubusercontent.com/Coach40oz/PowerSweep/main/PowerSweeplite.ps1 | iex
    Or from a file:
        powershell -ExecutionPolicy Bypass -File .\PowerSweeplite.ps1

    Scan only networks you are allowed to scan.
.NOTES
    Author:   Ulises Paiz
    Version:  2.1 (Lite)
    Requires: Windows PowerShell 5.1 or PowerShell 7
    License:  MIT
    Project:  https://github.com/Coach40oz/PowerSweep
#>

#requires -Version 5.1

# One block, so that "irm ... | iex" leaves none of these functions behind in your session.
& {

#region PowerSweep.Core
# Shared by powersweep.ps1 and PowerSweeplite.ps1. Keep this region identical in both files (tests/Static.Tests.ps1 checks it).

# ---- Console: glyphs, text shaping, drawing, prompts ----------------------------------------------------------------

function Get-PSWGlyph {
    # Line and block characters by name, built from code points because the source must stay ASCII.
    # Only characters that exist in the OEM code pages 437 and 850, so raster fonts and redirected output can show them.
    $codes = @{
        H = 0x2500; V = 0x2502; TL = 0x250C; TR = 0x2510; BL = 0x2514; BR = 0x2518; LT = 0x251C; RT = 0x2524; TT = 0x252C; BT = 0x2534; X = 0x253C
        DH = 0x2550; DV = 0x2551; DTL = 0x2554; DTR = 0x2557; DBL = 0x255A; DBR = 0x255D; Block = 0x2588; Fill = 0x25A0; Empty = 0x2591
        Upper = 0x2580; Lower = 0x2584
    }
    $glyph = @{}
    foreach ($name in $codes.Keys) { $glyph[$name] = [string][char]$codes[$name] }
    return $glyph
}

function Format-PSWText {
    # Text as exactly Width characters: padded, or cut with a trailing '..'.
    param([string]$Text, [int]$Width, [string]$Align = 'Left')
    if ($Width -le 0) { return '' }
    # Host names and error messages come from outside: a stray line break or escape sequence must not move the cursor.
    $clean = $Text -replace '\p{Cc}', ' '
    if ($clean.Length -gt $Width) {
        if ($Width -le 2) { return $clean.Substring(0, $Width) }
        return $clean.Substring(0, $Width - 2) + '..'
    }
    if ($Align -eq 'Right') { return $clean.PadLeft($Width) }
    if ($Align -eq 'Center') { $clean = (' ' * [int][math]::Floor(($Width - $clean.Length) / 2)) + $clean }
    return $clean.PadRight($Width)
}

function Split-PSWText {
    # Word-wraps text into lines of at most Width characters; continuation lines are indented two more than the first.
    param([string]$Text, [int]$Width)
    if ($Width -lt 1) { $Width = 1 }
    $rest = ($Text -replace '\p{Cc}', ' ').TrimEnd()
    $margin = $rest.Length - $rest.TrimStart().Length
    $indent = ' ' * [math]::Min($margin + 2, [int][math]::Floor($Width / 2))
    while ($rest.Length -gt $Width) {
        # Last blank that still leaves a full line; a blank inside the margin is no place to break.
        $cut = $rest.LastIndexOf(' ', $Width)
        if ($cut -le $margin) { $cut = $Width }
        $rest.Substring(0, $cut).TrimEnd()
        $rest = $indent + $rest.Substring($cut).TrimStart()
        $margin = $indent.Length
    }
    $rest
}

function Get-PSWConsoleWidth {
    # Window width in columns (40 to 300), 80 when there is no window to ask.
    $width = 0
    try { $width = [int]$Host.UI.RawUI.WindowSize.Width } catch { $width = 0 }
    if ($width -le 0) { try { $width = [int][Console]::WindowWidth } catch { $width = 0 } }
    if ($width -le 0) { $width = 80 }
    return [math]::Max(40, [math]::Min(300, $width))
}

function Test-PSWInteractive {
    # True when a person can see in-place drawing and press keys. [Environment]::UserInteractive is no help: false in SSH sessions.
    if (@('ConsoleHost', 'Visual Studio Code Host') -notcontains $Host.Name) { return $false }
    try {
        if ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected) { return $false }
        $null = [Console]::KeyAvailable
        return $true
    }
    catch { return $false }
}

function Clear-PSWKeyBuffer {
    # Drops key presses that are still waiting.
    if (-not (Test-PSWInteractive)) { return }
    try { while ([Console]::KeyAvailable) { $null = [Console]::ReadKey($true) } } catch { return }
}

function Wait-PSWKey {
    # Prints a prompt and waits for one key; does nothing when nobody is there to press it.
    param([string]$Prompt = 'Press any key to continue...')
    if (-not (Test-PSWInteractive)) { return }
    Write-PSWSegment -Text $Prompt
    Clear-PSWKeyBuffer
    try {
        # Polling keeps Ctrl+C working; a blocking ReadKey would swallow it until the next key.
        while (-not [Console]::KeyAvailable) { [System.Threading.Thread]::Sleep(50) }
        $null = [Console]::ReadKey($true)
    }
    catch { return }
}

function Test-PSWCancelRequested {
    # True when Esc is among the keys pressed since the last call.
    if (-not (Test-PSWInteractive)) { return $false }
    $cancel = $false
    try { while ([Console]::KeyAvailable) { if ([Console]::ReadKey($true).Key -eq [System.ConsoleKey]::Escape) { $cancel = $true } } }
    catch { return $cancel }
    return $cancel
}

function Get-PSWLayoutWidth {
    # Width of everything that is drawn. The last window column stays empty: writing to it wraps the line in some consoles.
    return [math]::Max(39, [math]::Min((Get-PSWConsoleWidth) - 1, 110))
}

function Test-PSWWindows {
    # The only Windows check ($IsWindows does not exist in Windows PowerShell 5.1).
    return ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
}

function Resolve-PSWPath {
    # Turns a typed path into an absolute one, relative to the PowerShell location. Throws for a drive that does not exist.
    param([string]$Path)
    $text = $Path.Trim()
    if ($text -match '^(["''])(.*)\1$') { $text = $Matches[2] }
    $text = [System.Environment]::ExpandEnvironmentVariables($text)
    if ($text -match '^~($|[\\/])') { $text = $HOME + $text.Substring(1) }
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($text)
}

function Clear-PSWScreen {
    # Clears the window, if there is one.
    if (Test-PSWInteractive) { try { Clear-Host } catch { return } }
}

function Write-PSWSegment {
    # Every write to the screen goes through here: a lost console or an unknown colour name must not stop a scan.
    param([string]$Text, [string]$Color = 'Gray', [switch]$NoNewline)
    try { Write-Host $Text -ForegroundColor $Color -NoNewline:$NoNewline -ErrorAction Stop }
    catch { try { Write-Host $Text -NoNewline:$NoNewline } catch { return } }
}

function Write-PSWBox {
    # A titled frame as wide as the layout around word-wrapped lines.
    param([string]$Title, [string[]]$Lines, [string]$BorderColor = 'Cyan', [string]$TitleColor = 'Yellow', [string]$TextColor = 'White', [switch]$Center)
    $glyph = Get-PSWGlyph
    $width = Get-PSWLayoutWidth
    $inner = $width - 4
    $align = 'Left'
    if ($Center) { $align = 'Center' }

    $caption = ''
    if ($Title) { $caption = ' ' + (Format-PSWText -Text $Title -Width ([math]::Min($Title.Length, $width - 6))) + ' ' }
    Write-PSWSegment -Text ($glyph.TL + $glyph.H) -Color $BorderColor -NoNewline
    Write-PSWSegment -Text $caption -Color $TitleColor -NoNewline
    Write-PSWSegment -Text (($glyph.H * ($width - 3 - $caption.Length)) + $glyph.TR) -Color $BorderColor
    foreach ($line in $Lines) {
        foreach ($part in @(Split-PSWText -Text $line -Width $inner)) {
            Write-PSWSegment -Text ($glyph.V + ' ') -Color $BorderColor -NoNewline
            Write-PSWSegment -Text (Format-PSWText -Text $part -Width $inner -Align $align) -Color $TextColor -NoNewline
            Write-PSWSegment -Text (' ' + $glyph.V) -Color $BorderColor
        }
    }
    Write-PSWSegment -Text ($glyph.BL + ($glyph.H * ($width - 2)) + $glyph.BR) -Color $BorderColor
}

function Write-PSWMenu {
    # One frame of key lists. A group is one panel or two side by side; a panel is @{ Title; Items }, an item 'key|label|value'.
    param([object[]]$Groups)
    $glyph = Get-PSWGlyph
    $width = Get-PSWLayoutWidth
    $half = [int][math]::Floor(($width - 3) / 2)
    # No room for two panels side by side: one below the other.
    if ($width -lt 78) { $Groups = @(foreach ($group in $Groups) { foreach ($panel in @($group)) { , @($panel) } }) }
    $wasSplit = 0
    for ($g = 0; $g -le $Groups.Count; $g++) {
        # The line above each group carries the titles; the last round only draws the bottom line.
        $panels = @()
        $ends = 'LT', 'RT'
        if ($g -lt $Groups.Count) { $panels = @($Groups[$g]) } else { $ends = 'BL', 'BR' }
        if ($g -eq 0) { $ends = 'TL', 'TR' }
        $isSplit = [int]($panels.Count -eq 2)
        $joint = $glyph[('H', 'BT', 'TT', 'X')[$wasSplit + 2 * $isSplit]]
        $line = $glyph[$ends[0]] + ($glyph.H * $half) + $joint + ($glyph.H * ($width - 3 - $half)) + $glyph[$ends[1]]
        $done = 0
        for ($p = 0; $p -lt $panels.Count; $p++) {
            if (-not $panels[$p].Title) { continue }
            $start = 2 + $p * ($half + 1)
            $title = Format-PSWText -Text $panels[$p].Title -Width ([math]::Min($panels[$p].Title.Length, $half - 3))
            Write-PSWSegment -Text $line.Substring($done, $start - $done) -Color 'Cyan' -NoNewline
            Write-PSWSegment -Text (' ' + $title + ' ') -Color 'Yellow' -NoNewline
            $done = $start + $title.Length + 2
        }
        Write-PSWSegment -Text $line.Substring($done) -Color 'Cyan'
        $wasSplit = $isSplit

        $rows = [int]($panels | ForEach-Object { @($_.Items).Count } | Measure-Object -Maximum).Maximum
        for ($row = 0; $row -lt $rows; $row++) {
            for ($p = 0; $p -lt $panels.Count; $p++) {
                $size = @(($width - 2), $half, ($width - 3 - $half))[$isSplit + $p]
                $key, $label, $value = "$($panels[$p].Items | Select-Object -Skip $row -First 1)".Split([char[]]'|', 3)
                # ON and off are words: the colour only repeats what is written.
                $color = @('Gray', 'Green')[[int]($value -ceq 'ON')]
                Write-PSWSegment -Text $glyph.V -Color 'Cyan' -NoNewline
                Write-PSWSegment -Text ('  ' + (Format-PSWText -Text $key -Width 3)) -Color 'Yellow' -NoNewline
                Write-PSWSegment -Text (Format-PSWText -Text $label -Width 19) -Color 'White' -NoNewline
                Write-PSWSegment -Text ((Format-PSWText -Text $value -Width ($size - 25)) + ' ') -Color $color -NoNewline
            }
            Write-PSWSegment -Text $glyph.V -Color 'Cyan'
        }
    }
}

function Write-PSWTable {
    # A framed table. Border, header and data all come from the one list of column widths, so they always line up.
    param([hashtable[]]$Columns, [object[]]$Rows, [string]$EmptyText = '(none)')
    $glyph = Get-PSWGlyph
    $layout = Get-PSWLayoutWidth
    $frame = 'Gray'

    # A cell is one blank + text, a row has one bar more than columns. Too wide: drop columns from the right.
    $shown = @($Columns)
    while ($true) {
        $flex = @($shown | Where-Object { $_.ContainsKey('Flex') -and $_.Flex })
        $spare = $layout - 2 * $shown.Count - 1
        foreach ($column in $shown) { if ($flex -notcontains $column) { $spare -= [int]$column.Width } }
        if ($spare -ge 10 * $flex.Count -or $shown.Count -le 1) { break }
        $shown = @($shown[0..($shown.Count - 2)])
    }
    $share = 0
    $extra = 0
    if ($flex.Count -gt 0) {
        $share = [int][math]::Floor($spare / $flex.Count)
        $extra = $spare - $share * $flex.Count
    }
    $widths = @(foreach ($column in $shown) {
            if ($flex -contains $column) { $share + $extra; $extra = 0 }
            else { [math]::Min([int]$column.Width, $layout - 3) }
        })

    $rules = @($widths | ForEach-Object { $glyph.H * ($_ + 1) })
    $data = @($Rows | Where-Object { $null -ne $_ })
    $header = for ($i = 0; $i -lt $shown.Count; $i++) { $glyph.V + ' ' + (Format-PSWText -Text $shown[$i].Name -Width $widths[$i]) }
    Write-PSWSegment -Text ($glyph.TL + ($rules -join $glyph.TT) + $glyph.TR) -Color $frame
    Write-PSWSegment -Text ((@($header) -join '') + $glyph.V) -Color 'Yellow'
    if ($data.Count -eq 0) {
        $line = $rules -join $glyph.H
        Write-PSWSegment -Text ($glyph.LT + ($rules -join $glyph.BT) + $glyph.RT) -Color $frame
        Write-PSWSegment -Text ($glyph.V + ' ' + (Format-PSWText -Text $EmptyText -Width ($line.Length - 1)) + $glyph.V) -Color $frame
        Write-PSWSegment -Text ($glyph.BL + $line + $glyph.BR) -Color $frame
        return
    }
    Write-PSWSegment -Text ($glyph.LT + ($rules -join $glyph.X) + $glyph.RT) -Color $frame
    foreach ($row in $data) {
        # Neighbouring cells in the frame colour go out in one write: hundreds of hosts would be slow cell by cell.
        $pending = ''
        for ($i = 0; $i -lt $shown.Count; $i++) {
            $column = $shown[$i]
            $color = $frame
            if ($column.ContainsKey('Color')) { $color = $column.Color }
            if ($column.ContainsKey('ColorProperty') -and $row.PSObject.Properties[$column.ColorProperty]) { $color = [string]$row.($column.ColorProperty) }
            $align = 'Left'
            if ($column.ContainsKey('Align')) { $align = $column.Align }
            $value = ''
            if ($row.PSObject.Properties[$column.Property]) { $value = "$($row.($column.Property))" }
            $cell = ' ' + (Format-PSWText -Text $value -Width $widths[$i] -Align $align)
            $pending += $glyph.V
            if ($color -eq $frame) { $pending += $cell; continue }
            Write-PSWSegment -Text $pending -Color $frame -NoNewline
            Write-PSWSegment -Text $cell -Color $color -NoNewline
            $pending = ''
        }
        Write-PSWSegment -Text ($pending + $glyph.V) -Color $frame
    }
    Write-PSWSegment -Text ($glyph.BL + ($rules -join $glyph.BT) + $glyph.BR) -Color $frame
}

function Write-PSWProgress {
    # Draws the progress line over the previous one: always the full layout width, in one write, so nothing is left behind.
    param([string]$Activity, [long]$Done, [long]$Total, [string]$Detail)
    if (-not (Test-PSWInteractive)) { return }
    $glyph = Get-PSWGlyph
    $width = Get-PSWLayoutWidth
    $Total = [math]::Max([long]0, $Total)
    $Done = [math]::Max([long]0, [math]::Min($Done, $Total))
    # Multiply first: 29 / 100 * 100 would come out as 28.99.
    $percent = 100
    if ($Total -gt 0) { $percent = [int][math]::Floor(100.0 * $Done / $Total) }
    $tail = ' {0}% ({1}/{2}), Esc stops' -f $percent, $Done, $Total
    if ($Detail) { $tail += '  ' + $Detail }
    $bar = ''
    $size = [math]::Min(40, $width - $Activity.Length - $tail.Length - 3)
    if ($size -ge 5) {
        $fill = [int][math]::Floor($size * $percent / 100)
        $bar = ' [' + ($glyph.Fill * $fill) + ($glyph.Empty * ($size - $fill)) + ']'
    }
    Write-PSWSegment -Text ("`r" + (Format-PSWText -Text ($Activity + $bar + $tail) -Width $width)) -Color 'Cyan' -NoNewline
}

function Clear-PSWProgress {
    # Blanks the progress line and puts the cursor back at its start.
    if (Test-PSWInteractive) { Write-PSWSegment -Text ("`r" + (' ' * (Get-PSWLayoutWidth)) + "`r") -NoNewline }
}

function Write-PSWStatus {
    # One normal line of text; replaces the progress line if there is one.
    param([string]$Text, [string]$Color = 'Gray')
    Clear-PSWProgress
    Write-PSWSegment -Text (Format-PSWText -Text $Text -Width (Get-PSWLayoutWidth)).TrimEnd() -Color $Color
}

function Show-PSWBanner {
    # The start-up title: large letters, half as high below 87 columns, one word below 76. POWER and SWEEP differ in colour.
    param([string]$Version, [string]$Tagline, [switch]$Animate)
    $width = Get-PSWLayoutWidth
    $caption = (Format-PSWText -Text ($Tagline + '  ' + $Version) -Width $width -Align Center).TrimEnd()
    # Stand-ins for the block and double-line glyphs ($names below): none of them is a letter of PowerSweep.
    $split = 43
    $art = @(
        '######7  ######7 ##7    ##7#######7######7 #######7##7    ##7#######7#######7######7'
        '##F==##7##F===##7##|    ##|##F====J##F==##7##F====J##|    ##|##F====J##F====J##F==##7'
        '######FJ##|   ##|##| #7 ##|#####7  ######FJ#######7##| #7 ##|#####7  #####7  ######FJ'
        '##F===J ##|   ##|##|###7##|##F==J  ##F==##7L====##|##|###7##|##F==J  ##F==J  ##F===J'
        '##|     L######FJL###F###FJ#######7##|  ##|#######|L###F###FJ#######7#######7##|'
        'L=J      L=====J  L==JL==J L======JL=J  L=JL======J L==JL==J L======JL======JL=J'
    )
    if ($width -lt 86) {
        $split = 38
        $art = @(
            '##^^#_ _#^^#_ ##    ## ##^^^^ ##^^#_  _#^^^^ ##    ## ##^^^^ ##^^^^ ##^^#_'
            '##__#^ ##  ## ## ## ## ##^^^  ##^##^   ^^^#_ ## ## ## ##^^^  ##^^^  ##__#^'
            '##     ^#__#^ ^##^^##^ ##____ ##  ##  ____#^ ^##^^##^ ##____ ##____ ##'
        )
    }
    if ($width -lt 75) { $split = 5; $art = @('PowerSweep') }
    $glyph = Get-PSWGlyph
    $names = @{ '#' = 'Block'; '=' = 'DH'; '|' = 'DV'; 'F' = 'DTL'; '7' = 'DTR'; 'L' = 'DBL'; 'J' = 'DBR'; '^' = 'Upper'; '_' = 'Lower' }
    $artWidth = [int]($art | Measure-Object -Property Length -Maximum).Maximum
    $margin = ' ' * [int][math]::Floor(($width - $artWidth) / 2)
    foreach ($line in $art) {
        foreach ($sign in $names.Keys) { $line = $line.Replace($sign, $glyph[$names[$sign]]) }
        Write-PSWSegment -Text ($margin + $line.Substring(0, $split)) -Color 'White' -NoNewline
        Write-PSWSegment -Text $line.Substring($split) -Color 'Cyan'
        if ($Animate -and (Test-PSWInteractive)) { Start-Sleep -Milliseconds 50 }
    }
    Write-PSWSegment -Text $caption
}

function Show-PSWHeader {
    # One-line title for redraws; the banner appears only once per launch.
    param([string]$Text)
    $glyph = Get-PSWGlyph
    $width = Get-PSWLayoutWidth
    $caption = ($glyph.H * 2) + ' ' + (Format-PSWText -Text $Text -Width ([math]::Min($Text.Length, $width - 6))) + ' '
    Write-PSWSegment -Text ($caption + ($glyph.H * ($width - $caption.Length))) -Color 'Cyan'
}

function Read-PSWLine {
    # Asks for one line. Returns it trimmed, or $null at end of input and in hosts that cannot prompt.
    param([string]$Prompt)
    # A long prompt is wrapped above the input line; Read-Host itself adds ': '.
    $lines = @(Split-PSWText -Text $Prompt -Width ((Get-PSWLayoutWidth) - 2))
    for ($i = 0; $i -lt $lines.Count - 1; $i++) { Write-PSWSegment -Text $lines[$i] }
    # Waiting keys are kept: dropping them would cut the start off an address typed quickly after the previous prompt.
    $answer = $null
    try { $answer = Read-Host $lines[-1] -ErrorAction Stop } catch { return $null }
    if ($null -eq $answer) { return $null }
    return ([string]$answer).Trim()
}

function Read-PSWYesNo {
    # Asks a yes/no question, at most three times. Blank or no input means the default.
    param([string]$Prompt, [bool]$Default = $false)
    if ($Prompt -notmatch '\(y/n\)\s*$') {
        if ($Default) { $Prompt += ' (Y/n)' } else { $Prompt += ' (y/N)' }
    }
    # A key pressed before the question was visible must not confirm anything.
    Clear-PSWKeyBuffer
    for ($try = 1; $try -le 3; $try++) {
        $answer = Read-PSWLine -Prompt $Prompt
        if (-not $answer) { return $Default }
        if ($answer -match '^(y|yes)$') { return $true }
        if ($answer -match '^(n|no)$') { return $false }
        Write-PSWStatus -Text 'Please answer y or n.' -Color 'Yellow'
    }
    return $Default
}

function Read-PSWInteger {
    # Asks for a whole number, at most three times. Blank or no input keeps the current value.
    param([string]$Prompt, [int]$Current, [int]$Min, [int]$Max)
    if ($Prompt -notmatch '\(Enter\b') { $Prompt += " (Enter = keep $Current)" }
    for ($try = 1; $try -le 3; $try++) {
        $answer = Read-PSWLine -Prompt $Prompt
        if (-not $answer) { return $Current }
        $value = 0
        if ([int]::TryParse($answer, [ref]$value) -and $value -ge $Min -and $value -le $Max) { return $value }
        Write-PSWStatus -Text "Please enter a whole number from $Min to $Max." -Color 'Yellow'
    }
    return $Current
}

function Read-PSWRange {
    # Asks for the addresses to scan. Returns a Resolve-PSWScanRange object, or $null when the range stays as it is.
    param([string]$Current)
    $keep = 'cancel'
    if ($Current) { $keep = "keep $Current" }
    for ($try = 1; $try -le 3; $try++) {
        $start = Read-PSWLine -Prompt "Start IP, CIDR or range (Enter = $keep)"
        if (-not $start) { return $null }
        $range = Resolve-PSWScanRange -Start $start
        if ($range.IsValid -and $start -notmatch '[/-]') {
            $end = Read-PSWLine -Prompt "End IP (Enter = only $($range.StartIP))"
            if ($null -eq $end) { return $null }
            if ($end) { $range = Resolve-PSWScanRange -Start $start -End $end }
        }
        if ($range.IsValid) { return $range }
        Write-PSWStatus -Text $range.Error -Color 'Yellow'
        Write-PSWStatus -Text 'Use 192.168.1.0/24, 192.168.1.10-192.168.1.50 or a single address.' -Color 'Yellow'
    }
    return $null
}

# --- IPv4 math -----------------------------------------------------------------------------------------------------------
# Addresses are [long] numbers in address order. UInt32, shifts and BitConverter gave wrong masks and negative counts, and
# [IPAddress]::Parse accepts '1' and '192.168.1' as addresses.

function ConvertTo-PSWIPNumber {
    # '192.168.1.1' -> 3232235777, or $null when the text is not a strict dotted quad.
    param([string]$Address)
    $text = $Address.Trim()
    # [0-9] and \z on purpose: \d also matches digits of other scripts and $ allows a trailing line feed.
    if ($text -notmatch '\A(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}\z') { return $null }
    $number = [long]0
    foreach ($octet in $text.Split('.')) {
        if ([int]$octet -gt 255) { return $null }
        $number = $number * 256 + [int]$octet
    }
    return $number
}

function ConvertFrom-PSWIPNumber {
    # 3232235777 -> '192.168.1.1'
    param([long]$Number)
    return ('{0}.{1}.{2}.{3}' -f [math]::Floor($Number / 16777216), ([math]::Floor($Number / 65536) % 256), ([math]::Floor($Number / 256) % 256), ($Number % 256))
}

function Get-PSWSubnet {
    # Network, broadcast, mask and host range of an address with its prefix length; $null for an invalid address.
    param([string]$Address, [ValidateRange(0, 32)][int]$PrefixLength)
    $size = [long][math]::Pow(2, 32 - $PrefixLength)
    $number = ConvertTo-PSWIPNumber -Address $Address
    if ($null -eq $number) { return $null }
    $network = $number - ($number % $size)
    $broadcast = $network + $size - 1
    $first = $network
    $last = $broadcast
    # A /31 (point-to-point link) and a /32 have no network and broadcast address to leave out.
    if ($PrefixLength -lt 31) { $first++; $last-- }
    return [pscustomobject]@{
        Network      = ConvertFrom-PSWIPNumber -Number $network
        Broadcast    = ConvertFrom-PSWIPNumber -Number $broadcast
        FirstHost    = ConvertFrom-PSWIPNumber -Number $first
        LastHost     = ConvertFrom-PSWIPNumber -Number $last
        Mask         = ConvertFrom-PSWIPNumber -Number (4294967296 - $size)
        HostCount    = [long]($last - $first + 1)
        PrefixLength = $PrefixLength
    }
}

function Resolve-PSWScanRange {
    # Turns what the user typed (start and end, a-b, CIDR or one address) into a checked range. Never throws.
    param([string]$Start, [string]$End)
    $result = [pscustomobject]@{ IsValid = $false; Error = ''; Note = ''; StartIP = ''; EndIP = ''; First = [long]0; Last = [long]0; Count = [long]0 }
    $from = $Start.Trim()
    $to = $End.Trim()
    if (-not $from) { $result.Error = 'No start address was given.'; return $result }

    if (-not $to) {
        $to = $from
        if ($from.Contains('/')) {
            $address, $prefix = $from.Split([char[]]'/', 2)
            if (($null -eq (ConvertTo-PSWIPNumber -Address $address)) -or ($prefix.Trim() -notmatch '\A[0-9]{1,2}\z') -or ([int]$prefix -gt 32)) {
                $result.Error = "'$from' is not a valid network (expected an address and a prefix length from 0 to 32)."
                return $result
            }
            $subnet = Get-PSWSubnet -Address $address -PrefixLength ([int]$prefix)
            $from = $subnet.FirstHost
            $to = $subnet.LastHost
        }
        elseif ($from.Contains('-')) {
            $whole = $from
            $from, $to = @($from.Split([char[]]'-', 2) | ForEach-Object { $_.Trim() })
            if (-not ($from -and $to)) { $result.Error = "'$whole' is not a complete range."; return $result }
        }
    }

    # An end that is only the last number: 192.168.1.10-50.
    if (($to -match '\A[0-9]{1,3}\z') -and ($null -ne (ConvertTo-PSWIPNumber -Address $from))) { $to = $from.Substring(0, $from.LastIndexOf('.') + 1) + $to }
    foreach ($text in $from, $to) {
        if ($null -eq (ConvertTo-PSWIPNumber -Address $text)) { $result.Error = "'$text' is not a valid IPv4 address."; return $result }
    }
    $first = ConvertTo-PSWIPNumber -Address $from
    $last = ConvertTo-PSWIPNumber -Address $to
    if ($first -gt $last) {
        $first, $last = $last, $first
        $result.Note = 'The start was higher than the end, so they were swapped.'
    }
    $result.First = $first
    $result.Last = $last
    $result.Count = $last - $first + 1
    $result.StartIP = ConvertFrom-PSWIPNumber -Number $first
    $result.EndIP = ConvertFrom-PSWIPNumber -Number $last
    $result.IsValid = $true
    return $result
}

# --- Local network -------------------------------------------------------------------------------------------------------

function Get-PSWInterfaceCandidate {
    # One object per IPv4 address of every interface that is up. .NET only: Get-NetIPConfiguration takes seconds and fails without a gateway.
    $interfaces = @()
    try { $interfaces = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) } catch { $interfaces = @() }
    foreach ($nic in $interfaces) {
        try {
            if (("$($nic.NetworkInterfaceType)" -eq 'Loopback') -or ("$($nic.OperationalStatus)" -ne 'Up')) { continue }
            $properties = $nic.GetIPProperties()
            # The next three are extras: some adapters and platforms throw on them.
            $gateways = @()
            $dns = @()
            $mac = ''
            # ConvertTo-PSWIPNumber filters IPv6 and, because 0 counts as false, the 0.0.0.0 gateway of a VPN.
            try { $gateways = @($properties.GatewayAddresses | ForEach-Object { "$($_.Address)" } | Where-Object { ConvertTo-PSWIPNumber -Address $_ }) } catch { $gateways = @() }
            try { $dns = @($properties.DnsAddresses | ForEach-Object { "$_" } | Where-Object { ConvertTo-PSWIPNumber -Address $_ }) } catch { $dns = @() }
            try { $mac = ConvertTo-PSWMacAddress -Text "$($nic.GetPhysicalAddress())" } catch { $mac = '' }
            foreach ($unicast in $properties.UnicastAddresses) {
                # Prefix 0 means the system gave no mask; it would stand for the whole Internet.
                if (("$($unicast.Address.AddressFamily)" -ne 'InterNetwork') -or ($unicast.PrefixLength -lt 1)) { continue }
                [pscustomobject]@{
                    Name         = [string]$nic.Name
                    Description  = [string]$nic.Description
                    Type         = "$($nic.NetworkInterfaceType)"
                    IPAddress    = "$($unicast.Address)"
                    PrefixLength = [int]$unicast.PrefixLength
                    Gateway      = [string]($gateways | Select-Object -First 1)
                    DnsServers   = $dns
                    MacAddress   = $mac
                }
            }
        }
        catch { continue }
    }
}

function Get-PSWPreferredSourceAddress {
    # Local address of the default route, '' without one. Connecting a UDP socket only looks up the route: no packet is sent.
    $client = $null
    try {
        $client = New-Object System.Net.Sockets.UdpClient
        $client.Connect([System.Net.IPAddress]'192.0.2.1', 9)
        return "$($client.Client.LocalEndPoint.Address)"
    }
    catch { return '' }
    finally { if ($null -ne $client) { $client.Close() } }
}

function Select-PSWInterface {
    # Sorts interface candidates, the one worth scanning first. A VPN often owns the default route, so a LAN adapter with a gateway beats it.
    param([object[]]$Candidates, [string]$PreferredAddress)
    $vpn = 'VPN|\bTAP\b|TAP-|WireGuard|Wintun|AnyConnect|Cisco Secure Client|PANGP|GlobalProtect|Forti|Zscaler|Juniper|Pulse Secure|SonicWall|Check Point|Tailscale|ZeroTier|NordLynx'
    $order = 0
    $scored = foreach ($candidate in $Candidates) {
        $score = 0
        if ($candidate.Type -match 'Ethernet|Wireless') { $score += 4 }
        if ($candidate.Gateway) { $score += 2 }
        if ($candidate.IPAddress -eq $PreferredAddress) { $score += 1 }
        # Many VPN clients pose as an Ethernet card with a gateway of its own.
        if ("$($candidate.Name) $($candidate.Description)" -match $vpn) { $score -= 3 }
        if ($candidate.PrefixLength -ge 31) { $score -= 8 }
        if ($candidate.IPAddress -like '169.254.*') { $score -= 16 }
        [pscustomobject]@{ Score = $score; Order = $order; Candidate = $candidate }
        $order++
    }
    $scored | Sort-Object -Property @{ Expression = 'Score'; Descending = $true }, @{ Expression = 'Order'; Descending = $false } | ForEach-Object { $_.Candidate }
}

function Get-PSWNetworkInfo {
    # The network this computer is on (plus its other networks), $null when there is none.
    $candidates = @(Select-PSWInterface -Candidates @(Get-PSWInterfaceCandidate) -PreferredAddress (Get-PSWPreferredSourceAddress))
    if ($candidates.Count -eq 0) { return $null }
    $best = $candidates[0]
    $subnet = Get-PSWSubnet -Address $best.IPAddress -PrefixLength $best.PrefixLength
    $localNetworks = foreach ($candidate in $candidates) {
        $own = Get-PSWSubnet -Address $candidate.IPAddress -PrefixLength $candidate.PrefixLength
        [pscustomobject]@{
            IPAddress  = $candidate.IPAddress
            MacAddress = $candidate.MacAddress
            First      = ConvertTo-PSWIPNumber -Address $own.FirstHost
            Last       = ConvertTo-PSWIPNumber -Address $own.LastHost
        }
    }
    return [pscustomobject]@{
        IPAddress            = $best.IPAddress
        PrefixLength         = $best.PrefixLength
        SubnetMask           = $subnet.Mask
        Gateway              = $best.Gateway
        DnsServers           = @($best.DnsServers)
        InterfaceName        = $best.Name
        InterfaceDescription = $best.Description
        MacAddress           = $best.MacAddress
        Network              = $subnet.Network
        Broadcast            = $subnet.Broadcast
        FirstIP              = $subnet.FirstHost
        LastIP               = $subnet.LastHost
        HostCount            = $subnet.HostCount
        ComputerName         = [System.Environment]::MachineName
        OtherNetworks        = @($candidates | Select-Object -Skip 1 | ForEach-Object { '{0}/{1} ({2})' -f $_.IPAddress, $_.PrefixLength, $_.Name })
        LocalNetworks        = @($localNetworks)
    }
}

function Show-PSWNetworkInfo {
    # The YOUR NETWORK box: address, adapter and other networks; one line below 100 columns so that the menu still fits.
    param($Info)
    if ($null -eq $Info) {
        Write-PSWBox -Title 'YOUR NETWORK' -Lines @('No active IPv4 network was found. Enter an IP range before you scan.')
        return
    }
    $wide = (Get-PSWConsoleWidth) -ge 100
    $gateway = 'none'
    if ($Info.Gateway) { $gateway = $Info.Gateway }
    $address = 'Address  {0}/{1}' -f $Info.IPAddress, $Info.PrefixLength
    if ($wide) { $address += ' ({0})' -f $Info.SubnetMask }
    $address += '   Gateway ' + $gateway
    if (@($Info.DnsServers).Count -gt 0) { $address += '   DNS ' + (@($Info.DnsServers) -join ', ') }
    $lines = @($address)
    if ($wide) {
        $adapter = 'Adapter  ' + $Info.InterfaceName
        if ($Info.MacAddress) { $adapter += '   MAC ' + $Info.MacAddress }
        $lines += $adapter + ('   Computer {0}   {1}' -f $Info.ComputerName, $Info.InterfaceDescription)
        if (@($Info.OtherNetworks).Count -gt 0) { $lines += 'Also on  ' + (@($Info.OtherNetworks) -join ', ') }
    }
    # Cut instead of wrapped: long driver descriptions must not push the menu off the screen.
    $width = (Get-PSWLayoutWidth) - 4
    Write-PSWBox -Title 'YOUR NETWORK' -Lines @($lines | ForEach-Object { (Format-PSWText -Text $_ -Width $width).TrimEnd() })
}

function Get-PSWRangeText {
    # A range as '192.168.1.1 - 192.168.1.254' or one address, '' when none is set. Takes anything with StartIP and EndIP.
    param($Settings, [switch]$WithCount)
    $range = Resolve-PSWScanRange -Start $Settings.StartIP -End $Settings.EndIP
    if (-not $range.IsValid) { return '' }
    $text = $range.StartIP
    $unit = 'address'
    if ($range.Count -gt 1) { $text += ' - ' + $range.EndIP; $unit = 'addresses' }
    if ($WithCount) { $text += ' ({0} {1})' -f $range.Count, $unit }
    return $text
}

function Get-PSWScanMenuItem {
    # The menu rows both apps share, as 'key|label|value' with the values in force. The keys for range and speed differ per app.
    param([hashtable]$Settings, $NetworkInfo, [string]$RangeKey, [string]$SpeedKey)
    $item = @{
        Start   = "S|Start scan|set an IP range first ($RangeKey)"
        Range   = "$RangeKey|IP range|not set"
        Network = 'N|Local network|none found (N looks again)'
        Speed   = '{0}|Timeout and probes|{1} ms, {2} at a time' -f $SpeedKey, $Settings.Timeout, $Settings.ThreadCount
    }
    $range = Resolve-PSWScanRange -Start $Settings.StartIP -End $Settings.EndIP
    if ($range.IsValid) {
        $size = "$($range.Count) addresses"
        $text = "$($range.StartIP) - $($range.EndIP)"
        if ($range.Count -eq 1) { $size = '1 address'; $text = $range.StartIP }
        $item.Start = "S|Start scan|$size, " + (Get-PSWScanEstimate -Count $range.Count -TimeoutMs $Settings.Timeout -MaxConcurrency $Settings.ThreadCount)
        $item.Range = "$RangeKey|IP range|$text"
    }
    if ($null -ne $NetworkInfo) {
        $use = 'not in use'
        if (($range.StartIP -eq $NetworkInfo.FirstIP) -and ($range.EndIP -eq $NetworkInfo.LastIP)) { $use = 'in use' }
        $item.Network = "N|Local network|$($NetworkInfo.Network)/$($NetworkInfo.PrefixLength) ($use)"
    }
    return $item
}

# --- Neighbor (ARP) table ------------------------------------------------------------------------------------------------

function ConvertTo-PSWMacAddress {
    # Any common MAC notation -> 'AA-BB-CC-DD-EE-FF'; '' for anything that is not the address of one device.
    param([string]$Text)
    $digits = ($Text -replace '[^0-9A-Za-z]', '').ToUpperInvariant()
    if (($digits -cnotmatch '\A[0-9A-F]{12}\z') -or ($digits -eq '000000000000')) { return '' }
    # The lowest bit of the first byte marks multicast and broadcast.
    if (([System.Convert]::ToInt32($digits.Substring(0, 2), 16) % 2) -eq 1) { return '' }
    return ($digits -replace '(..)(?!\z)', '$1-')
}

function ConvertFrom-PSWArpText {
    # Entries of "arp -a". Only lines that START with an address count: the translated interface headers contain one too.
    param([string[]]$Lines)
    foreach ($line in $Lines) {
        if ($line -notmatch '^\s*([0-9.]+)\s+([0-9A-Fa-f]{2}(?:[-:][0-9A-Fa-f]{2}){5})(?:\s|$)') { continue }
        $address = $Matches[1]
        $mac = ConvertTo-PSWMacAddress -Text $Matches[2]
        if ($mac -and ($null -ne (ConvertTo-PSWIPNumber -Address $address))) { [pscustomobject]@{ IPAddress = $address; MAC = $mac; State = 'Unknown' } }
    }
}

function Get-PSWNeighborTable {
    # Hashtable IP address -> MAC and State of everything Windows has resolved on the local networks. Never throws.
    $table = @{}
    if (-not (Test-PSWWindows)) { return $table }
    $rows = $null
    try {
        # Some failures arrive as error records in spite of -ErrorAction Stop; merged into the output they neither get printed nor overlooked.
        $rows = @(foreach ($entry in @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop 2>&1)) {
                if ($entry -is [System.Management.Automation.ErrorRecord]) { throw $entry }
                [pscustomobject]@{ IPAddress = [string]$entry.IPAddress; MAC = (ConvertTo-PSWMacAddress -Text $entry.LinkLayerAddress); State = [string]$entry.State }
            })
    }
    catch { $rows = $null }
    if ($null -eq $rows) {
        try { $rows = @(ConvertFrom-PSWArpText -Lines @(arp -a 2>&1)) } catch { $rows = @() }
    }

    # An address can be listed once per interface: the best state wins (a state that is not in the list ranks below all others).
    $ranking = 'Unknown', 'Stale', 'Incomplete', 'Delay', 'Probe', 'Permanent', 'Reachable'
    foreach ($row in $rows) {
        # Incomplete = still being resolved. The scan waits for those, so they are kept without a MAC address.
        if ((-not $row.MAC) -and ($row.State -ne 'Incomplete')) { continue }
        $known = $table[$row.IPAddress]
        if (($null -ne $known) -and ([array]::IndexOf($ranking, $known.State) -ge [array]::IndexOf($ranking, $row.State))) { continue }
        $table[$row.IPAddress] = [pscustomobject]@{ MAC = $row.MAC; State = $row.State }
    }
    return $table
}

# --- Device type ---------------------------------------------------------------------------------------------------------

function Get-PSWDeviceType {
    # Best guess at what a host is, from its name and open ports. Ordered rules, the first match decides.
    # Vendor, if the caller knows it, is the maker of the network card; it only counts when nothing else tells the type.
    param([string]$IPAddress, [string]$Hostname, [int[]]$Ports = @(), [string]$Gateway, [string]$Vendor)
    if ($Gateway -and ($IPAddress -eq $Gateway)) { return 'Router/Gateway' }

    # Only the host label counts: a DNS suffix such as "wifi.school.edu" says nothing about the device.
    $label = ''
    $name = $Hostname.Trim()
    if (($name -ne 'Unknown') -and (-not $name.Contains(':')) -and ($null -eq (ConvertTo-PSWIPNumber -Address $name))) {
        $label = $name.Split('.')[0].ToLowerInvariant()
        # Names a DHCP or DNS server made up from the address, e.g. dhcp-10-1-20-45.
        if ($label -cmatch '^(?:[a-z]+-?)?\d{1,3}(?:-\d{1,3}){3}$') { $label = '' }
    }

    $provenWindows = @(135, 3389, 5985, 5986 | Where-Object { $Ports -contains $_ }).Count -gt 0
    $hasLdap = ($Ports -contains 389) -or ($Ports -contains 636)
    $provenDirectory = $hasLdap -and (($Ports -contains 88) -or $provenWindows)

    # Short words must stand alone, with an optional number: "ap", "ap01" and "lobby-ap2" match, "laptop" does not.
    $b = '(?<![a-z0-9])'
    $e = '\d*(?![a-z0-9])'
    $computers = 'WinPC', 'WinServer', 'Server', 'PC'
    $rules = @(
        @('WinPC', '^(?:desktop|laptop)-[a-z0-9]{7,8}$'),       # Windows 10/11 default names
        @('WinServer', '^win-[a-z0-9]{11}$'),                   # Windows Server default name
        @('Server', '(?<!ob|pre)server|srv'),
        @('PC', "$b(?:pc|ws|wks|wkstn|workstation|desktop|laptop|lt|nb|notebook|thinkpad|thinkcentre|latitude|optiplex|elitebook|probook|surface)$e"),
        @('Printer', "printer|laserjet|officejet|deskjet|$b(?:epson|canon|brother|lexmark|ricoh|kyocera|xerox|zebra|zbr|dymo|mfp|mfc|plotter)$e"),
        @('Printer', '^(?:npi[0-9a-f]{6}|hp[0-9a-f]{6}(?:[0-9a-f]{6})?|br[nw][0-9a-f]{12}|epson[0-9a-f]{6}|rnp[0-9a-f]{6,12}|xrx[0-9a-f]{12}|km[0-9a-f]{6}|et[0-9a-f]{12})$'),
        @('Camera', "camera|hikvision|dahua|reolink|amcrest|cctv|$b(?:[a-z]*cam|nvr|dvr|uvc|axis)$e"),
        @('Media Device', "apple-tv|fire-tv|smart-tv|webos|$b(?:roku|sonos|bravia|chromecast|appletv|firetv|androidtv|smarttv)|$b(?:tv|shield|kodi)$e"),
        @('iOS Mobile', 'iphone|ipad|ipod'),
        @('Android Mobile', "^android-[0-9a-f]{6,16}`$|$b(?:android|galaxy|pixel|oneplus|xiaomi|redmi|huawei)$e"),
        @('macOS', "macbook|${b}mac-?(?:mini|studio|pro)|$b(?:imac|mbp)$e"),
        @('VoIP Phone', "^sep[0-9a-f]{12}`$|$b(?:polycom|yealink|grandstream|snom|mitel|avaya|voip|ipphone|deskphone)$e"),
        @('IoT Device', "google-home|^esp[_-]?[0-9a-f]{6}`$|$b(?:shelly|tasmota|sonoff|esphome)|$b(?:iot|hue|nest|echo|alexa|ring|blink|wyze|eufy)$e"),
        @('NAS', "$b(?:synology|diskstation|rackstation|qnap|truenas|freenas|readynas|unraid|wdmycloud|mycloud)|${b}nas$e|^nas[0-9a-f]{6}`$|${b}ds\d{3,4}(?:plus|play|slim|j|se|xs)?(?![a-z0-9])"),
        @('Network Device', "^u[67]-[a-z]|$b(?:mikrotik|netgear|ruckus|meraki|fortigate|sonicwall|pfsense|opnsense|juniper|ubiquiti|openwrt|edgerouter|edgeswitch|tplink)"),
        @('Network Device', "$b(?:router|gateway|gw|ap|wap|accesspoint|wifi|wlan|switch|sw|firewall|fw|ubnt|unifi|uap|usw|udm|usg|uxg|ucg|eap|cisco|aruba|dlink|eero|orbi)$e"),
        @('Mobile Device', "$b(?:phone|tablet|mobile)$e"),
        # Weaker server words come last: "web-cam" is a camera.
        @('Server', "$b(?:dc|pdc|bdc|rodc|ad|sql|mssql|mysql|postgres|db|exch|exchange|mail|smtp|web|www|iis|app|apps|fs|file|files|backup|bkp|veeam|dns|dhcp|ftp|sftp)$e"),
        @('Server', "$b(?:hv|hyperv|esx|esxi|vcenter|vcsa|pve|proxmox|pbx|wsus|sccm|rds|nfs|ldap)$e")
    )
    $class = ''
    foreach ($rule in $rules) {
        # Ports that prove Windows overrule names that look like a printer, camera or access point.
        if ($provenWindows -and ($computers -notcontains $rule[0])) { continue }
        if ($label -cmatch $rule[1]) { $class = $rule[0]; break }
    }
    if ($class -and ($computers -notcontains $class)) { return $class }

    $windowsName = $label -cmatch "windows|${b}win$e"
    $linuxName = $label -cmatch "linux|ubuntu|debian|centos|fedora|raspberry|$b(?:rhel|lnx)$e"
    if (($class -eq 'WinPC') -or (($class -eq 'PC') -and ($provenWindows -or $windowsName))) { return 'Windows PC' }
    if ($class -eq 'PC') { return 'PC' }
    if ($provenDirectory) { return 'Directory Server' }
    if ($class) {
        if (($class -eq 'WinServer') -or $provenWindows -or $windowsName) { return 'Windows Server' }
        if (($Ports -contains 22) -or $linuxName) { return 'Linux Server' }
        return 'Server'
    }

    # No telling name: the ports decide, the most specific evidence first.
    if (($Ports -contains 9100) -and (-not $provenWindows)) { return 'Printer' }
    if (@(1433, 1521, 3306, 5432, 6379, 27017 | Where-Object { $Ports -contains $_ }).Count -gt 0) { return 'Database Server' }
    if (($Ports -contains 25) -or (@(110, 143, 465, 587, 993, 995 | Where-Object { $Ports -contains $_ }).Count -ge 2)) { return 'Mail Server' }
    if ($provenWindows) { return 'Windows' }
    if (($Ports -contains 88) -and (($Ports -contains 445) -or ($Ports -contains 5900))) { return 'macOS' }     # file or screen sharing uses a local Kerberos service
    if ($Ports -contains 23) { return 'Network Device' }
    if (($Ports -contains 139) -or ($Ports -contains 445) -or ($Ports -contains 2049)) { return 'File Server' }
    if (($Ports -contains 22) -or ($Ports -contains 111)) { return 'Linux' }
    if ($windowsName) { return 'Windows' }
    if ($linuxName) { return 'Linux' }
    if (@(80, 443, 8080, 8443 | Where-Object { $Ports -contains $_ }).Count -gt 0) { return 'Web Device' }

    # Makers of mostly one kind of device. HP, Apple, Samsung, Dell, Cisco, Ubiquiti and others that make many kinds must stay out.
    switch -Regex ($Vendor) {
        '^(?:Bixolon|Brother|Canon|Konica Minolta|Kyocera|Lexmark|Pantum|Printronix|Ricoh|RISO|SATO|Star Micronics|Xerox)$' { return 'Printer' }
        '^(?:Amcrest|Arecont|Arlo|Avigilon|Axis|Dahua|Ezviz|GeoVision|Hanwha|Hikvision|i-PRO|Lorex|Mobotix|Night Owl|Reolink|Swann|Uniview|Vivotek)$' { return 'Camera' }
        '^(?:Fanvil|Mitel|Poly|Snom|Spectralink|Yealink)$' { return 'VoIP Phone' }
        '^(?:Drobo|QNAP|Synology|Thecus)$' { return 'NAS' }
        '^(?:Arista|Brocade|Cambium|Check Point|Cradlepoint|DrayTek|Edgecore|eero|EnGenius|Extreme|F5|Fortinet|Juniper|Linksys|Luxul|MikroTik|Mist)$' { return 'Network Device' }
        '^(?:Netgear|Open Mesh|Pakedge|Palo Alto|Peplink|Riverbed|Ruckus|SonicWall|Sophos|Stormshield|VeloCloud|WatchGuard|Zyxel)$' { return 'Network Device' }
        '^(?:Roku|Sonos)$' { return 'Media Device' }
        '^(?:August|Blink|ecobee|Espressif|Lutron|Philips Hue|Ring|Shelly|Tuya|Wyze)$' { return 'IoT Device' }
    }
    return 'Unknown'
}

function Get-PSWDeviceTypeColor {
    # The one console color of a device type.
    param([string]$DeviceType)
    switch -Regex ($DeviceType) {
        'Router|Gateway|Network' { return 'Magenta' }
        'Server|NAS' { return 'Red' }
        'Windows' { return 'Cyan' }
        'Linux' { return 'Yellow' }
        'Printer' { return 'DarkYellow' }
        'Camera' { return 'DarkCyan' }
        'Web' { return 'Green' }
    }
    return 'White'
}

# ---- Scan engine: one thread that starts pings and name lookups and polls them; discovery is one loop --------------------

function New-PSWTicket {
    # One piece of asynchronous work: the .NET task plus what is needed to time it out and to clean it up.
    # Tag, Task and Resource belong to the Start-/Get-...Result pair; callers identify work by Address and Port.
    param($Task, [string]$Address, [int]$Port = 0, [int]$DeadlineMs = 0, $Resource = $null, $Tag = $null, [string]$ErrorText = '')
    return [pscustomobject]@{
        Task = $Task; Resource = $Resource; Tag = $Tag; Address = $Address; Port = $Port
        DeadlineMs = $DeadlineMs; StartedMs = [long]0; TimedOut = $false; ErrorText = $ErrorText
    }
}

function Close-PSWTicket {
    # Releases what the ticket holds; a child process is killed first (Dispose alone leaves it running). Never throws.
    param($Ticket)
    $resource = $Ticket.Resource
    $Ticket.Resource = $null
    if ($null -eq $resource) { return }
    try { if (($null -ne $resource.PSObject.Methods['Kill']) -and (-not $resource.HasExited)) { $resource.Kill() } } catch { $null = $_ }
    try { $resource.Dispose() } catch { $null = $_ }
}

function Start-PSWPing {
    # Starts one ICMP echo request and returns its ticket.
    param([string]$Address, [int]$TimeoutMs)
    $ping = [System.Net.NetworkInformation.Ping]::new()
    try {
        $task = $ping.SendPingAsync([System.Net.IPAddress]::Parse($Address), $TimeoutMs)
        # The ping times out by itself; the ticket only guards against one that does not (Windows may round up).
        return (New-PSWTicket -Task $task -Address $Address -DeadlineMs ($TimeoutMs + 200) -Resource $ping)
    }
    catch {
        $ping.Dispose()
        return (New-PSWTicket -Address $Address -ErrorText $_.Exception.GetBaseException().Message)
    }
}

function Get-PSWPingResult {
    # Round-trip time in ms, or $null without a reply. Ticket.ErrorText is set when the probe itself failed.
    param($Ticket)
    $result = $null
    $task = $Ticket.Task
    if ($null -ne $task) {
        if ($task.Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) {
            # Windows reports most local failures as a completed reply. Compare numbers: 11050 has no name in .NET.
            $reply = $task.Result
            $status = [int]$reply.Status
            if ($status -eq 0) {
                # A ping to a broadcast address is answered by some other host: that is no device at this address.
                if (($null -eq $reply.Address) -or ("$($reply.Address)" -eq $Ticket.Address)) { $result = [int]$reply.RoundtripTime }
            }
            elseif ((11002, 11012) -contains $status) { $Ticket.ErrorText = 'no route to that network' }
            elseif ($status -eq 11050) { $Ticket.ErrorText = 'the network is down or the local firewall blocks ping' }
            elseif ((11003, 11004, 11005, 11010, 11013, 11040, 11041) -notcontains $status) { $Ticket.ErrorText = "ping status $status" }
        }
        elseif ($task.IsFaulted) { $Ticket.ErrorText = $task.Exception.GetBaseException().Message }
    }
    Close-PSWTicket -Ticket $Ticket
    return $result
}

function Start-PSWReverseLookup {
    # Starts one reverse name lookup and returns its ticket (the OS call cannot be cancelled, only abandoned).
    param([string]$Address, [int]$DeadlineMs)
    try { return (New-PSWTicket -Task ([System.Net.Dns]::GetHostEntryAsync($Address)) -Address $Address -DeadlineMs $DeadlineMs) }
    catch { return (New-PSWTicket -Address $Address -ErrorText $_.Exception.GetBaseException().Message) }
}

function Get-PSWReverseLookupResult {
    # Host name, or '' when the lookup failed, timed out or only echoed the address.
    param($Ticket)
    $name = ''
    $task = $Ticket.Task
    if ($null -ne $task) {
        if ($task.Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) { $name = [string]$task.Result.HostName }
        elseif ($task.IsFaulted) { $null = $task.Exception }
    }
    Close-PSWTicket -Ticket $Ticket
    if ($name -eq $Ticket.Address) { return '' }
    return $name
}

function Enter-PSWWorkerReserve {
    # Makes sure that Count more worker threads start at once and returns the old minimum for Exit-PSWWorkerReserve.
    # Name lookups that hang block their threads, and above its minimum the pool adds only about two threads a second:
    # finished probes would be delivered too late and count as "no answer".
    param([int]$Count)
    $workers = 0; $io = 0; $maxWorkers = 0; $freeWorkers = 0; $unused = 0
    [System.Threading.ThreadPool]::GetMinThreads([ref]$workers, [ref]$io)
    [System.Threading.ThreadPool]::GetMaxThreads([ref]$maxWorkers, [ref]$unused)
    [System.Threading.ThreadPool]::GetAvailableThreads([ref]$freeWorkers, [ref]$unused)
    [void][System.Threading.ThreadPool]::SetMinThreads([math]::Max($workers, $Count + $maxWorkers - $freeWorkers), $io)
    return @{ Workers = $workers; Io = $io }
}

function Exit-PSWWorkerReserve {
    param([hashtable]$Previous)
    [void][System.Threading.ThreadPool]::SetMinThreads($Previous.Workers, $Previous.Io)
}

function New-PSWPump {
    # Holds the tickets in flight and the clock their deadlines are measured with.
    param([int]$MaxConcurrency)
    return [pscustomobject]@{
        InFlight = New-Object System.Collections.ArrayList
        Max      = [math]::Max(1, $MaxConcurrency)
        Clock    = [System.Diagnostics.Stopwatch]::StartNew()
    }
}

function Add-PSWTicket {
    # Puts a ticket in flight; its deadline starts now.
    param($Pump, $Ticket)
    $Ticket.StartedMs = $Pump.Clock.ElapsedMilliseconds
    [void]$Pump.InFlight.Add($Ticket)
}

function Receive-PSWTicket {
    # Takes every finished, failed or expired ticket out of the pump. Waits once (WaitMs) when there is none.
    param($Pump, [int]$WaitMs = 10)
    $ready = New-Object System.Collections.ArrayList
    $inFlight = $Pump.InFlight
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        $now = $Pump.Clock.ElapsedMilliseconds
        $i = 0
        while ($i -lt $inFlight.Count) {
            $ticket = $inFlight[$i]
            # A finished task wins over an expired deadline: this thread may have been busy elsewhere for seconds.
            if (($null -ne $ticket.Task) -and (-not $ticket.Task.IsCompleted)) {
                if (($ticket.DeadlineMs -le 0) -or (($now - $ticket.StartedMs) -lt $ticket.DeadlineMs)) { $i++; continue }
                $ticket.TimedOut = $true
            }
            [void]$ready.Add($ticket)
            $inFlight.RemoveAt($i)
        }
        if (($ready.Count -gt 0) -or ($WaitMs -le 0) -or ($attempt -eq 2)) { break }
        [System.Threading.Thread]::Sleep($WaitMs)
    }
    return $ready.ToArray()
}

function Stop-PSWPump {
    # Abandons everything still in flight (called from finally, so Ctrl+C leaves nothing running).
    param($Pump)
    foreach ($ticket in $Pump.InFlight) { Close-PSWTicket -Ticket $ticket }
    $Pump.InFlight.Clear()
}

function New-PSWHostRecord {
    # The one place that defines what a discovered host looks like.
    param([string]$IPAddress, [string]$ResponseTime, [string]$Method)
    return [pscustomobject]@{
        IPAddress    = $IPAddress
        Hostname     = 'Unknown'
        MAC          = 'Unknown'
        Status       = 'Online'
        ResponseTime = $ResponseTime
        OpenPorts    = ''
        DeviceType   = 'Unknown'
        Shares       = ''
        IPNumber     = [long](ConvertTo-PSWIPNumber -Address $IPAddress)
        Ports        = [int[]]@()
        Method       = $Method
    }
}

function Add-PSWFoundHost {
    # Adds a live host to the running scan and queues its name lookup. This PC's own name and MAC are already known.
    param([hashtable]$Scan, [string]$Address, [string]$ResponseTime, [string]$Method)
    $record = New-PSWHostRecord -IPAddress $Address -ResponseTime $ResponseTime -Method $Method
    $Scan.Hosts[$Address] = $record
    $Scan.Unshown[$Address] = $Scan.Clock.ElapsedMilliseconds
    $Scan.ShowQueue.Enqueue($Address)
    if (-not $Scan.Self.ContainsKey($Address)) { $Scan.NameQueue.Enqueue($Address); return }
    $record.Method = 'Local'                                 # it always answers itself: no proof that the network works
    $record.Hostname = $Scan.ComputerName
    if ($Scan.Self[$Address]) { $record.MAC = $Scan.Self[$Address] }
    Show-PSWFoundHost -Scan $Scan -Address $Address
}

function Show-PSWFoundHost {
    # Prints the "Found" line of a host, once. The name comes last, so everything before it lines up. The line replaces
    # the progress line, which is therefore due again at once.
    param([hashtable]$Scan, [string]$Address)
    if (-not $Scan.Unshown.ContainsKey($Address)) { return }
    $Scan.Unshown.Remove($Address)
    if ($Scan.Quiet) { return }
    $record = $Scan.Hosts[$Address]
    Write-PSWStatus -Text ('Found {0,-15}  {1,-8}  {2}' -f $Address, $record.ResponseTime, ($record.Hostname -replace '^Unknown$')) -Color Green
    $Scan.NextTickMs = [long]0
}

function Update-PSWNeighborSample {
    # Reads the neighbor table once and merges what it says about the scanned range into $Scan.Neighbors.
    # MAC and Verified (seen Reachable) only grow; Resolving and Verifying count the silent addresses still undecided.
    param([hashtable]$Scan)
    $sample = $Scan.Neighbors
    $startedMs = $Scan.Clock.ElapsedMilliseconds
    $table = Get-PSWNeighborTable
    $sample.Resolving = 0; $sample.Verifying = 0
    # Entries without a state come from "arp -a", which cannot tell a device that is there from one that was there.
    $sample.ArpOnly = (($table.Count -gt 0) -and (@($table.Values | Where-Object { $_.State -ne 'Unknown' }).Count -eq 0))
    foreach ($ip in @($table.Keys)) {
        $number = ConvertTo-PSWIPNumber -Address $ip
        if (($null -eq $number) -or ($number -lt $Scan.First) -or ($number -gt $Scan.Last)) { continue }
        $entry = $table[$ip]
        if ($entry.MAC) { $sample.MAC[$ip] = $entry.MAC }
        if ($entry.State -eq 'Reachable') { $sample.Verified[$ip] = $entry.MAC }
        elseif ($Scan.Hosts.ContainsKey($ip) -or $sample.Verified.ContainsKey($ip)) { continue }
        elseif ($entry.State -eq 'Incomplete') { $sample.Resolving++ }
        elseif (($entry.State -eq 'Delay') -or ($entry.State -eq 'Probe')) { $sample.Verifying++ }
    }
    $sample.EndedMs = $Scan.Clock.ElapsedMilliseconds
    # The first read also loads a PowerShell module; its duration says nothing about the next ones.
    if ($sample.Reads -gt 0) { $sample.DurationMs = $sample.EndedMs - $startedMs }
    $sample.Reads++
}

function Add-PSWQuietHost {
    # Adds what a ping cannot find: this PC when it did not answer, and silent devices whose MAC the OS has verified.
    # Called after every neighbor table read once the pings are over, so that names and ARP checks overlap.
    param([hashtable]$Scan, [switch]$Final)
    foreach ($ip in $Scan.Self.Keys) {
        if (-not $Scan.Hosts.ContainsKey($ip)) { Add-PSWFoundHost -Scan $Scan -Address $ip -ResponseTime 'This PC' -Method 'Local' }
    }
    if ($Final -and $Scan.Neighbors.ArpOnly) { [void]$Scan.Notes.Add('Get-NetNeighbor does not work on this PC: devices that block ping are not listed.') }
    $byMac = @{}
    foreach ($ip in $Scan.Neighbors.Verified.Keys) {
        if ($Scan.Hosts.ContainsKey($ip) -and ($Scan.Hosts[$ip].Method -ne 'ARP')) { continue }
        $mac = $Scan.Neighbors.Verified[$ip]
        if (-not $byMac.ContainsKey($mac)) { $byMac[$mac] = New-Object System.Collections.ArrayList }
        [void]$byMac[$mac].Add($ip)
    }
    foreach ($mac in $byMac.Keys) {
        $isProxy = ($byMac[$mac].Count -gt 8)                # a router answering ARP for others, not that many devices
        foreach ($ip in $byMac[$mac]) {
            if ($isProxy) { $Scan.Hosts.Remove($ip); $Scan.Unshown.Remove($ip) }
            elseif (-not $Scan.Hosts.ContainsKey($ip)) { Add-PSWFoundHost -Scan $Scan -Address $ip -ResponseTime 'ARP only' -Method 'ARP' }
        }
        if ($isProxy -and $Final) { [void]$Scan.Notes.Add(('{0} silent addresses share the MAC {1} (proxy ARP) and are not listed.' -f $byMac[$mac].Count, $mac)) }
    }
}

function Write-PSWScanProgress {
    # Draws the progress of a scan. View remembers the last call: a phase that is over is first drawn at 100%, and
    # while nothing moves the elapsed seconds are added, so the line never looks frozen.
    param([hashtable]$View, [string]$Activity, [long]$Done, [long]$Total, [string]$Detail, [long]$NowMs)
    if (($View.Activity -replace '\d') -ne ($Activity -replace '\d')) {          # the number of quiet devices may change
        if ($View.Activity) { Write-PSWProgress -Activity $View.Activity -Done $View.Total -Total $View.Total }
        $View.Done = [long]-1
    }
    if ($View.Done -ne $Done) { $View.MovedMs = $NowMs }
    if (($NowMs - $View.MovedMs) -ge 500) { $Detail += ', {0} s' -f [math]::Floor($NowMs / 1000) }
    $View.Activity = $Activity; $View.Done = $Done; $View.Total = $Total
    if ($Activity) { Write-PSWProgress -Activity $Activity -Done $Done -Total $Total -Detail $Detail }
}

function Format-PSWSweepRate {
    # Text behind '12 found' during the first pass: ', 420/s, ETA 1:05'. Meaningless in the first second, so empty then.
    param([long]$Done, [long]$Total, [long]$ElapsedMs)
    if (($ElapsedMs -lt 1000) -or ($Done -le 0)) { return '' }
    $left = [timespan]::FromSeconds([math]::Ceiling(($Total - $Done) * $ElapsedMs / 1000 / $Done))
    $eta = '{0:m\:ss}' -f $left
    if ($left.TotalHours -ge 1) { $eta = '{0}:{1:mm\:ss}' -f [math]::Floor($left.TotalHours), $left }
    return (', {0:0}/s, ETA {1}' -f ($Done * 1000 / $ElapsedMs), $eta)
}

function Invoke-PSWDiscovery {
    # Finds the live hosts between two addresses. One thread, one loop: every pass collects what has finished, starts
    # what there is room for and looks at the clock. .NET does the waiting, so pings, names and ARP checks overlap.
    param([long]$First, [long]$Last, [int]$TimeoutMs, [int]$MaxConcurrency, $NetworkInfo = $null, [switch]$Quiet)
    $count = $Last - $First + 1
    $smallRange = ($count -le 4096)
    $sweep = New-PSWPump -MaxConcurrency $MaxConcurrency
    $names = New-PSWPump -MaxConcurrency 64
    $clock = $sweep.Clock
    $scan = @{                                               # what this loop shares with the helper functions above
        First = $First; Last = $Last; Clock = $clock; Quiet = [bool]$Quiet
        Hosts = @{}; Self = @{}; ComputerName = ''           # address -> host record, own address -> own MAC
        Notes = New-Object System.Collections.ArrayList
        NameQueue = New-Object System.Collections.Queue      # addresses waiting for a name lookup
        ShowQueue = New-Object System.Collections.Queue      # addresses in the order they were found ...
        Unshown   = @{}                                      # ... and when, until their "Found" line is printed
        NextTickMs = [long]0                                 # when to look at Esc and draw the progress line again
        Neighbors = @{ MAC = @{}; Verified = @{}; Resolving = 0; Verifying = 0; Reads = 0; ArpOnly = $false; EndedMs = [long]0; DurationMs = [long]0 }
    }
    $neighbors = $scan.Neighbors
    $gateway = ''
    $onLink = [long]0                                        # how many addresses of the range are directly reachable
    if ($null -ne $NetworkInfo) {
        $gateway = $NetworkInfo.Gateway
        $scan.ComputerName = $NetworkInfo.ComputerName
        foreach ($local in @($NetworkInfo.LocalNetworks)) {
            $onLink = [math]::Max($onLink, ([math]::Min($Last, $local.Last) - [math]::Max($First, $local.First) + 1))
            $number = ConvertTo-PSWIPNumber -Address $local.IPAddress
            if (($number -ge $First) -and ($number -le $Last)) { $scan.Self[$local.IPAddress] = $local.MacAddress }
        }
    }
    if ($onLink -gt 256) { [void]$scan.Notes.Add('Large range: MAC addresses and devices that block ping may be incomplete. Scan it in /24 parts for full detail.') }

    $phase = 'First'                                         # First pass, Second pass, then Settle (names, ARP checks)
    $next = $First                                           # the range is only a cursor: memory does not grow with it
    $scanned = [long]0
    $retry = New-Object System.Collections.Queue             # silent addresses with the time of their second ping
    $retryTotal = 0
    $failed = New-Object 'System.Collections.Generic.HashSet[long]'     # addresses whose last ping could not be sent
    $lastError = ''
    $abandoned = New-Object System.Collections.ArrayList     # lookups past their deadline that still block a pool thread
    $cancelled = $false
    $settled = ($onLink -le 0)                               # no silent address is still being checked by the OS
    $firstPassEndMs = [long]0; $sweepEndMs = [long]0; $settleLimitMs = [long]0
    $nextReadMs = [long]5000; $nextReadAt = [long]0          # read the neighbor table then, once so many are scanned
    if ($smallRange) { $nextReadMs = [long]0; $nextReadAt = [long]200 }
    $view = @{ Activity = ''; Done = [long]0; Total = [long]0; MovedMs = [long]0 }

    $reserve = Enter-PSWWorkerReserve -Count 160             # up to 128 lookups may hang, 32 more deliver ping replies
    try {
        while ($true) {
            # --- collect names ---
            foreach ($ticket in @(Receive-PSWTicket -Pump $names -WaitMs 0)) {
                if ($ticket.TimedOut) { [void]$abandoned.Add($ticket.Task) }
                $name = Get-PSWReverseLookupResult -Ticket $ticket
                if ($name -and $scan.Hosts.ContainsKey($ticket.Address)) { $scan.Hosts[$ticket.Address].Hostname = $name }
                Show-PSWFoundHost -Scan $scan -Address $ticket.Address
            }

            # --- start pings and lookups while there is room ---
            while ((-not $cancelled) -and ($sweep.InFlight.Count -lt $sweep.Max)) {
                if (($phase -eq 'First') -and ($next -le $Last)) { $number = $next; $next++ }
                elseif (($phase -eq 'Second') -and ($retry.Count -gt 0) -and ($retry.Peek().DueMs -le $clock.ElapsedMilliseconds)) { $number = $retry.Dequeue().Number }
                else { break }
                Add-PSWTicket -Pump $sweep -Ticket (Start-PSWPing -Address (ConvertFrom-PSWIPNumber -Number $number) -TimeoutMs $TimeoutMs)
            }
            for ($i = $abandoned.Count - 1; $i -ge 0; $i--) { if ($abandoned[$i].IsCompleted) { $abandoned.RemoveAt($i) } }
            while ((-not $cancelled) -and ($scan.NameQueue.Count -gt 0) -and ($names.InFlight.Count -lt $names.Max)) {
                if (($names.InFlight.Count + $abandoned.Count) -ge 128) { break }
                Add-PSWTicket -Pump $names -Ticket (Start-PSWReverseLookup -Address $scan.NameQueue.Dequeue() -DeadlineMs 3000)
            }

            # --- collect pings (the loop rests here for a moment when nothing is ready) ---
            foreach ($ticket in @(Receive-PSWTicket -Pump $sweep -WaitMs 10)) {
                $rtt = Get-PSWPingResult -Ticket $ticket
                if ($phase -eq 'First') { $scanned++ }
                if ($null -ne $rtt) { Add-PSWFoundHost -Scan $scan -Address $ticket.Address -ResponseTime "$rtt ms" -Method 'ICMP'; continue }
                if ((-not $smallRange) -and (-not $ticket.ErrorText)) { continue }
                $number = ConvertTo-PSWIPNumber -Address $ticket.Address
                if ($ticket.ErrorText) { $lastError = $ticket.ErrorText; [void]$failed.Add($number) }
                else { [void]$failed.Remove($number) }
                # Windows repeats an unanswered ARP request after 1 s; an earlier second ping would wait on the same lost one.
                if ($smallRange -and ($phase -eq 'First')) { $retry.Enqueue([pscustomobject]@{ Number = $number; DueMs = $ticket.StartedMs + 1000 }) }
            }

            # --- ten times a second: Esc, overdue "Found" lines, progress ---
            $now = $clock.ElapsedMilliseconds
            $openNames = $scan.NameQueue.Count + $names.InFlight.Count
            if ($now -ge $scan.NextTickMs) {
                if (-not $cancelled) { $cancelled = Test-PSWCancelRequested }
                while ($scan.ShowQueue.Count -gt 0) {
                    $address = $scan.ShowQueue.Peek()
                    if ($scan.Unshown.ContainsKey($address) -and (($now - $scan.Unshown[$address]) -lt 1000)) { break }
                    Show-PSWFoundHost -Scan $scan -Address $scan.ShowQueue.Dequeue()
                }
                $scan.NextTickMs = $now + 100
                $found = $scan.Hosts.Count
                $undecided = $neighbors.Resolving + $neighbors.Verifying
                $activity = ''; $total = [long]0; $done = [long]0; $detail = "$found found"
                if ($phase -eq 'First') {
                    $activity = 'Finding hosts'; $total = $count; $done = $scanned; $detail += Format-PSWSweepRate -Done $scanned -Total $count -ElapsedMs $now
                }
                elseif ($phase -eq 'Second') { $activity = 'Checking silent addresses'; $total = $retryTotal; $done = $total - $retry.Count - $sweep.InFlight.Count }
                elseif ($openNames -gt 0) { $activity = 'Looking up names'; $total = $found; $done = [math]::Max(0, $total - $openNames) }
                elseif ($undecided -gt 0) {
                    $activity = "Checking $undecided quiet devices"
                    $total = $settleLimitMs - $firstPassEndMs; $done = [math]::Min($total, $now - $firstPassEndMs)
                }
                if ($activity -and (-not $Quiet)) { Write-PSWScanProgress -View $view -Activity $activity -Done $done -Total $total -Detail $detail -NowMs $now }
            }
            if ($cancelled -and ($sweep.InFlight.Count -eq 0)) { break }
            if ($cancelled) { continue }                     # let the pings in flight finish, start nothing else

            # --- is a pass over? ---
            $passEnded = $false
            if (($phase -eq 'First') -and ($next -gt $Last) -and ($sweep.InFlight.Count -eq 0)) {
                $phase = 'Second'; $firstPassEndMs = $now; $settleLimitMs = $now + 3500; $retryTotal = $retry.Count; $passEnded = $true
            }
            if (($phase -eq 'Second') -and ($retry.Count -eq 0) -and ($sweep.InFlight.Count -eq 0)) {
                $phase = 'Settle'; $sweepEndMs = $now; $passEnded = $true
            }
            if ($passEnded) { $nextReadAt = 0; $nextReadMs = $neighbors.EndedMs + $neighbors.DurationMs }

            # --- neighbor table: Windows forgets idle entries beyond about 256, so it is sampled during the sweep ---
            if ((-not $settled) -and ($now -ge $nextReadMs) -and ($scanned -ge $nextReadAt)) {
                Update-PSWNeighborSample -Scan $scan
                $pauseMs = $neighbors.DurationMs             # never spend more than half of the time reading
                if ($phase -ne 'First') {
                    # Undecided addresses are read again every second. Windows gives an ARP request up after 3 s, but
                    # checks a device it knew before only 5 s after the first packet.
                    $settleLimitMs = $firstPassEndMs + 3500
                    if ($neighbors.Verifying -gt 0) { $settleLimitMs = $firstPassEndMs + 6500 }
                    $pauseMs = [math]::Max($pauseMs, [math]::Min(1000, $settleLimitMs - $neighbors.EndedMs))
                }
                elseif ($smallRange) { $nextReadAt = $scanned + 200 }
                else { $pauseMs = [math]::Max(5000, 10 * $pauseMs) }
                $nextReadMs = $neighbors.EndedMs + $pauseMs
                if ($phase -eq 'Settle') {
                    $settled = ((($neighbors.Resolving + $neighbors.Verifying) -eq 0) -or ($now -ge $settleLimitMs))
                    Add-PSWQuietHost -Scan $scan
                }
            }

            # --- finished? ---
            if (($phase -eq 'Settle') -and $settled) {
                $openNames = $scan.NameQueue.Count + $names.InFlight.Count
                if ($openNames -eq 0) { break }
                if (($now - $sweepEndMs) -ge 15000) { [void]$scan.Notes.Add("$openNames host names were not looked up: the name server answers too slowly."); break }
            }
        }
        # After Esc, too: what is already certain is kept, and one more look tells the MAC addresses of what was found.
        if ($cancelled -and ($onLink -gt 0)) { Update-PSWNeighborSample -Scan $scan }
        Add-PSWQuietHost -Scan $scan -Final
        while ($scan.ShowQueue.Count -gt 0) { Show-PSWFoundHost -Scan $scan -Address $scan.ShowQueue.Dequeue() }
        if (-not ($Quiet -or $cancelled)) { Write-PSWScanProgress -View $view }    # the last phase ends at 100%, too
    }
    catch { throw }                                          # without this line PowerShell would carry on after the loop
    finally {
        Exit-PSWWorkerReserve -Previous $reserve
        Stop-PSWPump -Pump $sweep
        Stop-PSWPump -Pump $names
        if (-not $Quiet) { Clear-PSWProgress }
    }

    $hosts = @($scan.Hosts.Values | Sort-Object -Property IPNumber)
    foreach ($record in $hosts) {
        if ($record.ResponseTime -ne 'This PC') { [void]$failed.Remove($record.IPNumber) }           # found after all
        if (($record.MAC -eq 'Unknown') -and $neighbors.MAC.ContainsKey($record.IPAddress)) { $record.MAC = $neighbors.MAC[$record.IPAddress] }
        $record.DeviceType = Get-PSWDeviceType -IPAddress $record.IPAddress -Hostname $record.Hostname -Ports $record.Ports -Gateway $gateway
    }
    $probeErrors = [long]$failed.Count
    # Addresses about which nothing is known, as numbers: there can be thousands. This PC is known, ping or not.
    foreach ($record in $hosts) { [void]$failed.Remove($record.IPNumber) }
    $unprobed = New-Object 'long[]' $failed.Count
    $failed.CopyTo($unprobed)
    [array]::Sort($unprobed)
    return [pscustomobject]@{
        Hosts = $hosts; Scanned = $scanned; Cancelled = $cancelled; ElapsedMs = [long]$clock.ElapsedMilliseconds
        ProbeErrors = $probeErrors; LastError = $lastError; Notes = [string[]]$scan.Notes.ToArray(); Unprobed = $unprobed
    }
}

function Get-PSWScanEstimate {
    # Rough duration of a scan in which almost nothing answers: 'a few seconds', 'about 40 seconds', 'about 6 minutes'.
    param([long]$Count, [int]$TimeoutMs, [int]$MaxConcurrency)
    $seconds = [math]::Ceiling($Count / [math]::Max(1, $MaxConcurrency)) * $TimeoutMs / 1000
    if ($Count -le 4096) { $seconds = 2 * $seconds }         # silent addresses are pinged twice
    $seconds = 3 + [math]::Max($seconds, $Count / 1500)      # more probes stop helping: starting them takes time, too
    if ($seconds -le 5) { return 'a few seconds' }
    if ($seconds -le 55) { return ('about {0} seconds' -f (5 * [math]::Ceiling($seconds / 5))) }
    $minutes = [math]::Round($seconds / 60)
    if ($minutes -le 1) { return 'about 1 minute' }
    if ($minutes -lt 90) { return "about $minutes minutes" }
    return ('about {0} hours' -f [math]::Round($minutes / 60))
}

# ---- What both scripts print after a scan: details scroll up, the answer comes last, the hint line says what is next ----

function Format-PSWCount {
    # 1, 'host' -> '1 host'; 3, 'host' -> '3 hosts'.
    param([long]$Count, [string]$Noun)
    if ($Count -eq 1) { return "1 $Noun" }
    return "$Count ${Noun}s"
}

function Write-PSWReportLine {
    # Prints one report line outside a box, word-wrapped to the layout.
    param([string]$Text, [string]$Color = 'Gray')
    foreach ($line in @(Split-PSWText -Text $Text -Width (Get-PSWLayoutWidth))) { Write-PSWSegment -Text $line -Color $Color }
}

function Show-PSWHostTable {
    # The result table. In a narrow window the host name gets the room of the Response column.
    # Hosts with a Vendor get a column for it when the window is wide enough; the Lite script knows no vendors.
    param([object[]]$Hosts)
    $layout = Get-PSWLayoutWidth
    $isNarrow = ($layout -lt 90)
    $withVendor = (($layout -ge 100) -and (@($Hosts | Where-Object { ($null -ne $_) -and $_.PSObject.Properties['Vendor'] -and $_.Vendor }).Count -gt 0))
    $nameRoom = [int]::MaxValue                              # beside a vendor the name has less room: what the other columns leave
    if ($withVendor) { $nameRoom = $layout - 85 }
    # A dash instead of 'Unknown': the gaps must not be louder than the names. No room for a DNS suffix: leave it out.
    $name = @{ Name = 'Hostname'; Expression = { $text = $_.Hostname; if ($isNarrow -or ($text.Length -gt $nameRoom)) { $text = $text.Split('.')[0] }; $text -replace '^Unknown$', '-' } }
    $mac = @{ Name = 'MAC'; Expression = { $_.MAC -replace '^Unknown$', '-' } }
    $maker = @{ Name = 'Vendor'; Expression = { if ($withVendor -and $_.PSObject.Properties['Vendor'] -and $_.Vendor) { $_.Vendor } else { '-' } } }
    $color = @{ Name = 'TypeColor'; Expression = { Get-PSWDeviceTypeColor -DeviceType $_.DeviceType } }
    $rows = @($Hosts | Where-Object { $null -ne $_ } | Select-Object -Property IPAddress, $name, DeviceType, $mac, $maker, ResponseTime, $color)
    $columns = @(
        @{ Name = 'IP Address'; Property = 'IPAddress'; Width = 15 }
        @{ Name = 'Hostname'; Property = 'Hostname'; Flex = $true; Color = 'White' }
        @{ Name = 'Device Type'; Property = 'DeviceType'; Width = 17; ColorProperty = 'TypeColor' }
        @{ Name = 'MAC Address'; Property = 'MAC'; Width = 17 }
        @{ Name = 'Response'; Property = 'ResponseTime'; Width = 9 }
    )
    if ($isNarrow) { $columns = $columns[0..3] }
    if ($withVendor) { $columns = $columns[0..3] + @{ Name = 'Vendor'; Property = 'Vendor'; Width = 14 } + $columns[4] }
    Show-PSWHeader -Text 'HOSTS'
    Write-PSWTable -Rows $rows -EmptyText '(no hosts)' -Columns $columns
}

function Get-PSWScanProblem {
    # Why a finished discovery has nothing to report, as text lines; nothing when there is a report to show.
    param($Result, [string]$Range, [long]$Total, [bool]$IsLocal)
    $hosts = @($Result.Hosts | Where-Object { $null -ne $_ })
    if (@($hosts | Where-Object { ($Total -eq 1) -or ($_.Method -ne 'Local') }).Count -gt 0) { return }
    if ($Result.Cancelled) { return "Stopped after $($Result.Scanned) of $Total addresses. No other device had answered yet." }
    if (($Result.ProbeErrors -gt 0) -and (($Result.ProbeErrors + $hosts.Count) -ge $Result.Scanned)) { return "Could not probe the network: $($Result.LastError)" }
    "No other devices answered in $Range."
    foreach ($note in @($Result.Notes)) { if ($note) { "Note: $note" } }
    if ($IsLocal) { return 'Try a longer timeout or check the range.' }
    return 'Outside the local network only hosts that answer ping can be found; a firewall may block it.'
}

function Show-PSWScanResult {
    # Closes a report: what limits the result, then the one line that sums up the scan.
    param($Result, [long]$Total, [double]$Seconds, [string[]]$Notes = @())
    if ($Result.ProbeErrors -gt 0) { $Notes += '{0} of {1} addresses could not be probed: {2}' -f $Result.ProbeErrors, $Result.Scanned, $Result.LastError }
    foreach ($note in (@($Result.Notes) + $Notes)) { if ($note) { Write-PSWReportLine -Text "Note: $note" -Color 'Yellow' } }
    $text = 'Hosts found: {0} of {1} addresses in {2:0.0} s' -f @($Result.Hosts).Count, $Result.Scanned, $Seconds
    if (-not $Result.Cancelled) { Write-PSWReportLine -Text $text -Color 'Green'; return }
    $text += ' - stopped early'
    if ($Result.Scanned -lt $Total) { $text += ", $($Total - $Result.Scanned) not checked" }
    Write-PSWReportLine -Text $text -Color 'Yellow'
}

function Show-PSWHint {
    # What can be done next, one 'key label' text per item: 'S scan again'. Wraps between items, so no key is ever cut off.
    param([string[]]$Items)
    $used = 0
    foreach ($item in $Items) {
        if (($used -gt 0) -and (($used + 2 + $item.Length) -gt (Get-PSWLayoutWidth))) { Write-PSWSegment -Text ''; $used = 0 }
        if ($used -gt 0) { Write-PSWSegment -Text '  ' -NoNewline; $used += 2 }
        $key, $label = $item -split ' ', 2
        Write-PSWSegment -Text $key -Color 'Yellow' -NoNewline
        Write-PSWSegment -Text " $label" -NoNewline
        $used += $item.Length
    }
    Write-PSWSegment -Text ''
}

#endregion PowerSweep.Core

#region PowerSweep.LiteApp

# ---- Lite app: menu, dialogs and scan. $State holds everything the app remembers while it runs -------------------------

function Show-PSWLiteMenu {
    # The menu: every setting with its current value next to the key that changes it.
    param([hashtable]$State)
    $scan = Get-PSWScanMenuItem -Settings $State.Settings -NetworkInfo $State.NetworkInfo -RangeKey 'C' -SpeedKey 'T'
    Write-PSWMenu -Groups @(
        @(@{ Title = 'SCAN'; Items = $scan.Start, $scan.Range, $scan.Network, $scan.Speed }),
        @(@{ Title = ''; Items = 'H|Help and about' }, @{ Title = ''; Items = 'Q|Quit' })
    )
    $State.MenuShown = $true
}

function Complete-PSWLiteAction {
    # Ends an action: redraws the menu, unless a report is on the screen, and says in one line what is in force now.
    param([hashtable]$State, [string]$Text, [string]$Color = 'Green', [switch]$WithNetwork)
    if (-not $State.ReportShown) {
        Clear-PSWScreen
        Show-PSWHeader -Text "PowerSweep $($State.Version)"
    }
    if ($WithNetwork) { Show-PSWNetworkInfo -Info $State.NetworkInfo }
    if (-not $State.ReportShown) { Show-PSWLiteMenu -State $State }
    if ($Text) { Write-PSWReportLine -Text $Text -Color $Color }
}

function Edit-PSWLiteRange {
    # C: asks for another range.
    param([hashtable]$State)
    Write-PSWBox -Title 'IP RANGE' -Lines 'Whole network  192.168.1.0/24', 'From - to      192.168.1.10-192.168.1.50', 'One device     192.168.1.20'
    $range = Read-PSWRange -Current (Get-PSWRangeText -Settings $State.Settings)
    if ($null -eq $range) { Complete-PSWLiteAction -State $State -Text 'Range unchanged'; return }
    $State.Settings.StartIP = $range.StartIP
    $State.Settings.EndIP = $range.EndIP
    $text = 'Range: ' + (Get-PSWRangeText -Settings $range -WithCount)
    if ($range.Note) { $text += '. ' + $range.Note }
    Complete-PSWLiteAction -State $State -Text $text
}

function Set-PSWLiteLocalRange {
    # Looks at the network and selects all of it. Without a network the range stays as it is.
    param([hashtable]$State)
    $State.NetworkInfo = Get-PSWNetworkInfo
    if ($null -eq $State.NetworkInfo) { return }
    $State.Settings.StartIP = $State.NetworkInfo.FirstIP
    $State.Settings.EndIP = $State.NetworkInfo.LastIP
}

function Reset-PSWLiteRange {
    # N: back to the network this PC is on now.
    param([hashtable]$State)
    Set-PSWLiteLocalRange -State $State
    if ($null -eq $State.NetworkInfo) {
        Complete-PSWLiteAction -State $State -Text 'No active IPv4 network found - range unchanged' -Color 'Yellow'
        return
    }
    Complete-PSWLiteAction -State $State -Text "Range: $(Get-PSWRangeText -Settings $State.Settings) (local network)" -WithNetwork
}

function Edit-PSWLiteSpeed {
    # T: asks for the timeout and the number of parallel probes.
    param([hashtable]$State)
    $settings = $State.Settings
    Write-PSWBox -Title 'TIMEOUT AND PROBES' -Lines @(
        'Timeout          Wait this long for an answer. Raise it for VPN, Wi-Fi.'
        'Parallel probes  Addresses asked at the same time. Lower: gentler.'
    )
    $settings.Timeout = Read-PSWInteger -Prompt 'Timeout in ms, 100-5000' -Current $settings.Timeout -Min 100 -Max 5000
    $settings.ThreadCount = Read-PSWInteger -Prompt 'Parallel probes, 1-512' -Current $settings.ThreadCount -Min 1 -Max 512
    Complete-PSWLiteAction -State $State -Text ("Timeout $($settings.Timeout) ms, " + (Format-PSWCount -Count $settings.ThreadCount -Noun 'parallel probe'))
}

function Show-PSWLiteHelp {
    # H: help and about. The key wait is only needed when the menu would replace the text.
    param([hashtable]$State)
    Write-PSWBox -Title 'HELP' -Lines @(
        'First scan       S, then Enter. The range is set to your network.'
        'Stop a scan      Esc. Everything found so far is kept.'
        'Another network  C, then 10.0.0.0/24 or 10.0.0.5-10.0.0.90. N goes back.'
        'Device missing   It may block ping. Raise the timeout (T) and scan again.'
        '                 Outside your own network such devices cannot be found.'
        'Ports, shares    Use the full version, powersweep.ps1. It also exports.'
    )
    Write-PSWBox -Title 'ABOUT' -Lines @(
        "PowerSweep $($State.Version) by Ulises Paiz, MIT license"
        'https://github.com/Coach40oz/PowerSweep'
        'Scan only networks you are allowed to scan.'
    )
    if ($State.ReportShown) { return }
    Wait-PSWKey -Prompt 'Press any key for the menu...'
    Complete-PSWLiteAction -State $State
}

function Invoke-PSWLiteScan {
    # S: scans the range and prints the report. From here on the screen is never cleared again.
    param([hashtable]$State)
    $settings = $State.Settings
    $range = Resolve-PSWScanRange -Start $settings.StartIP -End $settings.EndIP
    if (-not $range.IsValid) { Write-PSWStatus -Text 'Set an IP range first (C)' -Color 'Yellow'; return }
    if ($range.Count -gt 10000) {
        $estimate = Get-PSWScanEstimate -Count $range.Count -TimeoutMs $settings.Timeout -MaxConcurrency $settings.ThreadCount
        if (-not (Read-PSWYesNo -Prompt "$($range.Count) addresses, $estimate. Scan them all?")) {
            Complete-PSWLiteAction -State $State -Text 'Scan cancelled' -Color 'Yellow'
            return
        }
    }
    # The PC may have changed networks since the last look.
    $info = Get-PSWNetworkInfo
    $State.NetworkInfo = $info
    $State.ReportShown = $true
    $State.MenuShown = $false
    $State.DropKeys = $true
    Show-PSWHeader -Text ('Scanning ' + (Get-PSWRangeText -Settings $range -WithCount))
    try {
        $result = Invoke-PSWDiscovery -First $range.First -Last $range.Last -TimeoutMs $settings.Timeout -MaxConcurrency $settings.ThreadCount -NetworkInfo $info
        $isLocal = ($null -ne $info) -and (@($info.LocalNetworks | Where-Object { ($_.First -le $range.Last) -and ($_.Last -ge $range.First) }).Count -gt 0)
        $problem = @(Get-PSWScanProblem -Result $result -Range (Get-PSWRangeText -Settings $range) -Total $range.Count -IsLocal $isLocal)
    }
    catch { $problem = @("The scan failed: $($_.Exception.Message)") }
    if ($problem.Count -gt 0) {
        $color = 'Yellow'
        if ($problem[0] -match '^(Could not probe|The scan failed)') { $color = 'Red' }
        foreach ($line in $problem) { Write-PSWReportLine -Text $line -Color $color }
        Show-PSWHint -Items 'S try again', 'C range', 'T timeout', 'N local network', 'Enter menu', 'Q quit'
        return
    }
    Show-PSWHostTable -Hosts $result.Hosts
    Show-PSWScanResult -Result $result -Total $range.Count -Seconds ($result.ElapsedMs / 1000)
    Show-PSWHint -Items 'S scan again', 'C range', 'T timeout', 'Enter menu', 'Q quit'
}

function Start-PowerSweepLite {
    # Entry point: one screen at launch, then one key at a time until Q or the end of the input.
    if ("$($ExecutionContext.SessionState.LanguageMode)" -ne 'FullLanguage') {
        Write-Host "PowerSweep needs Full Language mode; this session is $($ExecutionContext.SessionState.LanguageMode) (a security policy of this PC)."
        return
    }
    $state = @{
        Version     = 'LITE v2.1'
        Settings    = @{ StartIP = ''; EndIP = ''; Timeout = 300; ThreadCount = 128 }
        NetworkInfo = $null
        ReportShown = $false                                 # a report is on the screen: never clear it
        MenuShown   = $false                                 # the menu is the last thing drawn, not the hint line
        DropKeys    = $true                                  # keys pressed during the launch or a scan are not answers
    }
    $title = $null
    try { $title = $Host.UI.RawUI.WindowTitle; $Host.UI.RawUI.WindowTitle = "PowerSweep $($state.Version)" } catch { $null = $_ }
    try {
        Clear-PSWScreen
        Show-PSWBanner -Version $state.Version -Tagline 'Network scanner by Ulises Paiz: devices, names, MAC addresses' -Animate
        Set-PSWLiteLocalRange -State $state
        Show-PSWNetworkInfo -Info $state.NetworkInfo
        Show-PSWLiteMenu -State $state

        $quit = $false
        $blankLines = 0
        while (-not $quit) {
            $question = 'Type a key, then Enter'
            if ($state.MenuShown -and $state.Settings.StartIP) { $question += ' (S = start scan)' }
            if ($state.DropKeys) { Clear-PSWKeyBuffer; $state.DropKeys = $false }
            $choice = Read-PSWLine -Prompt $question
            if ($null -eq $choice) { break }
            if ($choice) { $blankLines = 0 }
            try {
                switch ($choice) {
                    '' {
                        $blankLines++
                        # A script that feeds only blank lines would keep the app running for ever.
                        if (($blankLines -ge 5) -and (-not (Test-PSWInteractive))) { $quit = $true }
                        elseif ($state.ReportShown) { Show-PSWHeader -Text "PowerSweep $($state.Version)"; Show-PSWLiteMenu -State $state }
                    }
                    'S' { Invoke-PSWLiteScan -State $state }
                    'C' { Edit-PSWLiteRange -State $state }
                    'N' { Reset-PSWLiteRange -State $state }
                    'T' { Edit-PSWLiteSpeed -State $state }
                    { 'H', 'HELP', '?' -contains $_ } { Show-PSWLiteHelp -State $state }
                    { 'Q', 'QUIT', 'EXIT' -contains $_ } { $quit = $true }
                    default { Write-PSWStatus -Text "Unknown option '$choice'" -Color 'Yellow' }
                }
            }
            catch { Write-PSWBox -Title 'ERROR' -Lines $_.Exception.Message -BorderColor 'Red' }
        }
        Write-PSWStatus -Text 'Goodbye.'
    }
    catch { throw }                                          # without this line PowerShell would carry on after the loop
    finally { if ($null -ne $title) { try { $Host.UI.RawUI.WindowTitle = $title } catch { $null = $_ } } }
}

#endregion PowerSweep.LiteApp

Start-PowerSweepLite

}
