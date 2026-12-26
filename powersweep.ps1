<#
.SYNOPSIS
    PowerSweep 5.1 - network discovery for Windows admins, in one script.
.DESCRIPTION
    Finds the devices on an IPv4 range and shows name, MAC address, device type, open ports and
    shares. Points out risky services, exports CSV and JSON, and compares scans over time.
    Works from a menu, runs as a normal user, needs no modules.

    Run it without saving a file:
        irm https://raw.githubusercontent.com/Coach40oz/PowerSweep/main/powersweep.ps1 | iex
    Or from a file:
        powershell -ExecutionPolicy Bypass -File .\powersweep.ps1

    Parameters, for an RMM tool or a scheduled task. Without -NoMenu they preset the menu.
        -NoMenu                             run one scan and end, without any prompt
        -Range <text>                       192.168.1.0/24, a-b, 192.168.1.10-50 or one address (default: local network)
        -ScanProfile Quick|Full|Security    as menu key 1
        -Ports <text>                       22,80,443 or 8000-8010, or default (turns the port scan on)
        -TimeoutMs <100-5000>, -Probes <1-512>
        -OutFolder <path>                   where files go (default: Desktop), created when missing
        -Csv, -Json                         save the scan in that format
        -Compare <path or Latest>           compare with that JSON report, or the newest one in the folder; turns -Json on
        -AlertOnChange                      with -Compare: exit code 2 when something changed
    Exit codes with -NoMenu: 0 the scan ran to the end, 1 it could not run or could not save, 2 see -AlertOnChange.

    Scan only networks you are allowed to scan.
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\powersweep.ps1 -NoMenu -Range 10.0.0.0/24 -Json -OutFolder C:\Scans
.NOTES
    Author:   Ulises Paiz
    Version:  5.1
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

#region PowerSweep.App

# ---------------------------------------------------------------- ports and profiles ----------------------------------------

function Get-PSWDefaultPort {
    # The ports scanned when the user has not chosen any.
    return [int[]]@(20, 21, 22, 23, 25, 53, 80, 88, 110, 123, 135, 139, 143, 389, 443, 445, 465, 587, 636, 993, 995,
        1433, 1434, 1521, 3306, 3389, 5432, 5900, 5985, 6379, 8080, 8443, 9100, 27017)
}

function Get-PSWEffectivePort {
    # The ports a scan with these settings checks. The only place that falls back to the default list.
    param($Settings)
    $ports = @($Settings.CustomPorts | Where-Object { $null -ne $_ } | ForEach-Object { [int]$_ })
    if ($ports.Count -eq 0) { $ports = @(Get-PSWDefaultPort) }
    return $ports
}

function Get-PSWScanProfile {
    # Settings of one built-in profile. CustomPorts @() means the default ports.
    param([ValidateSet('Quick', 'Full', 'Security')][string]$Name)
    $profiles = @{
        Quick    = @{ Name = 'Quick'; Description = 'Only who is online, no checks'; Timeout = 200; ThreadCount = 256; CustomPorts = @()
            ScanPorts = $false; DiscoverShares = $false; VulnerabilityScan = $false }
        Full     = @{ Name = 'Full'; Description = 'Default ports, shares, vulnerabilities'; Timeout = 500; ThreadCount = 128; CustomPorts = @()
            ScanPorts = $true; DiscoverShares = $true; VulnerabilityScan = $true }
        Security = @{ Name = 'Security'; Description = 'As Full plus WinRM over HTTPS; slower'; Timeout = 1000; ThreadCount = 64
            CustomPorts = [int[]]@(@(Get-PSWDefaultPort) + @(5986) | Sort-Object)
            ScanPorts = $true; DiscoverShares = $true; VulnerabilityScan = $true }
    }
    return $profiles[$Name]
}

function Get-PSWServiceName {
    # Usual service behind a TCP port, or 'Unknown'.
    param([int]$Port)
    $names = @{
        20 = 'FTP Data'; 21 = 'FTP Control'; 22 = 'SSH'; 23 = 'Telnet'; 25 = 'SMTP'; 53 = 'DNS'; 80 = 'HTTP'; 88 = 'Kerberos'
        110 = 'POP3'; 123 = 'NTP'; 135 = 'RPC'; 139 = 'NetBIOS'; 143 = 'IMAP'; 389 = 'LDAP'; 443 = 'HTTPS'; 445 = 'SMB'; 465 = 'SMTPS'
        587 = 'SMTP Submission'; 636 = 'LDAPS'; 993 = 'IMAPS'; 995 = 'POP3S'; 1433 = 'MS SQL'; 1434 = 'MS SQL Browser'
        1521 = 'Oracle'; 3306 = 'MySQL'; 3389 = 'RDP'; 5432 = 'PostgreSQL'; 5900 = 'VNC'; 5985 = 'WinRM'; 5986 = 'WinRM HTTPS'
        6379 = 'Redis'; 8080 = 'HTTP Proxy'; 8443 = 'HTTPS Alt'; 9100 = 'Printer'; 27017 = 'MongoDB'
    }
    if ($names.ContainsKey($Port)) { return $names[$Port] }
    return 'Unknown'
}

function Format-PSWPortText {
    # 80, 443 -> '80 (HTTP), 443 (HTTPS)', the notation of the OpenPorts column.
    param([int[]]$Ports)
    return (@($Ports | ForEach-Object { '{0} ({1})' -f $_, (Get-PSWServiceName -Port $_) }) -join ', ')
}

function ConvertTo-PSWPortList {
    # '22,80 8000-8010' -> sorted unique ports. One bad entry rejects the whole input, so a typo is never scanned silently. PURE.
    param([string]$Text)
    $result = [pscustomobject]@{ IsValid = $false; Error = ''; Ports = [int[]]@() }
    $clean = ($Text -replace '([0-9])\s*-\s*([0-9])', '$1-$2').Trim()
    if (-not $clean) { $result.Error = 'No ports were given.'; return $result }
    $ports = @{}
    foreach ($entry in ($clean -split '\s*,\s*|\s+')) {
        if (-not $entry) { $result.Error = 'There is an empty entry between two commas.'; return $result }
        if ($entry -notmatch '\A([0-9]{1,5})(?:-([0-9]{1,5}))?\z') { $result.Error = "'$entry' is not a port or a range such as 8000-8010."; return $result }
        $from = [int]$Matches[1]
        $to = $from
        if ($Matches.ContainsKey(2)) { $to = [int]$Matches[2] }
        if (($from -lt 1) -or ($to -gt 65535) -or ($from -gt $to)) { $result.Error = "'$entry' is outside 1-65535 or runs backwards."; return $result }
        for ($port = $from; $port -le $to; $port++) {
            $ports[$port] = $true
            if ($ports.Count -gt 1024) { $result.Error = 'More than 1024 ports at once are not supported.'; return $result }
        }
    }
    $result.Ports = [int[]]@($ports.Keys | Sort-Object)
    $result.IsValid = $true
    return $result
}

# ---------------------------------------------------------------- vendor names ----------------------------------------------

function Get-PSWVendorName {
    # Maker of the network card with this MAC address; '' when it is unknown or not in the table.
    # Table is an empty hashtable that the caller keeps for all its hosts: it is filled when the first address needs it.
    param([string]$MAC, [hashtable]$Table)
    $address = ConvertTo-PSWMacAddress -Text $MAC
    if (-not $address) { return '' }
    # Second digit 2, 6, A or E: the address was made up by software (private Wi-Fi address, virtual machine), no vendor has it.
    if ('26AE'.Contains($address.Substring(1, 1))) { return 'Private MAC' }
    if ($Table.Count -eq 0) {
        # Each number is the distance to the vendor's prefix before it: digits 0-9a-z (base 36), then one A-Z (base 26) as its end.
        foreach ($entry in ((Get-PSWVendorText) -replace '[\r\n]', '').Split(';')) {
            $name, $numbers = $entry.Split('=')
            $prefix = 0
            $high = 0
            foreach ($code in [int[]]$numbers.ToCharArray()) {
                if ($code -ge 97) { $high = $high * 36 + $code - 87 }
                elseif ($code -le 57) { $high = $high * 36 + $code - 48 }
                else { $prefix += $high * 26 + $code - 65; $Table[$prefix] = $name; $high = 0 }
            }
        }
    }
    return [string]$Table[[System.Convert]::ToInt32($address.Replace('-', '').Substring(0, 6), 16)]
}

# VENDOR TABLE START - written by tools/Update-VendorTable.ps1, do not edit by hand
# IEEE MA-L list of 2026-12-26: 13802 of 40787 prefixes, 293 names.
function Get-PSWVendorText {
    # Name=numbers;Name=numbers;... Get-PSWVendorName reads it.
    return @'
2N=6peiP;2Wire=3oK1eCkF10CgF8Q5VjReB9ChPbK6RaB8WaQ1akW134aZ119dZozkW6ezG93sX1xq0Yg0J5ypOw7aY1qi8U6nfQ1c3fYfjtHet1D1ifjU1hoaP5cB;3Com=9YBfTeD4CB6IeGyE3McWgIaSdP4YPmThZnOfImXjWjOjAgIkUiN2oK8qC5T2N45M5CL
cyZ4eUd9A2Odz3Q1clsD1obkV;Accton=8Y13F38KkS88SfhoH135pZukwO2771UemiEumnB1bbmLob9Km9cIvkbGff5J7o8H76dOwnsZ76fZ1bcjY11m6P;Acer=8S2Oq1ZhhX19igP93unU;Actiontec=4aP1gKtK1tM8ZcYzNiT3Io6UgoXf9hF7dtX7rhN6xL
arAek3Ug8rX1qeaTejKmxpPugyY135tO15tY5I12tqGtkeYfkrB8siZeqzE3gw1UfkaOgfzR6deD;Adtran=cX6mX2xJy1Z1pqmJgf7Avf9J1gtxI8jlLnj3B1plqU25cwQh1QuqwIvn5Y;Advantech=36XnB1qF1fjQ258oW44pqN49o0F1ccGf7aY;
Aiphone=36W;Akuvox=nguZ;ALE/Alcatel=4sT46T1c2H4eQ1P2drsY426oXvawKfbeH7ubV3vtfHp15S;Algo=9jY;Allied Telesis=7X1N29TsMgVwW16D1hSw6S4fT98F7c87T4q5rMop1B;AltoBeam=f9Kg1aL7s8F135lLnqaZ3eA7krN7hrN79lP9bMjlK
m7aXk4G85tXbsP6k4X2aPb6I8uvL64jA1wV92gR6vmT7u9G10jF6yjF7h6M7hiK103LnwrK78tR6ohL1kfA6y2J75kXwaZ79xX7gaU9cgS5wePyxK8uR6psO93oL824T6zeNo8dLeyqX6tdXp0Z7efCnxhXeqkN1aJ7m3Q7qaU1chVealX1igLe01A7ozK14vQdcB
frjO;Amazon=uzJ5pIeiVfcX2iGds5YiyS56G4fEbM2aQ3eU5M5rT7hW6tkF11OkuIjuQ4xO61jK12gK6iJ4nR3zV6aoD10rV6rdZguXbvS71eOg2Cj8Wt3R5z4G13lG80H5yCbdA6fmPzdG6hqKlnPxnN6lkM8bE7hzK7haT11qJ9iB714U110B6ltN112B73bP6uZ
1wM30Gi1F5wnXgpB1aB9lC2bE3rQfpL91Y6o5P7gY6wBgcN6l5XglX3gY134T60mH13tNg5A2cD6tR68mG7ivV13kX40KgbC6jfUk9Hg18O11P683V55E9uC7yIj0S1gF67Xa8E76S606DjzR8W4wTdfF7gvH7lkZ7qZduO77O4vXkM38N2wW6t0Ke5JhpS6t5ZfZvaF
6oA62lBqdWfjF6tmZ8sP12xG6gqLjqK73uJ4pJ9wO7bcK4vA60UuaPlwE6c7N8cMiTbmQ70zA1amZ7qyS69wL1kcIiB676S1gC999E7kK6j0R9eAssG73mM6kUimXaxP16F5zmZtkSg1McbU6rrO17hM7hjE65eR127W17K14G7ruNfZ7ghEpkF6icZxxN4pXjiGes7E
84gWgsZ6ieFgnS44J83mZc1Re9eO12cM68nQ87R1hSogF65C6uoV2bD8pUdnZ8xYdcM84L5z4G8edM19zT5z4VfsH7uNgbH1cEddI52T;Amcrest=rnQ8fq2L7fbP;AMPAK=9kE2xV96lR7t0Y4wUdzdX18vJf3gNexeX4iJ7ktZ7phS1gqW1aisSa0J66nMnhzB87aR
87M19sdF1ncV6frR1beC1i56Gb8KewrU700U8qfIupuL6slS1tjP12Adu5Y73Qg80VutWm1rYtvHeamP11wSn1sTuhjI;Anker/eufy=yrP42xsYwmbZ1qeyT2jq1S3addDmpzI;APC=1gpN24nbZ;Apple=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;Arcadyan=54P21BsX1mLwF7k7Ds4IdmI6ukO8k3TmxjB24J9dRbV9dG80vXclB6ckJnl9V8gbA
6mdW7n1H963BdvQfnwA6x5R6s4W4uG21D8h2O7aaPxgV3gGfqrN6muWjhM2eW7jaG21JlkFe6aF836HjcQ4xR707Zq2I8cyC6peP863L7vmY3gE1sD6kcU99F7oxPpnG3bF7tOf5iIfq7J86eO7z2F7fuZdlW6ahG19jKb8Qm3dC1flO69iKymJjzK7j3G7vrS77fC
7yiS9jQ67gE8i0E9eOgefF6jaMilE74eSf1TfhlU114H6xxN8avR6ppX7rsF;Arecont=74H;Arista=7sD1b7sPfqT7nkNnfpKlaX7pjWlzsC38DnhoKf1sP88jS7d4F9a0N6c7I7x6Hgp5Q796T6pZfg0Z7i2Z3kLn4gS816D10jX5wxO9fnM6k8KmvM7ekX7vgT
fonP7xuT75mXfjbM80dXjwB6pbL8fbStxP7ooZ6b4A87Q7otA1jaSf5oO6huIfq2QyuC74OioI6sjN6cZ80kG7i3F88pNmiaNr9F;Arlo=3ws5C4ybfA4s7kW;Arris=2tgrS;Askey=4wV1cO1aP1kVxViQsyMeusPesVj8D11u6M125Fg0mZfjnVmlaJ1362Di0W
6p6T1yevP6z3N8upM9yJ70yFf19R1asA8tIf8eN6aaY9lMq1EdiUmmeEa8X7voFnz1X6vrN3xNtgOn6dMf9yE6u0Xg2qT8qzQ5xqQ991Y15FefeY15dCmdiP6aI7o8J785G18gD;ASRock=a5Q4l01K1hkaY2ddfQnr2N12egL12s5D;ASUS=13Z2aLlWoZ6NjOkWcH
hIfZdYdSbOcCmTcHcAfG1evK6kuWlwEi7Y1fD6utXjKpiW7iqG7ioSaZiaT15J7yhErC6h1U8ffPd4Q7ymY6s6SfkiC2lW19mB6jdPbvRhhO7flD6ymI1a7X73pW708P164A6xhT7zbY8w7M6i8C19aN60sY16kS6owSfyjLpuNbtOu4pNh1Q8arQ6h6A7mmOouoN
fo6ImaeY7hqCwiPeyfQ7blMxxK7f4I5iHno7N4hPcxT3yAm5aN8kM74dE7ngA8b4C7onMffbN12aRf78PeqeTk7P7opB7c6E7sjF12qI;Aten=4iA;AudioCodes=6bLx7Y;August=6ikuZ;Avaya=13X6dAfoI124Q74kGnuoZ6yeFvqdYaoYfrpCeleO8b2J6suL
wiUelcPnp5QtfQe63Gfy9B80zDgtZ7iLfcqRmfZ68rC2fA72LbeAuecZ8jwPo90Cta8S2dBhaK7fuRmtJpcKn1eG703GqsU1uJfjhC74kJ8k9O6klU1m0M7tiSekuWv3Su1sE12cmZptB7wfRa0Y;Avigilon=6219D;Avocent/Vertiv=2bJeSnkZz3S;Axis=hnO
9bl8Kn17D2kelE;AzureWave=5xN3fWiMgQ69K1b6Pf2oAf2bQ74tJ1grTeiuWzoT6arVigS79bI8hdFp5Q3nY6ndD185Feq4V7jjGg45Q1nYibK7pcC6uhE11vM71iV9nN6uaHbzOqmEi5F65aG7hxF8wmV7c1E18tY6zjCf9wLgfZ78hD7d1R159BbjM650Mgh5I
4vDpD8vD3bVuepXvnM75uG9vT8wGfeoKm1iHa3A17xL73qI8jlW71cYnq6V9zA6hoZfnlBygA7s8T97R774U82dO7bzSueL7btWfsgU9kT684U37Q7d3ArpVf8cL6cI;Barco=3V15Y2aR;Barracuda=tO;Belkin=4qM1mL1jK1jA3wQg7iSnfaLvvnSlqlP27clD
e67S1qlqO1281Ke8U1qlvOn3rD7mbJ1476Muj9A6rnL;Bilian=hc7K72bWifP7gdD6lqYmrE3xWmwiD1h1GfjxZ7f2U6fqHsmE7snF6tzMx8O78fOf6nVdkBvx0WmnDnffPn1wKfqxO68dM8shOg77W6f4Zo72N6e8JgqlPfqaK7mqRf5tVuquS98yL6lyP13jnF
mehG8tuDfwwD66dU5dG;Bixolon=5wM;Blink=39wwQ2t8eH6lyJ15nN4i9kV26hjT;Bosch Security=bTvM37G34P;Bose=3fM8baB8ugI1oocO856Y1i7uY8jrK136bHg3dDtlxD2u9dTup3Tn8oZ1i72N;Bouffalo Lab=ocfNnqlA7adEfcrSb4H3zM82tX
1xt1Of9xVvkhS711VnqrDezuWxlA76fSeziI9b3ZfbwUearPfbwV7wqP8mrBm4Se12K1d8Za8C6hhXoibU78kDnmX1pr7V9gSmb0If7gI;BrightSign=7tdkP;Brivo=7xO;Broadcom=7T1cM18G7OrB2ZkN5B33Ij6OcuDluH6g9Cv0fLB8ywD1in0K7jxWeu3R
kqDeyeQ132sPv9rG47E827P6ieAv5oUgecAud7R12xmBguaR7d0M804HfpjTltiU10VnrwG7rrA1aviC;Brocade=5G5FxX6CV23K1nZiD1yI29R10YffT4OyuXduxM3xtdYuitD12slX7ylXuz8I7lnQ2m6lRfnbEeadGmzjC;Brother=7kJrkO2kf5LnmhO4sigU
1hpuC73aW;Buffalo=1zK1lB2gG21I1yW20A5iV19cLu7tEg6zCbjC1h4kV1b81MqiI7ivRed3Zg9mNg9lVlngJ14tFvakAfjZ6ogDt2Df8bI1i3aE8ihI11stJ1oSgt8T6q2Z7geIh4oMtwaL8zbDesvH;Calix=nH11S95ySlxnQuwI2mI72jMgd9B1b3dJnmdX
6sjP7wxN7duHw9uB7s6G1xycD7tyX2ktqO137sZ78fQurvH81tDfc4Jnr3R;Cambium=16S2mvdH25pvF2zlpDo9J1yf3Ufm3ZgnT3eutH;Canon=5D87U16zU19ciX140cYfk9Vo0nOt98Yo22H768RnnoJ1dvOe58H10xPlwlL966C7e2Y129aLgzwZe3kG2droC
8pbU1a6hGb1M6lcJ14rP;Carrier=mW2ty8K5nb3Y;Chamberlain=5sFob6M2zwxH1qqeX3vqkR1qpmK;Check Point=54R2nY104HmquV;Christie=7cH;Cisco=MbYB1GB1YB1WC2ZB1MNB1YB2HB2OB2AB2FB1ZB2PBZB1PB1LB1FB1SB1LB1CB1IB1WB1SBUB
1MB2NB2XC1OB1P2RVB1FXB2NB1THB1UB2DB2ABOBBB2WB1MB1E1GB1UB1XB2DB2GB1XB3KB2UB1SB2HB3DBZB1L2FB2JB1ZB3GB2UB3LB2IB3IB1VB2XB2WB3EB2YBQB3MB3ZBPECEDLKG1L1LC1R3CJ1HB2HB2BB1OB2QB2OB2HB3LB2LB2RB1FB2PB3JB2ZB2KB2UB
2FB2CB3VB1YB2YB3HB1QB2SB1S1EB2GB2WB2EB3BLB2RB2YB1OBXOB3FB2JB2TB2IB2AB2MB1PB1DB1OBT1OB2QBC2DB2UB3KB2RD2YB1QB1WB2PB1TB2BB1HOB2PB2EB1VB2RB1WB1RBcZB2FB2WB1DZB2AB1T1BB2GB1SBQ2CB1UB1PB2ZBS1SB1OB2IB2SB1RB1ZC
2BXB2JB1WB3HB2SB2SB1XB2NB5B3FiL3A3MnIpK7HL1C1XHDFFPCNT2IbHtR11DfY1BBBBBeI13F5JcE5GOqR2zQEFWUSDB1FN1IFWURO1fNgHfU4IzJkL5B1MPJVUTnTdC23T7V1kM13YaD9R1nPvJ1hL1ZvM12BfTVK2AOCXMUFGO1AZ2pGwM17N3X6E2PjAaH4QvG
1aFbN1A1Q2A1F9Y18V9XcK10FkN9YiZ2Z1vMnEkPtY3ELWXH1JBBETR1B1nB5PrI19U1I9NKW1B2MUN2TCF4H2jSaUrY12E11WhP18W4AgG664C1oAcsHqW2sC2rFdaF63Y27H5sO2dT24B59N5ytE20A2eCacW2oY3C5cR6kF1aG65C3M4mG9zJ2L13C7rA1xE9L
61uD5pK8RhqT30ArE47SbiA98P1bV11B7oG5ygWbFlxW28EcgG2qD4rF36JPB2jEahUtO12H2dW1nR624FoWtcQ89D71WabU6gbV95I14U7MakD2xL3K4kYkgL29B2oS62fI1kD19OjsE75Sa8BawJ3hV4A24AfQ5eG5ycGbtXtP53BueG4hNyT3cM5sW5ylV5kE5A
5bB3iK4KekA19L1gU22RvDeiY11K7lHgY4yD6ejR84X6tZ14T9zJR6pVxF1iY4zP69vZ2sM3uY6bRiZ12L25F4B4eO1bVuIrQ35E3uP59A7oL2eD2T9xA5aV5mC5F5wjGerJmzOodX4zE26B61rNfsSzN1eK1cA3kI8JrG5pZ8tE4fP1fX1Y1nF6kI4oO38E5zwO3rX
15Sh8YdgXaO6nM8aPa1S4mE5x2C1eZ1jT58A4fC2qO4dO1oL22Oc8MibG4kD8mS5utM1gTrG2zLciO56R50RhbQ42F6oD9eA14X2Z5y2X67P4jZccO3aX9tA1kP8rG2Y2cR33I4uS3hS16H61oC7dHhS4nM61Ld0B39Q30Q1uX49R6k1YeJhjR3bB43Z5fCB1qUuP2jY
9fB60L5nT4iIB2wJ5zqV1eQ6L2eZ2bR1aFP56F2nH18Y32Q3zB1cA1fJ1mL2nQ62BdxZgkW6gpU25M9tYmO16LyR1vAlAiI5rGqKdoD68qNbyN8ySecViZ2rH6D5oD4aL11B8lN5jN6azY3eQ4xV2xI2dDeZ3bG52G90TgD30Jd7K7dG65mA14WjuIerK4hS6hO671H
21J2oB17K9yBn2I4aRjG3lLbhWeJ4bJ3mZ5xuY4qX1rI4fD43PeqV23K19Z2gDbB4xNuJbL87LfZ3mF3zI3bW2gIbJ5zbW6Q4eU3fD2lK1zG4dO3O3pK6P6Q3tE3zS15Q7bQgE3aWxK3uU23L9wN1qB80Z5w0M2mO14L9I29R1tS5xUc5Q25NnJdKdGkW2iE13QwMb2S
2mI2iNcW3cA8F2fI1vBcYzJ1cT1mU1rWrG60uI1iI5qOcjDdjYqM1xF4hTqT2xIdpPvI62qW2sX1aB58JhhA3rH54KeqObD8aQ6dW61zS4zRB4dOdmV1xN81X3zG6eA1L19VcAixD663RsF1qHe2P2eSwaZ29Y63wGdhX7sI8bQ15Y5OqL2uEvUa0KqSsTa9I3xZ1gQ
3yP62bMadD34Y32N7bO1hE5yV3bKmuI2S39E60kF2tUafP7kK9tZ4cF2O8xTcJ71uO95T3qJrElJ3gWmhGjE63cLajP52TslHa8Z7ehN93K5fT6oL60yLcqJ5xI3Q1mSzJ42WicZ1nUabF39X66kJ5kY4aM2rRB6jCgyO4pE4aW28W34D22F4qQ3dA33K5w8V3eR12X
aB1uGe4E1wVuW60KiZ2pV4hT2yV10M1bH1rXvU3hDjSb3W66yUiiAl6M5nVoS6qeP4bI4cXRd3Z15K96I7vF6bZ8eZuV5x0G7gQ2vO1cEmeH3zCBfBvB5yX14W7bPeoP5w0L51RfbRo5R11U9cE5aI35F64vVaoW8lT2tHhvK7gQ2uJemA60kN5O4bU1oH81W4dO3hU
aeH8fQ1xX4sNyJ2jXbS5lT2zC2gJ616P4hEvVyMc2D2sVoJrN5hL47YbYfwPdoA5z2A2kZ1aUbxSdU1eXmX66D3tB5V2xQfLbvFaG1wEbT1qX3cGdmO5wfJb1P3aE4yQ1hK5hY6oI2iZnX6fGpoEbP5z6S2cK8uF4dV5bX4cI1uG2fU1jIB43NjR28B89N7sKjJyUrU
4uOjN61aU9fDbsD7jK51F8uX7wE1dN2lC32D14G39R6bcK8FftW14BuP2tG9Z1tA3oY5bP3mT2Y7iT3uI4pOsQ69qJgyZ1dVk5V6gxP1lGcpG9vC71R16E4jV71L1fX9pW2lI53H7G35L60jT7jG1dN2jFaoJ2qN8pZpV8yB9zMuS6b8D3bJ6lS8PjZ3wK1hE5mTaoG
77E1pP7vH3iD67aV1qLenB7lQ2jB5kKguZvCoE63A2jM41OrB5zhQ6dX16Z57I5fXpjA1kR5gDgFtJ2aW1iV44J18N51B5ycI6yN29L10P8zLclS1wI8kV5lY1nU8hU8kI60jY4jZ5fC6gIsD3qT14Q5mY2yB2sX9nP34A1iB4zW3aI3yV11I625IzW1hM9wT63B6gL
kFsC1xP20H8PbnXeJ4kA2wW11G8jA11P69bLf6GpV6dNalNqzW;Cisco Meraki=6kStkEfd0F1xPz6D6vtL4xZ3iFfleD8b4Q7s8EtuqQ7r1M7znH84iHeurBg45K8g2Ztn2DmaXgtxJ6a7S48E86bXdDirY7dN4oElmvOv5uP8nlDmhkX9bhW6neZ2vOff3G7f9J
mfRn0Q1mK45WfnjO64xL18vF2kQ6snBymHb9Ue1vLwjTkgD6wkS71zDt2VclSmscX8klL6zyXweT26M6tlK13g6E7pcG;ClearOne=13iN;Clevo=13nH6xr0O4ilbP;Clover=98uXb87kB;CommScope=7PFuK8NwRtGiLeLcL1TcW3Y1U4P3X2L2U3S5R5U3A2T3Z
EIBBE1MBBB3H3B2M2X5C3QM7A1C4E1Y2U1A3N2XR2C1UD4M5J2AB6TC2E4I3FPBBBBBBBBB4IU1Z9H2S4U8OYN2J5O6I3J4BB1GNBM2KB6JCLB1GbSB2QLB4Q1F49T2nE4iA3BhfL7qI9nZ3D1K4bF6o4D7nlY8a0Wf8Xe1O3rU5xnAlzKd9J3kLlaU6riOlwX5jY4aA
1eI6esP5qQrzQ7nK6j9H1yEwuI74iWerBv7B3cKiD60bQ11uU3hJ7hiMl7OceL5x0S7yBg0XagC69O10T1fNuS7a7A7ahXoqY7fjK8iX16N6ymJdtJ3gSdlS1fSrnR66gX89W92L9qGjoCirI69eKesIhkOeuG6o2R106L6bbMaiP88sB8kY4iX7akKy6W694IgoA2pW
7peOfjA8wGduU68xJvkV1nRhbN67bN49UieM15hE6dcX853Yi5W7lU28W6umE17P9bF27N21ZbwQcrL6qcTe7VpmVuW31Y66iYj9P21Ta3K6xcQ15zH7guUlhN4bF6nrHekAa0Ba3R6xsZa0NoaE61eKlxPhR1kD5mY2gM6x1O3jZ9tHn5V2rV5eD64G70eLa5B29Z
gnU7oE6kzX8qP12dC3I6ajR14pM6wlA53KpeQ9dS62aU4aOclCf2M81VnbF643AptHasI27ZniF79sWazX4pO3dC6loQ72M3bU48VjlE7ymD63oJ7yoPcgN2bIs0K6a7H102V2vU38Qa5DejnE53X4tJj6R6ymMaqA4fP20FapR6ywB1axQ62oA7V1dX94W5eIc7Mh9D
1wQ6peU80tDqkE6rwX14rK6L71oX3kJ8kI7iZo4V6aiC35BcoG5rD1vDrbD6u1IfhX7tsFl4T5ywL7rbF9aWesR5sRoA4aZ5uMl2S22J6jcC88D8fB8oG;Compal=mD3oJ1yI17G10M17QrKgd0Z25D126jRgcJ736KuhU126zC7yaFraNfrnG127cHf6fUmyeBg87I
7vjDftuOnluIexrBf60S9W85dE81nAmn9Bh54S6snX6jR8jcN1ojtXitZg7hRmybPfy5V70rV;Comtrend=7yU5eG1iumT1agfE83xL2dhtS3837I2779Gux1L1pxjY;Control4=4dN;Cradlepoint=d7G1c3K;Crestron=4iL80r9U2ktqH;CyberData=90P;
CyberPower=3aZ;D-Link=1gV28LgVnCgRpZgRhHgWiLdWvTbBcZnDblGd5Ec4U7vtI71lR77eB1a1S754Jp6G7ygI69oR8dvH8oKdfE3rMm0tQbrRmwnE1hGlNfpkB5sO8exP5qWg6mTmxfQ803W7t7M6vpS7c7BffuIo8B7nuU8oxI6hwZ9bNisSeouV90oZ75dN
fqcX21Cnu3B7d3B17Y1yP6sxA87mU8v0K7fvX6pdK8liS6nmA52S1m2Z74lU6paO14sQhrH6xaHj1K5wC7iyO6t6Kh3yU7mlS67qZ8eiT8hiJ6hoQ124I7etGf5Q7h5P8h9G6wdB;Dahua=hd7PmsyKmefE82kNoeaMf7fB86dA3bL63jBskJmjiP118Rvt7UfmcH
duoIgvdO1axbF60vPhfqH61bR927UfntAmdnWfd2I7tzF8n3EubwSn6pW96J7g0Bw6xM7zsV6xsCnvW;Daikin=z3J8lwL4xb7T873C;Datalogic=24G2oF1vW;Dell=5V6R6I17VkRaSmVePhPlC9SJbM6UaK5TbNfVbQ8XeX8WcO4SqDYT4WfPcC4UdDaqU4zZ8sE
d8U3oLkE733FonLd7I5ymO13wR6zlR889X6jM7dV1D6t4R10qU5kAkoG5vcOnrP3fEi9HdrR8mN6ctXdoB6xyWidWhpX7dtD7aNqYj1Z6e7M1tqT7q9X7kwD6dnLdeOblT1sFtsY66gB1sbT64mD1pG85eZpgE7n7L738UigC7kqRlsU4pUoI7arP75kUnuB8sX7dkG
70mU1lxR62gIi7V738S1ekM6z3Q7i7P4pJ8p9K7b6L3xB4Aq9G6cwJ73Ts1G800W6fmW7x8PdeS8oK5bY7jfN6yrYibW110D7dMmQ724L9rI6k3Q85aVluHnpLe44O7pfLceKu3V5Q6teEpdK6taIwnO9jJ70bVc1Y2fD7auM16oJ2dH6brEowSanF85J9F6lqG7p5A
6uZ2aA7xfVuyM2zU6dwLc5O1awK6g6OliPcuU6saVsW99HajW1mJceD7alQ90O35L4iRC7jcKdkN81rL7khNuB6mhM4tLriGexA6q5Jl2KxR71B6ixF1jbT65sUckL10zS66iK128Iq7K6zaMc6K2xS40G4lO6p2G;Delta=1rI4uJ1rxvN37vwP;
Denon/Marantz=1lD6P7liyTevhL;Digi=hoF;Dish=2cB7pEhiE8jqO1x5bI1ychO393aD;DrayTek=84CdwN12uhT;Drobo=77U;Dyson=3p3sI5ttoPvtxRg5vX;Eaton=1gDaY1qO1sEnC6MkX28BmUpnG;ecobee=3ozqW;ECS=22RwRpXqKbIrRrElTpOrZtV
yGvr6Nn80I2611A2kmjQ13x9BnioUfkgA1i9pKeprCg9kX1y3rZev6R;Edgecore=9o5WfdkUedcTgteIe6cVwjlUe2rVfr0J1300N7brGnewMg6eUnjjH7xpHnvvI6chC46A94zW65fHfklV8j1D74mU12RntgX7s0Dga3Um8bE89lZ8jmDlocJ8yoN12saK;
Edimax=6Y3oS4mVdmZge4Y5u9dSlx0C;eero=1auMffxXn0V662Y7yXoqEe5Meb4Y8m2J6yBepjJ1dLepSfhD4qXayO6dcN1iaD7pyD6bhH14J1eeX6bsU2zZ1oQ80E7duM15sQed6QguT7m6BkW7dgA15pPbtI7icFb6U63yL82kOfrA9wVmy3F2aCknR76oB27K
14mQ72mPbuR6dXbN6okB7v7SaoHdoB4fT7g6WotT7csY76lB3xOqcF6phX5oR8uV85dM2pB8wZ6zaIsqF6wqC8l5W34F67kZ98fT80oR624PkzJl9C7lpC6tcBp5QcqF6r9B172R6vfX1d1G3aV7q6M66sQ160Q6r1X16aIeevSfnX87iSk2K7ceP41V1eP69L1jT
dynHmcDr9U69wZfoM7leNsgBo0X6twCkdYedtG972A6jhAieO75kJ14mF6odJ137U75iQoiB3B6tfXlR;Elo Touch=1k9sJ4yhfX;EnGenius=nZ7e5zR38r0Av4tJ;Enphase=84Y;Epson=2UahZ30tkXzwInqmGmenSexrXoszLa1Q6n4I2tt8Hfv6V6bNdxjZ
9d2Qn3iO1a4nJfl0Mk3C7n9N19jaX1aqC;Espressif=kjEa3X123F6v6KcxF6vbQ3XnxO5mB1nV2hL7mGawX6h8IgoFc6E9yN63tT1lX7aCdfT2NhdS1nX4jQ37U2lU6eeJ9mD28Nd6TpqA7d5FvhU65rKg8R1aP9eQ11R3xZadH6lX2gH6bpY89Z3eB8gEc8IfwB
4cKlC63mIi0X38J2sH3eZdqM4sGa4V1bS48X60zNdjU8hGc3NkT77xRziHf6D6aoHj5C3gLbrW6nNlJ8nB1cH6p4VacLcN3tN14W58D2fHxO4qW18E6efFafQ1rH7cuDjHmfN4kS51G1mUmiS1lW1uF69uW2gO90MiqTraT63hB17FeCpnOeuK3bB6n4V2oV3vF5tF
jpW54S77C7wO4bH61dGr7J43OhcBb1C609Rw9C71bC5pR1rW4uC6aAieI6wkLaSqfYa2A3sQ4gU6dK61aK1keY67qZn2Z861RckMdgD633O7tMhuUeyJ6sZ48Xb1D4cK67iD3wAweS4gZzD72E638H4WjlTr5F2pT6yqTg9A6yaB1gA8wY184J2zB629Z8rK9nI9tR
5jA69VewX2uB2hG6jeW3yJ4jBbM6gRfcEgiQlG612Y50S19wL1cN9qH10IuM1lZ60aViaT4T166I6h3N1iA12QgqF2dU5zA5sV3xScuP60jP9kWc6T38GasE7hSaqF32T6hvH5rQsRn6X37X14ZcbK6hwAkkK76C8uV2sNanZ62iPzvZ1gCmTcgT5mC6blFhdF62F49L
85O5dYaeL5qK6vlBlvEyP64S13A1tD5z9ZhfLzDoW1d8V5y5CqM1rH50OhkUg2E19IbcA7iG6h0FhyV9zKbQ2zM71K6o9D1vD1oHiaB7qE70HagU6pO62yGp6KhfW7eF73J2aF630M1hrW96H6egS15X47DupT6tfP3fNh6O12SfyL18KfF6f1CoSnuF1fMh9W4iS4gI
uOuH6kdT6jG52ZrF48TcaR91O35R775DebW8uX603O10hQcVjuN5rU49P612B4dW6qUk6W78J7oTyUdkL5ztQ12Y5lCd7P1gLcEq0Ya6H6t2T6pM77P30Qd2Z7eH6ttYkfFrC6gvHbtT39SbsWtRe3FgfR4zL29T1iT5yhGnoPnTd4SejW3bG14Q2gJ6fS5xwN3mY42I
x9TntV621T7bZf4Ct5N6anGerOgE6cFo8M6f8N1d0TaxE3eH3kE;Extreme=bS7OpY3jM26D1lEt4UcoEa0FyF1lZflaK76iQmfDf68R6x9E7k8Yt8T7g3RdsN5nE6nmQqqUo8pH6wnYmifXajUjyAbgOdeO16M6d5Y1e7X783B6o9P6sE7ldIg5iV9L77hX7w4D4eS
8zbWe1dWgbmT7xwU6xG7rtE46K7ntBf4eP9dO7dnX8mcQ7k4Sf35MyvR7m1M75eI9tMd8N9gQ7i5H6v4SdlKtzP6a2Z7tkXwdV9tC6hpAdnYcaNq1M6ibA1g1Adv3M7nqOlbJ5kS9XnrBtp0DmeGd2Ip2U6ceZ68CyhBvP96C2mB68sZ10cQ6q1ActA158R99MlqrC
fhYfiX785Z78Jq6H7rXdutK;Extron=1jQ;Ezviz=g70Z8enV1327K12zdX83yU1i8qM78uWmisW1kjA12bgN7eK1is2R193jN3hexQf99GezdA;F5=iD2bE70IutW1324Xu67Vb8d0Q;Fanvil=nrlE;Fitbit=1aonF3hqxW7e6I5ujpN2511K;FLIR=7mEa0X;
Fn-Link=oieG29E7z1B74S80tC7bzHeswY7avS9gcN7ikI7beY84qH6ioHgb8AvpG6y5I7aeC13vReacL8xuI7cO3sS6ovRzfX7jgA7arU7qyL7dtXfrdCg7oI6mbLr0H7giCh9Eei7ButP133dA6x7R1iqP7ouI75iA71sFasG21J82zGf2sIf1iGzkC75xMvq5UjuX
n3hJewgOg72V6wcD;Fortinet=2hF11V7ozN1lyT6ukG13oiQ44A1ic1Wu3dO137qSo4xEel4H843T71vY7vjR86iJabO78rFnq6R8syS36W19lkCg24D1ps2DgzSm8mDfi5J1l6Y;Foxconn=eA59G6YeKBqKBqDBgT4L9E6LBoWB8UB8NBbMaCC7aUdbY7piMuzW
6lmCqzKkxJ37X6m7S9yK4xQo2M613Vs7Si2C6rrS3oL8nRifZ40Q70eR26J196U6ebMawZdrO26L8hO6nfCb2Bfd8I7oFt8K3fK6lvIghV4sX67T16D4wO6hfU30V1f3QciT663XivY1tQ7m9Ao1I9qT68oJblL8sG9fCwrB686CacE54ZpdI6lfA7gG3xQ1ciDrJ
6epG5oY1cDzqP66eO5eWawXf6WmnI63I6caFeeRq7PbuG648X97Z7hyFhmKy8K6nqAarG35NhaA40DcwO44GkH6pdTt2W4sZ2zM67wLiyF73vDz1Q7z1Yh5D664Z26NnsN70hY6aI6aYnqC75vV57O100A1wQ6tvBzsU6c5EbrD2oFesL704D7hOmjD7siQ7ifFkoGzG
68eD41E9nBqN5dE16H99EmaX3oIckI6b2T6xB7tcD13bR6cbY1mHkpZdjD9zRe50Lz5G64IB6wqA38M9yHauB5jVcxK6k3U7bNz8S10E7wA629Li0F68QjmH7tgN7apP7w7Bi1GcgO62nD16E8rTy9H5uNchI61bV18RclZjtM7tkD4cO797S3bQipA6qwA1jxL64uQ
5eWg6D738HrOknH7kG1wT7mQ68I72pSkrNjgW622O9ciD6jjG5oZ87I2qMczO6l6K3iWjhD1rJehP7m5YbmVk5M69jFafB7wAayP9xB6heN9eR1qBddC9kRlxY64uE1byWdrZ;Framework=8guxD;FRITZ!/AVM=13Y4nI1fVjNtD1kPnfI881A7jtP8mE79iBmpG
tofD7lL1j6ZeiuGe7JeufHnpMetwRlvSq8F66yI82iZueBew4W7w4A9dRgc8Gm5cD8lmQ120vMgzrY63zC13j3I827C3pY80cJ137xQ7uxLdoiS80rF857M78nO98lI6cuB7x0Kfg0L9rB7enA8sAgy6Xf76Q;Fujitsu=O33J39DnB2mB3iT1c4T19wdK13l6EfvpY
76iV126sD7g3Ao80I880Dey3FmnuA1b84E73wIvosKg55Afd3Y5fE12jaQ1howR8kaX6zpI8ioNu9dH;Gaoshengda=1gfJ86lXeg5M67J6kT750C7gvG1mmBe0hG4oV9a0L6ecK88dKxVcqU6o6G1g1AfqnW7grW8oM7isVfp8D7c8V76sY7cL1aisF11fQ11z5AccO
6yiVzdD2iFeodZ11vVunxFapGfbrUmdjGg78Mg1qF6juT9b3U78hZ3jQmbjTr9L86sD6mfW8hxI6xcEh34BefaRu5Lex5R;Garmin=1gHo99D7f1TwxZ6euTxxU1ytuA24cuH8k6T2e64ItlcN142fQv6oJ1hgmVvqeZ;Gemtek=2pH2yA1lE1sN1iGsxP1hx4A7chF
2ev9Bm2mK25nzD2793U7a8M39fiDtt8E;GeoVision=5fU;Gigabyte=3nToZ13T5QnLxNvKmXaZvKvynEtqNf2qZ6ivKn2M12peWvjeJvsbP1ijhOee0DygJ1h69F953W1owfT1ydtAggkD1i4nA;Gigaset=91C140eA3o3iK1x66O;Google=74R1o6T5wvI1irU
7beU4zS67D7w9Y7xyT6dwR17iH7ohI71rD17dX669H5jY1b3K4lZ5zsE9rGtjFluM7h9IftmX7xC6afI132H5zN74bN17Er6X69tP2gXbaEdsM7yeO6l2F2iB1asD7zmG74lEfb4O1zK79pO19pX6mjL7vvBcvMjfE6k0Y10vM8eqLe1jQ50G87sLeveZ5pI1anZf6oI
6ysY6aHueJe68E1g0S6gpQatKlyEneI4rQ6avPpyAfrC6s6Q8ivH7c5V8s6W6chSb5ZysP6ciUhiCdsRfoB42G66pV4iK8g6Wq3G6yI7m8U6arEfo3F8q8EkvKe5aP1f6H6qmQ8rYpxL7qgF68oU8agM13zB6jwA10rTen4M65By2Y2dK5x0KxiPwwJQ616N2sKw6D
76jOlyL;Grandstream=35I13e9D9atsO2dksS;H3C=4cK5dN16hC8gB6l4DjwM8qIcnW6l0LgRc7O7a9S5cB17kH6bbOafR8iOdrG3xD6bB70hGdxX4uK6w4N17eD7g4X68MegbT17zO7w6F7aO6mlH14rM6shW7pT1cPd0U66UcoA6qdSq0W4yE6d9Lu4Q8H1nD4qC
17U1W7iwSjbP54R4fA6sdP16Y10wM61tLowP7reK1zNi5R824X25G75vGhuU6gfY16fL71qP13BjxM5iB7j6B9fK5fJ75M5zdD1krC5Q6h7U7lyUx9X7osIp2XuY6cwA4bRnZ7aObfIfpI39MdtW639E15N1pO5mS4aO1rWemKayDb7S5gVD6bxMw0V2jGi8D65nS1rL
l0J47PreY6tvGzsZ4vT6ekW9wFvoA6g9D1dkQ77iAlZ6pqE6wP7lY87A67MvfE4jU67bG9X52FtbC4I6r5CrhL9yQ7sWbzI5zoSwWklP14fN6teQ8vmJ7eoU74oPorL6q6W1dlF7iwI6o5X134D6f7CmP3nCb1AwgXe11L1ekT2vAmpvI75aDggAhkP86rI6wpYw1R
ewiV6xxTr2E8f5E3kN68vR8jeUvzH6foQ830W;Hanwha=2hO3pjxZ8m6mT;Harman=4bZ1sDtE8fz7A;HID=1sO;Hikvision=1fkZ6dbT1shB6f3O6nKl6UbrC74cZ711Hg7lW6dYmhfI6xY2nL5wPsnK73nL8ddEedeSfp7Y8vnZ2dP6lhEclUpuC7fiN73rVifD
osYfeJ7niQ73sZf7G6bjAl1Q7k9EgtvC6y1HmzmSnemRe5Ri4Vf1N71gD1mD8anT6ctH1hqKfilS74dM55RhyB4sYfnyO5zuH5oT9jBo7KdiNfcbP4yO867W6pcRdoMemrIefFgqH4vE3pY6zaA1hD6aW7b0L8oqO6nuNh68AdurX1jdI7lkT49F5pF7pgQ7doK7ueI
8iXmeoA8ehX;Hisense=79Tg54JmpX64AeeqD7p1T7skBoeP7jaP4wR8ajT6frV1m2OfrwZdpfP9k5Tf98On1gVn1bE77qDghrLvdgJ12pqV7l6U70yO14bCtjlVqzRfsmJ9xG733Qnd0I7x1Aew3I9wBpuL6swH3fK7qtJw5kFeu8MljUg98Vu12H;Hitron=1lAkG
8cL1mlAlymEvvrN7a8UvpeMfh7Z25ayU7v3U7yjTavYn4sU7o9FmciR11hOmtoGolX19z3W7fgX9ebUlmmFbhU4dC1446QdzlY7y7N14btTdxtM6dJ82eH81E;Honeywell=8kN8YlL88KhjN4s3gJ5tybE1a7yO126bS;HP=iSB7I6RfSuM4Z2QfKeKhW8S2A4F2NbE
3S1N4T9K6MgB6C8F5C3B6A7X5L7H5O9K2FcUcPbAlPaG8T2CaA1N7D3E6G6A2lL3F8pA4eZ29B6eY2N7hQ6paO7o6RcoG7uoY7ldDhqLpQmuVdhO6oyWv9H6ytJjxP7yvDew4ImyTgxE6u8A4yTe3A6jlY19L6xX11D5eIbO7uB70zT4oOspGmxO63aQqnG76qW3bZ
hqNs4B8sL6kaH26EnfKdeN7evP1zO6o9D56N7iuB133I7jLd5K7kpQ6z7J7gVetqF89kZbcOcsRej0X82TlN8jkT6f6T2bQd9V10pI6zmE7mrD14fS6o3TrgPf1D14M6lvQ2oJ8l3A3jO71Y6cbT2mOehSheX747H8u1PejpP7ouQ16oT6yiX53UavF6m7O3yE7rOiuF
amD8qR6vnH8f1T6lnU1jzA4tB60qH5xHffCjS7ihSq8E7iJdFbzP738FawP6kgM1neYhR66dHx5H72oXdbF7p9HuvT29N1lJ6ljX89iNctO52Y7c5GiqX7fwAesW6qiV82nGtL714E1miK6ggM17nO77sU37R6eH70xT5fPd0T71fP29W14tL6beC19lUfqW64wYbjB;
HPE=qI2fE2dQ1mC2tMbfLxeFehN5xdUsgGksX6itKyrSotE630L10aO6upVdnM776AvjX24YcjF78iS5yNoiA24B6f5N20EsoZ771F7iNekA2rL79gZxwQ5eF7mkOe30F9qN1dyG6clBlvEg5Bf7W5zkX1vF2qQy2B8jA83tK7f5UbnM66rAewN58U72yPcxR7iSmxY
60IbmA7esEakL2N7w9P6y5Y2cWnzV6sG6s2H878J5xNe1W69gZ9Y990K6bnAb1T8crXavActO61yUbdVp6O73nQ2iLo6Mf0nRllErE6v8MpeD8bfJ6fcNqR5sA1bzO6x9T3hG70gBbyT1hV7ccSaqMaD8rOwPluXgpP3sO6xfMr9R65dF7dMngYd2S88BhA6e4OxeW
6o9KdgK7xbH2hZprItQ7kyD6s3A10oX54E735P83T77zN1kX3Z6XjHdtM61ZmeI7dkNf8Zn2wY7fsKjmI6cyPfcQ6xWtqO6d2W1ieF1E5vQ6m8Pf1T85Z5zU71vWlsA8B6fjY9ewV67tO3aR2pK1l1Z5x5F6tK6oN7wG69Q5sG8fL6aUfmR4nY627UhwR1jRu6M681R
btStlIjhZ6srW80jT;HTC=2iJ76V1jlN7fwJ12gaU83aCutuKo1rAee4GuvkG13tgFvpsTefiL71sRx5R7s0JmntD1i9VdwcShbcSdzxX7wkCgpmPfkdE196mC5tZ8waGux8Vvm9B;Humax=yE8crB8yuB621W97iK19gtD3nY7giTfxbF98hN6r4N7e0Rgt7D7n3X
1p87UswX19bhGg24U8ufN9fF604K9pKnv7Lf6oMzeKfg3Zn5cBmvfM7o5Sp8I8eeIegmO8k6LepdA7a3J13yQ7wgE;i-PRO=bgo5D;IBM=mZnBeRwC12ZyF2YvTsC7B7MgT1lHbL6GtRbvV4eSettM6gKfdoO1yi7VooyA1igrVulaDfedI1yarRutoQ37rzR1c0mT;
Ingenico=yNvbrD27duVn4pSugzHqsE5502C;Inseego=60P1cbmTua7W4aplF5n71R;Intel=qP5S8M11E1dOaX1PsE3WePS1E6S1AaUXdGH4MB2WgJ9JBcX3IcQBbCB5BBC8EBcH8RBNBfJBZBhHBjBB2TCiU6wQdbQ7zTeLfT3pQ18T1aABB4rA20W3tH12LrR17U
1jX6a5O6dU9lZ5vGfzJb2X17H5rDfXoS3N10T62zKkbC43B1uX7xO47O69E81ShU6bH6mrGaeE4wI1iZ2dI5gV7gZ2gY2wC64bT2gE9eD44U3nT1sK40GdpS2fT2uHxCjkM1nH63jTaeD4lGacJ4eYagWkjF64qO2aL6dX6sW22LejUfjRdxV61vYdlRkrJauZ6hhL
24X7lBh6RilT18G6t1PemLvqXyQ626K1gQ1dLn4I5mW4zDvD32W12D3yH57X4F2xB43T66kEabDfzD7O3lB4xXl5M4dD616F8iZ62O15ZkeXooA1Q59Z5x7Z4rE7bZ53QgkRklF1uF3vGuH1iE3jHqN1yJ5usN6mXlxJ4sD3rRdzN9rP86P646If3A4wFdiM3sVhiH
1oC29X1jG62eJ2jBlnAcuAsT8wF2qD7hU1K606TepC4jSg9O8eP34NerB6j5E16H3fZO65T96Z79J2iEe5E4fJ5yxG39N3xG69Y4bV1dX60U6nVgD2Y1vLb5H1wOg4Q6aqU1gQjLjfW1kQ28Dp5J2zO65eO93IeyW8vJnyH69dRlnPcK9yMpSgS2qS27QadPceO6hiP
3uU27W6wD1vYbpPkJ4qS22D1iN3sRxL6goD3wZ4wK4dW1fYfqAf8E1jH45V14F6aiN68V9WgZ35K1lC4qW30Y1tPgcH6pIhG25B64tLcT4eI7xG2qR2mT3fX2fT7yVkvCafD3dA67bQ1mH81I83H83P3dI3gCnhI21Q5wpS3tB1aRlN5sQt6WyG1sBjZ71D2vPmA2fE
6D664X43LaoKesBkmS7lZ3iB9E64nJ8cWjzW89Q7rWlyT63cD2fRagY3fB2xA2iV1gS16YetPhBsR6dQ683F57N1oG6vJ1tO3iWh5CnT5iS7fX2oJa0M63rK3aX1yO8fO9hG33F58B6bA5kT8fY3bF80X40Z6heJa6Z52GafGapD7uI63hN1pLf8M7eM7vQ7rE43O3tZ
9oV42D5yqG1rS85D70OlW6hK11U54NfaEdD7hX5zF6cqQ4xG7dH4tLlzXnObfR1aPU6d4B41Z2aX39S15D1gX1kXclD9bZ3uXhpM65vKa1W6hLiXcxL68FxWb7A9hI5vmJakF3nP6rFgZ29LaoZ1aSwC2X7oJ13S1wIyI50I3sMV5cR61mK9vD3uL3nU39U82Rj5R3mM
1cP6IeeD6kcU35Y2dX19R3gF6uxT3cM1bVqM4wA50V28E5rH3dX32AlG1wI1tMtaJ4hY69bL1zH30V6qL7wEanWfgX67pN6vOhtFsDfB5yS59O8qB8jZ66fS1lAx1H2eM4bM86Y20VfaW5xaX1kT1pX2aA8zS7jR7aX2aBdiTa3V19B8fT4E6ejKsvJlG42VfE6elT
34A5kI71I2sMcoN47HfjX57A2dCaeW5wsX36S3aO59E9vXN1mF47J7tI32I7vP6uH68H5oW629E76M3uN16pQ8tG6c5Z7hKD3tQ6rPchG77U6k4M5vL6zJ6tAaqI67SanL1nD4pN2mX6dwKzyXe3K1kJ14A62jQ1jRU8uBzP8S3mE89M6zU1cB23T4uLmdV67cRlA3gH
f8E7xE1eH2eOa6H1vA1xR14P5C4N3jV62vN2wL53J9iV29A5aLiM4jTe5HvJ34Y5jZdgNnLmM66jHf9S99Vc2MbZ3rG1P29ObzZ6i9K6dJbnSoeE1gV1pG66kL92B5wC8sFajJ5lFxL87BgK67dA8rS5uL2uD2dK8aY3rU4qD2pK3wJ3zG5wB1jDsN6d0E86Ra6E1fB
19NdjN2oS3sB2fS74F5wJ3mH3cQ6d8Mb7H2qJamT5uDSiuW;Intermec=4gA;Inventec=2iT30Z2pR1lRnIs1U5fJ30hnO1xj0Rgs1B1ar5PeedP1y9rQ3o92EnoqH;Iomega=1l3C;iRobot=4585I6itN50mtY;Jabra=23G34TyE10OvX1mSgtcK11xeD12yeA
1pttW19wI4Q1sE1iuaI7bkF70wZ;Johnson Ctrls=4iZhmI;Juniper=1iJ33QcLsArXkPiKjHdLmLbMaVcIgM2xU17FotOefN1xGgR6x1F3lJ70tBusH35Jd8M85E6vnQatI1cK6vdEbvN8pcY6qnM8n6FenM6e7FduUitGitQ5tC6orNygS8yG6wuC6mD5zI2dP
6keL2NbnV8pW7pvH6oUfuN6p9En8G61S79fM8dSy6E1yU609Wo4P3yF7gDiP29I72bUg2Y3sM4fY43Z25B3yNbeZ7dqXi6S23L6luC1hW5cL72vWe5G9hC1mT9iJ851XeQ6hxLcdEvoB8zP62yFlpJevEpnG6hdJ37C6zG7t5FrlZ710G9jXa0T6hB6jyMofIv1J1pF
6ojC5yHeygB3kD1cgD67tVeoE8R1biV64sR1frO67fWczTcjS42Fc8EcpB650J5uMfrWr6U3bP6dzM8aU1zGq7M50Nf3L20U1gQ7koO1lOffcDfcJ6gcAgsO7g0Vd7NgwI12UccGea4FciJqsX66tOrsQp0T6rnVcbLavW6y9PvxW89Ca3H65sZvpFucW6mnZqcPciO
62sB7onM5yIbdCy5F8tU65hI7uoA1i9E3xJ65I7k5TV64iChqLfmQp1C64wWnbKhaB6swHg2TpkY6v6L1b7R6eoZ1hxS66dNfuXfP78Lx5T2qS651CycXuJ4rK6jiNa0I1sEgsN6oZ6v2McvHdjXnmQ7g1U3tM2vD3gV7opCaR6paAr2V;Konica Minolta=8vFd7B
ey7W;Kramer=80W;Kyocera=6iE2yI17bEc9A1wj3AeqNvo2Q30jbHfx3MmyhT3nmsBgapJ8naZ7qvT;Lantronix=3lSjSv1FhlF;Lenovo=1oD3iX6oJchGvxyS6p0JsrE712JfzuCg97TvdeTm8rH8iaWejbUh6V6vvA1o4Kna0Dfs7S66bSg5S5dC7rvX6y0OobZ
gfaR7chYfmM7hnZ7ckMeaC6p3NwdT727Gh42R1fH66mRsiS70vA7j1JxpV71jM7viHuttFgxkHb6B6l7Q2aZznF65kLfrcL85lT83Nf1dBg10K62A67W7ofLn6nJ7lbE;Leviton=1fBoH6bS;Lexmark=13K7nSgXr4W6hg4C;LG=1kZ66NkL2J7D4QkQ6SiGdQ9T
3tO2hE5hD1lKcrI3cO40U2hNesZ6a5Ke0S8uF8jtA6ptB7idMidK11nV21T6uoYk5Ke3jI1jiC6cjF2uH7oQ92qC64vSwoG732Mb6C1aP77lUafNhxSe2L2yWjqX6g7W15tV60Z60jE7rCozJ85mE4aX6kuH9uSpjY9vZ6giQ18xM6wsG1zAd2U7v4U8lSkK6zoWfe6B
lyX1qX3gTovW6phQh2H6wvCfgGeoIfhG65eCy1O38KakI1vE2hB6rOfejP1qM66sC88dYs0E77Oa6O6qmE16bM63uIjqC130X6m7DdP8mvW6a9AcvO14bT6ozF7hRff7Q8dtOa3Q89Ted7C5wG8sN98H73aC7jaP3mYu4WagS6h7PlaJ151W1mL6bqC8ppKdgXnE37C
1kX62gO1zV9f5I6exA16bH6ilP3lJnnF6miK1vLtsUy9C6a1JosCv5A615T1etA7aeL7b9Q14dU62vE22YpvK7zlHf8nYf4JqbQdxdX7q2I7muZ32TbvYpjIbZ55I49A;Linksys=16WhR1oEhNdMqN9PgPjJeX7JeMgAeCdVmIcK9UlR1r8uD26e4Qu27Wv96BmiaL
1zsmC25cqLfg8D9rA;Liteon=sL4uDgS3bF6IyeNmwRf3dBexbK7pnWouF7z2F6z5F76iXmdD7olRnqNkeN7kyB7mwD6bnLi2UymUmuqByV33Y8dwA6saE8jmZenrI85fQ6puP10rL7vfYf9yL86nV73yA79qY4rS1bxYb1B6ixW13tAfO1iIlypMn66Sff8E133WmhA
69rQ7vjI111Ofu0Tf9tTbnF64bGfqzSseXseSe5hLh3dM76nM6vdT73M12dPfpnEdshA1cyZ7muL6svUf3UruN2nHmk9X79tCxkN;Logitech=8iMgb3MfpaZ1xx9U8kmPeeiN7yxQlB3ovoIlulY2dv8VgwzL1xc4Ffg7M;Lorex=8kM;Lutron=4cP;Luxul=8v43A
8mcI1iksZ;Marvell=3vA3kU2oNbuAusS8nY2sehY1hsdF8w6iC9cK;MediaTek=2qMmH6I2xU;Meta=2dv6D1i7jDmkFg1yK264pNfwzH6leU7e4Zoy8Btc0Cv6vHoubUmvrU7x2S81jB1p7bG;Microchip=19R75D8nfEeh0RgrdY1be4W11yvR866Sn6qR6nvZ
o9cEet2NokiC3hFly8M5rQnsvEve7W383qFfhYvxiG118eA;Microsoft=13J2iX1eMtRpT1lU17SxMbuA7gnA7vzP7kyK70T3bC19dN6dtMkfZl2P7fpZdhTe7uWvrX6v1EkuGjgPefyBhW1lbN6bfObrE78kKkwUf5uA3xI9fK16oB6xrRwfL60qNxuB6v8O880R
boU37L6udUd5X7j0O85oN84bZ2jJ879N4cL6rvFfmM76bE88wX120C623O46DtEepHdtB7ywA5bFgkW6scZlbN5gP2vNpB723Z6znWljKmvCc9Z7h8B6xsN3gLlcMm8jHk9K854O7bzE76N7o8RgyS71vVgbA7dpB885N7srBfsqKe4B6fwZ88Q3fJppY7d2D765H
18pN6w1YggG9bX34M6poYnvB6qpMmpD5vPe5J1tZ7juH7r4V8eyI77nT7sU835N6f7Tu4NqtL2M10O743NloM6fyF5aXbbT70aIlyT7r6Y897R7k0L;Midea=9euYm1lPfpxUn4xTdvHgmjK6njQqaA74eY7c5K3vL11qW6m6VfpyEn9zSd9N86cIaeOmvcUny9N79aD
ukgBffV7toB8odQ6ezJfhrBgm1Y73pNdeR6xpT17bW6quP85uM8zZ7kjH8eF7qfF6roNz3J6qvW10lB7qpNwB76hWvapUe2F764N17aJts6E1kdBf9jH70tW70bPbdD1arT7upS;MikroTik=3cS9jhI6klTweaPn2dAffeBm7aDvtoI75W77fE1bjxWef4XfozP8d4A
3g3xKnulOelbG97jL60jE1ivUecxHgapEu9uX;Milesight=1jxuCfscW8f3zV;Mist=h2X15hR7frIa0MusyA25ohP19xtPfuxF13auQnmoM2cmtK6uI18yI65vP1j3tHmo7T1f8R;Mitel=2aJ25HT4LffkTncfU;Mitsubishi El.=2uK7pKvebG1bvpGf8aJ
ftiX1p5pKg1V38vgE;Mobotix=11D;Motorola=qsZnpTi3K69xW17dV6lrL1pJtbO99A738W3dBlaJ91G6b5V7hsN5rU61Z28U82iJ7puD3tI7fgIvvF3kV6wzSucJ8mG1gY69fH7t8R1r2G5xcVhuTfjF877G7c4Rr0I2aUeoiP49R6uHolU637TgiRayD7u7Z8h7O
66qT11V6rZ5nZ7k3Y94vF6qtD7duVuiTdjX6gqL1j5F751X33GdnH7fsQek1D16xF3zU7ylX6olHedVa6W1cA777M58L72wCjnQqhD7arYg6M702M18iY6qsJ2wHgxN2dW7t8V6fhN8hH93iF6nxR7ibO32PiaR82cXi2UehcHctOk0Teh5Vk8D78M2nK6rqQxqKs6Q
6nfM92A79oVg9Y7jM6lrMmoRj9VrSa8U4xP68fTmyPqtD6bkXvhBzeU6l2JvS1fPrrP703UtqG7nqObvG68gPndX9jO30N6spU1aFswJ7s8S6qtDyxDrlH6buD1a9W7z8PwD65jY1caP4kM42QnD7csR77J;Motorola Sol.=18F5hG1xLvrhL39d1D4b27R1j5qV;
Moxa=13mU4akwA;MSI=3eS17I1TrMmI11C10PmBgWpS1daU72tT26ohN751E7a2Zne5U838Ng27JtwrCvitB1qj9W3vgeN7trKwuH4bL1xnwD;Murata=3yB1hR3uE1dG4iRb6WgpK4sX6zgTygMf1hM76qJs2D3kN7h4F7dkV82tWb9I6mvN9bjYekwZ10dOf2eI
o31M6zhF1vT64X8ajVe2eRgvrF7tnM85L65aT1ktXu5yP5cT7ohP7f7J1acW7bmB7jiV7r8N705Y7xnY8n4Gg09A6k4Z8p3ZpBhO6a6LcuQnolS3pD73cZ98dVn0cS50OfkmO6ehE3cSbcW18oL6mvE1lV79pT1d8K83xO3xHey5V7tL6udE160C6pqB7djL66UnviW
h0P6sN;NCR=fk5M;Neat=alypB;NEC=2Y3hE3O1xZkW1cU2oR2xN2vUafG1Jd4Yel1Ag7nOni8WegX19r8S13h3DnijZ82pP135tOe9iPn5pQorvYnh4Mln4J1ilsAofuLfa6X1pyoQ8c5R56K6zdJ;NetApp=z9D8oD1G1pmxD9i4iR;NetBotz=rV;Netgear=2kD
1qO1aL12FsKtJaFuAoDmEsgA7x3J6knHeaH10sCe7rSaQ1k0E6sxDmr5OhzB157NesmC5bTdtT6myBz1Y6z5D8eiX7r1G72iV82gM878S4hYf1dW7lxO8mZ714K1bypX7xWeifV8v2HedpN14sR6flIfszB1f3KdveE9iBtdCeriF12bO2lQ67fV80X8gJ9kB7cqX
nfzEj9BftHn6lV706B1gqC5v7TfsC7flO12uY72iJwfxH6i0B3GkiTd8D85vI7u8Ju2rX;Night Owl=4jpaL;Nintendo=2nZ3fZdDeG8Q9C5P4I8E9U4R4M5H5ReW4O5N3Q1T3M5Z3E1M6T6R7D6U7ifX9mqCtk6T7zgT7caF4hRgx4H6byE8p7N73eNyuT7auNnoR
7k3P70iY12pZ95Te2xGvuMksM6b5F7oiPfndJzaC3nX6fqHixO7cxPm7S8c8XmajF7wW19tX6yhXw3T64oLqiD91S7yvU7ygL7n0Ier8YwlB6qoA7xfVeoC76zRw5LbvO1tL7rbFe8pN9oDrjUaDfzqAm85K4aS54W9pQ7c6B5uH5rPcyW7grMeurIk1E7daCi9VpjP
6ikM10zB7xkP6rqQ4M7r8MreJ6beD1nuO2bA1wOea7TmfJfoL7m1D;Nokia=sW3aDqO7NaK5L6O5B4O2K4I4G5N3X3R1Z2X2E4A1I1Q2K3R4L3F3J4U2L2T3X2GC3X1Z1Q3DU2JB4AB3OB3NB4ZBbLB6FB3DC3ZB5UB7B3BB4QB7UB5FB5WB3V2tYd7E65K3HivL5eI
6haO6fI6tV15GkeFtS74X6mbP84G5CmyF7X6zuF8E5sF2kZasH3aOh0Q6fP64zEhvJedU40N3qPlyW4rY5zvW2fO86D2aH6dXadRj0C6gsY3Kh4H24DbyAXghD8iB6dvI1geE6pwU71JpmR27RoO5dZ66bHo0LrsL6kL5xpHijGayL1fOpdA6vcG5sSmmR2rT1vE66nP
9eU5qF1i4E6t2Mc4Y81Q1rA6eiC8xU6mRleZ6q1JwFhM34S4hM10yY1bUegX6gaA3kUa4GjP8dS2rMglHsK6azG1awD6plU16jC47K36C9G651Q17HgrX7tLk7X69mFbqJ4hIsK4vUlgBhlB6l5PemBa9Xp1O5xpQb2K82tY8hT3gVrdU740E2dD4kN8xS6wiJ10kI
7ckQ24C6kwL5yHhdVcuW2lI3fA20TfwM3uH66nOseX6ubJ7o5N5fY29N48D1jB2rNmvHb8W40Id1O6dqCihEbkH71zOoxY3tP6nuB5fDd0N1eXtvS6aqBc1Lu7G6ifPtxX2pF3jOs2M6cfHg6AkmB3tStE7cIxP5ygU6bJ2eQ7aB5pZ3sUkvCjJ3bFdiX630HxxQbgE
6mkDczSoX2pSlnEarC5uU4oE6jeL72G2oT8sJ30Ac8ZbnA5zlAudL11K1uO4mBlyU14G5vCtC5zhR49UgC8oZeyUtI7uAixX1lK5uA6lqD12V83F3rA3BvR72gOarK58Q1fSpbD6epSj5T77pTfhTj3Lh0L6bfWgfYdD6qF98J1rUdbIqB6fcN6yB2yY28I58U4iF
72rWd6W7tgLegXa5PfpK3yF6r8D1pG23V8wYqPn7T3wL6izQ146H6paZ4bNevA9mN32H2nN6gA6djJkfPa9Un9K6fpJlhQ4yGeQ47M6bD4yH6eG66nV7MyjC29Ja0Z6keU5zVdgR42TmmG6iW659Mv4B3fW38Oc5GawE1gT5zgOzeY3mVo2M6r6EisC7ihCscE623F
44ZfwMsFghK8lW6ksD57L7aBjoMmqI;Nordic Semi=v8Id79cG;Nortel=4NaI8O8TJ9D6I1aPxGBcQ1I3Q2S3W3V4QaP6F5I5F3N6MB7D4R3N2Z4Q4C5Z4E8P7D4Q6S5U5T3P5D3B3J4F4I3R2Y2M2I3G2M9U5I4X5E6K9J2P2I2Cg9Zd7Y2N3gqdX1itjImj5M
19xxP1c57Rly5M38qaYfb6D;Nutanix=4cesF5elgS2cukW;NVIDIA=rLeW93K7rjS7lV10qX6iyW17rO6tjA19zI6urQ7u1J8gbT6leF7yrK3fB859E6qtE8hgWh7H5iLwSm92O2rJ13yX74vT87S8dtN9hO66wZ7yGsiUpO6k0J82JyrZ7v3U6d3JnkQ5iZ855P23A
6nmQ14hB6trM87nEjlV6w3UoE44Qg63T7kzM754XxAgbbFvbR6swJ8lwL7edJ7c2P54Q6r8C1n8L6vyLixU6g4H7slUprJ826W805KjwG7mvN6jzN7gvQ1b4N4lH6wsP7k6B72Bw3J75U7wvQ76aL7c3W7hqH7kuN4hQ7s0O8zyP76zK6kRlnN6r1S83eT3wY6p2Om0O
85dEl7M63aLx5A86pSh2O7P644GdmDfqpO;NXP=qbJ8m8H3MelsJ8awMeiS9gN6kwIezgY8t4B6ydW8w7MmfyZ19bB7h3Ce67R1sfS7kvB6ymV3wI7jlDy3Q7mxV6luJfzxT10eW628Ig76C1qBaxXuyyHf9gK91dA7coRm1aG9flR618G1omEnj2K6cbPpuYq0A6ieY
7mdD89aY87jI7jjX7lgGnroWe7E674Ggx7S6u3A131bQfw9A;Obihai=8gq8P;OKI=4qT5fRozD2ejgG;OnePlus=2euoP7xfA199mEv9L7i6QuoxHgm7Ef1uJoeyC7sxPu1wVfkaH1gH71mPglaHmylWqcW5yU1335Jtv0J12u2C;Ooma=6oB;Open Mesh=9bjpS
44g2Q;Opengear=5eS;Oracle=X3Y8QnH11G24RaA5PqT7C3gL2C7YynIec8M1zhqU6ohtS;Pakedge=7tccJ2taeN;Palo Alto=7eTteRmuP6nvF79hWccReoU13p5Ze2eMws5AfpoM1h42XceV7jxY79jP8kfX12s5K7zrXevO21BfnkCed1GfstVoiwQ68mIuwrC
vawB7tkC7w6MacN7phM7ctMyvNo0Kdt6UgpwL7o0E7eyQgdyNe24Y;Panasonic=51F2kUrnP71pY7j6V1c6sA76iU25aoL1y9uQ1j97Rue0MmqyTv7uW804V10fRulkV;Pantum=9c0uP;Parallels=7qG;PAX=6eT4k6cW43crM32B1a6fDvi0F2d3qV;
Paxton=38O5uabH;PCS/VirtualBox=46TffzS;Pegatron=v4Cn48T76aIvd4T1b4kLo1tS6l3S8eeSg1gC3jOlwoLvqrS7wS7xdU8m0E5z3DfitE93eS6kwM2tytA12nvQ87wD8k1T6ngWf90V8kzA;Peplink=4rQ2kXvknX4zinD38wzJ2c9gG;
Philips Hue=6fSalcaK26v2Yu11Q;Philips/TPV=1lmNna3MmvrE3wfsTe4fMgu4C1y4lY120sNgrtM;Poly=yVdX5mJ2qMos0F2ckjEup7T16qR1h5nV26szA2m0qB247tJw8pZ;Printronix=2cO;Proxmox=a5x2V;QNAP=1yqjAakzyM;Qualcomm=yL4dD
12nM49C5ecaL1wytL9kiO12epH;Quanta=62S1cOwE1ePuH164J79pK80yS1xjoDvf5J1ay3NntrJ12q6I1hu0W19wzToecQm8dC88gU77xTwj4OussA;Quantum=40E99W8qU13eW;Raritan=3nP;Raspberry Pi=27cyN7siS4ylbRvtcW1olwP1qdqG8lfH
f0nZ;Razer=3oz3H;Realtek=1pcMdlj9A;Reolink=crv6H;Resideo=1kxTtwmA31s8N13kyH4xcmD;Ricoh=4MaeD4rafQ;Ring=1dcD1a9yJmpbIv9fA1jptJ7qwCeedDg6uJ2cycBnooXvfoI1b4sSecgO;RISO=1zfiH;Riverbed=40W66O5uxgT;
Roborock=1z7yR7jncM1bn8R;Rockwell=7G7wIg2qFuydR1jcgRmd7K8u7H19dmVs3BntxT4jpdU250tQgOuntA;Roku=3mXfi0Gg70Zw9gDu3sC7opP1hsnX8brFnurK1i4oTgk1I7opS6n8RwecKmvpG6ufIvmL7q6SjhSe7ySr3W86xVm55N862R7j6Y8n5W9nV
6fnX7ukSvutVnifB;Ruckus=5cS2mQkLvYjVcK3pS1cxI6mwAgtbF7quXeawVdeK7a3XyuI71fX810Zm0H7m0A74lAl9B79L90R723P6wtI33Ku5SteE6egM1evF6dlB8n4M6m2HgoeJ7p6C6z2Y1buU73uD9gVizF6v7Ip6Z7nvFf36UtgM75bF6v2N5uXt8J6mT
6m7B3gVmoP7vzKedhY1eiPedW64tZ33IfduUtyJ107J6agO8p4N3eRexXuy7W660K8gyXwjN71cQ7rdNteCf09F7n8JfxQiW6a1I44G7omP18GxxX95S6q5A51W818O7ywFn9A16L6qpE8obR6kqQfnqN1owX6jdBe5G76pUdgWhnGfz4M6q3J;Sagemcom=3xH1wV
12ZoEqRbD10LkZbK4oWb3P6nMmmHcfV7m4W6j0L5cVb8YorN7guB6ilJa8F1b1Ue0kC4xEiiQ2aBahNev3F51QmnC84G6mnWajL21Td7V80sE6whQ3uMhkRt1Z3zN2aW65dPidHc2HqvO6guP2vB2oM3qM8lGm4W6ahL8aGuqKgaX68kUhtM1NbcL7kcTqoGbpW5zbI
4cN15qBakKB5wB6beRoqRanOatS4fJ68nXeG8fiD7ecZ2zB7yBl8N6j7Z46X4yLfgLavT813FjxV6eqU7fsCl4V5bPeZyqZxR60lYmhNikK6tuIt8E94HiwG5x4DvcQfdhWb1EebW6bwB5K54B4cDv4AgjW5fJ69gT7rgR8kYqxBdRmW6ngH15cE6n2C11oDbsV4lT
arH5uyZksXa6M7dbOp5Ps0F62kN9xKjyM6zxD7pjB54C3aXLlF6uDblR43A6rjX6xK8bvUd3C722Ak1YmlA68wN50EgbHeyN1lX77W2jYhoL6b8C83vV17O93El3M5oJ6d5D5gT12vB6lzBupW9tWccT7n3EIBB73nIg9P684XdwC9yZ18iN632XgbC62RaR5yWkcG
6idPb0CrsEi5K6acGfnE4jIbfZayH27O796Z1hS78aL8n2B7mtC4lZ5lU8eF65lXeeZqgB3pEgrU6gdTcgR1nS9C6txSrzUytH620H18iC799A;Samsung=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;Sangoma=4bVhnH;SATO=70A;Schneider=3GY7BmV6HaG20Q18HlC1qlzA4kq5V1oprQfbgC3xshD;Seagate=1bJ21X1hUtLzR1bQ
tN18HbuZ7DhjPd5E9p8tC;Sense=cjmrP;Sercomm=3zJ1cjFmr6T7ikR7iqYliL8ngD114zV128Yem6W7mbT8icKemWvviAffyGn3yK6zvOur4NrxI7kaF5dYu0iAnvkE1biGt90Yg2yFga7Cfg0W19s7HhfTnc2Pf19Rnw9D;Server Tech=2wM;Sharp=6eA1iW
1nHfamAny5AusrT32W8ewGn0gM16pN2s6wQueoNfruYnj6P8w5Vn4bD7y3WmxmFv6pZ2t03N;Shelly=74qiI;Shuttle=d5R1byuY5mfeA;Siemens=iPvQ1sKfYcTqD26JjF1bX180Me3dYh6rD2mZug1A94T6j4J8i0EeycL7jP11iXeq9Z95iE7mwEnakV1h69D
os8T72pIue1I36M91zK1hftB7pmPg59R1h5qO1qjI7utLdqkW9exBlvmJ;Sierra Wirel.=17zP25tbW24peY14bfT1qc1H3vhkL;Silicon Labs=33RdgFzhOh5X5ykHx9Rj4O68Q6v8Kl7K9zW8lF66eB6qRtcLhxVe2vV10yCcfM664YowR4pKqrG6icX126M
7l3X6qwUbyS124Q6xyL3wCrnY67fD1bX9jzF601K5oI7cCkxT758E97XgX7fhI7sgE23L8kgYicW6goO7wcF64IgeC70dM7ihO1k8C5wS687B5wAczV96GgS6prLfdG12lN61A73gX8tX4yQaY78N85R5z7W7ucLrtS7mmHihHipI6pE6hxAnyY6zW2zE6a2Q7wvFnaB
7amU14oM6ubM7i5Q1xAicLiiQ1fXibZ5z1J2xI17vC74vJ2rI14R6eStbT654Y69HyAv8QmfT691ItkI4tDc7M3oS62sZ8cY23H85sZfh5U5hTdaJcjAmj4UrvV91I6ewK1dVllWotW772P6ndQdgWokK1jW703Vu9X76L81mHebtJlxP7oY1eDa0ZejxJkW1d4T6rmU
cT7xmW7keQ1wUj0G6dnW10OkuLtdS7i6Gi7O6a9FwcZrfA6fjBd3W3tXxiJ5vaL1cnP6xnIypR6fbBghX;SMA Solar=5xZ;SnapAV=13dsDadqzQ;Snom=14D1jabF;SolarEdge=aoC762bV;SonicWall=1tX4oE1bufO4lW12tsM8087B37cgW;Sonos=3xG
2tziY7bkPvvtDme4LgjdY8cmH12kdO6jvMfthG13jeI1ykuNlzvA2f0sUeduP;Sony=cSrX1uGvIiDuE1N5SkQ3R5WdJcY3U6UL8JcT4B1B5Q5J5V7V2JhA9QO6D6Q6A1X1X9O1d7M2tO1xK6p9M166B5wgO8mpD12uG6gbF7noW7apN8ppC7hhT7e6J7moRdiReI
8fvS1nVcnO6epK94OgeAe5Xm6GdufJqaC6voF1iGdjN7ofH5rAwpG79iZqdSe75W7nuI176L6qbU7oE4tS148A677BdEd2E88iG4yW8eSm9pWlaX6zjY5xK12yK6pqShjPfbJfd1RioF6iIf0vU6m7F12uRflR8bP7kaN708K7k6KxbH7vnJ3lQ80iE6awNa6C8t3E
fk1B70qY7dWegpE5lLe0AB91nY69wNcfY3rH73nJ82dB7weW6xH86gK78lV7laO1gaV7ibZepeVfmyR7tsS8clJ731J7jvM26PzpT6bcK1eyWaoS;Sophos=79K6pniE2dzvI1pqjG;Spectralink=13iO;Star Micronics=4rE;STMicro=z8ZvwcBfkjE250nZ
u8sG2m8fW;Stormshield=3qY;Supermicro=a9W2xOogqO2lnvX3g5fY123tJ1i0gD961B;Swann=a69nA;Synology=4pI7s0fY;TCL=7qUgtxBuxzZ13aeUeh3Y7g9M85yM85zCfizE6wlJedEuz8HwhEuhnB1pnzDo5iB25sdVfljJ81iO7bsY71nA7weC;
Technicolor=3wYmJcWpS14M3N8ZyV9XbY18A7EdB1Gt0Y4Eg1Qex1D20V68G53A8tD69yW1x0M5zpU8wOsTc2SitB7bR7gmH8lZfcvUdIj5X7dmAfo4S6p3J7teIpbTt9LdtlLawC1cnG6ahFnaG6hN7vW6i8WrwK73jJ67Q7e8L7eJdaIv6GfuO7j6W67qTf0ExrE
7m9D6saMvcUjX6vyZmwL1wA7agZ16jA69sS2jRftfK6oL75jA48TjlDntmS6x8I11dG5lN2mT2vC6asF8suNofZ5xoAntX3yB7n2Y759ArsE7goN4rY2iIi0X6nyK12eX80aSkaQ6hyAg3X8tGesfW64C863Lc3R6mdF86eHjcU7pdZ7kkZ73vOb0I7R15zLdt6ZdhE
1g4A6m0I8dI4wXazV6tpHpiFamFbdS7pdA707LwxJ6erAm8GdjS9aA7kgJ7vnN7cbK5nE6o5HelQ8o7U6k8O76X9mBv4MpU6t0Zh3R11N;Telit=95UpvZ3v2xA4krsK;Teltonika=89Y1r5mB1akuO2tf5QvfuF2zh6X;Tenda=8x2K74uB8aoWn6cW306sG7iS
1bwTebwG180Z1ihlRmv8Mm5vWhdZ1qb7L8vtD671I83rX85wGmyfJ7ohSndkDvhnPrV;Tesla=nnkP3i2tZfj4G38jxBfm2V37hqM;Thecus=5qR;TI=4zJU5EB1aF3SBBBBBBBBB2PBBBBBoS1xC9BbR8W4qBksCb7W6qwVrI92DdvCbbJhuH2nM5z0N18U1l4P68mQ
4sAd0P5zLkzA15QfsZ51D5wlFajF16oQ12O3jT6mbMgfN86E8fX6e1X4dV6eV6rD85MddZ76nW84OnvFa2CyG652O10pIdrB2nE2sX706V19K1yM9dC70zZqoO6iGeyO6srFgeL10Xb2O6jiX5jLt3XdyJ636H1dJ21S16U3Q5zIgwE7pNcbV51A6dfVicSe3DbbUapO
4hB6ejVlvMa7RgoK3U16I63cAawBdhP6xG8jOa3GewO6eiWc6Z6lV1hWfhMbcMvW6tmG5lV8iM6taP7gD168F6ihJ88O1aO44Y3gJ79L39AnkCpL6h0G1bY9aM4uTzbI664HlpG6yS3pFd4L6kaAfuQf5WndV66lP8zE7zL5bG90N8cDdjE686Z6iHemH1xQ34U4mL
42A9VnNddO6gzJ8uKwD68ThiBbqW89V686E5tGk4GfnX4iDbcH704OdtVc2K74I5uzNakI7zM9sRg5G53X76Y17H13K1sY63lXvqCc6X8zT21G3sK10N63eCf5CcnB3dA7nPmuJ2rC6crFh6QbiTbkMdkK6s7I36Z77Z9fR34M66C3tO60bD2zJagE3cG36M2lPu2G
3oQ69jWzuGiuH68yYhvG4rL67Q34B8eFeaN2iP2rJ6dyYa8OfcA94EfsV62uBzVmgI17K8aC2gA15Xs9N13W657T8doVtqJ3sO4dT5yeQclGaqAn7C50R4yW1aO68wV2zFjaGjYyoP1aQ699AclFl3T3xI6miDtxP57T8qNvP89GwU6a3Ri3QjbN5aF4cHdrS683F7lV
i5H5mGj0NaaM5xsH35Qm5I7jaJ6yOvbU3uU6n3V2fT2tSwJoiN5pU77C1gQ6epNqoXayL6dD83H5vsSd1U51SdyK5jCb1Xa8J65bQzXapB2dUkJagWcaZb8Fk4G5vwHd6GptOn6J37H64oRbBeqTcI7yH9tI5kM3jCatI4zE65uF18iI8zR5jD6ofS7kW5nHuYdnM4eR
1zC1vP75I602RggI31J102F6wZ7nvY62gI20O5cRw4UaaI6g5TejX6tRmlE17Q4uCdiX5xoSo6ThS9sVe8S2Gb3A7eQ67oSjIvJxQ8eBeiS1xPt0Z5zgDewI9pShbOetI;Toast=d6y5K;Toshiba=2F25C1rI1zG1uT1tAglF1xnjV9cvS3f2aLok3G7nrXud5I
2lajBuqvC1q8oMr2EidO6boG7Kg2bK;TP-Link=2zN2mB1hGvJ14IqCgZfN2vDcjH766T1ekHdlJ64aVf7B7ovOamM3vZjXtqB69lWduM18yE6qhZ4nMj0WxY2eW3yU1bM6seDgvMd2U7hT6e8H28G83N13wX1uR658R55LepHuwP17Z6fiHbnB44B7bgSowI2jMpiS
6w6Q7ndLksTbGb3D88N6lkBemN7aY36JbzL3yW6weD6tzMhkB38B4zA1hX5I3rN38N6y1Lb6ZnjD6qH4xQc8W6raUkyJ6j5F5bCglS88Wj8L6f7G84dK8JmrLbwE2uE3mEa9T6rpPdiS2cM6oY2vU5kT13U60yVgmV15aG6vxHbWacT7uR5Vi4T665M5eI2lU24Tk2X
8qY8Eh2U6pgS4kK25SdZ7u0S2eQg4O9iV98M6f6N3tKnpGf2P6m6Y77wWe6Y181F4aO5mQ637Va1C7hMc4S5kB8kM7doYbfT3lRcsA6efQl2X1nI8jJgbV66cK187B8mP6f8QvpR6v4EruP2jS67M6r2JxkG5fDjrB603N1k5E5wV5zlE98E9jHlsF9gL8uZ13W6c9Q
afC36MltYuV8dbG64kR4rY7lyB5gT5S6rX5nP6cO73rIueI9mH6p0IcyF1jWjiDZ4yX67X64Y6uyHn2H4jR87bKvK5x6GhdC11zI1vE66rM8iS5lC4aH6bK5wTmrC76W6vsCvPwvKduqDbgScMedLmfR6ntK4aQabO73Am4B69tTtpPsoB67eT1gZ26KczOqF61Q14gC
5y8JqtA16kH5w5L9dL1avC6osVytZ4dWatQ6fdKkuSk0R65mA41K49RfrT5mV5cDdaW6fwE179CksN696D3Ri5B66S7KscT1pDpU649SnbT7sBgnM1eKsY7tqW;Tuya=e2WveuBxpYeqqDvuU76xF8iiPlq8J157Y6yjOf8xW3nKx2I6ltWwbfC7jkNgT1aa1KfxwB
o60A6o5U8qqS1hu9MffaRbpBduQ7zdSlhwN84xX99gN6vyCfmuC73hWlvTD81rA6r2V1a7U3xKafUmqyO11quN82dIbkI;u-blox=56P1riaPfn3O2cugE14aIlj0BnhpW13wcUvs0K25rkO12xpWf7bB;Ubee=3gFoneWuppDv65J25ayR84aT7iiMndEf7tZf1nP
25ymOojpQ7jyZ2sh0F1bdpV;Ubiquiti=5uZ4uJ7o5Sh5dEnboN63qGpvCfftHk8A7dvE8o6T1al6G12vbCe6xJfnfMimJrpH6wfY8agZ7icZb7JkwT9T6emDitGeu0Y8daUf0hE1ftR6gzD7lpLfa4PhenD72qZ7nhLgetZ1968V7mmU8kgI83gX43E7imN7bnR7g7T
o4fZ7oiJlvZfmwE;Ugreen=5ualF6wwrO;Uniview=14bcY2thzF1y2kD1gwwB39bnY;USI=4lE1hZ15A11KwPtGpL8f8Q7a7X7soV914R2511G8jqP6enN7vkQ25g1G7zeZ1k4M1h22R3gnhT12lcTa1X1ig3D;VeloCloud=czv6H;Verifone=33J5854Z25qeB
1hqgM3nkhR;Verkada=c4xiE;ViewSonic=31C7t2S;Vivotek=rT;Vizio=70FmfLmbSmylNg09W1rElzqC9dpGeibUvjiL3n3xX1r07P81mT1pduQgh6Ufq3K120wBfqhW;VMware=1hH1uM4cTeaO;VTech=4yW1437DfbeH30omG4bw0U1pvtK;WatchGuard=bD
137Q;WD=7K5iSxuH;Wistron=2zG39N1tFgE1xVgefMv46Yf8mLv30Kg6cR7jaNf72Y7bjLu0YnzoCfopW12ohVuxnQ92J7emWvedT7waZ4ixlT83kJ7d2Ak4J625R1gaN;Withings=a3G8vnfY;WNC=34L4gG8xoAnqnYn7bB6thD7lzF7b8U8wF2lY8n3MglQ699L
gh7VbpBed0Q7v1O1gfQ7bwMuyzBl7UduiN1qfG7ynUf4aR70vZ7vyN7pmTgjzPeguW7q9H10Ne5O7z1Rev1Ev7gG88qF6odG9cnA776V7oP6tG6r0UBfgoU13bgN1pJ7m4H7mmSgnjKmn7L7sgE7moJ;Wyze=2eveK4b7qI7esS4biwL1ra4M;Xen/Citrix=63A
crq7J;Xerox=ABBBBBBBBB6F8girW43abQ;Xiaomi=17fK9xAb7S640BnsG53UeaIuU66U22BgO5kO691U2dV12uY6h7I5yUxiNcsNalZ1iC5xyKb9F5mNznF6vbHjbQ2eIhaX85X5x7ZnvHclIswE68fL1fNqlNhrB85U6a8A3zQ5X1pH3gObpN4eL66G3hIlgE61xL
3yNisRt6J14D6cgIi8E56ArnS4wY654IlW35T1e2GckB5woMjxR7dvU7qGjkBfjU5lJ9bP2qT74rT7xO1bK8kF66gA6xC35EjhYd7L3pF4eN9aW60xEb5L7obCalJ3oA70QkxH3sV5eEqK5uJ68lOotHwcS5vaBjmP38H3rJboAfdJ79NbW4dB6erW4rX5qE9tM1pG9Z
uS1lF24YdxK25P4sCqE46F6ehDyiU6igL9wXv1Ze7W60lTh2B13dT5nA6vrGgjRkpS5z2RohMcMc5V3oI11N51R6hR4uP6omRppU3jZ35X7jL64nG1yPfzV1bxT65jF6sKa7Mf8Ga0I6ijO3rZ5pM70A183S5yfI42QhvJj8Mh5P65uK2Z2jI4mM3kC8hWopU8aH5eZ
aoK69gOmdM27C82LfmS6keLsiX6t9C65A3jBjH6fKl1P2tE6xhK1yZ8jXdaF5gI4wU2iA1eP6etTl9SzqP61lZkmR6wR3cC10LjlE6bgX15QprStbJ3uP22J1aW66nO1jUc0Ah9N12CdF88L7d9E76zP34G1uI17T1gCmvK4pW2jQ11I1eX5yY7yM665Eh5HdsH6tiV
m3X7vVeoI9jU58D5ziD13iVj3M63qQ9aOfoK84Kj8V6qjS5rGkA6IhvVnfT6qlJ2jA5pB6zbZisJ76bZpkFeL1qM9hK6ynR5xI8gQqxW6cmVh6P34FsjO9fEiJ4pU76hS4sT5eG3kB6dwZ85V3xA49W37UfcP3dQerX7B68J6c3LdaGd8H7sP86L5tA2sM6cwPfeMkvB
euZ67qJiaL87OeqW66X4dV6b2YbfYhHgyFaeV4vA69U25D9jA6euV4fR1eV8jN2jW4dS98YgtI60tS8uS4hL3bQzxPbeZ6p8JjmY6m2P5zZd7ZbkQt6F6feQccF4xA94J1yH6hvG6aPbeI6nB2iKixR6fS6fV;Yamaha=17zY99tsU3x4rQ;Yealink=1z6yUv3gH
vmvF1p64M1ikiC6Y2ldmF142lH243uD7q2G;Zebra=1dYlZ3vF3tOycI3g94Wfn3T1aq6P12vxA828Sm7nJ8xoHf0rU8siX2kejF71lI2tlfO;Zyxel=59X1sC2sFy4V6tqF16qD6m9Qg4oM2sUk9B6nzVpP13uSex8Rmq7G1aYfeyW19uIns5I6gnQ7xoH1fS8tuQ
76hPagP72jUwwJ72mV7ugJ7haP1mOwuA4yL6apS932FehcB7qgJgi0L76mN8niJf3dLjfX6luK7gjFulKlyKdubRh71SuqmFftiO6fH6y0Q77AeuC6k1W8lkC6zyX8zJ6mQ7nwPf1yH9lY8etVp3Flq3I80kH7u1P1fV8ahW7c7Q7anH7xwDxzAniS
'@
}
# VENDOR TABLE END

# ---------------------------------------------------------------- port scan and share scan ----------------------------------

function Start-PSWTcpConnect {
    # Starts one TCP connect and returns its ticket.
    param([string]$Address, [int]$Port, [int]$DeadlineMs)
    $client = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient ([System.Net.Sockets.AddressFamily]::InterNetwork)
        $task = $client.ConnectAsync([System.Net.IPAddress]::Parse($Address), $Port)
        return (New-PSWTicket -Task $task -Address $Address -Port $Port -DeadlineMs $DeadlineMs -Resource $client)
    }
    catch {
        $failed = New-PSWTicket -Address $Address -Port $Port -Resource $client -ErrorText $_.Exception.GetBaseException().Message
        Close-PSWTicket -Ticket $failed
        return $failed
    }
}

function Get-PSWTcpConnectResult {
    # $true when the connect succeeded. Refused, filtered and failed all mean "not open".
    param($Ticket)
    $open = $false
    $task = $Ticket.Task
    if ($null -ne $task) {
        if ($task.Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) { $open = $true }
        elseif ($task.IsFaulted) { $null = $task.Exception }
    }
    Close-PSWTicket -Ticket $Ticket
    return $open
}

function Invoke-PSWPortScan {
    # Checks every port on every host and fills Ports and OpenPorts. Returns $true when Esc stopped it.
    # A connect without any answer is tried once more with at least a second: the packet may have been lost, the link slow.
    param($Hosts, [int[]]$Ports, [int]$TimeoutMs, [int]$MaxConcurrency)
    $targets = @($Hosts | Where-Object { $null -ne $_ })
    $portList = @($Ports | Where-Object { $null -ne $_ })
    if (($targets.Count -eq 0) -or ($portList.Count -eq 0)) { return $false }

    $total = [long]$targets.Count * $portList.Count
    $deadline = [math]::Max(200, [math]::Min(2000, $TimeoutMs))
    $pump = New-PSWPump -MaxConcurrency ([math]::Max(32, [math]::Min(256, 2 * $MaxConcurrency)))
    $next = @{}                                              # address -> index of its next port
    $again = @{}                                             # address -> ports to try once more
    $open = @{}                                              # address -> open ports so far
    # Eight turns per host, dealt round robin. A connect uses up a turn and gives it back when it ends, so no host ever
    # sees more than eight at a time and all hosts advance together.
    $turns = New-Object System.Collections.Queue
    foreach ($target in $targets) {
        $next[$target.IPAddress] = 0
        $again[$target.IPAddress] = New-Object System.Collections.Queue
        $open[$target.IPAddress] = New-Object System.Collections.ArrayList
    }
    for ($i = 0; $i -lt 8; $i++) { foreach ($target in $targets) { $turns.Enqueue($target.IPAddress) } }

    $isSecond = @{}
    $done = [long]0
    $openCount = 0
    $nextTickMs = [long]0
    $cancelled = $false
    $ready = @()
    $reserve = Enter-PSWWorkerReserve -Count 32              # lookups of the discovery may still hang
    try {
        while ($done -lt $total) {
            while (($turns.Count -gt 0) -and ($pump.InFlight.Count -lt $pump.Max)) {
                $address = $turns.Dequeue()
                if ($next[$address] -lt $portList.Count) {
                    Add-PSWTicket -Pump $pump -Ticket (Start-PSWTcpConnect -Address $address -Port $portList[$next[$address]] -DeadlineMs $deadline)
                    $next[$address]++
                }
                elseif ($again[$address].Count -gt 0) {
                    $port = $again[$address].Dequeue()
                    $isSecond["${address}:$port"] = $true
                    Add-PSWTicket -Pump $pump -Ticket (Start-PSWTcpConnect -Address $address -Port $port -DeadlineMs ([math]::Max(1000, $deadline)))
                }
            }
            $ready = @(Receive-PSWTicket -Pump $pump)
            foreach ($ticket in $ready) {
                $isOpen = Get-PSWTcpConnectResult -Ticket $ticket
                $turns.Enqueue($ticket.Address)
                if ($ticket.TimedOut -and (-not $isSecond.ContainsKey("$($ticket.Address):$($ticket.Port)"))) { $again[$ticket.Address].Enqueue($ticket.Port); continue }
                if ($isOpen) { [void]$open[$ticket.Address].Add($ticket.Port); $openCount++ }
                $done++
            }
            $now = $pump.Clock.ElapsedMilliseconds
            if (($now -ge $nextTickMs) -or ($done -eq $total)) {
                $nextTickMs = $now + 100
                if (Test-PSWCancelRequested) { $cancelled = $true; break }
                Write-PSWProgress -Activity 'Scanning ports' -Done $done -Total $total -Detail ('{0} open, {1} s' -f $openCount, [math]::Floor($now / 1000))
            }
        }
    }
    catch { throw }                                          # without this line PowerShell would carry on after the loop
    finally {
        Exit-PSWWorkerReserve -Previous $reserve
        foreach ($ticket in $ready) { Close-PSWTicket -Ticket $ticket }     # taken out of the pump, maybe not evaluated yet
        Stop-PSWPump -Pump $pump
        Clear-PSWProgress
    }
    foreach ($target in $targets) {
        $target.Ports = [int[]]@($open[$target.IPAddress] | Sort-Object -Unique)
        $target.OpenPorts = Format-PSWPortText -Ports $target.Ports
    }
    return $cancelled
}

function Start-PSWNetView {
    # Starts "net view \\address" without a window; the ticket's task reads its output.
    param([string]$Address, [int]$DeadlineMs)
    $process = $null
    try {
        $info = New-Object System.Diagnostics.ProcessStartInfo
        $info.FileName = Join-Path ([System.Environment]::SystemDirectory) 'net.exe'
        $info.Arguments = 'view \\' + $Address
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true                  # nobody reads it, but it must not end up on the screen
        $process = [System.Diagnostics.Process]::Start($info)
        return (New-PSWTicket -Task $process.StandardOutput.ReadToEndAsync() -Address $Address -DeadlineMs $DeadlineMs -Resource $process)
    }
    catch {
        $failed = New-PSWTicket -Address $Address -Resource $process -ErrorText $_.Exception.GetBaseException().Message
        Close-PSWTicket -Ticket $failed
        return $failed
    }
}

function Get-PSWNetViewResult {
    # Share names from a finished "net view"; nothing when it failed, was refused or took too long.
    param($Ticket)
    $shares = @()
    $task = $Ticket.Task
    if ($null -ne $task) {
        if ($task.Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) {
            $shares = @(ConvertFrom-PSWNetViewText -Lines ([string]$task.Result -split '\r?\n'))
        }
        elseif ($task.IsFaulted) { $null = $task.Exception }
    }
    Close-PSWTicket -Ticket $Ticket
    return $shares
}

function ConvertFrom-PSWNetViewText {
    # Share names from the output of "net view \\host". Relies on the layout, not on English headings. PURE.
    # Known limit: the type word is translated, so on a non-English Windows a shared printer may be listed.
    param([string[]]$Lines)
    $inTable = $false
    foreach ($line in $Lines) {
        if (-not $inTable) { $inTable = ($line -match '^-{3,}\s*$'); continue }
        if ($line -notmatch '^(\S.*?)\s{2,}(\S+)') { continue }
        if (($Matches[2] -eq 'Print') -or $Matches[1].EndsWith('$')) { continue }
        $Matches[1]
    }
}

function Invoke-PSWShareScan {
    # Lists the shared folders of the hosts and fills Shares. Returns $true when Esc stopped it. Windows only.
    param($Hosts, [bool]$PortsWereScanned)
    $byAddress = @{}
    $queue = New-Object System.Collections.Queue
    foreach ($target in $Hosts) {
        if ($PortsWereScanned -and ($target.Ports -notcontains 445) -and ($target.Ports -notcontains 139)) { continue }
        $byAddress[$target.IPAddress] = $target
        $queue.Enqueue($target.IPAddress)
    }
    if (($queue.Count -eq 0) -or (-not (Test-PSWWindows))) { return $false }

    $total = $queue.Count
    $done = 0
    $nextTickMs = [long]0
    $cancelled = $false
    $ready = @()
    $pump = New-PSWPump -MaxConcurrency 8
    $reserve = Enter-PSWWorkerReserve -Count 32              # reading the output of a process blocks a worker thread, too
    try {
        while ($done -lt $total) {
            while (($queue.Count -gt 0) -and ($pump.InFlight.Count -lt $pump.Max)) {
                Add-PSWTicket -Pump $pump -Ticket (Start-PSWNetView -Address $queue.Dequeue() -DeadlineMs 6000)
            }
            $ready = @(Receive-PSWTicket -Pump $pump)
            foreach ($ticket in $ready) {
                $byAddress[$ticket.Address].Shares = @(Get-PSWNetViewResult -Ticket $ticket) -join ', '
                $done++
            }
            $now = $pump.Clock.ElapsedMilliseconds
            if (($now -ge $nextTickMs) -or ($done -eq $total)) {
                $nextTickMs = $now + 100
                if (Test-PSWCancelRequested) { $cancelled = $true; break }
                Write-PSWProgress -Activity 'Reading shares' -Done $done -Total $total -Detail ('{0} s' -f [math]::Floor($now / 1000))
            }
        }
    }
    catch { throw }                                          # without this line PowerShell would carry on after the loop
    finally {
        Exit-PSWWorkerReserve -Previous $reserve
        foreach ($ticket in $ready) { Close-PSWTicket -Ticket $ticket }     # taken out of the pump, maybe not evaluated yet
        Stop-PSWPump -Pump $pump
        Clear-PSWProgress
    }
    return $cancelled
}

# ---------------------------------------------------------------- findings --------------------------------------------------

function Get-PSWPortRule {
    # The findings an open port leads to. A rule states what was seen from outside and must not claim anything that was
    # not checked, such as a missing patch.
    $databaseAdvice = 'Restrict database access with firewall rules, use strong authentication'
    $databaseReferences = 'CIS Controls 4.5, NIST SP 800-53 SC-7'
    return @(
        @{ Port = 21; Severity = 'Medium'; Type = 'Insecure Protocol'; Description = 'FTP service detected (port 21). FTP transmits data in cleartext.'
            Recommendation = 'Replace with SFTP (port 22) or FTPS (port 990)'; References = 'NIST SP 800-52, PCI DSS 4.0 Req 4.2.1' }
        @{ Port = 23; Severity = 'High'; Type = 'Insecure Protocol'; Description = 'Telnet service detected (port 23). Telnet transmits credentials in cleartext.'
            Recommendation = 'Replace with SSH (port 22)'; References = 'CIS Controls 4.5, NIST SP 800-53 IA-2(1)' }
        @{ Port = 80; Severity = 'Medium'; Type = 'Insecure Protocol'; Description = 'HTTP without HTTPS detected. Data transmitted in cleartext.'
            Recommendation = 'Implement HTTPS with valid certificates'; References = 'OWASP Top 10 A02:2021, PCI DSS 4.0 Req 4.2.1' }
        @{ Port = 3389; Severity = 'Medium'; Type = 'Remote Access'; Description = 'RDP service exposed (port 3389).'
            Recommendation = 'Restrict RDP access with firewall rules, use strong passwords and Network Level Authentication (NLA)'; References = 'CIS Controls 4.5, NIST SP 800-46' }
        @{ Port = 5900; Severity = 'Medium'; Type = 'Remote Access'; Description = 'VNC service exposed (port 5900).'
            Recommendation = 'Use SSH tunneling, strong passwords, and access controls for VNC'; References = 'CIS Controls 4.3, NIST SP 800-46' }
        @{ Port = 5985; Severity = 'Medium'; Type = 'Remote Access'; Description = 'WinRM over HTTP exposed (port 5985).'
            Recommendation = 'Limit WinRM to management computers with firewall rules, prefer WinRM over HTTPS (port 5986)'; References = 'CIS Controls 4.5, NIST SP 800-46' }
        @{ Port = 445; Severity = 'Low'; Type = 'File Sharing'; Description = 'Windows file sharing (SMB) is reachable (port 445).'
            Recommendation = 'Make sure SMBv1 is turned off and only computers that need file sharing can connect'; References = 'CIS Controls 4.5, NIST SP 800-53 SC-7' }
        @{ Port = 1433; Severity = 'High'; Type = 'Database Exposure'; Description = 'MS SQL Server exposed (port 1433).'; Recommendation = $databaseAdvice; References = $databaseReferences }
        @{ Port = 1521; Severity = 'High'; Type = 'Database Exposure'; Description = 'Oracle database exposed (port 1521).'; Recommendation = $databaseAdvice; References = $databaseReferences }
        @{ Port = 3306; Severity = 'High'; Type = 'Database Exposure'; Description = 'MySQL/MariaDB exposed (port 3306).'; Recommendation = $databaseAdvice; References = $databaseReferences }
        @{ Port = 5432; Severity = 'High'; Type = 'Database Exposure'; Description = 'PostgreSQL exposed (port 5432).'; Recommendation = $databaseAdvice; References = $databaseReferences }
        @{ Port = 6379; Severity = 'High'; Type = 'Database Exposure'; Description = 'Redis exposed (port 6379).'; Recommendation = $databaseAdvice; References = $databaseReferences }
        @{ Port = 27017; Severity = 'High'; Type = 'Database Exposure'; Description = 'MongoDB exposed (port 27017).'; Recommendation = $databaseAdvice; References = $databaseReferences }
        @{ Port = 8080; Severity = 'Medium'; Type = 'Web Application'; Description = 'HTTP Proxy or alternate web port (8080) detected.'
            Recommendation = 'Ensure the web application is patched and properly configured. Consider using HTTPS.'; References = 'OWASP Top 10, CIS Controls 18.1' }
        @{ Port = 9100; Severity = 'Low'; Type = 'Printer Access'; Description = 'Printer port (9100) directly accessible.'
            Recommendation = 'Restrict printer port access to authorized systems only.'; References = 'CIS Controls 12, NIST SP 800-53 AC-3' }
    )
}

function Get-PSWUncheckedPort {
    # Ports with a rule that these scanned ports do not allow to judge. PURE.
    param([int[]]$PortsScanned)
    # "HTTP without HTTPS" can only be said when port 443 was looked at.
    return @(Get-PSWPortRule | ForEach-Object { $_.Port } | Where-Object { ($PortsScanned -notcontains $_) -or (($_ -eq 80) -and ($PortsScanned -notcontains 443)) } | Sort-Object)
}

function Get-PSWNotAssessedReason {
    # Why these scanned ports allow no verdict at all; '' when at least one port rule could be checked. PURE.
    param([int[]]$PortsScanned)
    if (@($PortsScanned | Where-Object { $null -ne $_ }).Count -eq 0) { return 'port scanning is off' }
    if (@(Get-PSWUncheckedPort -PortsScanned $PortsScanned).Count -eq @(Get-PSWPortRule).Count) { return 'none of the scanned ports belongs to this check' }
    return ''
}

function Get-PSWVulnerability {
    # Checks the open ports and shares of each host against the rules; returns the hosts with findings. PURE.
    param($Hosts, [int[]]$PortsScanned)
    $unchecked = @(Get-PSWUncheckedPort -PortsScanned $PortsScanned)
    $rules = @(Get-PSWPortRule)
    $highRiskPorts = @(21, 23, 3389, 5900, 1433, 3306)

    foreach ($target in $Hosts) {
        $matching = New-Object System.Collections.ArrayList
        foreach ($rule in $rules) {
            if (($target.Ports -notcontains $rule.Port) -or (($rule.Port -eq 80) -and (($unchecked -contains 80) -or ($target.Ports -contains 443)))) { continue }
            [void]$matching.Add($rule)
        }
        # Every domain controller shares NETLOGON and SYSVOL, by design.
        $shares = @("$($target.Shares)" -split ', ' | Where-Object { $_ -and ('NETLOGON', 'SYSVOL' -notcontains $_) })
        if ($shares.Count -gt 0) {
            [void]$matching.Add(@{ Severity = 'High'; Type = 'Excessive Exposure'; Description = 'Open network shares detected: ' + ($shares -join ', ')
                    Recommendation = 'Review and secure shared folders with appropriate permissions'; References = 'CIS Controls 13.4, NIST SP 800-53 AC-3, AC-6' })
        }
        $risky = @($target.Ports | Where-Object { $highRiskPorts -contains $_ })
        if ($risky.Count -ge 3) {
            [void]$matching.Add(@{ Severity = 'High'; Type = 'Multiple Exposures'; Description = 'Multiple high-risk services exposed: ' + ($risky -join ', ')
                    Recommendation = 'Review and minimize exposed services. Implement network segmentation and strict access controls.'; References = 'CIS Controls 4.5, NIST SP 800-53 CM-7, SC-7' })
        }
        if ($matching.Count -eq 0) { continue }
        [pscustomobject]@{
            IPAddress       = $target.IPAddress
            Hostname        = $target.Hostname
            DeviceType      = $target.DeviceType
            Vulnerabilities = [object[]]@($matching | ForEach-Object {
                    [pscustomobject]@{ Severity = $_.Severity; Type = $_.Type; Description = $_.Description; Recommendation = $_.Recommendation; References = $_.References }
                })
        }
    }
}

# ---------------------------------------------------------------- report screens --------------------------------------------

function Join-PSWItem {
    # Joins items with commas into lines of at most Width characters, breaking only between items (so '53 (DNS)' stays in
    # one piece). Later lines start below the first item.
    param([string]$Label, [string[]]$Items, [int]$Width)
    $list = @($Items)
    $line = $Label
    $hasItem = $false
    for ($i = 0; $i -lt $list.Count; $i++) {
        $piece = $list[$i]
        if ($i -lt $list.Count - 1) { $piece += ',' }
        if ($hasItem -and (($line.Length + 1 + $piece.Length) -gt $Width)) {
            $line
            $line = ' ' * $Label.Length
            $hasItem = $false
        }
        if ($hasItem) { $line += ' ' }
        $line += $piece
        $hasItem = $true
    }
    $line
}

function Format-PSWHostLabel {
    # '192.168.1.10 (NAME)' without the DNS suffix, or the bare address when the name is not known.
    param($Record)
    if ((-not $Record.Hostname) -or ($Record.Hostname -eq 'Unknown')) { return $Record.IPAddress }
    return '{0} ({1})' -f $Record.IPAddress, $Record.Hostname.Split('.')[0]
}

function Format-PSWFindingCount {
    # '8 high, 15 medium, 16 low on 20 of 30 hosts'
    param($Vulnerabilities, [int]$HostCount)
    $entries = @($Vulnerabilities | Where-Object { $null -ne $_ })
    if ($entries.Count -eq 0) { return 'none on ' + (Format-PSWCount -Count $HostCount -Noun 'host') }
    $counts = @{ High = 0; Medium = 0; Low = 0 }
    foreach ($entry in $entries) { foreach ($item in $entry.Vulnerabilities) { $counts[$item.Severity]++ } }
    return '{0} high, {1} medium, {2} low on {3} of {4}' -f $counts.High, $counts.Medium, $counts.Low, $entries.Count, (Format-PSWCount -Count $HostCount -Noun 'host')
}

function Show-PSWVulnerabilityReport {
    # Findings grouped by what was found, highest severity first; each recommendation is printed once.
    param($Vulnerabilities, [int]$HostCount, [int[]]$PortsScanned)
    $groups = [ordered]@{}                                   # one per recommendation; several findings can share one (databases)
    foreach ($entry in $Vulnerabilities) {
        foreach ($item in $entry.Vulnerabilities) {
            $key = $item.Severity + '|' + $item.Recommendation
            if (-not $groups.Contains($key)) {
                $groups[$key] = [pscustomobject]@{ Severity = $item.Severity; Recommendation = $item.Recommendation; Size = 0; Findings = [ordered]@{} }
            }
            # 'Open network shares detected: Public, Data': the part after the colon belongs to the host, not to the heading.
            $title, $detail = $item.Description -split ': ', 2
            $title = $title.TrimEnd('.')
            $findings = $groups[$key].Findings
            if (-not $findings.Contains($title)) { $findings[$title] = [pscustomobject]@{ Labels = New-Object System.Collections.ArrayList; HasDetail = [bool]$detail } }
            $label = Format-PSWHostLabel -Record $entry
            if ($detail) { $label += ': ' + $detail }
            [void]$findings[$title].Labels.Add($label)
            $groups[$key].Size++
        }
    }

    $reason = Get-PSWNotAssessedReason -PortsScanned $PortsScanned
    $unchecked = @(Get-PSWUncheckedPort -PortsScanned $PortsScanned)
    $heading = Format-PSWFindingCount -Vulnerabilities $Vulnerabilities -HostCount $HostCount
    if ($reason -and ($groups.Count -eq 0)) { $heading = 'not assessed' }           # 'none' would sound like an all-clear
    Show-PSWHeader -Text "FINDINGS: $heading"
    if ($reason) { Write-PSWReportLine -Text "Open ports: not assessed ($reason)" -Color 'Yellow' }
    elseif ($unchecked.Count -gt 0) {
        $all = @(Get-PSWPortRule).Count
        Write-PSWReportLine -Text ('{0} of {1} port checks done, not checked: {2}' -f ($all - $unchecked.Count), $all, ($unchecked -join ', '))
    }
    if (-not $reason -and ($groups.Count -eq 0)) { Write-PSWReportLine -Text 'This basic check does not replace a professional security audit.' }

    $colors = @{ High = 'Red'; Medium = 'Yellow'; Low = 'Cyan' }
    $rank = @{ High = 0; Medium = 1; Low = 2 }
    $width = Get-PSWLayoutWidth
    foreach ($group in @($groups.Values | Sort-Object -Property @{ Expression = { $rank[$_.Severity] } }, @{ Expression = { $_.Size }; Descending = $true })) {
        foreach ($title in $group.Findings.Keys) {
            $finding = $group.Findings[$title]
            Write-PSWReportLine -Text ('[{0}] {1} - {2}' -f $group.Severity, $title, (Format-PSWCount -Count $finding.Labels.Count -Noun 'host')) -Color $colors[$group.Severity]
            if ($finding.HasDetail) { $rows = @($finding.Labels | ForEach-Object { '    ' + $_ }) }
            else { $rows = @(Join-PSWItem -Label '    ' -Items $finding.Labels.ToArray() -Width $width) }
            foreach ($row in $rows) { Write-PSWReportLine -Text $row -Color 'White' }
        }
        Write-PSWReportLine -Text ('    Fix: ' + $group.Recommendation)
    }
}

function Show-PSWScanSummary {
    # The scan in a few lines, right above the prompt: what is there, and what to look at first. Every number counts hosts.
    # NotAssessed says why there was no vulnerability check; '' when there was one.
    param($Hosts, [int[]]$PortsScanned, $Vulnerabilities, [string]$NotAssessed)
    $width = Get-PSWLayoutWidth
    $list = @($Hosts | Where-Object { $null -ne $_ })
    $byCount = @{ Expression = 'Count'; Descending = $true }
    $rows = @()
    $rows += @(Join-PSWItem -Label 'Devices   ' -Items @($list | Group-Object -Property DeviceType | Sort-Object -Property $byCount, Name | ForEach-Object { '{0}: {1}' -f $_.Name, $_.Count }) -Width $width)
    $noPorts = (@($PortsScanned | Where-Object { $null -ne $_ }).Count -eq 0)
    # No shares found can also mean that nobody looked, so a zero is not printed.
    $shares = @($list | Where-Object { $_.Shares }).Count
    $shareText = @()
    if ($shares -gt 0) { $shareText += "shares: $shares" }
    if ($noPorts) { $rows += 'Services  ' + ((@('ports not scanned') + $shareText) -join ', ') }
    else {
        $services = @($list | ForEach-Object { $_.Ports } | Group-Object | Sort-Object -Property $byCount, @{ Expression = { [int]$_.Name } } | Select-Object -First 10)
        if ($services.Count -gt 0) { $rows += @(Join-PSWItem -Label 'Services  ' -Items @($services | ForEach-Object { '{0} ({1}): {2}' -f (Get-PSWServiceName -Port $_.Name), $_.Name, $_.Count }) -Width $width) }
        $items = @('any open port: ' + @($list | Where-Object { @($_.Ports).Count -gt 0 }).Count)
        foreach ($category in @(@{ Text = 'FTP/Telnet'; Ports = @(21, 23) }, @{ Text = 'remote access'; Ports = @(22, 3389, 5900, 5985, 5986) }, @{ Text = 'databases'; Ports = @(1433, 1521, 3306, 5432, 6379, 27017) })) {
            if (@($category.Ports | Where-Object { $PortsScanned -contains $_ }).Count -eq 0) { continue }      # nobody looked
            $items += '{0}: {1}' -f $category.Text, @($list | Where-Object { @($_.Ports | Where-Object { $category.Ports -contains $_ }).Count -gt 0 }).Count
        }
        $rows += @(Join-PSWItem -Label 'Exposed   ' -Items ($items + $shareText) -Width $width)
    }
    Show-PSWHeader -Text 'SUMMARY (number of hosts)'
    foreach ($row in $rows) { Write-PSWReportLine -Text $row }

    $hasFindings = (@($Vulnerabilities | Where-Object { $null -ne $_ }).Count -gt 0)
    if ((-not $hasFindings) -and (-not $NotAssessed)) { $NotAssessed = Get-PSWNotAssessedReason -PortsScanned $PortsScanned }
    if ($NotAssessed) { Write-PSWReportLine -Text "Findings  not assessed ($NotAssessed)" -Color 'Yellow'; return }
    $text = 'Findings  ' + (Format-PSWFindingCount -Vulnerabilities $Vulnerabilities -HostCount $list.Count)
    $unchecked = @(Get-PSWUncheckedPort -PortsScanned $PortsScanned).Count
    $all = @(Get-PSWPortRule).Count
    if ($unchecked -gt 0) { $text += ', {0} of {1} port checks done' -f ($all - $unchecked), $all }
    Write-PSWReportLine -Text $text
    # The high ones again, one line each: their details are screens away by now.
    $high = @(foreach ($entry in $Vulnerabilities) {
            foreach ($item in $entry.Vulnerabilities) {
                if ($item.Severity -eq 'High') { [pscustomobject]@{ Title = ($item.Description -split '\. |: ')[0].TrimEnd('.'); Name = $entry.Hostname.Split('.')[0] -replace '^Unknown$', $entry.IPAddress } }
            }
        })
    $groups = @($high | Group-Object -Property Title | Sort-Object -Property $byCount, Name)
    foreach ($group in @($groups | Select-Object -First 5)) {
        $text = '[High]    {0} - {1}: {2}' -f $group.Name, (Format-PSWCount -Count $group.Count -Noun 'host'), (@($group.Group | ForEach-Object { $_.Name }) -join ', ')
        Write-PSWSegment -Text (Format-PSWText -Text $text -Width $width).TrimEnd() -Color 'Red'
    }
    if ($groups.Count -gt 5) { Write-PSWReportLine -Text "          $($groups.Count - 5) more under FINDINGS" -Color 'Red' }
}

function Show-PSWServiceList {
    # Every open port and share of every host, wrapped but never cut: address and short name on the left, the rest beside it.
    param($Hosts)
    $width = Get-PSWLayoutWidth
    $list = @($Hosts | Where-Object { ($null -ne $_) -and ($_.OpenPorts -or $_.Shares) })
    $without = @($Hosts | Where-Object { $null -ne $_ }).Count - $list.Count
    Show-PSWHeader -Text 'OPEN PORTS AND SHARES'
    if ($list.Count -eq 0) { Write-PSWReportLine -Text 'None found.'; return }
    $names = @($list | ForEach-Object { $_.Hostname.Split('.')[0] -replace '^Unknown$', '-' })
    $nameWidth = [math]::Min([int]($names | Measure-Object -Property Length -Maximum).Maximum, [int][math]::Floor($width / 4))
    $margin = ' ' * ($nameWidth + 19)                        # address 15, two blanks after each column
    for ($i = 0; $i -lt $list.Count; $i++) {
        $rows = @()
        if ($list[$i].OpenPorts) { $rows += @(Join-PSWItem -Label $margin -Items ($list[$i].OpenPorts -split ', ') -Width $width) }
        if ($list[$i].Shares) { $rows += @(Join-PSWItem -Label ($margin + 'Shares: ') -Items ($list[$i].Shares -split ', ') -Width $width) }
        $rows = @($rows | ForEach-Object { Split-PSWText -Text $_ -Width $width })      # a share name can be longer than the column
        Write-PSWSegment -Text ('{0,-15}  {1}  ' -f $list[$i].IPAddress, (Format-PSWText -Text $names[$i] -Width $nameWidth)) -Color 'White' -NoNewline
        Write-PSWSegment -Text $rows[0].Substring($margin.Length)
        foreach ($row in @($rows | Select-Object -Skip 1)) { Write-PSWSegment -Text $row }
    }
    if ($without -gt 0) { Write-PSWReportLine -Text ((Format-PSWCount -Count $without -Noun 'host') + ': no open ports or shares found') }
}

function Show-PSWReport {
    # A whole scan on the screen. The order is by distance to the prompt: what is looked at first comes last.
    param($Result, [long]$Total, [double]$Seconds, [int[]]$PortsScanned, $Vulnerabilities, [string]$NotAssessed, [string[]]$Notes = @())
    if (@($Result.Hosts | Where-Object { $_.OpenPorts -or $_.Shares }).Count -gt 0) { Show-PSWServiceList -Hosts $Result.Hosts }
    if (-not $NotAssessed) { Show-PSWVulnerabilityReport -Vulnerabilities $Vulnerabilities -HostCount @($Result.Hosts).Count -PortsScanned $PortsScanned }
    Show-PSWHostTable -Hosts $Result.Hosts
    Show-PSWScanSummary -Hosts $Result.Hosts -PortsScanned $PortsScanned -Vulnerabilities $Vulnerabilities -NotAssessed $NotAssessed
    Show-PSWScanResult -Result $Result -Total $Total -Seconds $Seconds -Notes $Notes
}

function Show-PSWFilterResult {
    # The hosts a filter left over, with their ports. Condition finishes the sentence '7 of 30 hosts match ...'.
    param($Hosts, [int]$Total, [string]$Condition)
    $list = @($Hosts | Where-Object { $null -ne $_ })
    if ($list.Count -eq 0) { Write-PSWReportLine -Text "No host matches $Condition ($Total checked)." -Color 'Yellow'; return }
    if (@($list | Where-Object { $_.OpenPorts -or $_.Shares }).Count -gt 0) { Show-PSWServiceList -Hosts $list }
    Show-PSWHostTable -Hosts $list
    Write-PSWReportLine -Text ('{0} of {1} hosts match {2}' -f $list.Count, $Total, $Condition) -Color 'Green'
}

# ---------------------------------------------------------------- export ----------------------------------------------------

function ConvertTo-PSWExportRow {
    # The 9 export columns of each host in address order. Nothing else ever reaches a file.
    param($Hosts)
    $vendor = @{ Name = 'Vendor'; Expression = { [string](Get-PSWMember -InputObject $_ -Name 'Vendor') } }
    return @($Hosts | Where-Object { $null -ne $_ } | Sort-Object -Property IPNumber |
            Select-Object -Property IPAddress, Hostname, MAC, Status, ResponseTime, OpenPorts, DeviceType, Shares, $vendor)
}

function Resolve-PSWExportFolder {
    # Folder for exports as an absolute path, created when missing. Empty = Desktop. Throws a readable message.
    param([string]$Path)
    if (-not "$Path".Trim()) {
        # Known folders follow OneDrive redirection and are '' when missing. Never the current location: elevated, that is System32.
        foreach ($known in 'Desktop', 'MyDocuments') {
            $candidate = [System.Environment]::GetFolderPath($known)
            if ($candidate -and [System.IO.Directory]::Exists($candidate)) { return $candidate }
        }
        return [System.IO.Path]::GetTempPath()
    }
    $folder = $Path
    try {
        $folder = Resolve-PSWPath -Path $Path
        if (($folder -match '\.(csv|json)$') -and (-not [System.IO.Directory]::Exists($folder))) { $folder = [System.IO.Path]::GetDirectoryName($folder) }
        # A path of another provider (HKLM:\...) would end up relative to the start folder of the process.
        if (-not [System.IO.Path]::IsPathRooted($folder)) { throw 'this is not a file system path' }
        [void][System.IO.Directory]::CreateDirectory($folder)
    }
    catch { throw ('Cannot use the folder {0}: {1}' -f $folder, $_.Exception.GetBaseException().Message) }
    return $folder
}

function New-PSWExportFile {
    # Writes Text to a new time-stamped file and returns its full path. An existing file is never overwritten.
    param([string]$Folder, [string]$Extension, [string]$Text, [bool]$WithBom)
    $target = Resolve-PSWExportFolder -Path $Folder
    $base = 'PowerSweep_' + [datetime]::Now.ToString('yyyyMMdd_HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)
    $path = Join-Path $target ($base + $Extension)
    for ($i = 2; [System.IO.File]::Exists($path); $i++) { $path = Join-Path $target ('{0}_{1}{2}' -f $base, $i, $Extension) }
    $writer = $null
    try {
        $stream = New-Object System.IO.FileStream ($path, [System.IO.FileMode]::CreateNew)
        $writer = New-Object System.IO.StreamWriter ($stream, (New-Object System.Text.UTF8Encoding ($WithBom)))
        $writer.Write($Text)
        $writer.Flush()
    }
    catch { throw ('Cannot write {0}: {1}' -f $path, $_.Exception.GetBaseException().Message) }
    finally { if ($null -ne $writer) { $writer.Dispose() } }
    return $path
}

function Export-PSWCsv {
    # Writes the hosts to a CSV file and returns its path.
    param($Hosts, [string]$Folder)
    $lines = @('"IPAddress","Hostname","MAC","Status","ResponseTime","OpenPorts","DeviceType","Shares","Vendor"')
    $rows = @(ConvertTo-PSWExportRow -Hosts $Hosts)
    foreach ($row in $rows) {
        # These two come from other devices, and a spreadsheet runs text starting with one of these characters as a formula.
        foreach ($column in 'Hostname', 'Shares') { if ($row.$column -match '^[=+\-@]') { $row.$column = "'" + $row.$column } }
    }
    if ($rows.Count -gt 0) { $lines += @($rows | ConvertTo-Csv -NoTypeInformation | Select-Object -Skip 1) }
    # With a byte order mark, because Excel reads the file as ANSI without it.
    return (New-PSWExportFile -Folder $Folder -Extension '.csv' -Text (($lines -join "`r`n") + "`r`n") -WithBom $true)
}

function Export-PSWJson {
    # Writes the scan report (hosts, findings, scan parameters) to a JSON file and returns its path.
    # Settings supplies StartIP and EndIP and must be those of the scan being saved. VulnerabilityCheck and ShareScan say
    # whether that was looked at: without them a reader could take an empty list for an all-clear. Unprobed: addresses (as
    # numbers) that could not be pinged, so that a comparison does not take them for removed.
    param($Hosts, $Vulnerabilities, $Settings, [int[]]$PortsScanned, [string]$Folder, [bool]$Completed = $true, [bool]$VulnerabilityCheck = $true, [bool]$ShareScan = $false, [long[]]$Unprobed = @())
    # Every list is rebuilt as a plain array: one element must stay a list, and Windows PowerShell 5.1 writes an array that
    # went through the pipeline as {"value": [...], "Count": n}.
    $rows = [object[]]@(ConvertTo-PSWExportRow -Hosts $Hosts)
    $found = [object[]]@(foreach ($entry in $Vulnerabilities) {
            [ordered]@{ IPAddress = $entry.IPAddress; Hostname = $entry.Hostname; DeviceType = $entry.DeviceType; Vulnerabilities = [object[]]@($entry.Vulnerabilities) }
        })
    $ports = [int[]]@($PortsScanned | Where-Object { $null -ne $_ })
    $foundCount = $null
    if ($VulnerabilityCheck) { $foundCount = $found.Count }
    $report = [ordered]@{
        ScanMetadata    = [ordered]@{
            ScanDate             = [datetime]::Now.ToString('yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture)
            Tool                 = 'PowerSweep'
            Version              = '5.1'
            TotalHosts           = $rows.Count
            VulnerabilityCheck   = $VulnerabilityCheck
            VulnerabilitiesFound = $foundCount               # hosts with findings, as in v4.1; null when not checked
            StartIP              = [string]$Settings.StartIP
            EndIP                = [string]$Settings.EndIP
            PortScan             = ($ports.Count -gt 0)
            PortsScanned         = $ports
            ShareScan            = $ShareScan
            Completed            = $Completed
            Unprobed             = [string[]]@(foreach ($number in $Unprobed) { ConvertFrom-PSWIPNumber -Number $number })
        }
        Hosts           = $rows
        Vulnerabilities = $found
    }
    return (New-PSWExportFile -Folder $Folder -Extension '.json' -Text (ConvertTo-Json -InputObject $report -Depth 6) -WithBom $false)
}

# ---------------------------------------------------------------- import and compare ----------------------------------------

function Get-PSWMember {
    # Value of a property that may be missing (JSON written by other versions or by hand); $null when it is.
    param($InputObject, [string]$Name)
    if ($null -eq $InputObject) { return $null }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Read-PSWJsonFile {
    # Parsed content of a JSON file, or a readable error.
    param([string]$Path)
    if (-not "$Path".Trim()) { throw 'No file was given.' }
    $file = Resolve-PSWPath -Path $Path
    if (-not [System.IO.File]::Exists($file)) { throw "File not found: $file" }
    try { $text = [System.IO.File]::ReadAllText($file) }
    catch { throw ('Cannot read {0}: {1}' -f $file, $_.Exception.GetBaseException().Message) }
    if (-not $text.Trim()) { return $null }
    try { return (ConvertFrom-Json -InputObject $text -ErrorAction Stop) }
    catch { throw "$file is not valid JSON." }
}

function Get-PSWNewestReport {
    # Newest JSON report in the export folder that is not one of Except; '' when there is none. Only names that an export
    # gives count: a renamed report, such as PowerSweep_baseline.json, says nothing about its age.
    param([string]$Folder, [string[]]$Except)
    $pattern = '\APowerSweep_([0-9]{8}_[0-9]{6})(?:_([0-9]+))?\.json\z'
    try { $files = @(Get-ChildItem -LiteralPath (Resolve-PSWExportFolder -Path $Folder) -Filter 'PowerSweep_*.json' -ErrorAction Stop | Where-Object { $_.Name -match $pattern }) }
    catch { return '' }
    # The time, then the number that a second file of the same second gets.
    $byAge = { [regex]::Match($_.Name, $pattern, 'IgnoreCase').Groups[1].Value }, { [double]('0' + [regex]::Match($_.Name, $pattern, 'IgnoreCase').Groups[2].Value) }
    foreach ($file in @($files | Sort-Object -Property $byAge -Descending)) { if ($Except -notcontains $file.FullName) { return $file.FullName } }
    return ''
}

function Resolve-PSWReportPath {
    # Where a report is that was named by the user. A name without a folder: the export folder is where the reports are.
    param([string]$Name, [string]$Folder)
    if (($Name -match '[\\/:]') -or (Test-Path -LiteralPath $Name)) { return $Name }
    try { return (Join-Path (Resolve-PSWExportFolder -Path $Folder) $Name) } catch { return $Name }
}

function Import-PSWScanReport {
    # Reads a saved JSON report (v4.1 or later) into the shape of a finished scan, or throws a readable message.
    param([string]$Path)
    $json = Read-PSWJsonFile -Path $Path
    if (($null -eq $json) -or ($null -eq $json.PSObject.Properties['Hosts'])) { throw "$Path is not a PowerSweep scan report." }

    $byAddress = @{}
    foreach ($entry in @(Get-PSWMember -InputObject $json -Name 'Hosts')) {
        # v4.1 wrote seven junk entries without an address for every scanned address.
        $number = ConvertTo-PSWIPNumber -Address ([string](Get-PSWMember -InputObject $entry -Name 'IPAddress'))
        if ($null -eq $number) { continue }
        $time = [string](Get-PSWMember -InputObject $entry -Name 'ResponseTime')
        $method = 'ICMP'
        if ($time -eq 'ARP only') { $method = 'ARP' }
        elseif ($time -eq 'This PC') { $method = 'Local' }
        $record = New-PSWHostRecord -IPAddress (ConvertFrom-PSWIPNumber -Number $number) -ResponseTime $time -Method $method
        foreach ($name in 'Hostname', 'Status', 'OpenPorts', 'DeviceType', 'Shares') {
            $value = [string](Get-PSWMember -InputObject $entry -Name $name)
            if ($value) { $record.$name = $value }
        }
        $mac = ConvertTo-PSWMacAddress -Text ([string](Get-PSWMember -InputObject $entry -Name 'MAC'))
        if ($mac) { $record.MAC = $mac }
        $vendor = [string](Get-PSWMember -InputObject $entry -Name 'Vendor')       # missing in reports of v5.0 and before
        if ($vendor) { Add-Member -InputObject $record -NotePropertyName 'Vendor' -NotePropertyValue $vendor }
        $record.Ports = [int[]]@([regex]::Matches($record.OpenPorts, '(?:^|, )([0-9]{1,5}) \(') | ForEach-Object { [int]$_.Groups[1].Value } | Sort-Object -Unique)
        $byAddress[$record.IPAddress] = $record
    }
    $hosts = [object[]]@($byAddress.Values | Sort-Object -Property IPNumber)

    $meta = Get-PSWMember -InputObject $json -Name 'ScanMetadata'
    $range = Resolve-PSWScanRange -Start ([string](Get-PSWMember -InputObject $meta -Name 'StartIP')) -End ([string](Get-PSWMember -InputObject $meta -Name 'EndIP'))
    $portScan = Get-PSWMember -InputObject $meta -Name 'PortScan'
    if ($portScan -isnot [bool]) { $portScan = (@($hosts | Where-Object { $_.OpenPorts }).Count -gt 0) }
    $shareScan = Get-PSWMember -InputObject $meta -Name 'ShareScan'
    if ($shareScan -isnot [bool]) { $shareScan = $null }     # v4.1 did not say
    return [pscustomobject]@{
        Hosts        = $hosts
        StartIP      = $range.StartIP
        EndIP        = $range.EndIP
        PortScan     = $portScan
        PortsScanned = (ConvertTo-PSWPortList -Text (@(Get-PSWMember -InputObject $meta -Name 'PortsScanned') -join ',')).Ports
        ShareScan    = $shareScan
        Completed    = ((Get-PSWMember -InputObject $meta -Name 'Completed') -ne $false)
        # Missing in reports of v5.0 and before.
        Unprobed     = [long[]]@(@(foreach ($address in @(Get-PSWMember -InputObject $meta -Name 'Unprobed')) { ConvertTo-PSWIPNumber -Address ([string]$address) }) -ne $null)
    }
}

function Format-PSWSetChange {
    # 'opened 3389; closed 80' for two lists, '' when they hold the same items.
    param([string[]]$Old, [string[]]$New, [string]$AddedWord, [string]$RemovedWord)
    $parts = @()
    $added = @($New | Where-Object { $Old -notcontains $_ })
    $removed = @($Old | Where-Object { $New -notcontains $_ })
    if ($added.Count -gt 0) { $parts += $AddedWord + ' ' + ($added -join ', ') }
    if ($removed.Count -gt 0) { $parts += $RemovedWord + ' ' + ($removed -join ', ') }
    return ($parts -join '; ')
}

function Compare-PSWScan {
    # Differences between two scans, limited to what both of them looked at. PURE.
    # The device type is not compared: it is derived from name, ports and vendor, and its names changed in v5.0.
    # Neither is the vendor: it follows from the MAC address, and older reports do not have it.
    param($Previous, $Current)
    $notes = New-Object System.Collections.ArrayList
    $common = $null                                          # ports both scans checked; $null = no limit known
    $comparePorts = ($Previous.PortScan -and $Current.PortScan)
    if ($comparePorts) {
        $oldList = @($Previous.PortsScanned)
        $newList = @($Current.PortsScanned)
        if (($oldList.Count -gt 0) -and ($newList.Count -gt 0)) {
            $common = @($newList | Where-Object { $oldList -contains $_ })
            if (($common.Count -ne $oldList.Count) -or ($common.Count -ne $newList.Count)) {
                [void]$notes.Add(('The two scans checked different ports; only the {0} checked by both are compared.' -f $common.Count))
            }
        }
        else {
            if ($oldList.Count -gt 0) { $common = $oldList } elseif ($newList.Count -gt 0) { $common = $newList }
            [void]$notes.Add('The saved scan does not say which ports it checked; a port may look opened only because it was not checked then.')
        }
    }
    else { [void]$notes.Add('Open ports are not compared: at least one of the scans has no port data.') }
    $compareShares = ($Previous.ShareScan -and $Current.ShareScan)
    if (($Previous.ShareScan -eq $false) -or ($Current.ShareScan -eq $false)) { [void]$notes.Add('Shares are not compared: at least one of the scans did not look for them.') }
    elseif (-not $compareShares) { [void]$notes.Add('The saved scan does not say whether it looked for shares; only hosts with shares in both scans are compared.') }
    if ((Get-PSWMember -InputObject $Previous -Name 'Completed') -eq $false) { [void]$notes.Add('The saved scan was stopped early, so some hosts and ports may only look new.') }
    if ((Get-PSWMember -InputObject $Current -Name 'Completed') -eq $false) { [void]$notes.Add('The current scan was stopped early, so some hosts and ports may only look removed.') }

    $old = @{}
    foreach ($record in $Previous.Hosts) { $old[$record.IPAddress] = $record }
    $new = @{}
    foreach ($record in $Current.Hosts) { $new[$record.IPAddress] = $record }

    # What one of the scans could not probe may be there or not: such a host is neither new, removed nor changed.
    $unknown = New-Object 'System.Collections.Generic.HashSet[long]'
    foreach ($scan in $Previous, $Current) { foreach ($number in @(Get-PSWMember -InputObject $scan -Name 'Unprobed')) { if ($null -ne $number) { [void]$unknown.Add($number) } } }
    $skipped = @(@($old.Values) + @($new.Values) | Where-Object { $unknown.Contains($_.IPNumber) } | ForEach-Object { $_.IPAddress } | Sort-Object -Unique)
    foreach ($address in $skipped) { $old.Remove($address); $new.Remove($address) }
    if ($skipped.Count -gt 0) { [void]$notes.Add(('Not compared: {0} that one of the scans could not probe.' -f (Format-PSWCount -Count $skipped.Count -Noun 'host'))) }

    # A host that the other scan could not have seen is neither new nor removed.
    $outside = 0
    $lists = @{}
    foreach ($side in @(@{ Name = 'New'; From = $new; Other = $old; Scan = $Previous }, @{ Name = 'Removed'; From = $old; Other = $new; Scan = $Current })) {
        $first = ConvertTo-PSWIPNumber -Address $side.Scan.StartIP
        $last = ConvertTo-PSWIPNumber -Address $side.Scan.EndIP
        $lists[$side.Name] = [object[]]@(foreach ($record in @($side.From.Values | Sort-Object -Property IPNumber)) {
                if ($side.Other.ContainsKey($record.IPAddress)) { continue }
                if (($null -ne $first) -and ($null -ne $last) -and (($record.IPNumber -lt $first) -or ($record.IPNumber -gt $last))) { $outside++; continue }
                $record
            })
    }

    $changed = New-Object System.Collections.ArrayList
    $macChanges = New-Object System.Collections.ArrayList
    $both = @($new.Values | Where-Object { $old.ContainsKey($_.IPAddress) } | Sort-Object -Property IPNumber)
    foreach ($now in $both) {
        $before = $old[$now.IPAddress]
        $changes = @()
        # A value one of the scans could not determine is not a change.
        if (($before.Hostname -ne 'Unknown') -and ($now.Hostname -ne 'Unknown')) {
            $oldName = $before.Hostname
            $newName = $now.Hostname
            # The same machine can report 'pc3' once and 'pc3.corp.local' another time.
            if (-not ($oldName.Contains('.') -and $newName.Contains('.'))) { $oldName = $oldName.Split('.')[0]; $newName = $newName.Split('.')[0] }
            if ($oldName -ne $newName) { $changes += 'Hostname: {0} -> {1}' -f $before.Hostname, $now.Hostname }
        }
        if ($comparePorts) {
            $oldPorts = @($before.Ports | Where-Object { ($null -eq $common) -or ($common -contains $_) } | ForEach-Object { Format-PSWPortText -Ports $_ })
            $newPorts = @($now.Ports | Where-Object { ($null -eq $common) -or ($common -contains $_) } | ForEach-Object { Format-PSWPortText -Ports $_ })
            $text = Format-PSWSetChange -Old $oldPorts -New $newPorts -AddedWord 'opened' -RemovedWord 'closed'
            if ($text) { $changes += "Ports: $text" }
        }
        if ($compareShares -or ($before.Shares -and $now.Shares)) {
            $text = Format-PSWSetChange -Old @($before.Shares -split ', ' -ne '') -New @($now.Shares -split ', ' -ne '') -AddedWord 'added' -RemovedWord 'removed'
            if ($text) { $changes += "Shares: $text" }
        }
        if (($before.MAC -ne 'Unknown') -and ($now.MAC -ne 'Unknown') -and ($before.MAC -ne $now.MAC)) {
            if ($changes.Count -gt 0) { $changes += 'Different device? MAC was {0}, now {1}' -f $before.MAC, $now.MAC }
            # Another MAC alone is normal (DHCP reuses addresses, phones randomise their MAC): listed apart, not counted.
            else { [void]$macChanges.Add([pscustomobject]@{ IPAddress = $now.IPAddress; Hostname = $now.Hostname; Old = $before.MAC; New = $now.MAC }) }
        }
        if ($changes.Count -gt 0) { [void]$changed.Add([pscustomobject]@{ IPAddress = $now.IPAddress; Hostname = $now.Hostname; Changes = [string[]]$changes }) }
    }
    return [pscustomobject]@{
        NewHosts          = $lists['New']
        RemovedHosts      = $lists['Removed']
        ChangedHosts      = [object[]]$changed.ToArray()
        MacChanges        = [object[]]$macChanges.ToArray()
        UnchangedCount    = $both.Count - $changed.Count
        OutsideRangeCount = $outside
        Notes             = [string[]]$notes.ToArray()
    }
}

function Test-PSWCommonRange {
    # False when the ranges of two scans have no address in common. A report that does not say its range may have one. PURE.
    param($Previous, $Current)
    $numbers = @(@(foreach ($address in $Previous.StartIP, $Previous.EndIP, $Current.StartIP, $Current.EndIP) { ConvertTo-PSWIPNumber -Address $address }) -ne $null)
    if ($numbers.Count -lt 4) { return $true }
    return (($numbers[0] -le $numbers[3]) -and ($numbers[2] -le $numbers[1]))
}

function Show-PSWComparison {
    # Prints a comparison: every host behind the numbers, then the numbers.
    param($Comparison)
    Show-PSWHeader -Text 'COMPARISON WITH THE SAVED SCAN'
    foreach ($section in @(@{ Title = 'New'; Hosts = $Comparison.NewHosts; Color = 'Green' }, @{ Title = 'Removed'; Hosts = $Comparison.RemovedHosts; Color = 'Red' })) {
        foreach ($record in $section.Hosts) {
            $text = '[{0}] {1}' -f $section.Title, (Format-PSWHostLabel -Record $record)
            if ($record.DeviceType -ne 'Unknown') { $text += '  ' + $record.DeviceType }
            Write-PSWReportLine -Text $text -Color $section.Color
            if ($record.OpenPorts) { foreach ($row in @(Join-PSWItem -Label '    Ports: ' -Items ($record.OpenPorts -split ', ') -Width (Get-PSWLayoutWidth))) { Write-PSWReportLine -Text $row } }
        }
    }
    foreach ($record in $Comparison.ChangedHosts) {
        Write-PSWReportLine -Text ('[Changed] ' + (Format-PSWHostLabel -Record $record)) -Color 'Yellow'
        foreach ($change in $record.Changes) { Write-PSWReportLine -Text ('    ' + $change) }
    }
    foreach ($record in $Comparison.MacChanges) {
        Write-PSWReportLine -Text ('[Other MAC] {0}: {1} -> {2}, possibly another device' -f (Format-PSWHostLabel -Record $record), $record.Old, $record.New) -Color 'Cyan'
    }
    foreach ($note in $Comparison.Notes) { Write-PSWReportLine -Text "Note: $note" -Color 'Yellow' }
    if ($Comparison.OutsideRangeCount -gt 0) {
        Write-PSWReportLine -Text ('Note: {0} outside the range of the other scan, not compared' -f (Format-PSWCount -Count $Comparison.OutsideRangeCount -Noun 'host')) -Color 'Yellow'
    }
    Write-PSWReportLine -Text ('Compared with the saved scan: {0} new, {1} removed, {2} changed, {3} unchanged' -f @($Comparison.NewHosts).Count, @($Comparison.RemovedHosts).Count, @($Comparison.ChangedHosts).Count, $Comparison.UnchangedCount) -Color 'Green'
}

# ---------------------------------------------------------------- filter ----------------------------------------------------

function Select-PSWHost {
    # Hosts that match every given condition. DeviceType and Hostname are patterns; an invalid one is taken literally. PURE.
    param($Hosts, [string]$DeviceType, [int]$Port, [string]$Hostname)
    $patterns = @{ DeviceType = $DeviceType; Hostname = $Hostname }
    foreach ($name in 'DeviceType', 'Hostname') {
        try { $null = '' -match $patterns[$name] } catch { $patterns[$name] = [regex]::Escape($patterns[$name]) }
    }
    return @($Hosts | Where-Object {
            ($null -ne $_) -and ($_.DeviceType -match $patterns.DeviceType) -and ($_.Hostname -match $patterns.Hostname) -and (($Port -le 0) -or ($_.Ports -contains $Port))
        })
}

# ---------------------------------------------------------------- settings file ---------------------------------------------

function Get-PSWDefaultConfigPath {
    # <home>/.powersweep/config.json
    $userHome = [System.Environment]::GetFolderPath('UserProfile')
    if (-not $userHome) { $userHome = $HOME }
    return (Join-Path (Join-Path $userHome '.powersweep') 'config.json')
}

function Save-PSWConfig {
    # Writes the settings (never results) to a JSON file. Throws a readable message.
    param([hashtable]$Settings, [string]$Path)
    $config = [ordered]@{}
    foreach ($name in 'StartIP', 'EndIP', 'Timeout', 'ThreadCount', 'ScanPorts', 'DiscoverShares', 'VulnerabilityScan', 'ExportResults', 'ExportJSON', 'ExportPath', 'ScanProfile') {
        $config[$name] = $Settings[$name]
    }
    $config['CustomPorts'] = [int[]]@($Settings['CustomPorts'] | Where-Object { $null -ne $_ })
    $file = $Path
    try {
        $file = Resolve-PSWPath -Path $Path
        [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($file))
        [System.IO.File]::WriteAllText($file, (ConvertTo-Json -InputObject $config))
    }
    catch { throw ('Cannot save {0}: {1}' -f $file, $_.Exception.GetBaseException().Message) }
}

function Read-PSWConfig {
    # Reads a settings file: Settings holds only known keys that are in the file, typed and checked; Warnings names every
    # value that was not usable. Throws a readable message when the file is missing or something else.
    param([string]$Path)
    $json = Read-PSWJsonFile -Path $Path
    $settings = @{}
    $warnings = New-Object System.Collections.ArrayList

    foreach ($rule in @(@{ Name = 'Timeout'; Min = 100; Max = 5000; Default = 300 }, @{ Name = 'ThreadCount'; Min = 1; Max = 512; Default = 128 })) {
        $value = Get-PSWMember -InputObject $json -Name $rule.Name
        if ($null -eq $value) { continue }
        $settings[$rule.Name] = $rule.Default
        if (("$value" -match '\A[0-9]{1,6}\z') -and ([int]"$value" -ge $rule.Min) -and ([int]"$value" -le $rule.Max)) { $settings[$rule.Name] = [int]"$value" }
        else { [void]$warnings.Add(('{0}: "{1}" is not between {2} and {3}, using {4}.' -f $rule.Name, $value, $rule.Min, $rule.Max, $rule.Default)) }
    }
    $switches = [ordered]@{ ScanPorts = $true; DiscoverShares = $true; VulnerabilityScan = $true; ExportResults = $false; ExportJSON = $false }
    foreach ($name in $switches.Keys) {
        $value = Get-PSWMember -InputObject $json -Name $name
        if ($null -eq $value) { continue }
        $settings[$name] = $switches[$name]
        # No conversion: [bool]'false' is $true.
        if ($value -is [bool]) { $settings[$name] = $value }
        else { [void]$warnings.Add(('{0}: "{1}" is not true or false, using {2}.' -f $name, $value, "$($switches[$name])".ToLower())) }
    }
    if (($null -ne $json) -and ($null -ne $json.PSObject.Properties['CustomPorts'])) {
        # An empty list is a value too (use the default ports); a single port may stand without a list.
        $settings['CustomPorts'] = [int[]]@()
        $value = @(Get-PSWMember -InputObject $json -Name 'CustomPorts' | Where-Object { $null -ne $_ })
        if ($value.Count -gt 0) {
            $list = ConvertTo-PSWPortList -Text ($value -join ',')
            if ($list.IsValid) { $settings['CustomPorts'] = $list.Ports }
            else { [void]$warnings.Add(('CustomPorts: {0} Using the default ports.' -f $list.Error)) }
        }
    }
    $start = [string](Get-PSWMember -InputObject $json -Name 'StartIP')
    $end = [string](Get-PSWMember -InputObject $json -Name 'EndIP')
    if ($start -or $end) {
        # Only two full addresses make a range here; the other notations belong to the prompt.
        if (($null -ne (ConvertTo-PSWIPNumber -Address $start)) -and ($null -ne (ConvertTo-PSWIPNumber -Address $end))) {
            $range = Resolve-PSWScanRange -Start $start -End $end
            $settings['StartIP'] = $range.StartIP
            $settings['EndIP'] = $range.EndIP
        }
        else { [void]$warnings.Add(('StartIP and EndIP: "{0}" - "{1}" is not a valid range, keeping the current one.' -f $start, $end)) }
    }
    $value = Get-PSWMember -InputObject $json -Name 'ExportPath'
    if ($null -ne $value) {
        # v4.1 stored a file name here, v5.0 a folder.
        $settings['ExportPath'] = [string]$value
        if ("$value" -match '\.(csv|json)$') {
            try { $settings['ExportPath'] = [string][System.IO.Path]::GetDirectoryName("$value") } catch { $settings['ExportPath'] = '' }
        }
    }
    $name = [string](Get-PSWMember -InputObject $json -Name 'ScanProfile')
    if ($name) {
        # Keep the profile name only while the other values still are that profile (v4.1 used different ones).
        $settings['ScanProfile'] = 'Custom'
        if (@('Quick', 'Full', 'Security') -contains $name) {
            $builtIn = Get-PSWScanProfile -Name $name
            $same = (@($settings['CustomPorts']) -join ',') -eq ($builtIn.CustomPorts -join ',')
            foreach ($key in 'Timeout', 'ThreadCount', 'ScanPorts', 'DiscoverShares', 'VulnerabilityScan') { if ($settings[$key] -ne $builtIn[$key]) { $same = $false } }
            if ($same) { $settings['ScanProfile'] = $builtIn.Name }
        }
    }
    if (($settings.Count -eq 0) -and ($warnings.Count -eq 0)) { throw "$Path is not a PowerSweep settings file." }
    return [pscustomobject]@{ Settings = $settings; Warnings = [string[]]$warnings.ToArray() }
}

# ---------------------------------------------------------------- screens ---------------------------------------------------

function Get-PSWPortText {
    # The ports in force as text. A list of a thousand ports is cut: it must not fill the screen.
    param([hashtable]$Settings)
    $text = @(Get-PSWEffectivePort -Settings $Settings) -join ', '
    return (Format-PSWText -Text $text -Width ([math]::Min($text.Length, 250)))
}

function Show-PSWMainMenu {
    # The menu: every setting with its current value, next to the key that changes it.
    param([hashtable]$State)
    $settings = $State.Settings
    $onOff = @{}
    foreach ($name in 'ScanPorts', 'DiscoverShares', 'VulnerabilityScan', 'ExportResults', 'ExportJSON') { $onOff[$name] = @('off', 'ON')[[int][bool]$settings[$name]] }
    $scan = Get-PSWScanMenuItem -Settings $settings -NetworkInfo $State.NetworkInfo -RangeKey '2' -SpeedKey '3'
    if (($scan.Start -match 'seconds|minute|hours') -and ($settings.ScanPorts -or $settings.DiscoverShares)) { $scan.Start += ' + the checks below' }
    $custom = @($settings.CustomPorts)
    $ports = "$(@(Get-PSWDefaultPort).Count) default ports"
    if ($custom.Count -gt 0) { $ports = "$($custom.Count) chosen: $($custom -join ', ')" }
    if (-not $settings.ScanPorts) {
        $ports = 'not used (T is off)'
        if ($settings.VulnerabilityScan) { $onOff.VulnerabilityScan = 'ON (needs T)' }
    }
    # Only the last folder name fits here; dialog P shows the whole path.
    $folder = 'Desktop'
    if ($settings.ExportPath) { $folder = @($settings.ExportPath.TrimEnd('\', '/') -split '[\\/]')[-1] }
    $last = 'after a scan', 'after a scan'
    if ($State.LastScan) { $last = "$(@($State.LastScan.Hosts).Count) found", 'to saved JSON' }
    Write-PSWMenu -Groups @(
        @(@{ Title = 'SCAN'; Items = $scan.Start, "1|Scan profile|$($settings.ScanProfile) (Quick, Full or Security)", $scan.Range, $scan.Network, $scan.Speed, "4|Ports to scan|$ports" }),
        @(@{ Title = 'ALSO LOOK FOR'; Items = "T|Open ports|$($onOff.ScanPorts)", "H|Shared folders|$($onOff.DiscoverShares)", "V|Vulnerabilities|$($onOff.VulnerabilityScan)" },
            @{ Title = 'SAVE EVERY SCAN'; Items = "E|As CSV|$($onOff.ExportResults)", "J|As JSON|$($onOff.ExportJSON)", "P|To folder|$folder" }),
        @(@{ Title = 'LAST SCAN'; Items = "F|Filter results|$($last[0])", "C|Compare scans|$($last[1])" }, @{ Title = 'SETTINGS FILE'; Items = 'X|Save settings', 'L|Load settings' }),
        @(@{ Title = ''; Items = 'A|Help and about' }, @{ Title = ''; Items = 'Q|Quit' })
    )
    $State.MenuShown = $true                                 # the last thing drawn is the menu, not the hint line
}

function Show-PSWMenuScreen {
    # Header line and menu with the values of the running app; after N the network box stands in between.
    param([hashtable]$State)
    Show-PSWHeader -Text "PowerSweep $($State.Version)"
    if ($State.ShowNetwork) { Show-PSWNetworkInfo -Info $State.NetworkInfo }
    Show-PSWMainMenu -State $State
}

function Show-PSWNextStep {
    # The hint line below a report. E and J are only offered while they are off: pressed again they would turn off.
    param([hashtable]$State)
    $State.MenuShown = $false
    if (-not $State.LastScan) { Show-PSWHint -Items 'S try again', '2 range', '3 timeout', 'N local network', 'Enter menu', 'Q quit'; return }
    $items = @('S scan again', 'F filter', 'C compare')
    if (-not $State.Settings.ExportResults) { $items += 'E save CSV' }
    if (-not $State.Settings.ExportJSON) { $items += 'J save JSON' }
    Show-PSWHint -Items ($items + @('Enter menu', 'Q quit'))
}

function Show-PSWHelp {
    # Help and about, one screen at 80x25.
    param([string]$Version)
    Write-PSWBox -Title 'HELP' -Lines @(
        'First scan       S, then Enter. The range is set to your network.'
        'Stop a scan      Esc. Everything found so far is kept.'
        'Another network  2, then 10.0.0.0/24 or 10.0.0.5-10.0.0.90. N goes back.'
        'Only who is on   1, then Quick: no ports, no shares, fastest.'
        'Keep results     E or J saves every scan. Both off: it asks after each one.'
        'What changed     Scan with J on. Later: scan again, then C and Enter.'
        'Device missing   It may block ping. Raise the timeout (3) and scan again.'
        '                 Outside your own network such devices cannot be found.'
        'Vulnerabilities  Judged from open ports and shares. Check before you act.'
    )
    Write-PSWBox -Title 'ABOUT' -Lines @("PowerSweep $Version by Ulises Paiz, MIT license", 'https://github.com/Coach40oz/PowerSweep', 'Scan only networks you are allowed to scan.')
}

# ---------------------------------------------------------------- settings: one function per key ----------------------------
# Every action leaves its outcome in State.Status (one line) and State.Warnings; the menu loop prints both after the redraw.

function Use-PSWProfile {
    # Takes over the settings of a built-in profile.
    param([hashtable]$Settings, [string]$Name)
    $entry = Get-PSWScanProfile -Name $Name
    foreach ($key in 'Timeout', 'ThreadCount', 'ScanPorts', 'DiscoverShares', 'VulnerabilityScan', 'CustomPorts') { $Settings[$key] = $entry[$key] }
    $Settings.ScanProfile = $entry.Name
}

function Set-PSWProfileChoice {
    # Key 1: takes over the settings of a built-in profile.
    param([hashtable]$State)
    $names = 'Quick', 'Full', 'Security'
    $lines = for ($i = 0; $i -lt 3; $i++) {
        $entry = Get-PSWScanProfile -Name $names[$i]
        '{0}  {1,-9} {2,4} ms, {3,3} probes   {4}' -f ($i + 1), $entry.Name, $entry.Timeout, $entry.ThreadCount, $entry.Description
    }
    Write-PSWBox -Title 'SCAN PROFILE' -Lines $lines
    $State.Status = 'Profile unchanged: ' + $State.Settings.ScanProfile
    for ($try = 1; $try -le 3; $try++) {
        $answer = Read-PSWLine -Prompt "Number or name (Enter = keep $($State.Settings.ScanProfile))"
        if (-not $answer) { return }
        if ('1', '2', '3' -contains $answer) { $answer = $names[[int]$answer - 1] }
        if ($names -contains $answer) {
            Use-PSWProfile -Settings $State.Settings -Name $answer
            $entry = Get-PSWScanProfile -Name $answer
            $State.Status = 'Profile {0}: timeout {1} ms, {2}' -f $entry.Name, $entry.Timeout, (Format-PSWCount -Count $entry.ThreadCount -Noun 'parallel probe')
            return
        }
        Write-PSWStatus -Text 'Please enter 1, 2, 3 or the name of a profile.' -Color 'Yellow'
    }
}

function Set-PSWRangeChoice {
    # Key 2: asks for the addresses to scan.
    param([hashtable]$State)
    Write-PSWBox -Title 'IP RANGE' -Lines @('Whole network  192.168.1.0/24', 'From - to      192.168.1.10-192.168.1.50', 'One device     192.168.1.20')
    $range = Read-PSWRange -Current (Get-PSWRangeText -Settings $State.Settings)
    if ($null -eq $range) { $State.Status = 'Range unchanged'; return }
    $State.Settings.StartIP = $range.StartIP
    $State.Settings.EndIP = $range.EndIP
    $State.Status = 'Range: ' + (Get-PSWRangeText -Settings $State.Settings -WithCount)
    if ($range.Note) { $State.Status += '. ' + $range.Note }
}

function Set-PSWLocalRange {
    # Key N: looks for the local network again and scans that one.
    param([hashtable]$State)
    $State.NetworkInfo = Get-PSWNetworkInfo
    $State.ShowNetwork = $true
    if ($null -eq $State.NetworkInfo) { $State.Status = 'No active IPv4 network found - range unchanged'; return }
    $State.Settings.StartIP = $State.NetworkInfo.FirstIP
    $State.Settings.EndIP = $State.NetworkInfo.LastIP
    $State.Status = 'Range: {0} (local network)' -f (Get-PSWRangeText -Settings $State.Settings)
}

function Set-PSWSpeedChoice {
    # Key 3: timeout and number of parallel probes.
    param([hashtable]$State)
    $settings = $State.Settings
    Write-PSWBox -Title 'TIMEOUT AND PROBES' -Lines @(
        'Timeout          Wait this long for an answer. Raise it for VPN, Wi-Fi.'
        'Parallel probes  Addresses asked at the same time. Lower: gentler.')
    $timeout = Read-PSWInteger -Prompt 'Timeout in ms, 100-5000' -Current $settings.Timeout -Min 100 -Max 5000
    $probes = Read-PSWInteger -Prompt 'Parallel probes, 1-512' -Current $settings.ThreadCount -Min 1 -Max 512
    if (($timeout -ne $settings.Timeout) -or ($probes -ne $settings.ThreadCount)) { $settings.ScanProfile = 'Custom' }
    $settings.Timeout = $timeout
    $settings.ThreadCount = $probes
    $State.Status = "Timeout $timeout ms, " + (Format-PSWCount -Count $probes -Noun 'parallel probe')
}

function Set-PSWPortChoice {
    # Key 4: which ports to check. Choosing some also turns the port scan on.
    param([hashtable]$State)
    $settings = $State.Settings
    Write-PSWBox -Title 'PORTS TO SCAN' -Lines @(('Now:  ' + (Get-PSWPortText -Settings $settings)), 'Type: 22,80,443 or 8000-8010 or both, D for the default list')
    $State.Status = 'Ports unchanged'
    for ($try = 1; $try -le 3; $try++) {
        $answer = Read-PSWLine -Prompt 'Ports (Enter = keep)'
        if (-not $answer) { return }
        $isDefault = ('D', 'DEFAULT' -contains $answer)
        $list = ConvertTo-PSWPortList -Text $answer
        if ($isDefault -or $list.IsValid) {
            $settings.CustomPorts = $list.Ports              # empty for D: the default list
            $settings.ScanPorts = $true
            $settings.ScanProfile = 'Custom'
            $State.Status = 'Ports: {0} ({1}) - port scan ON' -f (Get-PSWPortText -Settings $settings), @(Get-PSWEffectivePort -Settings $settings).Count
            return
        }
        Write-PSWStatus -Text $list.Error -Color 'Yellow'
    }
}

function Set-PSWFolderChoice {
    # Key P: where exports go. The folder is created at once, so a bad one is noticed here and not after the scan.
    param([hashtable]$State)
    $now = 'Desktop (default)'
    if ($State.Settings.ExportPath) { $now = $State.Settings.ExportPath }
    Write-PSWBox -Title 'EXPORT FOLDER' -Lines "Now:  $now", 'Type: a folder (created when missing), D for the Desktop'
    $State.Status = "Export folder unchanged: $now"
    for ($try = 1; $try -le 3; $try++) {
        $answer = Read-PSWLine -Prompt 'Folder (Enter = keep)'
        if (-not $answer) { return }
        if ($answer -eq 'D') { $State.Settings.ExportPath = ''; $State.Status = 'Export folder: Desktop (default)'; return }
        try {
            $State.Settings.ExportPath = Resolve-PSWExportFolder -Path $answer
            $State.Status = 'Export folder: ' + $State.Settings.ExportPath
            return
        }
        catch { Write-PSWReportLine -Text $_.Exception.Message -Color 'Yellow' }
    }
}

function Switch-PSWCheck {
    # Keys T, H and V: what a scan looks for besides the hosts.
    param([hashtable]$State, [string]$Name, [string]$Label)
    $settings = $State.Settings
    $settings[$Name] = -not $settings[$Name]
    $settings.ScanProfile = 'Custom'
    $State.Status = '{0} {1}' -f $Label, @('off', 'ON')[[int]$settings[$Name]]
    if ($settings.ScanPorts -or (-not $settings.VulnerabilityScan) -or ($Name -eq 'DiscoverShares')) { return }
    if ($Name -eq 'VulnerabilityScan') { $State.Status += ' - but open ports are off (T)'; return }
    # Shares are judged without port data, too.
    if ($settings.DiscoverShares) { $State.Status += ' - vulnerabilities are judged from shares only' }
    else { $State.Status += ' - the vulnerability check is skipped, too' }
}

function Switch-PSWExport {
    # Keys E and J: save every scan. Turned on with results on the screen, it offers to save those as well.
    param([hashtable]$State, [string]$Name, [string]$Format)
    $isOn = -not $State.Settings[$Name]
    $State.Settings[$Name] = $isOn
    if ($isOn -and $State.LastScan -and (Read-PSWYesNo -Default $true -Prompt ('Save the last scan ({0}) now?' -f (Format-PSWCount -Count @($State.LastScan.Hosts).Count -Noun 'host')))) {
        Save-PSWLastScan -State $State -Formats $Format
    }
    $State.Status = 'Save every scan as {0}: {1}' -f $Format, @('off', 'ON')[[int]$isOn]
}

function Save-PSWSettingsFile {
    # Key X: writes the settings to a file.
    param([hashtable]$State)
    $default = Get-PSWDefaultConfigPath
    for ($try = 1; $try -le 3; $try++) {
        $State.Status = 'Settings not saved'
        $answer = Read-PSWLine -Prompt "Save settings to (Enter = $default)"
        if ($null -eq $answer) { return }
        $path = $answer
        if (-not $answer) { $path = $default }
        try {
            $file = Resolve-PSWPath -Path $path
            if ([System.IO.File]::Exists($file)) {
                $isOurs = $false
                try { $isOurs = ($null -ne (Read-PSWConfig -Path $file)) } catch { $isOurs = $false }
                if ((-not $isOurs) -and (-not (Read-PSWYesNo -Prompt "$file is not a PowerSweep settings file. Replace it?"))) { return }
            }
            Save-PSWConfig -Settings $State.Settings -Path $path
            $State.Status = 'Settings saved: ' + (Resolve-PSWPath -Path $path)
            return
        }
        catch { $problem = $_.Exception.Message }
        if (-not $answer) { $State.Status = ''; $State.Warnings = @($problem); return }      # Enter again would only fail again
        Write-PSWReportLine -Text $problem -Color 'Yellow'
    }
}

function Read-PSWSettingsFile {
    # Key L: takes over the settings of a file. What the file does not contain stays as it is.
    param([hashtable]$State)
    $settings = $State.Settings
    $default = Get-PSWDefaultConfigPath
    for ($try = 1; $try -le 3; $try++) {
        $State.Status = 'Settings unchanged'
        $answer = Read-PSWLine -Prompt "Load settings from (Enter = $default)"
        if ($null -eq $answer) { return }
        $path = $answer
        if (-not $answer) { $path = $default }
        try {
            $config = Read-PSWConfig -Path $path
            $settings.ScanProfile = 'Custom'                 # unless the file names one that fits
            foreach ($key in $config.Settings.Keys) { $settings[$key] = $config.Settings[$key] }
            $State.Status = 'Loaded {0}.' -f (Resolve-PSWPath -Path $path)
            $State.Warnings = @($config.Warnings)
            # The file may come from another site. Nobody should scan that range without having been told.
            if ($config.Settings.ContainsKey('StartIP')) {
                $State.Status += ' Range from the file: ' + (Get-PSWRangeText -Settings $settings)
                $info = $State.NetworkInfo
                if (($null -ne $info) -and (($settings.StartIP -ne $info.FirstIP) -or ($settings.EndIP -ne $info.LastIP))) { $State.Status += ' (N = your local network)' }
            }
            if ($config.Settings['ExportPath']) { $State.Status += '. Exports go to: ' + $settings.ExportPath }
            return
        }
        catch { $problem = $_.Exception.Message }
        if (-not $answer) { $State.Status = ''; $State.Warnings = @($problem); return }
        Write-PSWReportLine -Text $problem -Color 'Yellow'
    }
}

# ---------------------------------------------------------------- scan ------------------------------------------------------

function Invoke-PSWScan {
    # Key S: finds the hosts, checks ports and shares, prints the report and saves it. LastScan is set only when all of that
    # worked, so nothing can ever show or export the results of an earlier scan as new ones.
    param([hashtable]$State)
    $settings = $State.Settings
    $range = Resolve-PSWScanRange -Start $settings.StartIP -End $settings.EndIP
    if (-not $range.IsValid) { $State.Warnings = @('Set an IP range first (2)'); $State.Redraw = $false; return }
    if (($range.Count -gt 10000) -and (-not $State.Unattended)) {
        $estimate = Get-PSWScanEstimate -Count $range.Count -TimeoutMs $settings.Timeout -MaxConcurrency $settings.ThreadCount
        if (-not (Read-PSWYesNo -Prompt "$($range.Count) addresses, $estimate. Scan them all?")) { $State.Status = 'Scan cancelled'; return }
    }

    $State.LastScan = $null
    $State.ReportShown = $true
    $State.ShowHint = $true
    $State.DropKeys = $true
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    Show-PSWHeader -Text ('Scanning ' + (Get-PSWRangeText -Settings $settings -WithCount))
    $info = Get-PSWNetworkInfo                               # the cable or the Wi-Fi may have changed since the last scan
    $State.NetworkInfo = $info
    $result = Invoke-PSWDiscovery -First $range.First -Last $range.Last -TimeoutMs $settings.Timeout -MaxConcurrency $settings.ThreadCount -NetworkInfo $info

    $networks = @()
    $gateway = ''
    if ($null -ne $info) { $networks = @($info.LocalNetworks); $gateway = $info.Gateway }
    $isLocal = (@($networks | Where-Object { ($_.First -le $range.Last) -and ($_.Last -ge $range.First) }).Count -gt 0)
    $problem = @(Get-PSWScanProblem -Result $result -Range (Get-PSWRangeText -Settings $settings) -Total $range.Count -IsLocal $isLocal)
    if ($problem.Count -gt 0) {
        $color = 'Yellow'
        if ($problem[0] -like 'Could not probe*') { $color = 'Red' }
        foreach ($line in $problem) { Write-PSWReportLine -Text $line -Color $color }
        # Unattended, an empty network is a result like any other: it is saved and compared.
        if ((-not $State.Unattended) -or ($color -eq 'Red')) { return }
    }

    # One Esc ends the whole scan: every later step is skipped.
    $ports = [int[]]@()
    $notes = @()
    $notAssessed = ''
    if ($result.Cancelled) { $notAssessed = 'the scan was stopped early' }
    if ($settings.ScanPorts -and (-not $result.Cancelled)) {
        $ports = [int[]]@(Get-PSWEffectivePort -Settings $settings)
        $result.Cancelled = Invoke-PSWPortScan -Hosts $result.Hosts -Ports $ports -TimeoutMs $settings.Timeout -MaxConcurrency $settings.ThreadCount
        if ($result.Cancelled) {
            $notAssessed = 'the scan was stopped early'
            $notes += 'Port scan stopped early - ports, shares and findings are incomplete'
        }
    }
    if ($settings.DiscoverShares -and (-not $result.Cancelled)) {
        # Without port 445 among the scanned ones nothing is known about file sharing: ask every host.
        $result.Cancelled = Invoke-PSWShareScan -Hosts $result.Hosts -PortsWereScanned ($ports -contains 445)
        if ($result.Cancelled) { $notes += 'Share scan stopped early - shares are incomplete' }
    }
    $vendors = @{}
    foreach ($record in $result.Hosts) {                     # open ports say more about a device than its name
        $vendor = Get-PSWVendorName -MAC $record.MAC -Table $vendors
        Add-Member -InputObject $record -NotePropertyName 'Vendor' -NotePropertyValue $vendor -Force
        $record.DeviceType = Get-PSWDeviceType -IPAddress $record.IPAddress -Hostname $record.Hostname -Ports $record.Ports -Gateway $gateway -Vendor $vendor
    }
    $findings = @()
    if (-not $settings.VulnerabilityScan) { $notAssessed = 'the check is off' }
    elseif (-not $notAssessed) {
        $findings = @(Get-PSWVulnerability -Hosts $result.Hosts -PortsScanned $ports)
        if ($findings.Count -eq 0) { $notAssessed = Get-PSWNotAssessedReason -PortsScanned $ports }
    }

    $report = @{
        Result = $result; Total = $range.Count; Seconds = $clock.Elapsed.TotalSeconds; PortsScanned = $ports
        Vulnerabilities = $findings; NotAssessed = $notAssessed; Notes = $notes
    }
    Show-PSWReport @report
    # The same members as a saved report, so that both can be compared, plus what F needs to print the report again.
    $State.LastScan = [pscustomobject]@{
        Hosts = $result.Hosts; StartIP = $range.StartIP; EndIP = $range.EndIP; PortScan = ($ports.Count -gt 0); PortsScanned = $ports
        Completed = (-not $result.Cancelled); Vulnerabilities = $findings; Report = $report; Files = @()
        VulnerabilityCheck = (-not $notAssessed); ShareScan = ($settings.DiscoverShares -and (-not $result.Cancelled) -and (Test-PSWWindows))
        Unprobed = $result.Unprobed
    }

    $formats = @()
    if ($settings.ExportResults) { $formats += 'CSV' }
    if ($settings.ExportJSON) { $formats += 'JSON' }
    if (($formats.Count -eq 0) -and (Read-PSWYesNo -Prompt 'Save these results to CSV?')) { $formats += 'CSV' }
    if ($formats.Count -gt 0) { Save-PSWLastScan -State $State -Formats $formats }
}

function Save-PSWLastScan {
    # Writes the last scan in the given formats. When the folder cannot be used it asks for another one, once.
    param([hashtable]$State, [string[]]$Formats)
    $scan = $State.LastScan
    $folder = $State.Settings.ExportPath
    $saved = @()
    for ($try = 1; $try -le 2; $try++) {
        try {
            if ($try -eq 2) { $folder = Resolve-PSWExportFolder -Path $folder; $State.Settings.ExportPath = $folder }
            foreach ($format in $Formats) {
                if ($saved -contains $format) { continue }
                if ($format -eq 'CSV') { $path = Export-PSWCsv -Hosts $scan.Hosts -Folder $folder }
                else { $path = Export-PSWJson -Hosts $scan.Hosts -Vulnerabilities $scan.Vulnerabilities -Settings $scan -PortsScanned $scan.PortsScanned -Folder $folder -Completed $scan.Completed -VulnerabilityCheck $scan.VulnerabilityCheck -ShareScan $scan.ShareScan -Unprobed $scan.Unprobed }
                $saved += $format
                $scan.Files += $path
                Write-PSWSegment -Text "Saved: $path" -Color 'Green'            # in one piece, so it can be copied
            }
            return
        }
        catch { Write-PSWReportLine -Text $_.Exception.Message -Color 'Yellow' }
        if ($try -eq 1) { $folder = Read-PSWLine -Prompt 'Other folder (Enter = skip)' }
        if (-not $folder) { break }
    }
    Write-PSWReportLine -Text ('Not saved: ' + (@($Formats | Where-Object { $saved -notcontains $_ }) -join ', ')) -Color 'Yellow'
}

# ---------------------------------------------------------------- results ---------------------------------------------------

function Select-PSWLastScan {
    # Key F: shows only the hosts of the last scan that match, or the whole report again.
    param([hashtable]$State)
    $scan = $State.LastScan
    if (-not $scan) { $State.Warnings = @('No scan results yet - press S first'); $State.Redraw = $false; return }
    $types = @($scan.Hosts | ForEach-Object { $_.DeviceType } | Sort-Object -Unique) -join ', '
    Write-PSWBox -Title 'FILTER RESULTS' -Lines "1  Device type  ($types)", '2  Port', '3  Host name', '4  Show the whole report again'
    $State.Status = 'Filter cancelled'
    $choice = 0
    for ($try = 1; ($try -le 3) -and ($choice -eq 0); $try++) {
        $answer = Read-PSWLine -Prompt 'Number (Enter = cancel)'
        if (-not $answer) { return }
        if ('1', '2', '3', '4' -contains $answer) { $choice = [int]$answer }
        else { Write-PSWStatus -Text 'Please enter 1, 2, 3 or 4.' -Color 'Yellow' }
    }
    if ($choice -eq 0) { return }
    if ($choice -eq 4) {
        $report = $scan.Report
        Show-PSWReport @report
    }
    else {
        $filter = @{}
        if ($choice -eq 2) {
            if (-not $scan.PortScan) { $State.Status = ''; $State.Warnings = @('The last scan did not check ports - turn them on (T) and scan again'); return }
            $filter.Port = Read-PSWInteger -Prompt 'Port, 1-65535 (Enter = cancel)' -Current 0 -Min 1 -Max 65535
            if ($filter.Port -eq 0) { return }
            $condition = 'port ' + ((Format-PSWPortText -Ports $filter.Port) -replace ' \(Unknown\)$')
        }
        else {
            $label = @('', 'Device type', '', 'Host name')[$choice]
            $answer = Read-PSWLine -Prompt "$label or a part of it (Enter = cancel)"
            if (-not $answer) { return }
            $filter[@('', 'DeviceType', '', 'Hostname')[$choice]] = $answer
            $condition = "{0} '{1}'" -f $label.ToLowerInvariant(), $answer
        }
        Show-PSWFilterResult -Hosts @(Select-PSWHost -Hosts $scan.Hosts @filter) -Total @($scan.Hosts).Count -Condition $condition
    }
    $State.Status = ''                                       # the report itself is the outcome
    $State.ShowHint = $true
}

function Compare-PSWLastScan {
    # Key C: compares the last scan with a saved JSON report.
    param([hashtable]$State)
    if (-not $State.LastScan) { $State.Warnings = @('No scan results yet - press S first'); $State.Redraw = $false; return }
    if (-not $State.LastScan.Completed) { $State.Warnings = @('The last scan was stopped early - run a complete scan before comparing.'); return }
    $State.Status = 'Comparison cancelled'
    $folder = $State.Settings.ExportPath
    $newest = Get-PSWNewestReport -Folder $folder -Except $State.LastScan.Files
    $prompt = 'Path of a saved JSON report (Enter = cancel)'
    if ($newest) { $prompt = 'Saved JSON report (Enter = {0}, N = cancel)' -f [System.IO.Path]::GetFileName($newest) }
    for ($try = 1; $try -le 3; $try++) {
        $answer = Read-PSWLine -Prompt $prompt
        if (($null -eq $answer) -or ($answer -eq 'N')) { return }
        if (-not $answer) { $answer = $newest }
        if (-not $answer) { return }
        $saved = $null
        try { $saved = Import-PSWScanReport -Path (Resolve-PSWReportPath -Name $answer -Folder $folder) }
        catch { Write-PSWReportLine -Text $_.Exception.Message -Color 'Yellow'; continue }
        Show-PSWComparison -Comparison (Compare-PSWScan -Previous $saved -Current $State.LastScan)
        $State.Status = ''
        $State.ShowHint = $true
        return
    }
}

# ---------------------------------------------------------------- parameters and unattended runs ----------------------------

function ConvertFrom-PSWArgument {
    # The command line as a table: '-Range', '10.0.0.0/24', '-Json' -> @{ Range = '10.0.0.0/24'; Json = $true }. PURE.
    # The script has no param() block, because "irm ... | iex" would leave its variables in the session of the user.
    param([object[]]$Arguments)
    $result = [pscustomobject]@{ Error = ''; Values = @{} }
    $texts = 'Range', 'ScanProfile', 'Ports', 'TimeoutMs', 'Probes', 'OutFolder', 'Compare'
    $switches = 'NoMenu', 'Csv', 'Json', 'AlertOnChange'
    # Also the long dashes that word processors make of a hyphen; PowerShell itself accepts them, too.
    $pattern = '\A[-\u2013-\u2015]([A-Za-z]+)(:?)((?s).*)\z'
    $list = @($Arguments | Where-Object { $null -ne $_ })
    for ($i = 0; $i -lt $list.Count; $i++) {
        if ("$($list[$i])" -notmatch $pattern) { $result.Error = "'$(@($list[$i]) -join ',')' does not belong to a parameter."; return $result }
        $name = @(($texts + $switches) | Where-Object { $_ -eq $Matches[1] })
        $hasColon = [bool]$Matches[2]
        $value = $Matches[3]
        if (($name.Count -eq 0) -or ($value -and (-not $hasColon))) {
            $result.Error = "'$($list[$i])' is not a parameter of PowerSweep. There are: -$(($switches + $texts) -join ', -')."
            return $result
        }
        $name = $name[0]
        if ($result.Values.ContainsKey($name)) { $result.Error = "-$name was given twice."; return $result }
        $isSwitch = ($switches -contains $name)
        if ($isSwitch -and (-not $hasColon)) {
            $result.Values[$name] = $true
            # "pwsh -File powersweep.ps1 -Json:$false" arrives as the name and a real boolean.
            if ((($i + 1) -lt $list.Count) -and ($list[$i + 1] -is [bool])) { $i++; $result.Values[$name] = $list[$i] }
            continue
        }
        if (-not $value) {
            # A number may be negative; anything else with a dash in front is the next parameter.
            if ((($i + 1) -ge $list.Count) -or ("$($list[$i + 1])" -match $pattern)) { $result.Error = "-$name needs a value."; return $result }
            $i++
            $value = @($list[$i]) -join ','                  # PowerShell makes a list of 22,80
        }
        if ($isSwitch) {
            if ("$value" -notmatch '\A\$?(true|false)\z') { $result.Error = "-$name '$value' is not usable: it must be true or false."; return $result }
            $value = ($Matches[1] -eq 'true')
        }
        $result.Values[$name] = $value
    }
    return $result
}

function Set-PSWParameter {
    # Checks the values of the command line and takes them over into the settings. Returns '' or what is wrong, in one sentence.
    param([hashtable]$State, [hashtable]$Values)
    $settings = $State.Settings
    $wrong = "-{0} '{1}' is not usable: {2}"
    if ($Values['AlertOnChange'] -and (-not $Values.ContainsKey('Compare'))) { return '-AlertOnChange needs -Compare.' }
    if ($Values.ContainsKey('Range')) {
        $range = Resolve-PSWScanRange -Start $Values.Range
        if (-not $range.IsValid) { return ($wrong -f 'Range', $Values.Range, $range.Error) }
        $settings.StartIP = $range.StartIP
        $settings.EndIP = $range.EndIP
        if ($range.Note) { $State.Warnings += $range.Note }
    }
    if ($Values.ContainsKey('ScanProfile')) {
        if (@('Quick', 'Full', 'Security') -notcontains $Values.ScanProfile) { return ($wrong -f 'ScanProfile', $Values.ScanProfile, 'it must be Quick, Full or Security.') }
        Use-PSWProfile -Settings $settings -Name $Values.ScanProfile
    }
    if ($Values.ContainsKey('Ports')) {
        $list = ConvertTo-PSWPortList -Text $Values.Ports
        if (($Values.Ports.Trim() -ne 'default') -and (-not $list.IsValid)) { return ($wrong -f 'Ports', $Values.Ports, $list.Error) }
        $settings.CustomPorts = $list.Ports                  # empty for "default": the default list
        $settings.ScanPorts = $true
        $settings.ScanProfile = 'Custom'
    }
    foreach ($rule in @(@{ Name = 'TimeoutMs'; Key = 'Timeout'; Min = 100; Max = 5000 }, @{ Name = 'Probes'; Key = 'ThreadCount'; Min = 1; Max = 512 })) {
        if (-not $Values.ContainsKey($rule.Name)) { continue }
        $number = 0
        $text = $Values[$rule.Name]
        if (($text -match '\A[0-9]{1,6}\z')) { $number = [int]$text }
        if (($number -lt $rule.Min) -or ($number -gt $rule.Max)) { return ($wrong -f $rule.Name, $text, "it must be a whole number from $($rule.Min) to $($rule.Max).") }
        if ($number -ne $settings[$rule.Key]) { $settings.ScanProfile = 'Custom' }
        $settings[$rule.Key] = $number
    }
    if ($Values.ContainsKey('OutFolder')) {
        if (-not $Values.OutFolder.Trim()) { return ($wrong -f 'OutFolder', $Values.OutFolder, 'no folder was given.') }
        try { $settings.ExportPath = Resolve-PSWExportFolder -Path $Values.OutFolder }
        catch { return ($wrong -f 'OutFolder', $Values.OutFolder, $_.Exception.Message) }
    }
    $settings.ExportResults = [bool]$Values['Csv']
    $settings.ExportJSON = [bool]$Values['Json']
    if ($Values.ContainsKey('Compare')) {
        $State.CompareWith = 'Latest'
        if ($Values.Compare.Trim() -ne 'Latest') {
            # Read before the scan: nobody should wait for a scan to learn that the file does not exist.
            try { $State.CompareWith = Import-PSWScanReport -Path (Resolve-PSWReportPath -Name $Values.Compare -Folder $settings.ExportPath) }
            catch { return ($wrong -f 'Compare', $Values.Compare, $_.Exception.Message) }
        }
        if (-not $settings.ExportJSON) { $State.Warnings += '-Compare turns -Json on, so that the next run has a report to compare with.' }
        $settings.ExportJSON = $true
        if (-not $Values['NoMenu']) { $State.Warnings += '-Compare compares by itself only with -NoMenu. Here, press C after the scan.' }
    }
    return ''
}

function Invoke-PSWUnattended {
    # One scan without anybody there. Returns the exit code: 0 done, 1 could not scan, save or compare, 2 something changed.
    param([hashtable]$State, [bool]$AlertOnChange)
    # Everything called from here finds these two instead of the real ones, also when the script runs in a visible window:
    # no progress line, no key press, no question.
    function Test-PSWInteractive { return $false }
    function Read-PSWLine { return $null }

    $settings = $State.Settings
    Show-PSWHeader -Text "PowerSweep $($State.Version)"
    foreach ($warning in $State.Warnings) { Write-PSWReportLine -Text $warning -Color 'Yellow' }
    if (-not $settings.StartIP) { Write-PSWSegment -Text 'No active IPv4 network was found. Say with -Range what to scan.' -Color 'Red'; return 1 }

    # Chosen before the scan, so it can never be the file that this run writes.
    $saved = $State.CompareWith
    $file = ''
    if ($saved -is [string]) { $file = Get-PSWNewestReport -Folder $settings.ExportPath }
    try { Invoke-PSWScan -State $State }
    catch { Write-PSWSegment -Text ('The scan failed: ' + $_.Exception.Message) -Color 'Red'; return 1 }
    if (-not $State.LastScan) { return 1 }                   # the reason is on the screen
    $code = 0
    if (@($State.LastScan.Files).Count -lt ([int]$settings.ExportResults + [int]$settings.ExportJSON)) { $code = 1 }
    if ($null -eq $saved) { return $code }

    if ($saved -is [string]) {
        if (-not $file) { Write-PSWReportLine -Text 'Nothing to compare with yet: there is no earlier report in the folder.' -Color 'Yellow'; return $code }
        Write-PSWSegment -Text "Comparing with: $file"
        try { $saved = Import-PSWScanReport -Path $file }
        catch { Write-PSWSegment -Text ('Not compared: ' + $_.Exception.Message) -Color 'Red'; return 1 }
    }
    if (-not (Test-PSWCommonRange -Previous $saved -Current $State.LastScan)) {
        # 0 would say that nothing changed, and nobody looked.
        Write-PSWSegment -Text ('Not compared: the two scans have no address in common ({0}-{1} and {2}-{3}).' -f $saved.StartIP, $saved.EndIP, $State.LastScan.StartIP, $State.LastScan.EndIP) -Color 'Red'
        return 1
    }
    $comparison = Compare-PSWScan -Previous $saved -Current $State.LastScan
    Show-PSWComparison -Comparison $comparison
    $changes = @($comparison.NewHosts).Count + @($comparison.RemovedHosts).Count + @($comparison.ChangedHosts).Count
    if ($AlertOnChange -and ($changes -gt 0) -and ($code -eq 0)) { $code = 2 }
    return $code
}

function Test-PSWOneCommandProcess {
    # True when PowerShell was started for one file or command and ends after it: -File, -Command, -EncodedCommand or the
    # same without the name, and no -NoExit. False for a window with a prompt and for commands from standard input. PURE.
    param([string[]]$ProcessArguments)
    $found = $false
    for ($i = 1; $i -lt @($ProcessArguments).Count; $i++) {  # the first one is the program itself
        $name = ''
        if ($ProcessArguments[$i] -match '\A(?:--|[-/\u2013-\u2015])([A-Za-z]+)\z') { $name = $Matches[1] }
        if ($name -match '\Anoe') { return $false }
        if (-not $name) { return ($found -or ($ProcessArguments[$i] -ne '-')) }
        if ($name -match '\A(f|fi|fil|file|c|co|com\w*|cwa)\z') { return ((($i + 1) -lt $ProcessArguments.Count) -and ($ProcessArguments[$i + 1] -ne '-')) }
        # Unlike the others, an encoded command may stand before further options.
        if ($name -match '\A(e|ec|en|enc|encodedc\w*)\z') { $found = $true; $i++; continue }
        # Options with a value of their own; the rest are switches.
        if ($name -match '\A(ep|ex\w*|if|inp\w*|o|of|ou\w*|v\w*|w\w*|ps\w*|con\w*|cus\w*|set\w*|ea|encodeda\w*)\z') { $i++ }
    }
    return $found
}

function Test-PSWLastStatement {
    # True when no caller has anything left to do after this script. Get-PSCallStack knows the statement each caller is in:
    # it must be one plain command, with nothing but comments after it. In a pipeline or a loop the other commands still
    # have work to do, and anything else is not worth the risk.
    $frames = @(Get-PSCallStack)
    $first = -1
    # Start-PowerSweep, then the "& { }" block around it, then the script itself and whoever called it.
    for ($i = 0; $i -lt $frames.Count; $i++) { if ($frames[$i].FunctionName -eq 'Start-PowerSweep') { $first = $i + 2 } }
    if (($first -lt 0) -or ($first -ge $frames.Count)) { return $false }
    foreach ($frame in $frames[$first..($frames.Count - 1)]) {
        $position = $frame.Position
        if ($null -eq $position) { continue }                # not PowerShell code
        $rest = $position.StartScriptPosition.GetFullScript().Substring($position.EndOffset)
        if (($rest -replace '#[^\n]*') -match '[^\s;]') { return $false }              # comments: a signature may follow
        if (-not $position.Text) { continue }
        $tokens = $null
        $errors = $null
        $code = [System.Management.Automation.Language.Parser]::ParseInput($position.Text, [ref]$tokens, [ref]$errors)
        $statements = @($code.EndBlock.Statements)
        if (($statements.Count -ne 1) -or ($statements[0] -isnot [System.Management.Automation.Language.PipelineAst])) { return $false }
        $commands = @($statements[0].PipelineElements)
        if (($commands.Count -ne 1) -or ($commands[0] -isnot [System.Management.Automation.Language.CommandAst])) { return $false }
    }
    return $true
}

function Exit-PSWRun {
    # Hands the exit code over. The only "exit" of the script: it runs only where the process would end anyway, so it can
    # neither close the window of a user nor cut off the rest of a script that called this one. Everybody else reads
    # $LASTEXITCODE.
    param([int]$Code)
    $isLast = $false
    try { $isLast = (($Host.Name -eq 'ConsoleHost') -and ($NestedPromptLevel -eq 0) -and (Test-PSWOneCommandProcess -ProcessArguments ([System.Environment]::GetCommandLineArgs())) -and (Test-PSWLastStatement)) }
    catch { $isLast = $false }
    if ($isLast) { exit $Code }
    $global:LASTEXITCODE = $Code
}

# ---------------------------------------------------------------- menu loop -------------------------------------------------

function Start-PowerSweep {
    # Entry point: title, network and menu, then one key after the other until Q. With -NoMenu one scan and an exit code.
    param([object[]]$Arguments)
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        # An error makes the exit code 1 here; Exit-PSWRun would not be allowed to look at the process.
        if (@($Arguments) -like '-NoMenu*') { throw "PowerSweep needs Full Language mode; this session is $($ExecutionContext.SessionState.LanguageMode)." }
        Write-Host "PowerSweep needs Full Language mode; this session is $($ExecutionContext.SessionState.LanguageMode) (a security policy of this PC)."
        return
    }
    $state = @{
        Version = 'v5.1'; NetworkInfo = $null; LastScan = $null
        ReportShown = $false                                 # from the first scan on the screen is never cleared again
        DropKeys = $true                                     # keys typed during the launch or a scan must not answer the next menu prompt
        Unattended = $false; CompareWith = $null             # -NoMenu; -Compare: 'Latest' or the report that was read
        Status = ''; Warnings = @(); Redraw = $true; ShowNetwork = $false; ShowHint = $false     # set by each action
        Settings = @{
            StartIP = ''; EndIP = ''; Timeout = 300; ThreadCount = 128; ScanPorts = $true; DiscoverShares = $true; VulnerabilityScan = $true
            ExportResults = $false; ExportJSON = $false; ExportPath = ''; CustomPorts = @(); ScanProfile = 'Custom'
        }
    }
    $parameters = ConvertFrom-PSWArgument -Arguments $Arguments
    $problem = $parameters.Error
    if (-not $problem) { $problem = Set-PSWParameter -State $state -Values $parameters.Values }
    if ($problem) { Write-PSWSegment -Text $problem -Color 'Red'; Exit-PSWRun -Code 1; return }
    if ($parameters.Values['NoMenu']) {
        $state.Unattended = $true
        if (-not $state.Settings.StartIP) { Set-PSWLocalRange -State $state }
        Exit-PSWRun -Code (Invoke-PSWUnattended -State $state -AlertOnChange ([bool]$parameters.Values['AlertOnChange']))
        return
    }

    $oldTitle = $null
    try { $oldTitle = $Host.UI.RawUI.WindowTitle; $Host.UI.RawUI.WindowTitle = "PowerSweep $($state.Version)" } catch { $oldTitle = $null }
    try {
        Clear-PSWScreen
        Show-PSWBanner -Version $state.Version -Tagline 'Network scanner by Ulises Paiz: devices, ports, shares, risks' -Animate
        $state.NetworkInfo = Get-PSWNetworkInfo
        if (($null -ne $state.NetworkInfo) -and (-not $state.Settings.StartIP)) { $state.Settings.StartIP = $state.NetworkInfo.FirstIP; $state.Settings.EndIP = $state.NetworkInfo.LastIP }
        Show-PSWNetworkInfo -Info $state.NetworkInfo
        Show-PSWMainMenu -State $state
        foreach ($warning in $state.Warnings) { Write-PSWReportLine -Text $warning -Color 'Yellow' }

        $blankLines = 0
        while ($true) {
            $prompt = 'Type a key, then Enter'
            if ($state.MenuShown -and $state.Settings.StartIP) { $prompt += ' (S = start scan)' }
            if ($state.DropKeys) { Clear-PSWKeyBuffer; $state.DropKeys = $false }
            $answer = Read-PSWLine -Prompt $prompt
            if ($null -eq $answer) { break }                 # end of input
            $key = $answer.ToUpperInvariant()
            if ('Q', 'QUIT', 'EXIT' -contains $key) { break }
            $state.Status = ''; $state.Warnings = @(); $state.Redraw = $true; $state.ShowNetwork = $false; $state.ShowHint = $false
            if (-not $key) {
                $blankLines++
                if (($blankLines -ge 5) -and (-not (Test-PSWInteractive))) { break }     # nobody is there
                if ($state.ReportShown) { Show-PSWMenuScreen -State $state }
                continue
            }
            $blankLines = 0
            try {
                switch ($key) {
                    'S' { Invoke-PSWScan -State $state }
                    '1' { Set-PSWProfileChoice -State $state }
                    '2' { Set-PSWRangeChoice -State $state }
                    '3' { Set-PSWSpeedChoice -State $state }
                    '4' { Set-PSWPortChoice -State $state }
                    'N' { Set-PSWLocalRange -State $state }
                    'T' { Switch-PSWCheck -State $state -Name 'ScanPorts' -Label 'Open ports' }
                    'H' { Switch-PSWCheck -State $state -Name 'DiscoverShares' -Label 'Shared folders' }
                    'V' { Switch-PSWCheck -State $state -Name 'VulnerabilityScan' -Label 'Vulnerabilities' }
                    'E' { Switch-PSWExport -State $state -Name 'ExportResults' -Format 'CSV' }
                    'J' { Switch-PSWExport -State $state -Name 'ExportJSON' -Format 'JSON' }
                    'P' { Set-PSWFolderChoice -State $state }
                    'F' { Select-PSWLastScan -State $state }
                    'C' { Compare-PSWLastScan -State $state }
                    'X' { Save-PSWSettingsFile -State $state }
                    'L' { Read-PSWSettingsFile -State $state }
                    { 'A', 'HELP', '?' -contains $_ } {
                        Show-PSWHelp -Version $state.Version
                        if (-not $state.ReportShown) { Wait-PSWKey -Prompt 'Press any key for the menu...' }
                    }
                    default { $state.Warnings = @("Unknown option '$answer'"); $state.Redraw = $false }
                }
            }
            catch {
                Write-PSWBox -Title 'ERROR' -Lines $_.Exception.Message, 'PowerSweep goes on; try again or change the settings.' -BorderColor 'Red'
                $state.Redraw = $false
            }
            if ($state.Redraw -and (-not $state.ReportShown)) { Clear-PSWScreen; Show-PSWMenuScreen -State $state }
            elseif ($state.ShowNetwork) { Show-PSWNetworkInfo -Info $state.NetworkInfo }
            if ($state.Status) { Write-PSWReportLine -Text $state.Status -Color 'Green' }
            foreach ($warning in $state.Warnings) { Write-PSWReportLine -Text $warning -Color 'Yellow' }
            if ($state.ShowHint) { Show-PSWNextStep -State $state }
        }
        Write-PSWStatus -Text 'Goodbye.'
    }
    catch { throw }                                          # without this line PowerShell would carry on after the loop
    finally {
        if ($null -ne $oldTitle) { try { $Host.UI.RawUI.WindowTitle = $oldTitle } catch { $oldTitle = $null } }
    }
}

#endregion PowerSweep.App

Start-PowerSweep $args[0]

} $args
