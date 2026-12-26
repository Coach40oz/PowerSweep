<#
.SYNOPSIS
    PowerSweep 5.0 - network discovery for Windows admins, in one script.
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
    Version:  5.0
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
    param([string]$IPAddress, [string]$Hostname, [int[]]$Ports = @(), [string]$Gateway)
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
    return [pscustomobject]@{
        Hosts = $hosts; Scanned = $scanned; Cancelled = $cancelled; ElapsedMs = [long]$clock.ElapsedMilliseconds
        ProbeErrors = [long]$failed.Count; LastError = $lastError; Notes = [string[]]$scan.Notes.ToArray()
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
    param([object[]]$Hosts)
    $isNarrow = ((Get-PSWLayoutWidth) -lt 90)
    # A dash instead of 'Unknown': the gaps must not be louder than the names. No room for a DNS suffix: leave it out.
    $name = @{ Name = 'Hostname'; Expression = { $text = $_.Hostname; if ($isNarrow) { $text = $text.Split('.')[0] }; $text -replace '^Unknown$', '-' } }
    $mac = @{ Name = 'MAC'; Expression = { $_.MAC -replace '^Unknown$', '-' } }
    $color = @{ Name = 'TypeColor'; Expression = { Get-PSWDeviceTypeColor -DeviceType $_.DeviceType } }
    $rows = @($Hosts | Where-Object { $null -ne $_ } | Select-Object -Property IPAddress, $name, DeviceType, $mac, ResponseTime, $color)
    $columns = @(
        @{ Name = 'IP Address'; Property = 'IPAddress'; Width = 15 }
        @{ Name = 'Hostname'; Property = 'Hostname'; Flex = $true; Color = 'White' }
        @{ Name = 'Device Type'; Property = 'DeviceType'; Width = 17; ColorProperty = 'TypeColor' }
        @{ Name = 'MAC Address'; Property = 'MAC'; Width = 17 }
        @{ Name = 'Response'; Property = 'ResponseTime'; Width = 9 }
    )
    if ($isNarrow) { $columns = $columns[0..3] }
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
    # The 8 export columns of each host in address order. Nothing else ever reaches a file.
    param($Hosts)
    return @($Hosts | Where-Object { $null -ne $_ } | Sort-Object -Property IPNumber |
            Select-Object -Property IPAddress, Hostname, MAC, Status, ResponseTime, OpenPorts, DeviceType, Shares)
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
    $lines = @('"IPAddress","Hostname","MAC","Status","ResponseTime","OpenPorts","DeviceType","Shares"')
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
    # whether that was looked at: without them a reader could take an empty list for an all-clear.
    param($Hosts, $Vulnerabilities, $Settings, [int[]]$PortsScanned, [string]$Folder, [bool]$Completed = $true, [bool]$VulnerabilityCheck = $true, [bool]$ShareScan = $false)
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
            Version              = '5.0'
            TotalHosts           = $rows.Count
            VulnerabilityCheck   = $VulnerabilityCheck
            VulnerabilitiesFound = $foundCount               # hosts with findings, as in v4.1; null when not checked
            StartIP              = [string]$Settings.StartIP
            EndIP                = [string]$Settings.EndIP
            PortScan             = ($ports.Count -gt 0)
            PortsScanned         = $ports
            ShareScan            = $ShareScan
            Completed            = $Completed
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
    # Newest JSON report in the export folder that is not one of Except; '' when there is none. The names sort by time.
    param([string]$Folder, [string[]]$Except)
    try { $files = @(Get-ChildItem -LiteralPath (Resolve-PSWExportFolder -Path $Folder) -Filter 'PowerSweep_*.json' -ErrorAction Stop | Sort-Object -Property Name -Descending) }
    catch { return '' }
    foreach ($file in $files) { if ($Except -notcontains $file.FullName) { return $file.FullName } }
    return ''
}

function Resolve-PSWReportPath {
    # Where a report is that was named by the user. A name without a folder: the export folder is where the reports are.
    param([string]$Name, [string]$Folder)
    if (($Name -match '[\\/:]') -or (Test-Path -LiteralPath $Name)) { return $Name }
    try { return (Join-Path (Resolve-PSWExportFolder -Path $Folder) $Name) } catch { return $Name }
}

function Import-PSWScanReport {
    # Reads a saved JSON report (v4.1 or v5.0) into the shape of a finished scan, or throws a readable message.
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
    # The device type is not compared: it is derived from name and ports, and its names changed in v5.0.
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
    foreach ($record in $result.Hosts) {                     # open ports say more about a device than its name
        $record.DeviceType = Get-PSWDeviceType -IPAddress $record.IPAddress -Hostname $record.Hostname -Ports $record.Ports -Gateway $gateway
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
                else { $path = Export-PSWJson -Hosts $scan.Hosts -Vulnerabilities $scan.Vulnerabilities -Settings $scan -PortsScanned $scan.PortsScanned -Folder $folder -Completed $scan.Completed -VulnerabilityCheck $scan.VulnerabilityCheck -ShareScan $scan.ShareScan }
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
        if ($isSwitch -and (-not $hasColon)) { $result.Values[$name] = $true; continue }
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
    # True when no caller has anything left to do after this script. Get-PSCallStack knows the statement each caller is in.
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
        Version = 'v5.0'; NetworkInfo = $null; LastScan = $null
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
