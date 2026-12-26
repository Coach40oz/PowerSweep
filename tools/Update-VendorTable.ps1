#requires -Version 5.1
# Rewrites the vendor table of powersweep.ps1 from the IEEE list of MAC address blocks (MA-L, "oui.csv").
#
#   ./tools/Update-VendorTable.ps1                                downloads the current list (about 4 MB)
#   ./tools/Update-VendorTable.ps1 -RegistryFile ./oui.csv        uses a list that was downloaded before
#
# Which organisations are used, and under which name, is written in tools/vendor-names.txt. The same list, names and date
# always give the same table, byte for byte. Runs in Windows PowerShell 5.1 and PowerShell 7.
[CmdletBinding()]
param(
    [string]$RegistryFile,
    [string]$RegistryDate,                                   # yyyy-MM-dd, for the comment above the table; default: the date of the file
    [string]$NamesFile = (Join-Path $PSScriptRoot 'vendor-names.txt'),
    [string]$ScriptFile = (Join-Path (Split-Path -Parent $PSScriptRoot) 'powersweep.ps1')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$invariant = [System.Globalization.CultureInfo]::InvariantCulture

function ConvertTo-MatchName {
    # Case, punctuation and blanks do not count: 'TP-LINK (Shenzhen) Co.,Ltd' -> 'tp link shenzhen co ltd'.
    param([string]$Text)
    return ($Text.ToLowerInvariant() -creplace '[^a-z0-9]+', ' ').Trim()
}

function ConvertTo-TableNumber {
    # A number as digits 0-9a-z (base 36) and one last digit A-Z (base 26), which also marks its end.
    param([int]$Value)
    $text = [string][char](65 + $Value % 26)
    $rest = [math]::Floor($Value / 26)
    while ($rest -gt 0) { $text = '0123456789abcdefghijklmnopqrstuvwxyz'[[int]($rest % 36)] + $text; $rest = [math]::Floor($rest / 36) }
    return $text
}

function Read-VendorName {
    # The names file as two tables from organisation to vendor name: whole names, and beginnings (written with a * at the end).
    param([string]$Path)
    $result = @{ Whole = @{}; Start = @{}; Names = @{}; Used = @{} }
    $number = 0
    foreach ($line in [System.IO.File]::ReadAllLines($Path)) {
        $number++
        if ((-not $line.Trim()) -or $line.StartsWith('#')) { continue }
        $name, $list = @($line -split '=', 2 | ForEach-Object { $_.Trim() })
        if (($name -cnotmatch '^[!-~](?:[ -~]{0,12}[!-~])?$') -or ($name -match '[|;=]') -or (-not $list)) { throw "$Path line ${number}: expected 'Name = organisation; organisation', the name in at most 14 plain characters." }
        if ($result.Names.ContainsKey($name)) { throw "$Path line ${number}: $name is listed twice." }
        $result.Names[$name] = $true
        foreach ($entry in $list.Split(';')) {
            $key = ConvertTo-MatchName -Text $entry
            if (-not $key) { throw "$Path line ${number}: empty organisation." }
            $kind = 'Whole'
            if ($entry.Trim().EndsWith('*')) { $kind = 'Start' }
            if ($result[$kind].ContainsKey($key)) { throw "$Path line ${number}: '$($entry.Trim())' is listed twice." }
            $result[$kind][$key] = $name
        }
    }
    return $result
}

function Find-VendorName {
    # Vendor name of an organisation, '' when it is not used. Two names for one organisation are an error in the names file.
    param([string]$Organisation, [hashtable]$Rules)
    $key = ConvertTo-MatchName -Text $Organisation
    $found = @()
    if ($Rules.Whole.ContainsKey($key)) { $found += $Rules.Whole[$key]; $Rules.Used["Whole $key"] = $true }
    $start = ''
    foreach ($word in $key.Split(' ')) {
        $start = "$start $word".Trim()
        if ($Rules.Start.ContainsKey($start)) { $found += $Rules.Start[$start]; $Rules.Used["Start $start"] = $true }
    }
    $found = @($found | Sort-Object -Unique)
    if ($found.Count -gt 1) { throw "'$Organisation' fits more than one name: $($found -join ', ')." }
    if ($found.Count -eq 1) { return $found[0] }
    return ''
}

# --- the list -------------------------------------------------------------------------------------------------------------
$download = ''
if (-not $RegistryFile) {
    $download = [System.IO.Path]::GetTempFileName()
    $RegistryFile = $download
    # Windows PowerShell 5.1 may still offer only older versions of TLS.
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri 'https://standards-oui.ieee.org/oui/oui.csv' -OutFile $download -UseBasicParsing
}
try {
    $file = (Resolve-Path -LiteralPath $RegistryFile).ProviderPath
    if (-not $RegistryDate) { $RegistryDate = [System.IO.File]::GetLastWriteTimeUtc($file).ToString('yyyy-MM-dd', $invariant) }
    if ($RegistryDate -notmatch '^\d{4}-\d\d-\d\d$') { throw 'RegistryDate must look like 2026-12-31.' }
    $registry = @(Import-Csv -LiteralPath $file -Encoding UTF8)
}
finally { if ($download) { Remove-Item -LiteralPath $download -Force } }
if (($registry.Count -eq 0) -or (@('Registry', 'Assignment', 'Organization Name' | Where-Object { $null -eq $registry[0].PSObject.Properties[$_] }).Count -gt 0)) { throw "$RegistryFile is not the IEEE list." }

# --- which prefix belongs to which name -----------------------------------------------------------------------------------
$rules = Read-VendorName -Path $NamesFile
$nameOf = New-Object 'System.Collections.Generic.Dictionary[string,string]'      # organisation -> vendor name, so each is matched once
$owner = @{}                                                 # prefix as a number -> vendor name; '' = none, or not clear
foreach ($row in $registry) {
    if ($row.Registry -cne 'MA-L') { continue }
    if ($row.Assignment -cnotmatch '^[0-9A-F]{6}$') { throw "'$($row.Assignment)' is not a prefix of 6 hex digits." }
    $organisation = $row.'Organization Name'
    if (-not $nameOf.ContainsKey($organisation)) { $nameOf[$organisation] = Find-VendorName -Organisation $organisation -Rules $rules }
    $name = $nameOf[$organisation]
    # Addresses with this bit are set by software, and the script says so instead of naming a vendor. A few old blocks have it.
    if ('26AE'.Contains($row.Assignment.Substring(1, 1))) { $name = '' }
    $prefix = [System.Convert]::ToInt32($row.Assignment, 16)
    if ($owner.ContainsKey($prefix) -and ($owner[$prefix] -cne $name)) { $name = '' }        # listed for two organisations
    $owner[$prefix] = $name
}
foreach ($kind in 'Whole', 'Start') {
    $unused = @($rules[$kind].Keys | Where-Object { -not $rules.Used.ContainsKey("$kind $_") } | Sort-Object)
    if ($unused.Count -gt 0) { Write-Warning ('Not in the list: ' + ($unused -join '; ')) }
}
$prefixes = @{}
foreach ($prefix in $owner.Keys) {
    $name = $owner[$prefix]
    if (-not $name) { continue }
    if (-not $prefixes.ContainsKey($name)) { $prefixes[$name] = New-Object 'System.Collections.Generic.List[int]' }
    $prefixes[$name].Add($prefix)
}
if ($prefixes.Count -eq 0) { throw 'No organisation of the list fits a name.' }

# --- the table: Name=numbers;Name=numbers;... each number is the distance to the prefix before it -------------------------
$names = [string[]]@($prefixes.Keys)
[System.Array]::Sort($names, [System.StringComparer]::OrdinalIgnoreCase)
$count = 0
$lines = New-Object 'System.Collections.Generic.List[string]'
$line = New-Object System.Text.StringBuilder
for ($i = 0; $i -lt $names.Count; $i++) {
    $sorted = $prefixes[$names[$i]].ToArray()
    [System.Array]::Sort($sorted)
    $previous = 0
    for ($k = 0; $k -lt $sorted.Count; $k++) {
        $part = ConvertTo-TableNumber -Value ($sorted[$k] - $previous)
        if ($k -eq 0) { $part = $names[$i] + '=' + $part }
        if (($k -eq $sorted.Count - 1) -and ($i -lt $names.Count - 1)) { $part += ';' }
        if (($line.Length + $part.Length) -gt 200) { $lines.Add($line.ToString()); [void]$line.Clear() }
        [void]$line.Append($part)
        $previous = $sorted[$k]
        $count++
    }
}
$lines.Add($line.ToString())

$startMark = '# VENDOR TABLE START - written by tools/Update-VendorTable.ps1, do not edit by hand'
$endMark = '# VENDOR TABLE END'
$block = @(
    $startMark
    "# IEEE MA-L list of ${RegistryDate}: $count of $($owner.Count) prefixes, $($names.Count) names."
    'function Get-PSWVendorText {'
    '    # Name=numbers;Name=numbers;... Get-PSWVendorName reads it.'
    "    return @'"
) + $lines.ToArray() + @("'@", '}', $endMark)

$scriptPath = (Resolve-Path -LiteralPath $ScriptFile).ProviderPath
$text = [System.IO.File]::ReadAllText($scriptPath)
$start = $text.IndexOf($startMark, [System.StringComparison]::Ordinal)
$end = $text.IndexOf($endMark, [System.StringComparison]::Ordinal)
if (($start -lt 0) -or ($end -lt $start)) { throw "The two marker lines of the vendor table are missing in $scriptPath." }
$text = $text.Substring(0, $start) + ($block -join "`n") + $text.Substring($end + $endMark.Length)
[System.IO.File]::WriteAllText($scriptPath, $text, (New-Object System.Text.UTF8Encoding ($false)))
"$count of $($owner.Count) prefixes, $($names.Count) names, $(($block -join "`n").Length) bytes written to $scriptPath"
