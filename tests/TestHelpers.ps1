# Shared helpers for the PowerSweep test suite (Pester 5).
# Pure ASCII on purpose. Works on Windows PowerShell 5.1 and PowerShell 7+.
#
# Typical use inside a test file:
#
#   BeforeAll {
#       . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
#       . (Get-PSWFunctionBlock -Script lite)          # defines the script's functions in this scope, without running it
#   }
#   BeforeEach { Enable-PSWVirtualConsole -Width 100 -Inputs 'Q' }
#   AfterEach  { Disable-PSWVirtualConsole }
#
# What the helpers guarantee:
#   * The scripts are loaded through the PowerShell AST, so their entry point never runs by accident.
#   * Every function that puts packets on the wire is wrapped by a guard that only lets 127.0.0.0/8 through.
#     A test can therefore never scan a real network, whatever the code under test does.
#   * The virtual console records what would have been drawn and typed, so screens can be asserted and nothing
#     ever blocks waiting for a key.

Set-StrictMode -Version Latest

$global:PSWTestRepoRoot = Split-Path -Parent $PSScriptRoot
$global:PSWTest = $null
$global:PSWFakeNet = $null

# Functions that are allowed to send traffic. Keep in sync with the scripts.
$global:PSWWireFunctions = @('Start-PSWPing', 'Start-PSWReverseLookup', 'Start-PSWTcpConnect', 'Start-PSWNetView')

function Get-PSWScriptPath {
    param([Parameter(Mandatory = $true)][ValidateSet('full', 'lite')][string]$Script)
    if ($Script -eq 'full') { return (Join-Path $global:PSWTestRepoRoot 'powersweep.ps1') }
    return (Join-Path $global:PSWTestRepoRoot 'PowerSweeplite.ps1')
}

function Get-PSWScriptAst {
    # Parses a script file and throws on any parse error (a script that does not parse must fail loudly).
    param([Parameter(Mandatory = $true)][string]$Path)
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) {
        throw ("{0} has {1} parse error(s). First: line {2}: {3}" -f $Path, $errors.Count, $errors[0].Extent.StartLineNumber, $errors[0].Message)
    }
    return $ast
}

function Get-PSWScriptBody {
    # The script block of the "& { ... }" that a published script consists of; the script itself when it has none.
    param([Parameter(Mandatory = $true)]$Ast)
    $statements = @($Ast.EndBlock.Statements)
    if (($statements.Count -eq 1) -and ($statements[0] -is [System.Management.Automation.Language.PipelineAst])) {
        $command = $statements[0].PipelineElements[0]
        if (($command -is [System.Management.Automation.Language.CommandAst]) -and ($command.CommandElements[0] -is [System.Management.Automation.Language.ScriptBlockExpressionAst])) {
            return $command.CommandElements[0].ScriptBlock
        }
    }
    return $Ast
}

function Get-PSWCoreRegionText {
    # Text of the shared core (between the region markers), used by the drift test.
    param([Parameter(Mandatory = $true)][ValidateSet('full', 'lite')][string]$Script)
    $text = [System.IO.File]::ReadAllText((Get-PSWScriptPath -Script $Script))
    $open = [regex]::Match($text, '(?m)^#region PowerSweep\.Core[^\n]*\n')
    $close = [regex]::Match($text, '(?m)^#endregion PowerSweep\.Core')
    if (-not ($open.Success -and $close.Success -and $close.Index -gt $open.Index)) {
        throw "Core region markers not found in the $Script script."
    }
    $start = $open.Index + $open.Length
    return $text.Substring($start, $close.Index - $start)
}

function Get-PSWFunctionDefinition {
    # Returns objects (Name, Text, StartLine) for the top-level functions of a script.
    #   full / lite : every top-level function of that script
    #   core        : only the functions inside the shared core region (taken from the full script)
    # When $env:PSW_SRC_DIR is set the functions are read from development fragments instead
    # (<dir>/core/*.ps1, plus <dir>/lite/*.ps1 or <dir>/full/*.ps1).
    param([Parameter(Mandatory = $true)][ValidateSet('full', 'lite', 'core')][string]$Script)

    $isFunction = { param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }
    $result = New-Object System.Collections.ArrayList

    if ($env:PSW_SRC_DIR) {
        $folders = @('core')
        if ($Script -ne 'core') { $folders += $Script }
        foreach ($folder in $folders) {
            $dir = Join-Path $env:PSW_SRC_DIR $folder
            if (-not (Test-Path -LiteralPath $dir)) { continue }
            foreach ($file in @(Get-ChildItem -LiteralPath $dir -Filter '*.ps1' | Sort-Object Name)) {
                $tokens = $null
                $errors = $null
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
                if ($errors.Count -gt 0) {
                    Write-Warning ("Skipping fragment with parse errors: {0} (line {1}: {2})" -f $file.FullName, $errors[0].Extent.StartLineNumber, $errors[0].Message)
                    continue
                }
                foreach ($f in $ast.FindAll($isFunction, $false)) {
                    [void]$result.Add([pscustomobject]@{ Name = $f.Name; Text = $f.Extent.Text; StartLine = $f.Extent.StartLineNumber })
                }
            }
        }
        return $result.ToArray()
    }

    $which = 'full'
    if ($Script -eq 'lite') { $which = 'lite' }
    $ast = Get-PSWScriptAst -Path (Get-PSWScriptPath -Script $which)
    $low = -1
    $high = [int]::MaxValue
    if ($Script -eq 'core') {
        $text = $ast.Extent.Text
        $open = [regex]::Match($text, '(?m)^#region PowerSweep\.Core')
        $close = [regex]::Match($text, '(?m)^#endregion PowerSweep\.Core')
        if (-not ($open.Success -and $close.Success)) { throw 'Core region markers not found in the full script.' }
        $low = $open.Index
        $high = $close.Index
    }
    foreach ($f in (Get-PSWScriptBody -Ast $ast).FindAll($isFunction, $false)) {
        if ($f.Extent.StartOffset -gt $low -and $f.Extent.EndOffset -lt $high) {
            [void]$result.Add([pscustomobject]@{ Name = $f.Name; Text = $f.Extent.Text; StartLine = $f.Extent.StartLineNumber })
        }
    }
    return $result.ToArray()
}

function Get-PSWFunctionBlock {
    # Returns a script block; DOT-SOURCE it to define the script's functions in the current scope:
    #     . (Get-PSWFunctionBlock -Script full)
    # Added on top of the script's own functions:
    #   1. the loopback guard around the wire functions (always),
    #   2. the console seams, redirected to the virtual console (unless -NoSeams),
    #   3. anything in -Override: @{ 'Function-Name' = { param(...) body } } replaces that function.
    param(
        [Parameter(Mandatory = $true)][ValidateSet('full', 'lite', 'core')][string]$Script,
        [hashtable]$Override = @{},
        [switch]$NoSeams
    )

    $parts = New-Object System.Collections.ArrayList
    foreach ($definition in @(Get-PSWFunctionDefinition -Script $Script)) { [void]$parts.Add($definition.Text) }
    $text = $parts -join "`n`n"

    # 1. Loopback guard: rename the real wire functions and put a checking wrapper in their place.
    $wirePattern = '(?m)^(\s*function\s+)(' + ($global:PSWWireFunctions -join '|') + ')\b'
    $text = [regex]::Replace($text, $wirePattern, '${1}${2}Unguarded')
    $text += @'

function Assert-PSWLoopbackTarget {
    param([string]$Address)
    if ($Address -notmatch '^\s*127\.\d{1,3}\.\d{1,3}\.\d{1,3}\s*$') {
        if ($null -ne $global:PSWTest) { [void]$global:PSWTest.GuardViolations.Add($Address) }
        throw "TEST SAFETY: refusing to send traffic to non-loopback address '$Address'."
    }
}
function Start-PSWPing { param([string]$Address, [int]$TimeoutMs) Assert-PSWLoopbackTarget $Address; Start-PSWPingUnguarded @PSBoundParameters }
# A reverse lookup of any 127.x address that is not in the hosts file is a DNS query that leaves the machine: only 127.0.0.1 is safe.
function Start-PSWReverseLookup { param([string]$Address, [int]$DeadlineMs) if ($Address -ne '127.0.0.1') { Assert-PSWLoopbackTarget ('reverse lookup of ' + $Address) }; Start-PSWReverseLookupUnguarded @PSBoundParameters }
function Start-PSWTcpConnect { param([string]$Address, [int]$Port, [int]$DeadlineMs) Assert-PSWLoopbackTarget $Address; Start-PSWTcpConnectUnguarded @PSBoundParameters }
function Start-PSWNetView { param([string]$Address, [int]$DeadlineMs) Assert-PSWLoopbackTarget $Address; Start-PSWNetViewUnguarded @PSBoundParameters }
'@

    # 2. Console seams.
    if (-not $NoSeams) {
        $text += @'

function Get-PSWConsoleWidth { if ($null -ne $global:PSWTest) { return [int]$global:PSWTest.Width }; return 100 }
function Test-PSWInteractive { if ($null -ne $global:PSWTest) { return [bool]$global:PSWTest.Interactive }; return $false }
function Wait-PSWKey {
    param([string]$Prompt)
    if ($null -ne $global:PSWTest) { $global:PSWTest.KeyWaits++; [void]$global:PSWTest.Events.Add('WAITKEY') }
}
function Clear-PSWKeyBuffer {
    if ($null -ne $global:PSWTest) { $global:PSWTest.KeyFlushes++; [void]$global:PSWTest.Events.Add('FLUSH') }
}
function Test-PSWCancelRequested {
    if ($null -eq $global:PSWTest) { return $false }
    $global:PSWTest.CancelChecks++
    return (($global:PSWTest.CancelAfterChecks -gt 0) -and ($global:PSWTest.CancelChecks -ge $global:PSWTest.CancelAfterChecks))
}
'@
    }

    # 3. Caller overrides (defined last, so they win).
    foreach ($name in $Override.Keys) {
        $text += "`nfunction $name {`n" + $Override[$name].ToString() + "`n}`n"
    }

    return [scriptblock]::Create($text)
}

function Enable-PSWVirtualConsole {
    # Replaces Write-Host / Clear-Host / Start-Sleep / Read-Host / Write-Progress with recorders (functions shadow cmdlets).
    #   $global:PSWTest.Lines        finished lines, oldest first
    #   $global:PSWTest.ClearCount   number of Clear-Host calls
    #   $global:PSWTest.SleepMs      total sleep the code ASKED for (nothing really sleeps)
    #   $global:PSWTest.Prompts      every Read-Host prompt
    #   -Inputs                      answers for Read-Host, in order. When they run out Read-Host returns $null,
    #                                which is what the real cmdlet returns at end of input. More than -MaxReadsAtEof
    #                                reads at end of input: the code under test is looping instead of ending. It gets 'Q'
    #                                from then on and Disable-PSWVirtualConsole (call it in AfterEach) throws.
    # A carriage return moves the cursor to column 0 and later text overwrites the line in place, like a real console,
    # so leftovers from a longer previous line stay visible to the tests.
    param(
        [int]$Width = 100,
        [bool]$Interactive = $true,
        [string[]]$Inputs = @(),
        [int]$MaxReadsAtEof = 20,
        [int]$CancelAfterChecks = 0
    )

    $queue = New-Object 'System.Collections.Generic.Queue[string]'
    foreach ($item in $Inputs) { $queue.Enqueue($item) }

    $global:PSWTest = [pscustomobject]@{
        Width             = $Width
        Interactive       = $Interactive
        Lines             = New-Object 'System.Collections.Generic.List[string]'
        Current           = New-Object 'System.Collections.Generic.List[char]'
        Cursor            = 0
        ClearCount        = 0
        LinesAtLastClear  = 0
        CarriageReturns   = 0
        SleepMs           = [double]0
        SleepCalls        = 0
        Prompts           = New-Object 'System.Collections.Generic.List[string]'
        Inputs            = $queue
        ReadsAtEof        = 0
        MaxReadsAtEof     = $MaxReadsAtEof
        Events            = New-Object 'System.Collections.Generic.List[string]'
        KeyWaits          = 0
        KeyFlushes        = 0
        CancelChecks      = 0
        CancelAfterChecks = $CancelAfterChecks
        GuardViolations   = New-Object 'System.Collections.Generic.List[string]'
    }

    function global:Write-Host {
        param(
            [Parameter(Position = 0, ValueFromRemainingArguments = $true)]$Object,
            [switch]$NoNewline,
            $ForegroundColor,
            $BackgroundColor,
            $Separator
        )
        $state = $global:PSWTest
        $text = ''
        if ($null -ne $Object) { $text = (@($Object) | ForEach-Object { "$_" }) -join ' ' }
        foreach ($ch in $text.ToCharArray()) {
            if ($ch -eq "`r") { $state.Cursor = 0; $state.CarriageReturns++; continue }
            if ($ch -eq "`n") {
                $state.Lines.Add((New-Object string (, $state.Current.ToArray())))
                $state.Current.Clear(); $state.Cursor = 0
                continue
            }
            if ($state.Cursor -lt $state.Current.Count) { $state.Current[$state.Cursor] = $ch } else { $state.Current.Add($ch) }
            $state.Cursor++
        }
        if (-not $NoNewline) {
            $state.Lines.Add((New-Object string (, $state.Current.ToArray())))
            $state.Current.Clear(); $state.Cursor = 0
        }
    }

    function global:Clear-Host {
        $state = $global:PSWTest
        $state.ClearCount++
        $state.Events.Add('CLEAR')
        $state.Current.Clear(); $state.Cursor = 0
        $state.LinesAtLastClear = $state.Lines.Count
    }

    function global:Start-Sleep {
        param([Parameter(Position = 0)][double]$Seconds = 0, [double]$Milliseconds = 0)
        $global:PSWTest.SleepCalls++
        $global:PSWTest.SleepMs += ($Seconds * 1000) + $Milliseconds
    }

    function global:Write-Progress { }

    function global:Read-Host {
        param([Parameter(Position = 0)]$Prompt, [switch]$AsSecureString)
        $state = $global:PSWTest
        $state.Prompts.Add("$Prompt")
        $state.Events.Add("READ[$Prompt]")
        $shown = (New-Object string (, $state.Current.ToArray())) + "$Prompt"
        $state.Current.Clear(); $state.Cursor = 0
        if ($state.Inputs.Count -eq 0) {
            $state.ReadsAtEof++
            if ($state.ReadsAtEof -gt $state.MaxReadsAtEof) {
                # The code under test swallows exceptions from Read-Host on purpose, so throwing here would not stop it.
                # Quit it instead; Disable-PSWVirtualConsole then fails the test.
                if ($state.ReadsAtEof -gt 10 * $state.MaxReadsAtEof) { [System.Environment]::Exit(99) }
                return 'Q'
            }
            $state.Lines.Add($shown + ' <<EOF>>')
            return $null
        }
        $answer = $state.Inputs.Dequeue()
        $state.Lines.Add($shown + " <<$answer>>")
        return $answer
    }
}

function Disable-PSWVirtualConsole {
    foreach ($name in 'Write-Host', 'Clear-Host', 'Start-Sleep', 'Read-Host', 'Write-Progress') {
        if (Test-Path -LiteralPath "function:\$name") { Remove-Item -LiteralPath "function:\$name" -Force }
    }
    $state = $global:PSWTest
    if ($state -and $state.ReadsAtEof -gt $state.MaxReadsAtEof) {
        $reads = $state.ReadsAtEof
        $state.ReadsAtEof = 0
        throw "VIRTUAL CONSOLE: $reads reads at end of input - the code under test did not end by itself."
    }
}

function Get-PSWScreenLines {
    # Lines drawn so far (including the unfinished current line when it is not empty).
    #   -SinceLastClear : only what is "on screen" after the most recent Clear-Host
    param([switch]$SinceLastClear)
    $state = $global:PSWTest
    $start = 0
    if ($SinceLastClear) { $start = $state.LinesAtLastClear }
    $lines = New-Object System.Collections.ArrayList
    for ($i = $start; $i -lt $state.Lines.Count; $i++) { [void]$lines.Add($state.Lines[$i]) }
    if ($state.Current.Count -gt 0) { [void]$lines.Add((New-Object string (, $state.Current.ToArray()))) }
    return $lines.ToArray()
}

function Get-PSWScreenText {
    param([switch]$SinceLastClear)
    return ((Get-PSWScreenLines -SinceLastClear:$SinceLastClear) -join "`n")
}

function New-PSWFakeNetworkInfo {
    # Stand-in for Get-PSWNetworkInfo (same property names) so tests never depend on the machine's real adapters.
    param([string]$IPAddress = '192.168.1.50', [int]$PrefixLength = 24, [string]$Gateway = '192.168.1.1', [string[]]$OtherNetworks = @())
    $octets = $IPAddress.Split('.')
    $number = ([long]$octets[0] * 16777216) + ([long]$octets[1] * 65536) + ([long]$octets[2] * 256) + [long]$octets[3]
    $size = [long][math]::Pow(2, 32 - $PrefixLength)
    $network = $number - ($number % $size)
    $broadcast = $network + $size - 1
    $toText = {
        param([long]$n)
        '{0}.{1}.{2}.{3}' -f [math]::Floor($n / 16777216), ([math]::Floor($n / 65536) % 256), ([math]::Floor($n / 256) % 256), ($n % 256)
    }
    $first = $network + 1
    $last = $broadcast - 1
    if ($PrefixLength -ge 31) { $first = $network; $last = $broadcast }
    return [pscustomobject]@{
        IPAddress            = $IPAddress
        PrefixLength         = $PrefixLength
        SubnetMask           = (& $toText (4294967296 - $size))
        Gateway              = $Gateway
        DnsServers           = @($Gateway)
        InterfaceName        = 'Ethernet'
        InterfaceDescription = 'Test Adapter'
        MacAddress           = '02-00-00-00-00-01'
        Network              = (& $toText $network)
        Broadcast            = (& $toText $broadcast)
        FirstIP              = (& $toText $first)
        LastIP               = (& $toText $last)
        HostCount            = ($last - $first + 1)
        ComputerName         = 'TESTPC'
        OtherNetworks        = @($OtherNetworks)
        LocalNetworks        = @([pscustomobject]@{ IPAddress = $IPAddress; MacAddress = '02-00-00-00-00-01'; First = [long]$first; Last = [long]$last })
    }
}

function New-PSWFakeNetwork {
    # Describes a simulated network for Get-PSWFakeNetworkOverride. Nothing here touches a real network.
    #   -Hosts @{ '192.168.1.10' = @{ Ping = $true; Rtt = 2; AnswerOnAttempt = 1; Name = 'pc10'; NameDelayMs = 5;
    #                                 OpenPorts = @(80, 445); RefusedPorts = @(22); Shares = @('Public') } }
    #       Ping            : answers ICMP (default $true)          AnswerOnAttempt : first ping attempt that gets a reply (default 1)
    #       Name            : reverse-lookup name; omit/'' = the lookup never completes (runs into its deadline)
    #       OpenPorts       : connect succeeds quickly              RefusedPorts    : connect fails quickly
    #       any other port  : filtered (connect never completes, runs into its deadline)
    #   -Neighbors @{ '192.168.1.20' = @{ MAC = 'AA-BB-CC-00-00-14'; State = 'Reachable' } }
    #       State may also be a list: the state seen by the 1st, 2nd, ... read of the neighbor table (the last one
    #       sticks), e.g. @('Delay', 'Probe', 'Reachable') for a device the OS is still verifying.
    param([hashtable]$Hosts = @{}, [hashtable]$Neighbors = @{}, $NetworkInfo = $null)
    if ($null -eq $NetworkInfo) { $NetworkInfo = New-PSWFakeNetworkInfo }
    $global:PSWFakeNet = [pscustomobject]@{
        Hosts         = $Hosts
        Neighbors     = $Neighbors
        NetworkInfo   = $NetworkInfo
        PingAttempts  = @{}
        PingStarts    = 0
        LookupStarts  = 0
        ConnectStarts = 0
        NetViewStarts = 0
        NeighborReads = 0
        InFlight      = 0
        MaxInFlight   = 0
    }
    return $global:PSWFakeNet
}

function Get-PSWFakeNetworkOverride {
    # Overrides for Get-PSWFunctionBlock that replace the wire functions (and the two local lookups) with the simulated
    # network in $global:PSWFakeNet. Latency is real time (Task.Delay), so concurrency and timing behave like the real thing.
    #     . (Get-PSWFunctionBlock -Script lite -Override (Get-PSWFakeNetworkOverride))
    return @{
        'Start-PSWPing' = {
            param([string]$Address, [int]$TimeoutMs)
            $net = $global:PSWFakeNet
            $net.PingStarts++
            $net.InFlight++
            if ($net.InFlight -gt $net.MaxInFlight) { $net.MaxInFlight = $net.InFlight }
            $attempt = 1
            if ($net.PingAttempts.ContainsKey($Address)) { $attempt = $net.PingAttempts[$Address] + 1 }
            $net.PingAttempts[$Address] = $attempt
            $reply = $false
            $rtt = 0
            if ($net.Hosts.ContainsKey($Address)) {
                $h = $net.Hosts[$Address]
                $pings = $true
                if ($h.ContainsKey('Ping')) { $pings = [bool]$h.Ping }
                $firstAnswer = 1
                if ($h.ContainsKey('AnswerOnAttempt')) { $firstAnswer = [int]$h.AnswerOnAttempt }
                if ($h.ContainsKey('Rtt')) { $rtt = [int]$h.Rtt }
                $reply = ($pings -and ($attempt -ge $firstAnswer))
            }
            $delay = $TimeoutMs
            if ($reply) { $delay = $rtt }
            New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay($delay)) -Address $Address -Tag @{ Reply = $reply; Rtt = $rtt }
        }
        'Get-PSWPingResult' = {
            param($Ticket)
            $global:PSWFakeNet.InFlight--
            if ($Ticket.Tag.Reply) { return [int]$Ticket.Tag.Rtt }
            return $null
        }
        'Start-PSWReverseLookup' = {
            param([string]$Address, [int]$DeadlineMs)
            $net = $global:PSWFakeNet
            $net.LookupStarts++
            if ($DeadlineMs -le 0) { $DeadlineMs = 2000 }
            $name = ''
            $delay = -1
            if ($net.Hosts.ContainsKey($Address) -and $net.Hosts[$Address].ContainsKey('Name') -and $net.Hosts[$Address].Name) {
                $name = [string]$net.Hosts[$Address].Name
                $delay = 5
                if ($net.Hosts[$Address].ContainsKey('NameDelayMs')) { $delay = [int]$net.Hosts[$Address].NameDelayMs }
            }
            New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay($delay)) -DeadlineMs $DeadlineMs -Address $Address -Tag $name
        }
        'Get-PSWReverseLookupResult' = {
            param($Ticket)
            if ($Ticket.TimedOut) { return '' }
            return [string]$Ticket.Tag
        }
        'Start-PSWTcpConnect' = {
            param([string]$Address, [int]$Port, [int]$DeadlineMs)
            $net = $global:PSWFakeNet
            $net.ConnectStarts++
            $net.InFlight++
            if ($net.InFlight -gt $net.MaxInFlight) { $net.MaxInFlight = $net.InFlight }
            if ($DeadlineMs -le 0) { $DeadlineMs = 500 }
            $open = $false
            $delay = -1
            if ($net.Hosts.ContainsKey($Address)) {
                $h = $net.Hosts[$Address]
                if ($h.ContainsKey('OpenPorts') -and (@($h.OpenPorts) -contains $Port)) { $open = $true; $delay = 2 }
                elseif ($h.ContainsKey('RefusedPorts') -and (@($h.RefusedPorts) -contains $Port)) { $delay = 2 }
            }
            New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay($delay)) -DeadlineMs $DeadlineMs -Address $Address -Port $Port -Tag $open
        }
        'Get-PSWTcpConnectResult' = {
            param($Ticket)
            $global:PSWFakeNet.InFlight--
            if ($Ticket.TimedOut) { return $false }
            return [bool]$Ticket.Tag
        }
        'Start-PSWNetView' = {
            param([string]$Address, [int]$DeadlineMs)
            $net = $global:PSWFakeNet
            $net.NetViewStarts++
            if ($DeadlineMs -le 0) { $DeadlineMs = 5000 }
            $shares = @()
            if ($net.Hosts.ContainsKey($Address) -and $net.Hosts[$Address].ContainsKey('Shares')) { $shares = @($net.Hosts[$Address].Shares) }
            New-PSWTicket -Task ([System.Threading.Tasks.Task]::Delay(2)) -DeadlineMs $DeadlineMs -Address $Address -Tag $shares
        }
        'Get-PSWNetViewResult' = {
            param($Ticket)
            if ($Ticket.TimedOut) { return @() }
            return @($Ticket.Tag)
        }
        'Get-PSWNeighborTable' = {
            $net = $global:PSWFakeNet
            $read = $net.NeighborReads
            $net.NeighborReads++
            $table = @{}
            foreach ($ip in $net.Neighbors.Keys) {
                $entry = $net.Neighbors[$ip]
                $states = @($entry.State)
                $state = [string]$states[[math]::Min($read, $states.Count - 1)]
                if ($state -eq 'None') { continue }
                $table[$ip] = [pscustomobject]@{ MAC = [string]$entry.MAC; State = $state }
            }
            return $table
        }
        'Get-PSWNetworkInfo' = {
            return $global:PSWFakeNet.NetworkInfo
        }
    }
}

function New-PSWLoopbackListener {
    # Opens a TCP listener on 127.0.0.1 with a free port. Call .Stop() on the returned Listener when done.
    $listener = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    return [pscustomobject]@{ Listener = $listener; Port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port }
}

function Get-PSWClosedLoopbackPort {
    # A port on 127.0.0.1 that nothing is listening on (opened and closed again a moment ago).
    $probe = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback, 0)
    $probe.Start()
    $port = ([System.Net.IPEndPoint]$probe.LocalEndpoint).Port
    $probe.Stop()
    return $port
}
