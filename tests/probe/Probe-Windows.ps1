<#
    TEMPORARY DIAGNOSTIC PROBE (will be replaced by the real test suite).
    Captures how the CURRENT PowerSweep scripts and the Windows APIs they rely on behave on a real Windows machine,
    under Windows PowerShell 5.1 and PowerShell 7. It only talks to loopback (127.0.0.0/8) and to the local machine.
    This file is deliberately pure ASCII so Windows PowerShell 5.1 reads it correctly without a BOM.
#>
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

function Section([string]$name) { Write-Output ''; Write-Output ('=' * 16 + ' ' + $name + ' ' + '=' * 16) }
function Try-Block([string]$label, [scriptblock]$sb) {
    try {
        $r = (& $sb 2>&1 | Out-String -Width 400).TrimEnd()
        Write-Output ("[{0}]`n{1}" -f $label, $r)
    } catch {
        Write-Output ("[{0}] THREW: {1}" -f $label, $_.Exception.Message)
    }
}
function Get-OriginalFunctions([string]$file) {
    # Read explicitly as UTF-8 so this works on 5.1 as well; returns a scriptblock defining all top-level functions.
    $text = [IO.File]::ReadAllText((Join-Path $repo $file), [Text.Encoding]::UTF8)
    $t = $null; $e = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$t, [ref]$e)
    $funcs = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)
    [scriptblock]::Create((($funcs | ForEach-Object { $_.Extent.Text }) -join "`n`n"))
}
function Run-Child([string]$exe, [string]$arguments, [int]$timeoutSec = 25) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe; $psi.Arguments = $arguments
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.RedirectStandardInput = $true
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.StandardInput.Close()
    $outTask = $p.StandardOutput.ReadToEndAsync(); $errTask = $p.StandardError.ReadToEndAsync()
    $exited = $p.WaitForExit($timeoutSec * 1000)
    if (-not $exited) { try { $p.Kill() } catch { } }
    [void]$outTask.Wait(5000); [void]$errTask.Wait(5000)
    $code = $null; if ($exited) { $code = $p.ExitCode }
    [pscustomobject]@{ Exited = $exited; ExitCode = $code; StdOut = [string]$outTask.Result; StdErr = [string]$errTask.Result }
}
function Ms($sw) { [int]$sw.Elapsed.TotalMilliseconds }

# ---------------------------------------------------------------------------------------------------------------
Section 'ENV'
Try-Block 'env' {
    "PSVersion=$($PSVersionTable.PSVersion) Edition=$($PSVersionTable.PSEdition) CLR=$($PSVersionTable.CLRVersion)"
    "OS=$([Environment]::OSVersion.VersionString)"
    "ANSI code page (Encoding.Default)=$([Text.Encoding]::Default.WebName) / $([Text.Encoding]::Default.CodePage)"
    "Console.OutputEncoding=$([Console]::OutputEncoding.WebName) InputEncoding=$([Console]::InputEncoding.WebName)"
    "Host=$($Host.Name) UserInteractive=$([Environment]::UserInteractive) LanguageMode=$($ExecutionContext.SessionState.LanguageMode)"
    "IsOutputRedirected=$([Console]::IsOutputRedirected) IsInputRedirected=$([Console]::IsInputRedirected)"
    "RawUI.WindowSize=$($Host.UI.RawUI.WindowSize) BufferSize=$($Host.UI.RawUI.BufferSize)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    'Elevated=' + (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    "Culture=$((Get-Culture).Name) UICulture=$((Get-UICulture).Name) Cores=$([Environment]::ProcessorCount)"
    'Pester: ' + ((Get-Module -ListAvailable Pester | ForEach-Object { $_.Version.ToString() }) -join ', ')
}
Try-Block 'console-width'  { '[Console]::WindowWidth=' + [Console]::WindowWidth }
Try-Block 'clear-host'     { Clear-Host; 'Clear-Host OK' }
Try-Block 'flush-input'    { $Host.UI.RawUI.FlushInputBuffer(); 'FlushInputBuffer OK' }
Try-Block 'key-available'  { 'KeyAvailable=' + $Host.UI.RawUI.KeyAvailable }
Try-Block 'set-windowsize' { $Host.UI.RawUI.WindowSize = New-Object System.Management.Automation.Host.Size(120, 40); 'set WindowSize OK -> ' + $Host.UI.RawUI.WindowSize }

# ---------------------------------------------------------------------------------------------------------------
Section 'PARSE ORIGINAL FILES THE WAY THIS ENGINE READS THEM'
foreach ($f in 'powersweep.ps1', 'PowerSweeplite.ps1') {
    Try-Block "ParseFile $f" {
        $t = $null; $e = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $repo $f), [ref]$t, [ref]$e)
        "ParseFile errors: $($e.Count)"
        $e | Select-Object -First 3 | ForEach-Object { "   line $($_.Extent.StartLineNumber): $($_.Message)" }
    }
}
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    foreach ($f in 'powersweep.ps1', 'PowerSweeplite.ps1') {
        foreach ($exe in 'powershell.exe', 'pwsh.exe') {
            Try-Block "REAL RUN: $exe -NonInteractive -File $f (stdin closed, killed after 20s)" {
                $r = Run-Child $exe ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + (Join-Path $repo $f) + '"') 20
                "exited=$($r.Exited) exitcode=$($r.ExitCode) stdoutChars=$($r.StdOut.Length) stderrChars=$($r.StdErr.Length)"
                $all = ($r.StdOut + "`n" + $r.StdErr)
                'banner taglines in output: ' + ([regex]::Matches($all, 'PowerShell Network Discovery Tool by')).Count
                'first 14 non-empty lines:'
                ($all -split "`r?`n") | Where-Object { $_.Trim() } | Select-Object -First 14 | ForEach-Object { '   | ' + $(if ($_.Length -gt 150) { $_.Substring(0, 150) } else { $_ }) }
            }
        }
    }
}

# ---------------------------------------------------------------------------------------------------------------
Section 'IRM | IEX WITH AND WITHOUT A UTF-8 BOM (local loopback HTTP server)'
Try-Block 'irm-iex-bom' {
    $g = [string][char]0x2500 + [char]0x2502 + [char]0x250C
    $payloadText = "#requires -Version 5.1`n<# probe #>`n`$g = '" + $g + "'`n'IEX-RESULT codes=' + ((`$g.ToCharArray() | ForEach-Object { '{0:X4}' -f [int]`$_ }) -join ' ')`n"
    $noBom = (New-Object System.Text.UTF8Encoding($false)).GetBytes($payloadText)
    $withBom = [byte[]](0xEF, 0xBB, 0xBF) + $noBom
    $bodies = @{
        '/nobom-charset'   = @{ bytes = $noBom;   ctype = 'text/plain; charset=utf-8' }
        '/bom-charset'     = @{ bytes = $withBom; ctype = 'text/plain; charset=utf-8' }
        '/nobom-nocharset' = @{ bytes = $noBom;   ctype = 'text/plain' }
        '/bom-nocharset'   = @{ bytes = $withBom; ctype = 'text/plain' }
    }
    $probe = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0); $probe.Start(); $port = $probe.LocalEndpoint.Port; $probe.Stop()
    $server = [powershell]::Create().AddScript({
        param($port, $bodies)
        $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $port); $l.Start()
        for ($i = 0; $i -lt 8; $i++) {
            $waited = 0
            while (-not $l.Pending() -and $waited -lt 30000) { Start-Sleep -Milliseconds 25; $waited += 25 }
            if (-not $l.Pending()) { break }
            $c = $l.AcceptTcpClient(); $s = $c.GetStream()
            $buf = New-Object byte[] 4096; $n = $s.Read($buf, 0, 4096)
            $path = (([Text.Encoding]::ASCII.GetString($buf, 0, $n)) -split ' ')[1]
            $b = $bodies[$path]
            if ($b) { $hdr = "HTTP/1.1 200 OK`r`nContent-Type: $($b.ctype)`r`nContent-Length: $($b.bytes.Length)`r`nConnection: close`r`n`r`n" }
            else { $hdr = "HTTP/1.1 404 Not Found`r`nContent-Length: 0`r`nConnection: close`r`n`r`n" }
            $hb = [Text.Encoding]::ASCII.GetBytes($hdr); $s.Write($hb, 0, $hb.Length)
            if ($b) { $s.Write($b.bytes, 0, $b.bytes.Length) }
            $s.Flush(); Start-Sleep -Milliseconds 50; $c.Close()
        }
        $l.Stop()
    }).AddArgument($port).AddArgument($bodies)
    $h = $server.BeginInvoke(); Start-Sleep -Milliseconds 400
    foreach ($p in '/nobom-charset', '/bom-charset', '/nobom-nocharset', '/bom-nocharset') {
        try {
            $s = Invoke-RestMethod -Uri "http://127.0.0.1:$port$p" -UseBasicParsing
            $line = "$p : type=$($s.GetType().Name) length=$($s.Length) firstCharCode=0x$('{0:X4}' -f [int][char]$s[0])"
            $out = ''
            try { $out = (Invoke-Expression $s 2>&1 | Out-String).Trim() } catch { $out = 'IEX THREW: ' + $_.Exception.Message }
            $line + ' => ' + ($out -replace "`r?`n", ' / ')
        } catch { "$p : REQUEST FAILED: $($_.Exception.Message)" }
    }
    $server.Stop(); $server.Dispose()
}

# ---------------------------------------------------------------------------------------------------------------
Section 'TIMINGS'
Try-Block 'sleep granularity' {
    $sw = [Diagnostics.Stopwatch]::StartNew(); for ($i = 0; $i -lt 118; $i++) { Start-Sleep -Milliseconds 5 }; "118 x Start-Sleep -Milliseconds 5  = $(Ms $sw) ms (nominal 590)"
    $sw.Restart(); for ($i = 0; $i -lt 9; $i++) { Start-Sleep -Milliseconds 50 }; "  9 x Start-Sleep -Milliseconds 50 = $(Ms $sw) ms (nominal 450)"
    $sw.Restart(); for ($i = 0; $i -lt 50; $i++) { Start-Sleep -Milliseconds 20 }; " 50 x Start-Sleep -Milliseconds 20 = $(Ms $sw) ms (nominal 1000)"
}
. (Get-OriginalFunctions 'powersweep.ps1')
Try-Block 'original full Show-AnimatedBanner real duration' {
    $sw = [Diagnostics.Stopwatch]::StartNew(); Show-AnimatedBanner 6>$null; "Show-AnimatedBanner took $(Ms $sw) ms (x3 at launch, x1 per menu redraw)"
}
Try-Block 'Get-NetIPConfiguration timing' {
    $sw = [Diagnostics.Stopwatch]::StartNew(); $c = Get-NetIPConfiguration; "first call $(Ms $sw) ms"
    $sw.Restart(); $c = Get-NetIPConfiguration; "second call $(Ms $sw) ms"
    $c | Where-Object { $_.IPv4DefaultGateway } | ForEach-Object { "   alias=$($_.InterfaceAlias) ip=$(@($_.IPv4Address.IPAddress) -join ',')/$(@($_.IPv4Address.PrefixLength) -join ',') gw=$(@($_.IPv4DefaultGateway.NextHop) -join ',') status=$($_.NetAdapter.Status)" }
}
Try-Block 'Get-CimInstance Win32_NetworkAdapterConfiguration timing' {
    $sw = [Diagnostics.Stopwatch]::StartNew(); $x = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration; "took $(Ms $sw) ms ($(@($x).Count) instances)"
}
Try-Block 'original Get-LocalNetworkInfo timing' {
    $sw = [Diagnostics.Stopwatch]::StartNew(); $ni = Get-LocalNetworkInfo 6>$null; "took $(Ms $sw) ms -> First=$($ni.FirstIP) Last=$($ni.LastIP) Gateway=$($ni.Gateway)"
}
Try-Block '.NET NetworkInterface enumeration' {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    foreach ($ni in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        $p = $ni.GetIPProperties()
        "name=$($ni.Name) | type=$($ni.NetworkInterfaceType) | status=$($ni.OperationalStatus) | mac=$($ni.GetPhysicalAddress()) | desc=$($ni.Description)"
        foreach ($a in @($p.UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork })) {
            "     ip=$($a.Address) mask=$($a.IPv4Mask) prefix=$($a.PrefixLength)"
        }
        '     gw=' + ((@($p.GatewayAddresses) | ForEach-Object { $_.Address.ToString() }) -join ',') + ' dns=' + ((@($p.DnsAddresses) | ForEach-Object { $_.ToString() }) -join ',') + ' dhcp=' + ((@($p.DhcpServerAddresses) | ForEach-Object { $_.ToString() }) -join ',')
    }
    "enumeration took $(Ms $sw) ms"
}
Try-Block 'udp connect trick (no packet is sent)' {
    $s = New-Object System.Net.Sockets.Socket([System.Net.Sockets.AddressFamily]::InterNetwork, [System.Net.Sockets.SocketType]::Dgram, [System.Net.Sockets.ProtocolType]::Udp)
    $s.Connect('192.0.2.1', 9); 'primary local endpoint=' + $s.LocalEndPoint; $s.Close()
}
Try-Block 'arp -a' {
    $sw = [Diagnostics.Stopwatch]::StartNew(); $o = arp -a; "took $(Ms $sw) ms; lines=$(@($o).Count)"
    $i = 0; foreach ($l in @($o) | Select-Object -First 16) { '{0,2}|{1}|' -f $i, $l; $i++ }
}
Try-Block 'Get-NetNeighbor' {
    $sw = [Diagnostics.Stopwatch]::StartNew(); $n = Get-NetNeighbor -AddressFamily IPv4; "first call $(Ms $sw) ms count=$(@($n).Count)"
    $sw.Restart(); $n = Get-NetNeighbor -AddressFamily IPv4; "second call $(Ms $sw) ms"
    @($n) | Select-Object -First 12 | ForEach-Object { "   ip=$($_.IPAddress) mac=[$($_.LinkLayerAddress)] state=$($_.State) ($($_.State.GetType().FullName)) if=$($_.InterfaceAlias)" }
    'distinct states: ' + ((@($n) | ForEach-Object { "$($_.State)" } | Sort-Object -Unique) -join ', ')
}
Try-Block 'runspace pool spin-up' {
    $pool = [runspacefactory]::CreateRunspacePool(1, 50); $sw = [Diagnostics.Stopwatch]::StartNew(); $pool.Open(); "pool.Open $(Ms $sw) ms"
    $jobs = @(); $sw.Restart()
    for ($i = 0; $i -lt 50; $i++) { $ps = [powershell]::Create().AddScript({ Start-Sleep -Milliseconds 300; 1 }); $ps.RunspacePool = $pool; $jobs += [pscustomobject]@{ ps = $ps; h = $ps.BeginInvoke() } }
    foreach ($j in $jobs) { [void]$j.ps.EndInvoke($j.h); $j.ps.Dispose() }
    "50 concurrent 300 ms sleeps finished after $(Ms $sw) ms (ideal 300; the excess is runspace creation)"
    $ps = [powershell]::Create().AddScript({ $s = [Diagnostics.Stopwatch]::StartNew(); $null = Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue; [int]$s.Elapsed.TotalMilliseconds }); $ps.RunspacePool = $pool
    'Get-NetNeighbor inside a pooled runspace (includes module autoload) ms=' + ($ps.Invoke() -join ','); $ps.Dispose(); $pool.Close()
}

# ---------------------------------------------------------------------------------------------------------------
Section 'ORIGINAL SCAN ENGINE ON LOOPBACK'
Try-Block 'full Scan-Network 127.0.0.1-127.0.0.4, ports+shares on' {
    $work = Join-Path $env:TEMP ('pswprobe_' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $work | Out-Null; Push-Location $work
    $Global:NetworkInfo = @{ Gateway = '127.0.0.250' }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = Scan-Network -StartIP 127.0.0.1 -EndIP 127.0.0.4 -TimeoutMilliseconds 300 -MaxThreads 50 -ScanPorts $true -DiscoverShares $true -ExportResults $false 6>$null
    "took $(Ms $sw) ms; objects returned=$(@($r).Count)"
    @($r) | Group-Object { $_.GetType().FullName } | ForEach-Object { "   $($_.Count) x $($_.Name)" }
    @($r) | Where-Object { $_.PSObject.Properties['IPAddress'] -and $_.IPAddress } | Select-Object -First 2 | ForEach-Object { "   RESULT: ip=$($_.IPAddress) host=$($_.Hostname) mac=$($_.MAC) rt=$($_.ResponseTime) type=$($_.DeviceType) ports=[$($_.OpenPorts)] shares=[$($_.Shares)]" }
    'files created in the working directory: ' + ((Get-ChildItem -Force | ForEach-Object { $_.Name }) -join ',')
    Pop-Location; Remove-Item -Recurse -Force $work
}
Try-Block 'full Scan-Network 127.0.0.1-127.0.0.64, ping only (time to completion)' {
    $work = Join-Path $env:TEMP ('pswprobe_' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $work | Out-Null; Push-Location $work
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = Scan-Network -StartIP 127.0.0.1 -EndIP 127.0.0.64 -TimeoutMilliseconds 300 -MaxThreads 50 -ScanPorts $false -DiscoverShares $false -ExportResults $false 6>$null
    "took $(Ms $sw) ms for 64 live loopback addresses; real results=$(@(@($r) | Where-Object { $_.PSObject.Properties['IPAddress'] }).Count)"
    Pop-Location; Remove-Item -Recurse -Force $work
}
Try-Block 'lite Scan-Network 127.0.0.1-127.0.0.16' {
    & {
        . (Get-OriginalFunctions 'PowerSweeplite.ps1')
        $work = Join-Path $env:TEMP ('pswprobe_' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $work | Out-Null; Push-Location $work
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $r = Scan-Network -StartIP 127.0.0.1 -EndIP 127.0.0.16 -TimeoutMilliseconds 300 -MaxThreads 50 6>$null 2>&1
        "took $(Ms $sw) ms; objects returned=$(@($r).Count)"
        @($r) | Group-Object { $_.GetType().FullName } | ForEach-Object { "   $($_.Count) x $($_.Name)" }
        'files created in the working directory: ' + ((Get-ChildItem -Force | ForEach-Object { $_.Name }) -join ',')
        Pop-Location; Remove-Item -Recurse -Force $work
    }
}

# ---------------------------------------------------------------------------------------------------------------
Section 'NET VIEW OUTPUT FORMAT (temporary local shares, removed afterwards)'
Try-Block 'net view' {
    $dir = Join-Path $env:TEMP 'pswprobe_share'; New-Item -ItemType Directory -Force -Path $dir | Out-Null
    cmd /c ('net share PSWProbe="' + $dir + '" /GRANT:Everyone,READ 2>&1') | ForEach-Object { "   share1: $_" }
    cmd /c ('net share "PSW Probe Two"="' + $dir + '" 2>&1') | ForEach-Object { "   share2: $_" }
    foreach ($cmdline in 'net view \\127.0.0.1', 'net view \\127.0.0.1 /all', 'net view 127.0.0.1', ('net view \\' + $env:COMPUTERNAME)) {
        $sw = [Diagnostics.Stopwatch]::StartNew(); $o = cmd /c ($cmdline + ' 2>&1'); $code = $LASTEXITCODE
        "--- $cmdline   (exit=$code, $(Ms $sw) ms)"
        $i = 0; foreach ($l in @($o)) { '{0,2}|{1}|' -f $i, $l; $i++ }
        'original pattern "^\\.*" matches: ' + @(@($o) | Select-String -Pattern "^\\.*").Count
    }
    cmd /c 'net share PSWProbe /delete /y 2>&1' | Out-Null; cmd /c 'net share "PSW Probe Two" /delete /y 2>&1' | Out-Null
    Remove-Item -Recurse -Force $dir
    'local SMB shares: ' + ((Get-SmbShare | ForEach-Object { $_.Name }) -join ', ')
}

# ---------------------------------------------------------------------------------------------------------------
Section 'LANGUAGE SEMANTICS'
Try-Block 'semantics' {
    $one = [pscustomobject]@{ a = 1 }
    "single pscustomobject .Count=[$($one.Count)]  @(x).Count=[$(@($one).Count)]  `$null.Count=[$($null.Count)]  'str'.Count=[$('str'.Count)]"
    $a = [uint32]5; $b = [uint32]10; $d = $a - $b; "uint32 5 - uint32 10 = $d ($($d.GetType().Name))"
    $m = [uint32]::MaxValue; $n = $m + 1; "uint32 max + 1 = $n ($($n.GetType().Name))"
    $s = [uint32]::MaxValue -shl 8; "uint32 max -shl 8 = $s ($($s.GetType().Name))"
    $s0 = [uint32]::MaxValue -shl 32; "uint32 max -shl 32 = $s0 ($($s0.GetType().Name))"
    try { $u = [uint32]::MaxValue; $u++; "uint32 max ++ = $u ($($u.GetType().Name))" } catch { "uint32 max ++ THREW: $($_.Exception.Message)" }
    "[int]2.5=$([int]2.5) [int]3.5=$([int]3.5) PadRight(2.5)=[$(''.PadRight(2.5, 'x'))] PadRight(3.5)=[$(''.PadRight(3.5, 'x'))]"
    foreach ($t in '1', '192.168.1', '192.168.1.300', '::1', '192.168.001.010', ' 192.168.1.1', '192.168.1.1 ', '192.168.1.1.') {
        $ip = $null; $ok = [System.Net.IPAddress]::TryParse($t, [ref]$ip); "TryParse('$t') = $ok -> $ip"
    }
    $j = '{"Ports":[80,443],"Timeout":300,"Flag":true}' | ConvertFrom-Json
    "ConvertFrom-Json: Timeout is $($j.Timeout.GetType().Name); Ports is $($j.Ports.GetType().Name) of $($j.Ports[0].GetType().Name)"
    $h = @{ 80 = 'HTTP' }; "hashtable with Int32 key 80: ContainsKey(json port)=$($h.ContainsKey($j.Ports[0]))  ContainsKey([int]json port)=$($h.ContainsKey([int]$j.Ports[0]))"
    "Desktop known folder=[$([Environment]::GetFolderPath('Desktop'))]  USERPROFILE\Desktop exists=$(Test-Path (Join-Path $env:USERPROFILE 'Desktop'))"
    $tmp = Join-Path $env:TEMP 'pswprobe_enc.txt'; 'x' | Out-File -FilePath $tmp -Encoding UTF8; 'Out-File -Encoding UTF8 first bytes: ' + ((([IO.File]::ReadAllBytes($tmp) | Select-Object -First 3) | ForEach-Object { '{0:X2}' -f $_ }) -join ' '); Remove-Item $tmp
}

# ---------------------------------------------------------------------------------------------------------------
Section 'NETWORK API BEHAVIOUR ON WINDOWS (loopback only)'
Try-Block 'ping sync' {
    $p = New-Object System.Net.NetworkInformation.Ping
    foreach ($ip in '127.0.0.1', '127.0.0.2', '127.1.2.3') { $r = $p.Send($ip, 300); "$ip -> $($r.Status) $($r.RoundtripTime) ms" }
    $p.Dispose()
}
Try-Block 'async ping sweep 127.0.0.1-127.0.0.200, at most 64 in flight' {
    'SendPingAsync overloads: ' + @([System.Net.NetworkInformation.Ping].GetMethods() | Where-Object { $_.Name -eq 'SendPingAsync' }).Count
    $sw = [Diagnostics.Stopwatch]::StartNew(); $pending = New-Object System.Collections.ArrayList; $alive = 0; $next = 1; $faulted = 0
    while ($next -le 200 -or $pending.Count -gt 0) {
        while ($next -le 200 -and $pending.Count -lt 64) {
            $pg = New-Object System.Net.NetworkInformation.Ping
            $t = $pg.SendPingAsync([System.Net.IPAddress]::Parse("127.0.0.$next"), 300)
            [void]$pending.Add(@($pg, $t)); $next++
        }
        for ($i = $pending.Count - 1; $i -ge 0; $i--) {
            $e = $pending[$i]
            if ($e[1].IsCompleted) {
                if ($e[1].Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) { if ($e[1].Result.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) { $alive++ } } else { $faulted++ }
                $e[0].Dispose(); $pending.RemoveAt($i)
            }
        }
        Start-Sleep -Milliseconds 10
    }
    "alive=$alive faulted=$faulted of 200 in $(Ms $sw) ms"
}
Try-Block 'tcp connect timings' {
    $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0); $l.Start(); $open = $l.LocalEndpoint.Port
    $l2 = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0); $l2.Start(); $closed = $l2.LocalEndpoint.Port; $l2.Stop()
    foreach ($case in @(@('open', $open), @('closed', $closed))) {
        $c = New-Object System.Net.Sockets.TcpClient; $sw = [Diagnostics.Stopwatch]::StartNew()
        $t = $c.ConnectAsync('127.0.0.1', $case[1]); $done = $false
        try { $done = $t.Wait(4000) } catch { $done = $true }
        "ConnectAsync to $($case[0]) port: completed=$done status=$($t.Status) connected=$($c.Connected) after $(Ms $sw) ms"
        $c.Close()
    }
    $c = New-Object System.Net.Sockets.TcpClient; $sw = [Diagnostics.Stopwatch]::StartNew()
    $ar = $c.BeginConnect('127.0.0.1', $closed, $null, $null); $w = $ar.AsyncWaitHandle.WaitOne(200, $false)
    "original-style probe of a closed port: signaled=$w connected=$($c.Connected) after $(Ms $sw) ms (the original then never closes this client)"
    $c.Close(); $l.Stop()
}
Try-Block 'dns reverse lookups' {
    foreach ($ip in '127.0.0.1', '127.0.0.2') {
        $sw = [Diagnostics.Stopwatch]::StartNew(); $h = ''
        try { $h = [System.Net.Dns]::GetHostEntry($ip).HostName } catch { $h = 'ERR ' + $_.Exception.InnerException.Message }
        "GetHostEntry($ip) = $h  ($(Ms $sw) ms)"
    }
    'GetHostEntryAsync(string) exists: ' + ($null -ne [System.Net.Dns].GetMethod('GetHostEntryAsync', [type[]]@([string])))
}

Section 'PROBE COMPLETE'
exit 0
