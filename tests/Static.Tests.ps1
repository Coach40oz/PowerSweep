# Checks on the two published script files. Nothing here touches the network; only the last group starts them, to quit at once.
# These rules exist because each one was a real defect in an earlier version (see the comments on the tests).

BeforeDiscovery {
    $script:Targets = @(
        @{ Name = 'powersweep.ps1'; Key = 'full'; Entry = 'Start-PowerSweep'; Call = 'Start-PowerSweep $args[0]'; BlockArguments = '$args'; MaxLines = 3600 }
        @{ Name = 'PowerSweeplite.ps1'; Key = 'lite'; Entry = 'Start-PowerSweepLite'; Call = 'Start-PowerSweepLite'; BlockArguments = ''; MaxLines = 1800 }
    )
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')

    function Get-EnclosingFunctionName {
        # Name of the top-most function a syntax node lives in ('' when it is at script level).
        param($Node)
        $name = ''
        $parent = $Node.Parent
        while ($null -ne $parent) {
            if ($parent -is [System.Management.Automation.Language.FunctionDefinitionAst]) { $name = $parent.Name }
            $parent = $parent.Parent
        }
        return $name
    }
}

Describe 'Source file <Name>' -ForEach $script:Targets {
    BeforeAll {
        $path = Get-PSWScriptPath -Script $Key
        $bytes = [System.IO.File]::ReadAllBytes($path)
        $text = [System.IO.File]::ReadAllText($path)
        $ast = Get-PSWScriptAst -Path $path
        $body = Get-PSWScriptBody -Ast $ast
        $functions = @($body.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] })
    }

    It 'is pure ASCII with no byte order mark' {
        # A BOM-less UTF-8 file is read as ANSI by Windows PowerShell 5.1 (box characters became parse errors),
        # and a BOM breaks "irm ... | iex" because the mark survives the download. ASCII is safe in every case.
        $firstBad = -1
        for ($i = 0; $i -lt $bytes.Length; $i++) { if ($bytes[$i] -gt 127) { $firstBad = $i; break } }
        $line = 0
        if ($firstBad -ge 0) { $line = @($text.Substring(0, [math]::Min($firstBad, $text.Length)).Split("`n")).Count }
        $firstBad | Should -Be -1 -Because "byte $firstBad (around line $line) is not ASCII; build such characters at runtime with [char]0x...."
    }

    It 'uses LF line endings' {
        $text.Contains("`r") | Should -BeFalse
    }

    It 'still parses when decoded as Windows-1252 (how Windows PowerShell 5.1 reads a file without a byte order mark)' {
        # In that code page the UTF-8 bytes of box-drawing characters contain curly quotes, which PowerShell treats as
        # string delimiters: the old scripts produced dozens of parse errors on a default Windows PowerShell 5.1.
        $ansi = $null
        try { $ansi = [System.Text.Encoding]::GetEncoding(1252) } catch { $ansi = $null }
        if ($null -eq $ansi) {
            Set-ItResult -Skipped -Because 'code page 1252 is not available on this platform'
            return
        }
        $ansiText = $ansi.GetString($bytes)
        $tokens = $null
        $errors = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput($ansiText, [ref]$tokens, [ref]$errors)
        $errors.Count | Should -Be 0
    }

    It 'declares PowerShell 5.1 as its minimum and does not demand elevation' {
        # Nothing the tool does needs administrator rights; the old hard requirement only stopped people from running it.
        $ast.ScriptRequirements | Should -Not -BeNullOrEmpty
        $ast.ScriptRequirements.RequiredPSVersion | Should -Be ([version]'5.1')
        $ast.ScriptRequirements.IsElevationRequired | Should -BeFalse
        $text | Should -Not -Match 'RunAsAdministrator'
    }

    It 'calls exit only in Exit-PSWRun, behind its check, and Lite never does' {
        # Started with "irm ... | iex" the script runs inside the user's own shell: exit would close their window. The one
        # exception hands the exit code of an unattended run over, and only where the process ends anyway.
        $exits = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ExitStatementAst] }, $true))
        $expected = @(0, 1)[[int]($Key -eq 'full')]
        $exits.Count | Should -Be $expected -Because ('exit found at line(s) ' + (($exits | ForEach-Object { $_.Extent.StartLineNumber }) -join ', '))
        if ($expected -eq 0) { return }
        Get-EnclosingFunctionName $exits[0] | Should -BeExactly 'Exit-PSWRun'
        $function = @($functions | Where-Object { $_.Name -eq 'Exit-PSWRun' })[0]
        # The whole body, so that no part of the check can get lost unnoticed.
        $code = @($function.Body.EndBlock.Statements | ForEach-Object { $_.Extent.Text })
        $code.Count | Should -Be 4
        $code[0] | Should -BeExactly '$isLast = $false'
        foreach ($part in "(`$Host.Name -eq 'ConsoleHost') -and (`$NestedPromptLevel -eq 0) -and ", '(Test-PSWOneCommandProcess -ProcessArguments ([System.Environment]::GetCommandLineArgs())) -and (Test-PSWLastStatement)', 'catch { $isLast = $false }') { $code[1].Contains($part) | Should -BeTrue -Because $part }
        $code[2] | Should -BeExactly 'if ($isLast) { exit $Code }'
        $code[3] | Should -BeExactly '$global:LASTEXITCODE = $Code'
    }

    It 'keeps no state in the global scope (LASTEXITCODE, set in Exit-PSWRun, is what callers read)' {
        $globals = @($ast.FindAll({ param($n) ($n -is [System.Management.Automation.Language.VariableExpressionAst]) -and $n.VariablePath.IsGlobal }, $true))
        $globals = @($globals | Where-Object { -not (($Key -eq 'full') -and ($_.VariablePath.UserPath -ceq 'global:LASTEXITCODE') -and ((Get-EnclosingFunctionName $_) -ceq 'Exit-PSWRun')) })
        $globals.Count | Should -Be 0 -Because ('global variable used at line(s) ' + (($globals | ForEach-Object { $_.Extent.StartLineNumber }) -join ', '))
        @($functions | Where-Object { $_.Name -match '^global:' }).Count | Should -Be 0
    }

    It 'is one "& { }" block that holds function definitions, followed by one call: <Call>' {
        # The block keeps the functions out of the session that ran "irm ... | iex". The tests load the functions from it
        # and rely on nothing running at load time except the entry call.
        foreach ($part in $ast, $body) {
            $part.ParamBlock | Should -BeNullOrEmpty
            $part.BeginBlock | Should -BeNullOrEmpty
            $part.ProcessBlock | Should -BeNullOrEmpty
        }
        @($ast.EndBlock.Statements).Count | Should -Be 1
        # Behind the block of the full script stands $args and nothing else. The block hands that list to the entry function
        # as it is. A param() block instead would leave its variables in the session of the user.
        $pipeline = $ast.EndBlock.Statements[0].PipelineElements
        @($pipeline).Count | Should -Be 1
        "$($pipeline[0].InvocationOperator)" | Should -Be 'Ampersand'
        (@($pipeline[0].CommandElements | Select-Object -Skip 1 | ForEach-Object { $_.Extent.Text }) -join ' ') | Should -BeExactly $BlockArguments
        @($pipeline[0].Redirections).Count | Should -Be 0
        $body | Should -Not -Be $ast
        $statements = @($body.EndBlock.Statements)
        $other = @($statements | Where-Object { $_ -isnot [System.Management.Automation.Language.FunctionDefinitionAst] })
        $other.Count | Should -Be 1 -Because ('unexpected top-level statement(s) at line(s) ' + (($other | ForEach-Object { $_.Extent.StartLineNumber }) -join ', '))
        $other[0].Extent.Text.Trim() | Should -BeExactly $Call
        $statements[$statements.Count - 1] | Should -Be $other[0]
        @($functions | Where-Object { $_.Name -eq $Entry }).Count | Should -Be 1
    }

    It 'names every function Verb-PSWNoun with an approved verb' {
        # A name of its own never hides a command of the session, such as a Show-Menu from the user's profile.
        $approved = @(Get-Verb | ForEach-Object { $_.Verb })
        $bad = @()
        foreach ($f in $functions) {
            if ($f.Name -eq $Entry) { continue }
            if ($f.Name -notmatch '^(?<verb>[A-Za-z]+)-PSW[A-Za-z0-9]+$') { $bad += $f.Name; continue }
            if ($approved -notcontains $Matches['verb']) { $bad += $f.Name }
        }
        ($bad -join ', ') | Should -BeNullOrEmpty
    }

    It 'defines each function once' {
        $duplicates = @($functions | Group-Object Name | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
        ($duplicates -join ', ') | Should -BeNullOrEmpty
    }

    It 'only pauses inside the one-time banner' {
        # Cosmetic sleeps were the "lag": about 3 s at launch and 1-2 s after most key presses.
        $sleeps = @($ast.FindAll({ param($n) ($n -is [System.Management.Automation.Language.CommandAst]) -and ($n.GetCommandName() -eq 'Start-Sleep') }, $true))
        $outside = @($sleeps | Where-Object { (Get-EnclosingFunctionName $_) -ne 'Show-PSWBanner' })
        $outside.Count | Should -Be 0 -Because ('Start-Sleep found at line(s) ' + (($outside | ForEach-Object { $_.Extent.StartLineNumber }) -join ', '))
    }

    It 'does not branch on $IsWindows / $IsLinux / $IsMacOS' {
        # Those variables do not exist on Windows PowerShell 5.1 (they read as $null there). Use Test-PSWWindows.
        $uses = @($ast.FindAll({ param($n) ($n -is [System.Management.Automation.Language.VariableExpressionAst]) -and ($n.VariablePath.UserPath -match '^(IsWindows|IsLinux|IsMacOS|IsCoreCLR)$') }, $true))
        $uses.Count | Should -Be 0
    }

    It 'does not use redirection operators' {
        # "if ($a - $b > 10000)" silently created a file named 10000 instead of comparing. Nothing here needs redirection.
        $redirections = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FileRedirectionAst] }, $true))
        $redirections.Count | Should -Be 0 -Because ('redirection at line(s) ' + (($redirections | ForEach-Object { $_.Extent.StartLineNumber }) -join ', '))
    }

    It 'sends traffic only from the wire functions' {
        # Everything that touches the network goes through a handful of functions the tests can guard and simulate.
        $allowed = @($global:PSWWireFunctions) + @('Get-PSWPreferredSourceAddress', 'Get-PSWNeighborTable', 'Get-PSWInterfaceCandidate')
        $networkType = 'System\.Net\.Sockets|NetworkInformation\.Ping|System\.Net\.Dns\b|Net\.WebClient|Diagnostics\.Process\b'
        $networkCommand = '^(Test-Connection|Test-NetConnection|Resolve-DnsName|Invoke-WebRequest|Invoke-RestMethod|Start-Process|Start-Job|net|net\.exe|ping|ping\.exe|nbtstat|nbtstat\.exe|arp|arp\.exe|ip|nslookup|nslookup\.exe)$'
        $offenders = @()
        foreach ($node in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.TypeExpressionAst] -or $n -is [System.Management.Automation.Language.TypeConstraintAst] }, $true)) {
            if ($node.TypeName.FullName -match $networkType) {
                $owner = Get-EnclosingFunctionName $node
                if ($allowed -notcontains $owner) { $offenders += ('{0} (line {1}, in {2})' -f $node.TypeName.FullName, $node.Extent.StartLineNumber, $owner) }
            }
        }
        foreach ($node in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
            $commandName = $node.GetCommandName()
            if ($commandName -and ($commandName -match $networkCommand)) {
                $owner = Get-EnclosingFunctionName $node
                if ($allowed -notcontains $owner) { $offenders += ('{0} (line {1}, in {2})' -f $commandName, $node.Extent.StartLineNumber, $owner) }
            }
            if ($commandName -eq 'New-Object' -and $node.Extent.Text -match $networkType) {
                $owner = Get-EnclosingFunctionName $node
                if ($allowed -notcontains $owner) { $offenders += ('{0} (line {1}, in {2})' -f $node.Extent.Text, $node.Extent.StartLineNumber, $owner) }
            }
        }
        ($offenders -join '; ') | Should -BeNullOrEmpty
    }

    It 'keeps no script-scope state' {
        # Under "irm | iex" a script-scope variable becomes a variable of the user's session.
        $names = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] -and $n.VariablePath.IsScript }, $true) | ForEach-Object { $_.VariablePath.UserPath } | Sort-Object -Unique)
        ($names -join ', ') | Should -BeNullOrEmpty
    }

    It 'stays within <MaxLines> lines' {
        @($text.Split("`n")).Count | Should -BeLessOrEqual $MaxLines
    }

    It 'passes the Windows PowerShell 5.1 and PowerShell 7 compatibility analyzer' {
        if (-not (Get-Module -ListAvailable -Name PSScriptAnalyzer)) {
            Set-ItResult -Skipped -Because 'PSScriptAnalyzer is not installed'
            return
        }
        $settings = Join-Path $PSScriptRoot 'PSScriptAnalyzerSettings.Compat.psd1'
        $issues = @(Invoke-ScriptAnalyzer -Path $path -Settings $settings)
        $report = ($issues | Select-Object -First 15 | ForEach-Object { 'line {0}: {1}' -f $_.Line, $_.Message }) -join "`n"
        $report | Should -BeNullOrEmpty
    }
}

Describe 'Shared core' {
    BeforeAll {
        $coreFull = Get-PSWCoreRegionText -Script full
        $coreLite = Get-PSWCoreRegionText -Script lite
    }

    It 'is byte-identical in powersweep.ps1 and PowerSweeplite.ps1' {
        # The two scripts share their engine. A fix made in one file and not the other is a bug waiting to happen.
        if ($coreFull -cne $coreLite) {
            $a = $coreFull.Split("`n")
            $b = $coreLite.Split("`n")
            $at = 0
            while ($at -lt $a.Count -and $at -lt $b.Count -and $a[$at] -ceq $b[$at]) { $at++ }
            $because = "the core regions differ from their line $($at + 1) on"
            $coreFull -ceq $coreLite | Should -BeTrue -Because $because
        }
        $coreFull.Length | Should -BeGreaterThan 1000
    }

    It 'does not depend on anything outside the core' {
        $coreNames = @(Get-PSWFunctionDefinition -Script core | ForEach-Object { $_.Name })
        $tokens = $null
        $errors = $null
        $coreAst = [System.Management.Automation.Language.Parser]::ParseInput($coreFull, [ref]$tokens, [ref]$errors)
        $errors.Count | Should -Be 0
        $missing = @()
        foreach ($node in $coreAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
            $commandName = $node.GetCommandName()
            if ($commandName -and ($commandName -match '-PSW|^Start-PowerSweep') -and ($coreNames -notcontains $commandName)) { $missing += $commandName }
        }
        (@($missing | Sort-Object -Unique) -join ', ') | Should -BeNullOrEmpty
    }
}

Describe 'Started with Invoke-Expression, <Name>' -ForEach $script:Targets {
    It 'leaves no function and no variable behind and ends without an error' {
        # The way "irm ... | iex" runs it, in a shell of its own. The answer Q ends it at the first prompt.
        $file = Join-Path $TestDrive "session-$Key.ps1"
        [System.IO.File]::WriteAllText($file, @'
param([string]$Path)
function Get-Snapshot {
    Get-ChildItem function: | ForEach-Object { $_.Name }
    Get-Variable -Scope 1 | Where-Object { $_.Name -notmatch '^(before|after|_|\?|\^|\$|Error|Matches|PSItem|StackTrace|LASTEXITCODE|foreach|switch)$' } | ForEach-Object { '$' + $_.Name }
}
$before = @(Get-Snapshot)
Invoke-Expression ([System.IO.File]::ReadAllText($Path))
$after = @(Get-Snapshot)
"LEFT=$(@($after | Where-Object { $before -notcontains $_ }) -join ',')"
"ERRORS=$($Error.Count)"
'@)
        $shell = (Get-Process -Id $PID).Path
        $lines = @('Q' | & $shell -NoProfile -File $file (Get-PSWScriptPath -Script $Key) | ForEach-Object { "$_" })
        $lines | Should -Contain 'Goodbye.'
        $lines | Should -Contain 'LEFT='
        $lines | Should -Contain 'ERRORS=0'
    }
}

Describe 'README.md' {
    It 'names the version of both scripts, and the release tag of that version' {
        # The address with a tag only works for a tag that exists: the release of a version is named v<version>.0.
        $readme = [System.IO.File]::ReadAllText((Join-Path $global:PSWTestRepoRoot 'README.md'))
        $full = [regex]::Match([System.IO.File]::ReadAllText((Get-PSWScriptPath -Script full)), '(?m)^\s*Version:\s+(\d+\.\d+)\s*$').Groups[1].Value
        $lite = [regex]::Match([System.IO.File]::ReadAllText((Get-PSWScriptPath -Script lite)), '(?m)^\s*Version:\s+(\d+\.\d+) \(Lite\)\s*$').Groups[1].Value
        $full | Should -Match '^\d+\.\d+$'
        $lite | Should -Match '^\d+\.\d+$'
        $readme | Should -Match ('(?m)^# PowerSweep ' + [regex]::Escape($full) + '$')
        $readme | Should -Match ([regex]::Escape("| PowerSweep $full | PowerSweep Lite $lite |"))
        $tags = @([regex]::Matches($readme, 'PowerSweep/(v\d+\.\d+\.\d+)/|`(v\d+\.\d+\.\d+)`') | ForEach-Object { $_.Groups[1].Value + $_.Groups[2].Value } | Sort-Object -Unique)
        $tags | Should -Be @("v$full.0")
    }
}
