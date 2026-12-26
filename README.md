# PowerSweep 5.1

PowerSweep finds the devices on an IPv4 network from a PowerShell window: names, MAC addresses, device types, open ports, shared folders and risky services. It exports CSV and JSON and shows what changed since an earlier scan.

There are two scripts, and each works on its own:

| | PowerSweep 5.1 | PowerSweep Lite 2.1 |
|---|---|---|
| Finds devices, names, MAC addresses, device types | Yes | Yes |
| Open ports, shared folders, vulnerabilities | Yes | No |
| Export, filter, compare, saved settings | Yes | No |
| Unattended runs for RMM tools and scheduled tasks | Yes | No |

```powershell
irm https://raw.githubusercontent.com/Coach40oz/PowerSweep/main/powersweep.ps1 | iex
```

## 🔆 What's New in Version 5.1 (and Lite 2.1)

- **Runs unattended**: `-NoMenu` with parameters, for RMM tools and scheduled tasks. No prompts, plain output and an exit code. See [Unattended use](#unattended-use-rmm-or-scheduled-task)
- **Watches for changes**: `-Compare Latest -AlertOnChange` compares with the previous report and returns exit code 2 when something changed
- **Start with your own settings**: the same parameters without `-NoMenu` preset the menu
- **Vendor names**: the hosts table shows who made each network card, in windows of about 100 columns or more. CSV and JSON files have a new last column, `Vendor`; older reports still load and compare
- **Fewer unknown devices**: printers, cameras, phones, NAS and network gear are recognised by their maker when name and ports say nothing. Addresses that phones make up for Wi-Fi are marked `Private MAC`
- **A default scan does all 15 risk checks**: the Oracle, PostgreSQL, WinRM, Redis and MongoDB ports are now in the default list (34 ports)
- **Short scans say "a few seconds"** in the menu, not "about 5 seconds" (also in Lite)

## 🔆 What's New in Version 5.0 (and Lite 2.0)

Both scripts were rebuilt around one shared scan engine.

**Fixed**

- **One title, no waiting**: the logo is drawn once at launch, not after every key. The built-in pauses are gone, and keys pressed too early no longer answer later prompts
- **No more lag**: devices show up while the scan runs, `Esc` stops it and keeps what was found, and nothing keeps running after `Ctrl+C`
- **Finds more**: silent addresses get a second ping, ports that do not answer get a second try, and devices on the local network that block ping are found through ARP
- **Correct results**: only real hosts, the right MAC address for each, shares that are actually listed, exports that contain the hosts
- **Comparing works**, also with JSON files written by version 4.1
- **Runs from a file in Windows PowerShell 5.1** (4.1 failed to start there), and as a normal user
- **Leaves nothing behind** in your PowerShell session when started with `irm ... | iex`

**New look**

- The menu is one panel with headings, and every key stands next to its current value
- Results stay on the screen. The summary comes last, right above the prompt, and a line below it says what you can do next
- `N` goes back to the local network range, `A` opens a help page
- The layout adapts to the window, from 60 columns up

**Changed, in case you are used to 4.1**

- Device types have new, shorter names
- `P` takes a folder, not a file name. Files are called `PowerSweep_<date>_<time>` instead of `NetworkScan_<date>_<time>`
- Enter at the port prompt keeps the current ports; `D` goes back to the default list
- Reachable file sharing (port 445) is a Low finding, not Medium: nearly every Windows PC has it
- The Security profile checks 35 ports, and the profiles use other numbers of parallel probes
- In Lite the menu is letters only; the old numbers are gone

## 🔆 What's New in Version 4.1

- **Scan Profiles**: One-click presets (Quick, Full, Security) for common scan scenarios
- **Custom Port Scanning**: Scan any ports you want with comma-separated lists
- **JSON Export**: Export results in JSON format for easy integration with other tools
- **Configuration Save/Load**: Save your preferred settings and load them instantly
- **Result Filtering**: Filter scan results by device type, port, or hostname
- **Scan Comparison**: Compare current scan with previous results to track network changes
- **Improved Menu**: Reorganized menu with cleaner layout and better grouping

## 🔆 What's New in Version 4.0

- **Enhanced GUI**: Beautiful console interface with info boxes, animated banners, and colored output
- **Real-time Progress**: Advanced progress bars with scan rate and ETA calculation
- **Device Type Detection**: Improved device fingerprinting for more accurate identification
- **Vulnerability Assessment**: Enhanced security scanning with severity ratings and references
- **Interactive Menu**: Streamlined, intuitive menu system with improved visual feedback

## 🚀 Features

- **Network Discovery**: Finds the active hosts on your local network or on any IPv4 range you enter
- **Port Scanning**: Detects open ports and maps them to common services (custom or default)
- **Device Types**: An educated guess from host name and open ports, or from the vendor when these say nothing
- **Vendor Names**: The maker of each network card, from its MAC address, without any lookup on the internet
- **Share Discovery**: Discovers open network shares on Windows devices
- **Vulnerability Check**: Points out risky services and shares, with a recommendation for each
- **Parallel Scanning**: Probes many addresses at once without starting threads or processes for each
- **Scan Profiles**: Quick, Full, and Security presets for different use cases
- **Export Capabilities**: Save scan results as CSV or JSON
- **Result Filtering**: Filter results by device type, port number, or hostname pattern
- **Scan Comparison**: Compare scans over time to detect network changes
- **Settings File**: Save your settings and load them again with a key

## 📋 Requirements

- Windows with Windows PowerShell 5.1 or PowerShell 7
- No administrator rights needed
- Full Language mode (on machines locked down with AppLocker or App Control the script says so and stops)

## 💻 Installation & Execution

### Direct Execution from GitHub

You can run PowerSweep directly from GitHub with these commands:

#### PowerSweep (Full Version)
```powershell
irm https://raw.githubusercontent.com/Coach40oz/PowerSweep/main/powersweep.ps1 | iex
```

#### PowerSweep Lite (Lightweight Version)
```powershell
irm https://raw.githubusercontent.com/Coach40oz/PowerSweep/main/PowerSweeplite.ps1 | iex
```

#### A fixed version

`main` always holds the newest version. To keep running one version, for example on client machines or in an RMM job, put a release tag in place of `main`:
```powershell
irm https://raw.githubusercontent.com/Coach40oz/PowerSweep/v5.1.0/powersweep.ps1 | iex
```
The tags are listed under [Releases](https://github.com/Coach40oz/PowerSweep/releases).

On an old Windows PowerShell 5.1 system where the download fails with a connection error, run this first:
```powershell
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
```

### Manual Download and Execution

1. Download `powersweep.ps1` or `PowerSweeplite.ps1` (each works on its own)

2. Ensure PowerShell execution policy allows script execution
```powershell
Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process
```

3. Run the script
```powershell
powershell -ExecutionPolicy Bypass -File .\powersweep.ps1
```

## 📖 How to Use

### Running PowerSweep

1. Start it with one of the methods above
2. Type a key from the menu and press Enter
3. For a first scan: `S`. The range is already set to your network
4. After a scan the results stay on the screen, and the last line says what you can do next. Enter on an empty line brings the menu back

### Main Menu Options

The menu shows the current value next to every key.

**Scan:**

| Option | Description |
|--------|-------------|
| S | Start the scan (`Esc` stops it) |
| 1 | Choose a scan profile (Quick, Full or Security) |
| 2 | IP range: `192.168.1.0/24`, `192.168.1.10-192.168.1.50`, `192.168.1.10-50` or a single address |
| N | Go back to the range of the local network |
| 3 | Timeout (100-5000 ms, default 300) and parallel probes (1-512, default 128) |
| 4 | Ports to scan: `22,80,443` or `8000-8010`; `D` for the default list |

**Also look for:**

| Option | Description |
|--------|-------------|
| T | Open ports on/off |
| H | Shared folders on/off |
| V | Vulnerabilities on/off |

**Save every scan:**

| Option | Description |
|--------|-------------|
| E | Save every scan as CSV on/off; offers to save the last scan, too |
| J | Save every scan as JSON on/off; offers to save the last scan, too |
| P | Export folder (default: Desktop) |

With both off, PowerSweep asks after each scan whether to save a CSV file.

**Last scan and settings file:**

| Option | Description |
|--------|-------------|
| F | Filter the results of the last scan |
| C | Compare the last scan with a saved JSON file |
| X | Save the settings to a file |
| L | Load settings from a file |

**Other:**

| Option | Description |
|--------|-------------|
| A | Help and about |
| Q | Quit |

### Unattended use (RMM or scheduled task)

With `-NoMenu` the full version runs one scan and ends. It never asks anything and never waits for a key. The report goes to the output as plain lines, and the exit code says how it went. (PowerSweep Lite has a menu only.)

| Parameter | Meaning |
|-----------|---------|
| `-NoMenu` | Run one scan and end |
| `-Range <text>` | What to scan: `192.168.1.0/24`, `192.168.1.10-192.168.1.50`, `192.168.1.10-50` or a single address. Default: the local network |
| `-ScanProfile Quick\|Full\|Security` | A built-in profile. Without it: 300 ms, 128 probes, default ports, shares and vulnerabilities |
| `-Ports <text>` | `22,80,443`, `8000-8010` or `default`. Also turns the port scan on |
| `-TimeoutMs <n>` | Timeout, 100 to 5000 |
| `-Probes <n>` | Parallel probes, 1 to 512 |
| `-OutFolder <path>` | Folder for the files, created when missing. Default: Desktop; give one when no user is signed in |
| `-Csv`, `-Json` | Save the scan in that format |
| `-Compare <path or Latest>` | Compare with that JSON report. `Latest` is the newest report in the output folder from before this run; only files that still have the name PowerSweep gave them count (`PowerSweep_<date>_<time>.json`). Turns `-Json` on, so that the next run has something to compare with. No earlier report is not an error |
| `-AlertOnChange` | With `-Compare`: exit code 2 when hosts are new, removed or changed. Another MAC address alone does not count |

| Exit code | Meaning |
|-----------|---------|
| 0 | The scan ran to the end |
| 1 | It could not run, save or compare: a wrong parameter value, no usable network, a folder that is not writable, an earlier report with no address in common. The output says why |
| 2 | Only with `-AlertOnChange`: something changed |

From a file:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Tools\powersweep.ps1 -NoMenu -Range 10.0.0.0/24 -Compare Latest -AlertOnChange -OutFolder C:\Scans\Office
```

Without saving a file:
```powershell
powershell -NoProfile -Command "& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Coach40oz/PowerSweep/main/powersweep.ps1))) -NoMenu -Range 10.0.0.0/24 -Json -OutFolder C:\Scans\Office; exit $LASTEXITCODE"
```
This is the line for a scheduled task, an RMM tool or `cmd`. To try it at a PowerShell prompt, put single quotes around the command instead; in double quotes the prompt would fill in its own `$LASTEXITCODE`.

From a script of your own:
```powershell
& C:\Tools\powersweep.ps1 -NoMenu -Range 10.0.0.0/24 -Compare Latest -AlertOnChange -OutFolder C:\Scans\Office
$code = $LASTEXITCODE
# Send a mail, write a log ...
exit $code
```

- **Pin the version** in a job that runs by itself: use a release tag such as `v5.1.0` in place of `main` in the address, so that the job runs the same script until you change it.
- **Use one output folder per network**, so that `Latest` is always a scan of the same network.
- **Share discovery signs in to other hosts with the account that runs the script.** Under an RMM that is often SYSTEM, which signs in as the computer account. To scan without it, use `-ScanProfile Quick` (add `-Ports default` for the ports).
- **More than 10,000 addresses** are scanned without asking.
- **The process ends with the exit code by itself only when PowerSweep is the whole command**, as in the first example. Inside a script, a block, a function, `try` or a pipeline, the code is in `$LASTEXITCODE`, and [PowerShell ends with 0 or 1](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1#parameters) unless your last line is `exit $LASTEXITCODE`.
- **An address that could not be probed** (the ping could not even be sent) is noted in the report, and a comparison leaves it out: it counts neither as new nor as removed.
- **Ports are compared only when both scans checked ports.** With a scan that did not, for example one with `-ScanProfile Quick`, the output says that open ports are not compared.
- **Without `-NoMenu`** the parameters preset the menu, and the menu opens as always.

### Scan Profiles

PowerSweep includes three built-in scan profiles:

| Profile | Timeout | Parallel probes | Ports | Shares | Vulns | Use Case |
|---------|---------|-----------------|-------|--------|-------|----------|
| **Quick** | 200ms | 256 | No | No | No | Fast ping sweep to see what's online |
| **Full** | 500ms | 128 | Yes (34) | Yes | Yes | Comprehensive network assessment |
| **Security** | 1000ms | 64 | Yes (35) | Yes | Yes | Security audit with extended port list |

### Export Formats

PowerSweep writes two export formats, as `PowerSweep_<date>_<time>.csv` or `.json`. An export never overwrites a file:

- **CSV**: Tabular data for spreadsheets and databases
- **JSON**: Structured data for scripts, and the format for comparing scans. It also says what was checked: `VulnerabilitiesFound` is `null` when there was no vulnerability check

### Filtering Results

After running a scan, press `F` to filter results by:

1. **Device type** - Use regex patterns (e.g., `Server`, `Printer`, `Router`)
2. **Open port** - Find hosts with a specific port open (e.g., `443`, `3389`)
3. **Host name** - Search by hostname pattern (e.g., `web`, `dc-`)
4. **Show the whole report again**

### Comparing Scans

Track network changes over time:

1. Run a scan with JSON export on (`J`)
2. Later, scan again and let the scan finish
3. Press `C`. Enter takes the newest report in the export folder; you can also type a file name or a path
4. See new hosts, removed hosts, and changes in ports, name, MAC address and shares

Only what both scans covered is compared: the same addresses, the same ports, and shares if both looked for them. An address that one of the scans could not probe is left out, too, instead of being called new or removed. PowerSweep says so when something is left out.

### Saving & Loading Configuration

- Press `X` to save your current settings to a file
- Press `L` to load them. PowerSweep never loads settings by itself; every start begins with the defaults
- Default location: `~/.powersweep/config.json`

### Example Usage Scenarios

**Quick Network Survey:**
```powershell
# Run PowerSweep
irm https://raw.githubusercontent.com/Coach40oz/PowerSweep/main/powersweep.ps1 | iex
# Press 1, select Quick profile
# Press S to start scanning
```

**Custom Port Scan:**
```powershell
# Run PowerSweep
irm https://raw.githubusercontent.com/Coach40oz/PowerSweep/main/powersweep.ps1 | iex
# Press 4, enter: 22,80,443,3389,8080
# Press S to start scanning
```

**Security Audit with Reports:**
```powershell
# Run PowerSweep
irm https://raw.githubusercontent.com/Coach40oz/PowerSweep/main/powersweep.ps1 | iex
# Press 1, select Security profile
# Press J to enable JSON export
# Press S to start the scan
# Results saved as JSON
```

**Track Network Changes Weekly:**
```powershell
# Week 1: Run scan with JSON export
# Week 2: Run scan again, press C and Enter to compare with last week's JSON
# See exactly what changed on your network
```

## 📊 Understanding the Output

### Device Types

PowerSweep judges by:

- Host name: words and typical patterns in the name (not in the domain) that say what the device is
- Port patterns: typical combinations, such as Kerberos and LDAP on a domain controller
- Default gateway: always shown as Router/Gateway
- Vendor: only when all of this says nothing, and only for makers of mostly one kind of device, such as Brother (printer) or Yealink (phone). It is a guess: a maker of network gear can also sell a NAS

### Vendor

The hosts table shows who made the network card in windows of about 100 columns or more; CSV and JSON files always have the column `Vendor`. The names come from a table of about 290 vendors that are common in small networks, so some devices have none.

`Private MAC` means that software made the address up. Phones and laptops do this on Wi-Fi, and so do some virtual machines. No vendor can be told from such an address, and it may be another one next time.

### Vulnerability Check

The check looks for:

- Insecure protocols: FTP, Telnet, unencrypted HTTP
- Exposed services: RDP, VNC, WinRM over HTTP, database servers, Windows file sharing (SMB), port 8080, printers
- Network shares that the current user can list
- Several high-risk services on one host

It only judges what it can see from outside: open ports and shares. It does not test for missing patches or weak passwords. The report says how many of the 15 port checks were possible with the ports you scanned; the default ports and the Security profile cover all 15.

Each finding includes:
- Severity rating (High, Medium, Low)
- Description of the issue
- Specific recommendation to address the vulnerability
- Reference information (in the JSON export)

On screen, findings are grouped: each recommendation is printed once, with all hosts it applies to.

### Color Coding

PowerSweep uses color to help identify important information:

- Yellow: the keys you can press, headings and notes
- Green: what is switched on, and what went well
- Red, yellow, cyan: findings of high, medium and low severity
- Device types: magenta for routers and network devices, red for servers and NAS, cyan for Windows, yellow for Linux, dark yellow for printers, dark cyan for cameras, green for web devices, white for the rest

## 🛠️ Advanced Features

### Visual Progress Tracking

The progress line shows:
- What the scan is doing right now (finding hosts, names, ports, shares)
- How much of it is done
- On larger ranges also the rate (addresses per second) and the estimated time left

### Real-time Discovery Notifications

As hosts answer, PowerSweep prints their IP address, response time and name. The device type is shown in the results table, because it also depends on the open ports.

### Default Port List

PowerSweep scans these common ports by default (or use option 4 to set custom ports):

20, 21, 22, 23, 25, 53, 80, 88, 110, 123, 135, 139, 143, 389, 443, 445, 465, 587, 636, 993, 995, 1433, 1434, 1521, 3306, 3389, 5432, 5900, 5985, 6379, 8080, 8443, 9100, 27017

The Security profile adds: 5986

### Parallel Probes

The number of addresses probed at the same time (1 to 512, default 128):
- Higher = faster on large ranges
- Lower = gentler on slow links and small devices

## ⚠️ Known Issues

- **MAC addresses and devices that block ping**: can only be found on networks this computer is directly connected to. Behind a router, only hosts that answer ping are listed.
- **Large ranges**: Windows remembers only a few hundred neighbors. On ranges larger than a /24, MAC addresses and devices that block ping may be incomplete; scan in /24 parts for full detail.
- **More than 10,000 addresses**: PowerSweep shows an estimate and asks before it starts.
- **Share Discovery**: Windows only. It signs in with the current user's account to every host that offers file sharing, and shows what that user may list; many servers refuse.
- **Port scan**: PowerSweep waits at most 2 seconds for a port, then counts it as closed.
- **Device Type Detection Accuracy**: An educated guess from name and ports.

## 🔒 Security Note

This tool is intended for legitimate network administration and security assessment. Always ensure you have proper authorization before scanning networks that you don't own or manage.

## ✅ Troubleshooting

- **CSV/JSON Export Issues**: If the export folder cannot be written, the script says why and asks for another one.
- **No Devices Found**: Check network connectivity and the range (`N` goes back to the local network). Try increasing the timeout value.
- **"Get-NetNeighbor does not work on this PC"**: PowerSweep then reads MAC addresses with `arp`, which cannot show devices that block ping.
- **"Could not probe the network"**: The pings could not be sent. The network is down or a local firewall blocks them.
- **Slow Scanning**: Raise the number of parallel probes, or turn off port scanning (`T`) and share discovery (`H`).
- **The Window Freezes**: A click into a classic console window selects text and pauses everything in it (the title bar starts with "Select"). Press `Esc` or `Enter` to continue.
- **Missing Device Types**: The script uses multiple detection methods; however, some devices may not be identifiable based on available information.
- **Config Not Loading**: PowerSweep names every value it cannot use. Settings are only loaded with `L`, so a restart goes back to the defaults.

# PowerSweep Lite

PowerSweep Lite is a minimal, lightweight network scanner for quickly discovering devices on your network. It focuses solely on finding active hosts without any of the advanced features of the full PowerSweep tool.

## Features

- **Simplified Network Discovery**: Finds active hosts on your network with minimal overhead
- **Basic Device Identification**: Identifies common device types based on hostname patterns
- **Parallel Scanning**: The same scan engine as the full version
- **Clean Visual Interface**: Colorful, easy-to-read console output
- **Direct Result Display**: Shows results in a simple table format

## Installation & Usage

Run directly from GitHub:
```powershell
irm https://raw.githubusercontent.com/Coach40oz/PowerSweep/main/PowerSweeplite.ps1 | iex
```

Or download and execute:
1. Download `PowerSweeplite.ps1`
2. Run `powershell -ExecutionPolicy Bypass -File .\PowerSweeplite.ps1`

## Menu

| Option | Description |
|--------|-------------|
| S | Start the scan (`Esc` stops it) |
| C | Custom IP range |
| T | Timeout and number of parallel probes |
| N | Back to the range of the local network |
| H | Help |
| Q | Quit |

## Key Differences from PowerSweep Full

- **Focused Functionality**: Only performs basic network discovery
- **No Port Scanning**: Doesn't scan for open ports
- **No Share Discovery**: Doesn't attempt to discover network shares
- **No Vulnerability Assessment**: No security checks performed
- **No Export Functionality**: Results are displayed directly in the console
- **Simplified Menu**: Only includes essential options

# Development

The region `PowerSweep.Core` is identical in both scripts: change it in both. Each script is one `& { }` block, so that `irm | iex` leaves no functions behind. The source is plain ASCII without a BOM on purpose. Windows PowerShell 5.1 misreads other files, and a BOM breaks `irm | iex`.

Run the tests (they send nothing beyond this computer):
```powershell
Install-Module Pester -RequiredVersion 5.7.1 -Force -SkipPublisherCheck -Scope CurrentUser
Install-Module PSScriptAnalyzer -Scope CurrentUser
Invoke-Pester ./tests
```

### Updating the vendor table

The vendor names in `powersweep.ps1` are written by a script. It downloads the list of the IEEE (about 4 MB) and rewrites the table; `-RegistryFile <path>` uses a list you already have:
```powershell
./tools/Update-VendorTable.ps1
```
Which companies are included, and under which name, is in `tools/vendor-names.txt`.

## License

This tool is released under the MIT License.

## Author

- **Ulises Paiz** - Initial work and development

---

MIT License

Copyright (c) 2025 Ulises Paiz

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
