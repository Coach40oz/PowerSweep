# PowerSweep 4.2

PowerSweep is an advanced PowerShell network discovery and security assessment tool designed to provide comprehensive network scanning capabilities with an enhanced, intuitive console interface.

## 🔆 What's New in Version 4.2 (and Lite 1.2)

- **One banner, no waiting**: the logo is drawn once at launch. Keys pressed too early no longer answer later prompts
- **New scan engine**: hosts show up while the scan runs, `Esc` stops it and keeps what was found, and nothing keeps running after `Ctrl+C`
- **Finds more**: silent addresses get a second ping, and devices on the local subnet that block ping are found through ARP
- **Correct results**: only real hosts, the right MAC address for each, shares that are actually listed, exports that contain the hosts
- **Comparing works**, also with JSON files written by version 4.1
- **Runs as a normal user**, from a file in Windows PowerShell 5.1 too (4.1 failed to start there)
- **New key `N`**: back to the local network range
- **Changed**: device types have new, shorter names. In Lite the menu is letters only; the old numbers are gone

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

- **Network Discovery**: Automatically identifies active hosts on your local network
- **Port Scanning**: Detects open ports and maps them to common services (custom or default)
- **Device Fingerprinting**: Identifies device types, operating systems, and roles based on open ports and hostnames
- **Share Discovery**: Discovers open network shares on Windows devices
- **Vulnerability Assessment**: Performs security assessment and provides recommendations
- **Parallel Scanning**: Probes many addresses at once without starting threads or processes for each
- **Enhanced UI**: Beautiful console interface with detailed progress and results
- **Scan Profiles**: Quick, Full, and Security presets for different use cases
- **Export Capabilities**: Save scan results as CSV or JSON
- **Result Filtering**: Filter results by device type, port number, or hostname pattern
- **Scan Comparison**: Compare scans over time to detect network changes
- **Configuration Persistence**: Save and load scan settings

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
3. After a scan the results stay on screen; press Enter on an empty line to see the menu again

### Main Menu Options

PowerSweep offers an intuitive menu interface organized into sections:

**Scan & Configuration:**

| Option | Description |
|--------|-------------|
| S | Start network scan with current settings |
| 1 | Load a scan profile (Quick, Full, or Security) |
| 2 | Change the IP range: start and end, `192.168.1.0/24`, `192.168.1.10-192.168.1.50` or a single address |
| 3 | Set timeout and number of parallel probes |
| 4 | Set the ports to scan: `22,80,443` or `8000-8010`; `D` for the default list |
| N | Go back to the range of the local network |

**Feature Toggles:**

| Option | Description |
|--------|-------------|
| T | Toggle port scanning on/off |
| H | Toggle share discovery on/off |
| V | Toggle vulnerability scanning on/off |
| E | Toggle CSV export on/off |
| J | Toggle JSON export on/off |
| P | Change the export folder (default: Desktop) |

**Tools:**

| Option | Description |
|--------|-------------|
| F | Filter last scan results |
| C | Compare with a previous scan |
| X | Save current configuration to file |
| L | Load a saved configuration |

**Other:**

| Option | Description |
|--------|-------------|
| A | About PowerSweep |
| Q | Quit PowerSweep |

### Scan Profiles

PowerSweep includes three built-in scan profiles:

| Profile | Timeout | Parallel probes | Ports | Shares | Vulns | Use Case |
|---------|---------|-----------------|-------|--------|-------|----------|
| **Quick** | 200ms | 256 | No | No | No | Fast ping sweep to see what's online |
| **Full** | 500ms | 128 | Yes (29) | Yes | Yes | Comprehensive network assessment |
| **Security** | 1000ms | 64 | Yes (35) | Yes | Yes | Security audit with extended port list |

### Export Formats

PowerSweep writes two export formats, as `PowerSweep_<date>_<time>.csv` or `.json`. Existing files are never overwritten:

- **CSV**: Tabular data for spreadsheets and databases
- **JSON**: Structured data for automation, scripting, and tool integration

### Filtering Results

After running a scan, press `F` to filter results by:

1. **Device type** - Use regex patterns (e.g., `Server`, `Printer`, `Router`)
2. **Open port** - Find hosts with a specific port open (e.g., `443`, `3389`)
3. **Hostname** - Search by hostname pattern (e.g., `web`, `dc-`)

### Comparing Scans

Track network changes over time:

1. Run a scan with JSON export enabled (`J` to toggle)
2. Wait a period of time, then scan again
3. Press `C` and provide the path to the previous JSON file
4. See new hosts, removed hosts, and changes in ports, name, MAC address and shares

Only addresses and ports that both scans covered are compared.

### Saving & Loading Configuration

- Press `X` to save your current scan settings to a file
- Press `L` to load previously saved settings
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
# Week 2: Run scan again, press C to compare with last week's JSON
# See exactly what changed on your network
```

## 📊 Understanding the Output

### Enhanced Device Type Detection

PowerSweep uses multiple techniques to determine device types:

- Hostname analysis: whole words in the host name (not in the domain) that say what the device is
- Port patterns: typical combinations, such as Kerberos and LDAP on a domain controller
- Default gateway: always shown as Router/Gateway

### Improved Vulnerability Assessment

The vulnerability scan checks for:

- Insecure protocols: FTP, Telnet, unencrypted HTTP
- Exposed services: RDP, database servers, VNC, printers
- Network shares: Open, potentially unsecured file shares
- Missing encryption: Services that should use encryption but don't
- Multiple high-risk services: Combinations of vulnerable services

Each finding includes:
- Severity rating (High, Medium, Low)
- Description of the issue
- Specific recommendation to address the vulnerability
- Reference information (in the JSON export)

On screen, findings are grouped: each recommendation is printed once, with all hosts it applies to.

### Color Coding

PowerSweep uses color to help identify important information:

- Red, yellow, cyan: findings of high, medium and low severity
- Device types: magenta for routers and network devices, red for servers and NAS, cyan for Windows, yellow for Linux, dark yellow for printers, dark cyan for cameras, green for web devices, white for the rest

## 🛠️ Advanced Features

### Visual Progress Tracking

The progress bar provides:
- Percentage completion
- Scan rate (addresses per second)
- Estimated time remaining
- What the scan is doing right now (finding hosts, names, ports, shares)

### Real-time Discovery Notifications

As hosts answer, PowerSweep prints their IP address, name and response time. The device type is shown in the results table, because it also depends on the open ports.

### Default Port List

PowerSweep scans these common ports by default (or use option 4 to set custom ports):

20, 21, 22, 23, 25, 53, 80, 88, 110, 123, 135, 139, 143, 389, 443, 445, 465, 587, 636, 993, 995, 1433, 1434, 3306, 3389, 5900, 8080, 8443, 9100

The Security profile adds: 1521, 5432, 5985, 5986, 6379, 27017

### Parallel Probes

The number of addresses probed at the same time (default 128, up to 512):
- Higher = faster on large ranges
- Lower = gentler on slow links and small devices

## ⚠️ Known Issues

- **MAC addresses and devices that block ping**: can only be found on networks this computer is directly connected to. Behind a router, only hosts that answer ping are listed.
- **Large ranges**: Windows remembers only a few hundred neighbors. On ranges larger than a /24, MAC addresses and devices that block ping may be incomplete; scan in /24 parts for full detail.
- **More than 10,000 addresses**: PowerSweep shows an estimate and asks before it starts.
- **Share Discovery**: Windows only. Shows what the current user may list; many servers refuse.
- **Device Type Detection Accuracy**: An educated guess from name and ports.

## 🔒 Security Note

This tool is intended for legitimate network administration and security assessment. Always ensure you have proper authorization before scanning networks that you don't own or manage.

## ✅ Troubleshooting

- **CSV/JSON Export Issues**: If the export folder cannot be written, the script says why and asks for another one.
- **No Devices Found**: Check network connectivity and the range (`N` goes back to the local network). Try increasing the timeout value.
- **"Could not probe the network"**: The pings could not be sent. The network is down or a local firewall blocks them.
- **Slow Scanning**: Raise the number of parallel probes, or turn off port scanning (`T`) and share discovery (`H`).
- **The Window Freezes**: A click into a classic console window selects text and pauses everything in it (the title bar starts with "Select"). Press `Esc` or `Enter` to continue.
- **Missing Device Types**: The script uses multiple detection methods; however, some devices may not be identifiable based on available information.
- **Config Not Loading**: Ensure the config file is valid JSON. Delete `~/.powersweep/config.json` to reset.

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

The region `PowerSweep.Core` is identical in both scripts: change it in both. The source is plain ASCII without a BOM on purpose. Windows PowerShell 5.1 misreads other files, and a BOM breaks `irm | iex`.

Run the tests (they send nothing beyond this computer):
```powershell
Install-Module Pester -RequiredVersion 5.7.1 -Force -SkipPublisherCheck -Scope CurrentUser
Install-Module PSScriptAnalyzer -Scope CurrentUser
Invoke-Pester ./tests
```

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
