# 🛡️ Security Operations Toolkit (SOC Toolkit)

> An enterprise-grade PowerShell toolkit that unifies security auditing, real-time threat detection, brute force analysis, memory forensics, and MITRE ATT&CK-mapped compliance reporting into a single, interactive platform for Windows environments.

**Tech:** PowerShell 5.1+ (7.x recommended) · Windows Event Log API · Registry / WMI · MITRE ATT&CK Framework · SHA-256 File Hashing · Authenticode Signature Verification

---

## 📋 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
  - [Modes](#modes)
  - [Parameters](#parameters)
  - [Examples](#examples)
- [Output Formats](#output-formats)
- [MITRE ATT&CK Mapping](#mitre-attck-mapping)
- [Configuration File](#configuration-file)
- [Severity Levels](#severity-levels)

---

## Overview

The **Security Operations Toolkit v3.0** is a comprehensive, single-script PowerShell solution for Windows security teams. It consolidates multiple SOC workflows — system auditing, persistence detection, brute force monitoring, memory analysis, network forensics, and hardening checks — into one unified tool with an optional interactive menu interface.

---

## Features

| Module | Description |
|---|---|
| **Autorun & Persistence Audit** | Scans registry Run keys, startup folders, scheduled tasks, and services for suspicious persistence mechanisms |
| **Service Audit** | Identifies misconfigured, unsigned, or suspicious Windows services |
| **Admin & Account Audit** | Reviews local admin accounts, privilege escalation risks, and unauthorized accounts |
| **Network Audit** | Analyzes active connections, listening ports, and anomalous network activity |
| **Filesystem Audit** | Detects suspicious files, unsigned binaries, and hidden artifacts |
| **Advanced Persistence Scan** | Deep scan for WMI subscriptions, DLL hijacking, AppInit/AppCert DLLs, and more |
| **Memory Analysis** | Inspects running processes for injection, hollowing, and reflective loading indicators |
| **Driver Audit** | Reviews loaded kernel drivers for unsigned or suspicious entries |
| **Credential Audit** | Checks for credential exposure in registry, files, and memory |
| **Event Log Audit** | Parses Windows Event Logs for brute force, lateral movement, and privilege abuse |
| **Advanced Threat Detection** | Correlates multiple signals for higher-confidence threat identification |
| **Hardening Check** | Validates system hardening posture against best practices |
| **Brute Force Detection** | Detects password guessing and spraying attacks with configurable thresholds |
| **Real-Time Monitor** | Continuous filesystem and registry monitoring with live alerting |
| **MITRE ATT&CK Mapping** | Tags every finding with the corresponding ATT&CK technique ID |
| **Multi-Format Reporting** | Exports results as Console, HTML, JSON, CSV, or all formats |
| **Interactive Menu** | Full TUI menu for exploring modules and configuring settings at runtime |

---

## Requirements

- **OS:** Windows 10 / 11, Windows Server 2016 or later
- **PowerShell:** 5.1 minimum (7.x strongly recommended)
- **Privileges:** Must be run as **Administrator**

---

## Installation

No installation required. Download or clone the script and run it directly.

```powershell
# Clone or download SecurityOperations.ps1, then:
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\SecurityOperations.ps1
```

---

## Usage

### Modes

| Mode | Description |
|---|---|
| `Audit` | Runs core security audits: autoruns, services, accounts, network, filesystem |
| `BruteForce` | Scans event logs for brute force and credential-based attacks |
| `Monitor` | Continuous real-time monitoring with configurable interval |
| `Full` | Runs every available module end-to-end |
| `Interactive` | Launches the interactive TUI menu (default) |

### Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-Mode` | String | `Interactive` | Execution mode (see above) |
| `-OutputFormat` | String | `Console` | Report format: `Console`, `HTML`, `JSON`, `CSV`, or `All` |
| `-OutputPath` | String | Current directory | Directory to save output reports |
| `-Threshold` | Int | `5` | Failed login attempts to trigger brute force alert |
| `-TimeWindow` | Int | `60` | Time window in minutes for brute force detection |
| `-MonitorInterval` | Int | `10` | Seconds between checks in Monitor mode |
| `-ConfigPath` | String | _(none)_ | Path to a JSON configuration file |
| `-SeverityFilter` | String | `All` | Filter findings: `Critical`, `High`, `Medium`, `Low`, or `All` |
| `-EnableRealtime` | Switch | `false` | Enable filesystem and registry watchers in Monitor mode |
| `-MITREMapping` | Switch | `false` | Annotate all findings with MITRE ATT&CK technique IDs |
| `-Quiet` | Switch | `false` | Suppress banner and console output |

### Examples

```powershell
# Full security audit with HTML report and MITRE ATT&CK mapping
.\SecurityOperations.ps1 -Mode Audit -OutputFormat HTML -MITREMapping

# Brute force detection with tighter thresholds
.\SecurityOperations.ps1 -Mode BruteForce -Threshold 3 -TimeWindow 30

# Real-time monitoring with JSON output
.\SecurityOperations.ps1 -Mode Monitor -EnableRealtime -OutputFormat JSON

# Complete scan — all modules — all output formats saved to a custom path
.\SecurityOperations.ps1 -Mode Full -OutputFormat All -OutputPath "C:\SecurityReports"

# Launch the interactive menu
.\SecurityOperations.ps1 -Mode Interactive
```

---

## Output Formats

| Format | Description |
|---|---|
| `Console` | Color-coded real-time output to the terminal |
| `HTML` | Styled report for browser viewing and sharing |
| `JSON` | Machine-readable structured output for SIEM integration |
| `CSV` | Spreadsheet-compatible format for bulk analysis |
| `All` | Generates all four formats simultaneously |

---

## MITRE ATT&CK Mapping

When `-MITREMapping` is enabled, every finding is tagged with the relevant ATT&CK technique. The toolkit covers over 80 techniques across the following tactics:

- Persistence (T1547, T1053, T1543, T1546, T1037)
- Credential Access (T1003, T1110, T1552, T1550)
- Defense Evasion (T1027, T1036, T1070, T1134, T1218, T1553, T1564)
- Discovery (T1007, T1018, T1033, T1046, T1057, T1082, T1083, T1087, T1135, T1518)
- Lateral Movement (T1021)
- Execution (T1055)
- Exfiltration (T1041, T1048, T1567)
- Command and Control (T1071, T1205, T1571, T1572)

---

## Configuration File

You can supply a JSON config file via `-ConfigPath` to set default values without passing parameters every run.

```json
{
  "Threshold": 3,
  "TimeWindow": 30,
  "MonitorInterval": 15
}
```

```powershell
.\SecurityOperations.ps1 -Mode Full -ConfigPath ".\soc-config.json"
```

---

## Severity Levels

| Level | Color | Meaning |
|---|---|---|
| `Critical` | Magenta | Immediate action required — active threat indicator |
| `High` | Red | Strong indicator of compromise or misconfiguration |
| `Medium` | Yellow | Suspicious activity warranting investigation |
| `Low` | Cyan | Informational finding with minor risk |
| `Info` | White | General audit output, no direct risk |

---

## Notes

- Always run as **Administrator** for full functionality. The script enforces this and will exit if not elevated.
- In `Monitor` mode the script runs indefinitely; use `Ctrl+C` to stop.
- Use `-SeverityFilter Critical` or `-SeverityFilter High` to reduce noise in large environments.
- Version: **3.0**
