# WinSOC

A single PowerShell script that audits a Windows machine for signs of compromise and weak settings, then writes the results to HTML, JSON or CSV. It only reads and reports. It never changes the system.

Works with Windows PowerShell 5.1, which is already part of Windows 10 and 11. Nothing to install.

## Quick start

Open PowerShell **as Administrator**, then:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\SecurityOperations.ps1 -Mode Full -OutputFormat HTML -OutputPath C:\Reports -MITREMapping
```

Run it without parameters for a menu.

## What it checks

| Area | Checks |
|---|---|
| Startup programs | Run keys, startup folders, Command Prompt AutoRun |
| Persistence | WMI subscriptions, BITS jobs, scheduled tasks, COM classes in user folders, Office add-ins, AppInit DLLs, BootExecute, Winlogon, LSA packages |
| Services | Missing signatures, user-writable folders, unquoted paths |
| Accounts | Administrators, recent password changes, accounts that need no password |
| Network | Connections on ports common in remote-access tools, programs connecting from temp folders, DNS cache, inbound firewall rules |
| Files | Unsigned recent programs, double extensions, hidden data streams, macro documents |
| Processes | Wrong folder or parent for system processes, Office starting a shell, unsigned programs |
| Drivers | Signatures of running kernel drivers |
| Credentials | Settings files with stored secrets (values are never shown), automatic logon passwords, UAC, Credential Guard |
| Event logs | Cleared logs, new services, risky PowerShell script blocks |
| Sign-ins | Brute force, password spraying, a success after many failures |
| Hardening | Defender, firewall, SMBv1, LLMNR, RDP |

## Modes

| Mode | What it runs |
|---|---|
| `Interactive` | Menu (default) |
| `Audit` | The core audits |
| `BruteForce` | Sign-in analysis only |
| `Monitor` | Watches startup entries and new processes until Ctrl+C. Add `-EnableRealtime` to also watch temp folders for new programs |
| `Full` | Every check |

## Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `-OutputFormat` | `Console` | `Console`, `HTML`, `JSON`, `CSV` or `All` |
| `-OutputPath` | Current folder | Where reports are saved |
| `-SeverityFilter` | `All` | Lowest severity to show and export, for example `High` |
| `-Threshold` | `5` | Failed sign-ins before an alert |
| `-TimeWindow` | `60` | Minutes of sign-in history to check |
| `-MonitorInterval` | `10` | Seconds between checks in Monitor mode |
| `-MITREMapping` | Off | Adds the MITRE ATT&CK technique to each finding |
| `-ConfigPath` | None | JSON file with default settings |
| `-Quiet` | Off | Less console output |

## Reading the results

A finding is a lead to check, not proof of an attack. Unsigned open-source tools and installers in the temp folder are common and usually harmless. Start with Critical and High.

The script does not inspect process memory, so it cannot see code injected into a running program.

## Tests

The tests need no administrator rights and change nothing outside a temp folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\SecurityOperations.Tests.ps1
```

## Author

[Deekshant Dahal](https://deekshantdahal.com.np)
