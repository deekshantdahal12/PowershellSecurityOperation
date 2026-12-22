<#
.SYNOPSIS
    WinSOC: security auditing and monitoring toolkit for Windows

.DESCRIPTION
    Read-only checks for persistence, services, accounts, network activity, processes,
    drivers, exposed credentials, event logs and hardening, with HTML, JSON and CSV reports.
    It reports findings and never changes the system.

    Must be run as Administrator.

.PARAMETER Mode
    Execution mode: Audit, Monitor, BruteForce, Full, or Interactive

.PARAMETER OutputFormat
    Report format: Console, HTML, JSON, CSV, or All

.PARAMETER OutputPath
    Directory to save reports (default: current directory)

.PARAMETER Threshold
    Brute force detection threshold (default: 5 failed attempts)

.PARAMETER TimeWindow
    Time window in minutes for brute force detection (default: 60)

.PARAMETER MonitorInterval
    Monitoring check interval in seconds (default: 10)

.PARAMETER ConfigPath
    Path to JSON configuration file

.PARAMETER SeverityFilter
    Filter results by severity: Critical, High, Medium, Low, or All

.PARAMETER EnableRealtime
    Also watch temp folders for new program files in Monitor mode

.PARAMETER MITREMapping
    Enable MITRE ATT&CK technique mapping in output

.EXAMPLE
    .\SecurityOperations.ps1 -Mode Audit -OutputFormat HTML -MITREMapping

.EXAMPLE
    .\SecurityOperations.ps1 -Mode BruteForce -Threshold 3 -TimeWindow 30

.EXAMPLE
    .\SecurityOperations.ps1 -Mode Monitor -EnableRealtime -OutputFormat JSON

.EXAMPLE
    .\SecurityOperations.ps1 -Mode Full -OutputFormat All -OutputPath "C:\SecurityReports"

.EXAMPLE
    .\SecurityOperations.ps1 -Mode Interactive

.NOTES
    Version: 3.1
    Author: Security Operations Toolkit
    Requires: PowerShell 5.1+ (7.x recommended), Administrator privileges
    Compatible: Windows 10/11, Windows Server 2016+
#>

[CmdletBinding()]
param(
    [ValidateSet("Audit", "Monitor", "BruteForce", "Full", "Interactive")]
    [string]$Mode = "Interactive",

    [ValidateSet("Console", "HTML", "JSON", "CSV", "All")]
    [string]$OutputFormat = "Console",

    [string]$OutputPath = (Get-Location).Path,

    [int]$Threshold = 5,
    [int]$TimeWindow = 60,
    [int]$MonitorInterval = 10,

    [string]$ConfigPath = "",

    [ValidateSet("Critical", "High", "Medium", "Low", "All")]
    [string]$SeverityFilter = "All",

    [switch]$EnableRealtime,
    [switch]$MITREMapping,
    [switch]$Quiet
)

#Requires -Version 5.1

# ===============================================================
# GLOBAL CONFIGURATION & INITIALIZATION
# ===============================================================

$Script:Version = "3.1"
$Script:StartTime = Get-Date
$Script:Findings = [System.Collections.Generic.List[PSCustomObject]]::new()
$Script:Alerts = [System.Collections.Generic.List[PSCustomObject]]::new()
$Script:SignatureCache = @{}
$Script:MonitoredKeys = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
)
$Script:MonitoredValues = @(
    @{ Key = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Name = "Shell" },
    @{ Key = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Name = "Userinit" },
    @{ Key = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"; Name = "AppInit_DLLs" },
    @{ Key = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager"; Name = "BootExecute" }
)
$Script:MITREMap = @{
    "T1547.001" = "Registry Run Keys"
    "T1547.002" = "Authentication Package"
    "T1547.004" = "Winlogon Helper DLL"
    "T1547.005" = "Security Support Provider"
    "T1547.006" = "Kernel Modules and Extensions"
    "T1547.008" = "LSASS Driver"
    "T1547.009" = "Shortcut Modification"
    "T1547.010" = "Port Monitors"
    "T1547.012" = "Print Processors"
    "T1547.014" = "Active Setup"
    "T1053.005" = "Scheduled Task"
    "T1543.003" = "Windows Service"
    "T1546.003" = "WMI Event Subscription"
    "T1546.002" = "Screensaver"
    "T1546.007" = "Netsh Helper DLL"
    "T1546.008" = "Accessibility Features"
    "T1546.009" = "AppCert DLLs"
    "T1546.010" = "AppInit DLLs"
    "T1546.011" = "Application Shimming"
    "T1546.012" = "Image File Execution Options"
    "T1546.013" = "PowerShell Profile"
    "T1546.015" = "Component Object Model Hijacking"
    "T1078" = "Valid Accounts"
    "T1110" = "Brute Force"
    "T1110.001" = "Password Guessing"
    "T1110.002" = "Password Cracking"
    "T1110.003" = "Password Spraying"
    "T1110.004" = "Credential Stuffing"
    "T1003.001" = "LSASS Memory"
    "T1003.002" = "Security Account Manager"
    "T1003.003" = "NTDS"
    "T1003.004" = "LSA Secrets"
    "T1003.005" = "Cached Domain Credentials"
    "T1003.006" = "DCSync"
    "T1055" = "Process Injection"
    "T1055.001" = "DLL Injection"
    "T1055.003" = "Thread Execution Hijacking"
    "T1055.012" = "Process Hollowing"
    "T1071" = "Application Layer Protocol"
    "T1071.001" = "Web Protocols"
    "T1071.004" = "DNS"
    "T1571" = "Non-Standard Port"
    "T1572" = "Protocol Tunneling"
    "T1021" = "Remote Services"
    "T1021.001" = "Remote Desktop Protocol"
    "T1021.002" = "SMB/Windows Admin Shares"
    "T1021.006" = "Windows Remote Management"
    "T1197" = "BITS Jobs"
    "T1037" = "Boot or Logon Initialization Scripts"
    "T1037.001" = "Logon Script"
    "T1037.005" = "Startup Items"
    "T1550" = "Use Alternate Authentication Material"
    "T1550.002" = "Pass the Hash"
    "T1550.003" = "Pass the Ticket"
    "T1136" = "Create Account"
    "T1136.001" = "Local Account"
    "T1074" = "Data Staged"
    "T1567" = "Exfiltration Over Web Service"
    "T1041" = "Exfiltration Over C2"
    "T1048" = "Exfiltration Over Alternative Protocol"
    "T1056" = "Input Capture"
    "T1056.001" = "Keylogging"
    "T1552" = "Unsecured Credentials"
    "T1552.001" = "Credentials In Files"
    "T1552.002" = "Credentials in Registry"
    "T1087" = "Account Discovery"
    "T1518" = "Software Discovery"
    "T1518.001" = "Security Software Discovery"
    "T1083" = "File and Directory Discovery"
    "T1135" = "Network Share Discovery"
    "T1046" = "Network Service Discovery"
    "T1018" = "Remote System Discovery"
    "T1033" = "System Owner/User Discovery"
    "T1082" = "System Information Discovery"
    "T1057" = "Process Discovery"
    "T1007" = "System Service Discovery"
    "T1497" = "Virtualization/Sandbox Evasion"
    "T1505" = "Server Software Component"
    "T1505.003" = "Web Shell"
    "T1548" = "Abuse Elevation Control Mechanism"
    "T1548.002" = "Bypass User Account Control"
    "T1134" = "Access Token Manipulation"
    "T1134.001" = "Token Impersonation"
    "T1134.002" = "Create Process with Token"
    "T1134.004" = "Parent PID Spoofing"
    "T1105" = "Ingress Tool Transfer"
    "T1040" = "Network Sniffing"
    "T1049" = "System Network Connections Discovery"
    "T1205" = "Traffic Signaling"
    "T1553" = "Subvert Trust Controls"
    "T1553.002" = "Code Signing"
    "T1553.004" = "Install Root Certificate"
    "T1218" = "System Binary Proxy Execution"
    "T1218.005" = "Mshta"
    "T1218.011" = "Rundll32"
    "T1218.010" = "Regsvr32"
    "T1218.001" = "Compiled HTML File"
    "T1216" = "System Script Proxy Execution"
    "T1070" = "Indicator Removal"
    "T1070.001" = "Clear Windows Event Logs"
    "T1070.004" = "File Deletion"
    "T1070.006" = "Timestomp"
    "T1564" = "Hide Artifacts"
    "T1564.001" = "Hidden Files and Directories"
    "T1564.004" = "NTFS File Attributes"
    "T1564.010" = "Process Argument Spoofing"
    "T1027" = "Obfuscated Files or Information"
    "T1027.010" = "Command Obfuscation"
    "T1036" = "Masquerading"
    "T1036.001" = "Invalid Code Signature"
    "T1036.005" = "Match Legitimate Name or Location"
    "T1036.007" = "Double File Extension"
    "T1620" = "Reflective Code Loading"
    "T1030" = "Data Transfer Size Limits"
    "T1134.005" = "SID-History Injection"
    "T1014" = "Rootkit"
    "T1059.001" = "PowerShell"
    "T1137" = "Office Application Startup"
    "T1204.002" = "Malicious File"
    "T1562.001" = "Disable or Modify Tools"
    "T1574.009" = "Path Interception by Unquoted Path"
    "T1222" = "File and Directory Permissions Modification"
}

# Severity color mapping
$Script:SeverityColors = @{
    "Critical" = "Magenta"
    "High"     = "Red"
    "Medium"   = "Yellow"
    "Low"      = "Cyan"
    "Info"     = "White"
}

# ===============================================================
# UTILITY FUNCTIONS
# ===============================================================

function Write-SOCLog {
    <#
    .SYNOPSIS
        Centralized logging with severity levels and color coding.
    #>
    param(
        [Parameter(Mandatory)]
        [string]$Message,

        [ValidateSet("Info", "Low", "Medium", "High", "Critical", "Success")]
        [string]$Level = "Info",

        [string]$Category = "General",
        [switch]$NoNewline
    )

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $colorMap = @{
        "Info"     = "White"
        "Low"      = "Cyan"
        "Medium"   = "Yellow"
        "High"     = "Red"
        "Critical" = "Magenta"
        "Success"  = "Green"
    }

    if (-not $Quiet) {
        $params = @{
            Object          = "[$timestamp] [$Level] [$Category] $Message"
            ForegroundColor = $colorMap[$Level]
            NoNewline       = $NoNewline
        }
        Write-Host @params
    }
}

function Add-Finding {
    <#
    .SYNOPSIS
        Adds a security finding to the centralized findings collection.
    #>
    param(
        [Parameter(Mandatory)]
        [string]$Title,

        [Parameter(Mandatory)]
        [string]$Description,

        [ValidateSet("Critical", "High", "Medium", "Low", "Info")]
        [string]$Severity = "Medium",

        [string]$Category = "General",
        [string]$Remediation = "",
        [string]$MITRE = "",
        [object]$Data = $null
    )

    $Script:Findings.Add([PSCustomObject]@{
        Timestamp   = Get-Date
        Title       = $Title
        Description = $Description
        Severity    = $Severity
        Category    = $Category
        Remediation = $Remediation
        MITRE       = if ($MITRE -and $MITREMapping) { Get-MITREInfo $MITRE } else { "" }
        Data        = $Data
    })

    if (-not $Quiet -and (Test-SeverityIncluded $Severity)) {
        Write-Host "  [$Severity] $Title" -ForegroundColor $Script:SeverityColors[$Severity]
        Write-Host "    $Description" -ForegroundColor DarkGray
    }
}

function Add-Alert {
    <#
    .SYNOPSIS
        Adds a real-time alert for monitoring mode.
    #>
    param(
        [Parameter(Mandatory)]
        [string]$Message,

        [ValidateSet("Critical", "High", "Medium", "Low")]
        [string]$Severity = "High",

        [string]$Category = "Monitoring",
        [object]$Data = $null
    )

    $alert = [PSCustomObject]@{
        Timestamp = Get-Date
        Message   = $Message
        Severity  = $Severity
        Category  = $Category
        Data      = $Data
    }

    [void]$Script:Alerts.Add($alert)

    $color = $Script:SeverityColors[$Severity]
    Write-Host "`n[!] ALERT [$Severity] $Category" -ForegroundColor $color
    Write-Host "   $Message" -ForegroundColor White
    Write-Host "   Time: $($alert.Timestamp)`n" -ForegroundColor DarkGray
}

function Resolve-CommandPath {
    <#
    .SYNOPSIS
        Finds the program inside a command line, including unquoted paths with spaces.
    #>
    param([string]$CommandLine)

    if (-not $CommandLine) { return $null }
    $text = [Environment]::ExpandEnvironmentVariables($CommandLine).Trim()
    $text = $text -replace '^\\\?\?\\', '' -replace '^\\SystemRoot', $env:SystemRoot
    $text = $text -replace '^system32\\', "$env:SystemRoot\System32\"
    if ($text -match '^"([^"]+)"') { return $Matches[1] }

    $parts = $text -split ' '
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $candidate = $parts[0..$i] -join ' '
        foreach ($path in @($candidate, "$candidate.exe")) {
            if ([IO.Path]::GetExtension($path) -and (Test-Path -LiteralPath $path -PathType Leaf -ErrorAction SilentlyContinue)) {
                return $path
            }
        }
    }
    if ($text -match '^(.+?\.(exe|dll|sys|ps1|bat|cmd|vbs|js))(\s|$)') { return $Matches[1] }
    return $parts[0]
}

function Test-SuspiciousCommand {
    <#
    .SYNOPSIS
        Returns the reason a command line looks suspicious, or nothing.
    #>
    param([string]$CommandLine)

    $rules = [ordered]@{
        'encoded PowerShell command'  = '\s[-/]e(c|nc|ncodedcommand)\s+[A-Za-z0-9+/=]{16,}'
        'hidden PowerShell window'    = '(powershell|pwsh).*-w(indowstyle)?\s+hidden'
        'download from the internet'  = 'downloadstring|downloadfile|invoke-webrequest|start-bitstransfer|net\.webclient'
        'code built at run time'      = 'invoke-expression|\biex\b|frombase64string'
        'certutil download or decode' = 'certutil.*(urlcache|-decode)'
        'BITS download'               = 'bitsadmin.*/transfer'
        'script run by a system tool' = '(mshta|regsvr32|rundll32)(\.exe)?["\s].*(https?:|javascript:|vbscript:|scrobj)'
        'runs from a temp folder'     = '\\(temp|tmp)\\'
        'runs from the Public folder' = '\\users\\public\\'
    }
    foreach ($reason in $rules.Keys) {
        if ($CommandLine -match $rules[$reason]) { return $reason }
    }
}

function Find-StoredCredential {
    <#
    .SYNOPSIS
        Name of the first setting that holds a literal secret. The value is never returned.
    #>
    param([string]$Text)

    $pattern = '(?i)(?:password|passwd|pwd|api[_-]?key|secret|token|access_key(?:_id)?)(?<=([\w-]{1,40}))["'']?[ \t]*[=:][ \t]*(["'']?)([^\s"''<>;,]{6,})'
    foreach ($match in [regex]::Matches($Text, $pattern)) {
        $value = $match.Groups[3].Value
        $isReference = $value -match '^[\$%{\[(@&|]|[(){}\[\]]|^(true|false|null|none|undefined|string|required|optional)$'
        $isPlaceholder = $value -match 'your|example|change_?me|placeholder|redacted|xxx|\*\*\*|dummy|sample'
        if (-not $isReference -and -not $isPlaceholder) { return $match.Groups[1].Value }
    }
}

function Get-SignatureStatus {
    <#
    .SYNOPSIS
        Signature status of a file. Results are cached because checks are slow.
    #>
    param([string]$Path)

    if (-not $Script:SignatureCache.ContainsKey($Path)) {
        $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction SilentlyContinue
        $Script:SignatureCache[$Path] = if ($signature) { [string]$signature.Status } else { "Unknown" }
    }
    return $Script:SignatureCache[$Path]
}

function Get-SeverityRank {
    param([string]$Severity)
    return [array]::IndexOf(@("Critical", "High", "Medium", "Low", "Info"), $Severity)
}

function Test-SeverityIncluded {
    <#
    .SYNOPSIS
        True when a severity passes the -SeverityFilter setting.
    #>
    param([string]$Severity)
    return $SeverityFilter -eq "All" -or (Get-SeverityRank $Severity) -le (Get-SeverityRank $SeverityFilter)
}

function Get-RegistryValues {
    <#
    .SYNOPSIS
        Values of a registry key as a name to text table, without PowerShell's own properties.
    #>
    param([string]$Path)

    $values = @{}
    $properties = Get-ItemProperty -Path $Path -ErrorAction SilentlyContinue
    if ($properties) {
        foreach ($property in $properties.PSObject.Properties) {
            if ($property.Name -notin @("PSPath", "PSParentPath", "PSChildName", "PSDrive", "PSProvider")) {
                $values[$property.Name] = @($property.Value) -join ', '
            }
        }
    }
    return $values
}

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-FileHashSafe {
    param([string]$Path)
    try {
        if (Test-Path $Path) {
            return (Get-FileHash -Path $Path -Algorithm SHA256 -ErrorAction Stop).Hash
        }
    } catch {}
    return "N/A"
}

function Get-FileInfo {
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return $null }
    $status = Get-SignatureStatus $Path
    return [PSCustomObject]@{
        Path            = $Path
        Size            = $item.Length
        Created         = $item.CreationTime
        Modified        = $item.LastWriteTime
        SHA256          = Get-FileHashSafe $Path
        Signed          = ($status -eq "Valid")
        SignatureStatus = $status
        Company         = $item.VersionInfo.CompanyName
        Product         = $item.VersionInfo.ProductName
        Version         = $item.VersionInfo.FileVersion
    }
}

function Format-TableOutput {
    param(
        [array]$Data,
        [string]$Title = "",
        [string]$EmptyMessage = "No data found."
    )

    if ($Quiet) { return }
    if ($Title) {
        Write-SOCLog -Message $Title -Level "Info"
    }

    if ($Data -and $Data.Count -gt 0) {
        $Data | Format-Table -AutoSize | Out-String | Write-Host
    } else {
        Write-SOCLog -Message $EmptyMessage -Level "Low"
    }
}

function Get-MITREInfo {
    param([string]$TechniqueID)
    if ($Script:MITREMap.ContainsKey($TechniqueID)) {
        return "$TechniqueID - $($Script:MITREMap[$TechniqueID])"
    }
    return $TechniqueID
}

# ===============================================================
# MODULE 1: SYSTEM AUDIT ENGINE
# ===============================================================

function Invoke-AutorunAudit {
    <#
    .SYNOPSIS
        Reviews programs that start automatically from registry Run keys and startup folders.
    #>
    Write-SOCLog -Message "=== AUTORUN & PERSISTENCE AUDIT ===" -Level "Info" -Category "Persistence"

    $runKeys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
    )

    $count = 0
    foreach ($key in $runKeys) {
        $values = Get-RegistryValues $key
        foreach ($name in $values.Keys) {
            $command = $values[$name]
            if (-not $command) { continue }
            $count++
            $path = Resolve-CommandPath $command
            $exists = [bool]($path -and (Test-Path -LiteralPath $path -PathType Leaf -ErrorAction SilentlyContinue))
            $signature = if ($exists) { Get-SignatureStatus $path } else { "N/A" }
            $reason = Test-SuspiciousCommand $command

            $severity = "Low"
            if ($reason) { $severity = "High" }
            elseif (-not $exists -or $signature -ne "Valid") { $severity = "Medium" }

            Add-Finding -Title "Autorun Entry: $name" `
                -Description "Key: $key`nCommand: $command`nSignature: $signature$(if ($reason) { "`nReason: $reason" })" `
                -Severity $severity -Category "Persistence" -MITRE "T1547.001" `
                -Remediation "Remove the entry if you do not recognise the program." `
                -Data ([PSCustomObject]@{
                    RegistryKey = $key
                    Name        = $name
                    Command     = $command
                    Path        = $path
                    FileExists  = $exists
                    Signature   = $signature
                    SHA256      = if ($exists) { Get-FileHashSafe $path } else { "N/A" }
                })
        }
    }

    foreach ($hive in @("HKLM:", "HKCU:")) {
        $autorun = (Get-ItemProperty "$hive\SOFTWARE\Microsoft\Command Processor" -ErrorAction SilentlyContinue).AutoRun
        if ($autorun) {
            $count++
            Add-Finding -Title "Command Prompt AutoRun Is Set" `
                -Description "Every cmd.exe window in $hive runs: $autorun" `
                -Severity "High" -Category "Persistence" -MITRE "T1547.001" `
                -Remediation "Delete the AutoRun value unless a known tool set it."
        }
    }

    $startupFolders = Get-Item -ErrorAction SilentlyContinue -Path @(
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
        "$env:SystemDrive\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
    )
    foreach ($folder in $startupFolders) {
        Get-ChildItem -LiteralPath $folder.FullName -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ne "desktop.ini" } |
            ForEach-Object {
                $count++
                Add-Finding -Title "Startup Folder Item: $($_.Name)" `
                    -Description "Located in: $($folder.FullName)" `
                    -Severity "Medium" -Category "Persistence" -MITRE "T1547.001" `
                    -Remediation "Check that this startup item is expected." `
                    -Data (Get-FileInfo $_.FullName)
            }
    }

    Write-SOCLog -Message "Autorun audit complete. Entries reviewed: $count" -Level "Success" -Category "Persistence"
}

function Invoke-ServiceAudit {
    <#
    .SYNOPSIS
        Checks running services for missing signatures, risky locations and unquoted paths.
    #>
    Write-SOCLog -Message "=== SERVICE SECURITY AUDIT ===" -Level "Info" -Category "Services"

    $services = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
        Where-Object { $_.State -eq "Running" -and $_.PathName })
    $checked = 0
    $issues = 0

    foreach ($service in $services) {
        $path = Resolve-CommandPath $service.PathName
        if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf -ErrorAction SilentlyContinue)) {
            Write-SOCLog -Message "Program not found for $($service.Name): $($service.PathName)" -Level "Low" -Category "Services"
            continue
        }
        $checked++
        $data = [PSCustomObject]@{
            Name      = $service.Name
            Path      = $path
            Signature = Get-SignatureStatus $path
            StartMode = $service.StartMode
            Account   = $service.StartName
        }

        if ($data.Signature -ne "Valid") {
            $issues++
            Add-Finding -Title "Unsigned Service: $($service.DisplayName)" `
                -Description "Path: $path`nSignature: $($data.Signature)`nAccount: $($service.StartName)" `
                -Severity "Medium" -Category "Services" -MITRE "T1543.003" `
                -Remediation "Confirm the service with its vendor, or remove it." -Data $data
        }
        if ($path -match '\\(temp|tmp|downloads)\\|\\users\\public\\|\\appdata\\') {
            $issues++
            Add-Finding -Title "Service in a User-Writable Folder: $($service.DisplayName)" `
                -Description "Path: $path`nA normal user can replace this file and gain the service's rights." `
                -Severity "High" -Category "Services" -MITRE "T1543.003" `
                -Remediation "Investigate it. Services should not run from temp or user folders." -Data $data
        }
        if ($service.PathName -notmatch '^\s*"' -and $path -match ' ' -and $path -notlike "$env:SystemRoot\*") {
            $issues++
            Add-Finding -Title "Unquoted Service Path: $($service.DisplayName)" `
                -Description "Path: $($service.PathName)`nWindows may run a different program placed earlier in this path." `
                -Severity "Medium" -Category "Services" -MITRE "T1574.009" `
                -Remediation "Put quotation marks around the path in the service settings." -Data $data
        }
    }

    Write-SOCLog -Message "Service audit complete. Checked: $checked of $($services.Count), issues: $issues" -Level "Success" -Category "Services"
}

function Invoke-AdminAudit {
    <#
    .SYNOPSIS
        Lists local administrators and accounts with recent password changes.
    #>
    Write-SOCLog -Message "=== PRIVILEGED ACCOUNT AUDIT ===" -Level "Info" -Category "Accounts"

    $users = @(Get-LocalUser -ErrorAction SilentlyContinue)
    foreach ($admin in @(Get-LocalGroupMember -SID "S-1-5-32-544" -ErrorAction SilentlyContinue)) {
        $account = $users | Where-Object { $_.SID.Value -eq $admin.SID.Value }
        if ($account -and -not $account.Enabled) { continue }
        $builtIn = $admin.SID.Value -like "S-1-5-21-*-500"
        Add-Finding -Title "Administrator Account: $($admin.Name)" `
            -Description "Type: $($admin.ObjectClass), Source: $($admin.PrincipalSource)$(if ($builtIn) { "`nThe built-in Administrator account is enabled." })" `
            -Severity $(if ($builtIn) { "Medium" } else { "Info" }) -Category "Accounts" -MITRE "T1078" `
            -Remediation "Remove administrator rights that are not needed."
    }

    foreach ($account in $users) {
        if ($account.Enabled -and $account.PasswordLastSet -gt (Get-Date).AddDays(-7)) {
            Add-Finding -Title "Recent Password Change: $($account.Name)" `
                -Description "Password set: $($account.PasswordLastSet)" `
                -Severity "Low" -Category "Accounts" -MITRE "T1136.001" `
                -Remediation "Confirm the change or the new account is expected."
        }
        if ($account.Enabled -and -not $account.PasswordRequired) {
            Add-Finding -Title "Account May Have No Password: $($account.Name)" `
                -Description "Windows does not require a password for this account." `
                -Severity "Medium" -Category "Accounts" -MITRE "T1078" `
                -Remediation "Require a password: net user `"$($account.Name)`" /passwordreq:yes"
        }
    }

    Write-SOCLog -Message "Account audit complete." -Level "Success" -Category "Accounts"
}

function Invoke-NetworkAudit {
    <#
    .SYNOPSIS
        Comprehensive network connection analysis and anomaly detection.
        Detects: Suspicious connections, unusual ports, beaconing patterns, DNS anomalies
    #>
    Write-SOCLog -Message "=== NETWORK FORENSICS AUDIT ===" -Level "Info" -Category "Network"

    # Established connections
    $connections = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | ForEach-Object {
        try {
            $process = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
            [PSCustomObject]@{
                LocalAddress    = $_.LocalAddress
                LocalPort       = $_.LocalPort
                RemoteAddress   = $_.RemoteAddress
                RemotePort      = $_.RemotePort
                State           = $_.State
                ProcessName     = $process.ProcessName
                PID             = $_.OwningProcess
                Path            = $process.Path
            }
        } catch {
            [PSCustomObject]@{
                LocalAddress  = $_.LocalAddress
                LocalPort     = $_.LocalPort
                RemoteAddress = $_.RemoteAddress
                RemotePort    = $_.RemotePort
                State         = $_.State
                ProcessName   = "Unknown"
                PID           = $_.OwningProcess
                Path          = "N/A"
            }
        }
    }

    # Ports often used by remote-access tools. A match is a lead, not proof.
    $suspiciousPorts = @(1337, 4444, 5555, 6666, 31337, 12345, 54321)
    $suspiciousConns = @($connections | Where-Object {
        ($_.RemotePort -in $suspiciousPorts -and $_.RemoteAddress -notmatch '^(127\.|::1$)') -or
        ($_.Path -and $_.RemoteAddress -notmatch '^(127\.|::1$)' -and $_.Path -match '\\(temp|tmp)\\|\\users\\public\\')
    })

    Format-TableOutput -Data ($connections | Select-Object -First 20) -Title "Active Established Connections (Top 20)"
    Format-TableOutput -Data $suspiciousConns -Title "Suspicious Connections" -EmptyMessage "No suspicious connections found."

    foreach ($conn in $suspiciousConns) {
        $severity = if ($conn.RemotePort -in $suspiciousPorts) { "High" } else { "Medium" }
        Add-Finding -Title "Suspicious Network Connection: $($conn.ProcessName)" `
            -Description "$($conn.ProcessName) ($($conn.PID)) connected to $($conn.RemoteAddress):$($conn.RemotePort)" `
            -Severity $severity `
            -Category "Network" `
            -Remediation "Investigate process and remote endpoint. Block if malicious." `
            -MITRE "T1071" `
            -Data $conn
    }

    # Listening ports
    $listeners = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
        try {
            $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
            [PSCustomObject]@{
                LocalAddress = $_.LocalAddress
                LocalPort    = $_.LocalPort
                ProcessName  = $proc.ProcessName
                PID          = $_.OwningProcess
                Path         = $proc.Path
            }
        } catch {
            [PSCustomObject]@{
                LocalAddress = $_.LocalAddress
                LocalPort    = $_.LocalPort
                ProcessName  = "Unknown"
                PID          = $_.OwningProcess
                Path         = "N/A"
            }
        }
    } | Sort-Object LocalPort

    Format-TableOutput -Data $listeners -Title "Listening Ports"

    # DNS Cache analysis
    Write-SOCLog -Message "Analyzing DNS cache..." -Level "Info" -Category "Network"
    $dnsCache = Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object -Property Name, Type, Data, TTL

    # Check for suspicious TLDs and domains
    $suspiciousTLDs = @('.tk', '.ml', '.ga', '.cf', '.top', '.xyz', '.click', '.download', '.work', '.date', '.racing', '.win')
    $suspiciousDNS = $dnsCache | Where-Object {
        foreach ($tld in $suspiciousTLDs) {
            if ($_.Name -like "*$tld") { return $true }
        }
        # Check for DGA-like patterns (high entropy)
        $domain = $_.Name -replace '\..*$', ''
        if ($domain.Length -gt 20 -and ($domain -replace '[aeiou]', '').Length / $domain.Length -gt 0.8) {
            return $true
        }
        return $false
    }

    Format-TableOutput -Data ($dnsCache | Select-Object -First 15) -Title "DNS Cache (Top 15)"
    Format-TableOutput -Data $suspiciousDNS -Title "Suspicious DNS Entries" -EmptyMessage "No suspicious DNS entries."

    foreach ($dns in $suspiciousDNS) {
        Add-Finding -Title "Suspicious DNS Entry: $($dns.Name)" `
            -Description "Resolves to: $($dns.Data)`nUnusual ending or random-looking name. Many are harmless, so check the domain first." `
            -Severity "Low" `
            -Category "Network" `
            -Remediation "Block domain, investigate connected processes." `
            -MITRE "T1071.004" `
            -Data $dns
    }

    # Firewall rules audit
    Write-SOCLog -Message "Auditing firewall rules..." -Level "Info" -Category "Network"
    $fwRules = Get-NetFirewallRule -Enabled True -ErrorAction SilentlyContinue |
        Where-Object { $_.Direction -eq "Inbound" -and $_.Action -eq "Allow" }

    $suspiciousRules = $fwRules | Where-Object {
        $_.DisplayName -match "(?i)(allow all|bypass|backdoor|\bncat\b|\bnc\.exe|meterpreter)"
    }

    Format-TableOutput -Data ($fwRules | Select-Object -First 10 DisplayName, Direction, Action, Profile) `
        -Title "Inbound Allow Firewall Rules (Top 10)"
    foreach ($rule in $suspiciousRules) {
        Add-Finding -Title "Inbound Firewall Rule to Review: $($rule.DisplayName)" `
            -Description "This rule allows inbound traffic. Profile: $($rule.Profile)" `
            -Severity "Medium" -Category "Network" `
            -Remediation "Disable the rule if it is not needed."
    }

    Write-SOCLog -Message "Network audit complete." -Level "Success" -Category "Network"
}

function Invoke-FileSystemAudit {
    <#
    .SYNOPSIS
        File system security audit with temporal analysis.
        Detects: Recently created executables, double extensions, alternate data streams
    #>
    Write-SOCLog -Message "=== FILE SYSTEM SECURITY AUDIT ===" -Level "Info" -Category "Filesystem"

    $folders = @($env:TEMP, "$env:SystemRoot\Temp", $env:PUBLIC, "$env:USERPROFILE\Downloads") |
        Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
    $programs = '\.(exe|dll|ps1|bat|cmd|vbs|js|wsf|hta|scr|pif|com)$'
    $doubleExtension = '\.(pdf|docx?|xlsx?|pptx?|txt|jpg|png|zip)\.(exe|dll|bat|cmd|ps1|vbs|js|scr|hta)$'
    $since = (Get-Date).AddDays(-7)

    foreach ($folder in $folders) {
        Write-SOCLog -Message "Scanning: $folder" -Level "Info" -Category "Filesystem"
        $files = @(Get-ChildItem -LiteralPath $folder -File -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.CreationTime -gt $since -and $_.Name -match $programs })

        foreach ($file in $files) {
            $details = "Path: $($file.FullName)`nSize: $($file.Length) bytes`nCreated: $($file.CreationTime)"
            if ($file.Name -match $doubleExtension) {
                Add-Finding -Title "Program Disguised as a Document: $($file.Name)" -Description $details `
                    -Severity "Critical" -Category "Filesystem" -MITRE "T1036.007" `
                    -Remediation "Do not open it. Quarantine the file and scan the system." `
                    -Data (Get-FileInfo $file.FullName)
                continue
            }
            $streams = @(Get-Item -LiteralPath $file.FullName -Stream * -ErrorAction SilentlyContinue |
                Where-Object { $_.Stream -notin @(':$DATA', 'Zone.Identifier', 'SmartScreen') })
            if ($streams.Count) {
                Add-Finding -Title "Alternate Data Stream: $($file.Name)" `
                    -Description "$details`nHidden streams: $($streams.Stream -join ', ')" `
                    -Severity "High" -Category "Filesystem" -MITRE "T1564.004" `
                    -Remediation "Inspect the stream with: Get-Content -Stream <name>"
            }
            if ($file.Extension -in @(".exe", ".dll", ".scr", ".com") -and (Get-SignatureStatus $file.FullName) -ne "Valid") {
                Add-Finding -Title "Recent Unsigned Program: $($file.Name)" -Description $details `
                    -Severity "Medium" -Category "Filesystem" -MITRE "T1105" `
                    -Remediation "Delete it if you do not recognise it." -Data (Get-FileInfo $file.FullName)
            }
        }
    }

    # Check for recently modified Office documents with macros
    $officePaths = @(
        "$env:USERPROFILE\Documents",
        "$env:USERPROFILE\Downloads",
        "$env:USERPROFILE\Desktop"
    )

    $macroExts = @('*.docm', '*.xlsm', '*.pptm')
    foreach ($path in $officePaths) {
        if (-not (Test-Path $path)) { continue }
        foreach ($ext in $macroExts) {
            Get-ChildItem -Path $path -Filter $ext -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-3) } |
                ForEach-Object {
                    Add-Finding -Title "Recent Macro-Enabled Document: $($_.Name)" `
                        -Description "Modified: $($_.LastWriteTime)`nPath: $($_.FullName)`nThis file type can run macros." `
                        -Severity "Medium" `
                        -Category "Filesystem" `
                        -Remediation "Scan with AV. Do not open untrusted macro documents." `
                        -MITRE "T1204.002" `
                        -Data (Get-FileInfo $_.FullName)
                }
        }
    }

    Write-SOCLog -Message "Filesystem audit complete." -Level "Success" -Category "Filesystem"
}

# ===============================================================
# MODULE 2: BRUTE FORCE & AUTH ATTACK DETECTION
# ===============================================================

function Invoke-BruteForceDetection {
    <#
    .SYNOPSIS
        Advanced brute force attack detection with anomaly analysis.
        Detects: Password spraying, credential stuffing, distributed attacks
    #>
    param(
        [int]$Threshold = 5,
        [int]$TimeWindow = 60
    )

    Write-SOCLog -Message "=== BRUTE FORCE ATTACK DETECTION ===" -Level "Info" -Category "BruteForce"
    Write-SOCLog -Message "Threshold: $Threshold attempts within ${TimeWindow} minutes" -Level "Info" -Category "BruteForce"

    $startTime = (Get-Date).AddMinutes(-$TimeWindow)

    # Event IDs for authentication
    $eventFilter = @{
        LogName   = 'Security'
        ID        = @(4624, 4625, 4740)
        StartTime = $startTime
    }

    try {
        $events = Get-WinEvent -FilterHashtable $eventFilter -ErrorAction SilentlyContinue
    } catch {
        Write-SOCLog -Message "Cannot read Security log. Ensure script runs as Admin." -Level "Critical" -Category "BruteForce"
        return
    }

    if (-not $events) {
        Write-SOCLog -Message "No authentication events in time window." -Level "Success" -Category "BruteForce"
        return
    }

    Write-SOCLog -Message "Analyzing $($events.Count) authentication events..." -Level "Info" -Category "BruteForce"

    # Parse events
    $parsedEvents = $events | ForEach-Object {
        $xml = [xml]$_.ToXml()
        $eventData = @{}
        foreach ($data in $xml.Event.EventData.Data) {
            $eventData[$data.Name] = $data.'#text'
        }

        [PSCustomObject]@{
            TimeCreated   = $_.TimeCreated
            EventID       = $_.Id
            TargetAccount = $eventData['TargetUserName']
            SourceIP      = ($eventData['IpAddress'] -replace '::ffff:', '')
            Workstation   = if ($_.Id -eq 4740) { $eventData['TargetDomainName'] } else { $eventData['WorkstationName'] }
            LogonType     = $eventData['LogonType']
            Status        = $eventData['Status']
            SubStatus     = $eventData['SubStatus']
            ProcessName   = $eventData['ProcessName']
        }
    }

    # Failed login analysis
    $failedLogins = @($parsedEvents | Where-Object { $_.EventID -eq 4625 })

    if ($failedLogins.Count -eq 0) {
        Write-SOCLog -Message "No failed logins detected." -Level "Success" -Category "BruteForce"
    } else {
        # Group by target account
        $byAccount = $failedLogins | Group-Object TargetAccount

        Write-SOCLog -Message "--- ACCOUNT ATTACK ANALYSIS ---" -Level "High" -Category "BruteForce"

        foreach ($group in $byAccount) {
            if ($group.Count -ge $Threshold) {
                $uniqueIPs = @($group.Group | Select-Object -ExpandProperty SourceIP -Unique | Where-Object { $_ -and $_ -ne '-' })
                $timeSpan = ($group.Group | Measure-Object TimeCreated -Maximum -Minimum)

                # Determine attack type
                $attackType = "Password Guessing"
                if ($uniqueIPs.Count -gt 3) { $attackType = "Distributed Attack" }

                Add-Finding -Title "BRUTE FORCE TARGET: $($group.Name)" `
                    -Description "Failed Attempts: $($group.Count)`nAttack Type: $attackType`nUnique Source IPs: $($uniqueIPs.Count)`nIP Addresses: $($uniqueIPs -join ', ')`nFirst Attempt: $($timeSpan.Minimum)`nLast Attempt: $($timeSpan.Maximum)" `
                    -Severity "Critical" `
                    -Category "BruteForce" `
                    -Remediation "Block source IPs, disable account if compromised, enable account lockout." `
                    -MITRE "T1110" `
                    -Data ([PSCustomObject]@{
                        Account = $group.Name
                        Attempts = $group.Count
                        AttackType = $attackType
                        SourceIPs = $uniqueIPs
                        TimeSpan = $timeSpan
                    })
            }
        }

        # Source IP analysis
        $byIP = $failedLogins | Where-Object { $_.SourceIP -and $_.SourceIP -ne '-' -and $_.SourceIP -ne '127.0.0.1' } |
            Group-Object SourceIP

        Write-SOCLog -Message "--- SOURCE IP ANALYSIS ---" -Level "Info" -Category "BruteForce"

        foreach ($ipGroup in $byIP) {
            if ($ipGroup.Count -ge $Threshold) {
                $targetedAccounts = @($ipGroup.Group | Select-Object -ExpandProperty TargetAccount -Unique)

                $attackType = "Targeted"
                if ($targetedAccounts.Count -gt 3) { $attackType = "Password Spraying" }

                Add-Finding -Title "Suspicious Source IP: $($ipGroup.Name)" `
                    -Description "Failed Attempts: $($ipGroup.Count)`nTargets: $($targetedAccounts.Count) accounts ($($targetedAccounts -join ', '))`nAttack Type: $attackType" `
                    -Severity "High" `
                    -Category "BruteForce" `
                    -Remediation "Block IP at firewall. Investigate all targeted accounts." `
                    -MITRE "T1110.003" `
                    -Data ([PSCustomObject]@{
                        SourceIP = $ipGroup.Name
                        Attempts = $ipGroup.Count
                        TargetedAccounts = $targetedAccounts
                        AttackType = $attackType
                    })
            }
        }

        # Successful logins after failures (compromise indicator)
        $successfulLogins = $parsedEvents | Where-Object { $_.EventID -eq 4624 -and $_.LogonType -in @(2, 3, 10) }
        foreach ($success in $successfulLogins) {
            $recentFailures = @($failedLogins | Where-Object {
                $_.TargetAccount -eq $success.TargetAccount -and
                $_.TimeCreated -lt $success.TimeCreated -and
                $_.TimeCreated -gt $success.TimeCreated.AddMinutes(-10)
            })

            if ($recentFailures.Count -ge 3) {
                Add-Finding -Title "POTENTIAL COMPROMISE: $($success.TargetAccount)" `
                    -Description "Account had $($recentFailures.Count) failed logins before successful login at $($success.TimeCreated) from $($success.SourceIP)" `
                    -Severity "Critical" `
                    -Category "BruteForce" `
                    -Remediation "FORCE PASSWORD RESET IMMEDIATELY. Review account activity." `
                    -MITRE "T1078" `
                    -Data $success
            }
        }
    }

    # Account lockouts
    $lockouts = $parsedEvents | Where-Object { $_.EventID -eq 4740 }
    foreach ($lock in $lockouts) {
        Add-Finding -Title "ACCOUNT LOCKOUT: $($lock.TargetAccount)" `
            -Description "Account locked out at $($lock.TimeCreated) from computer $($lock.Workstation)" `
            -Severity "High" `
            -Category "BruteForce" `
            -Remediation "Unlock account after verifying identity. Investigate source." `
            -MITRE "T1110"
    }

    Write-SOCLog -Message "Brute force detection complete. Events analyzed: $($events.Count)" -Level "Success" -Category "BruteForce"
}

# ===============================================================
# MODULE 3: ADVANCED PERSISTENCE DETECTION
# ===============================================================

function Invoke-AdvancedPersistenceScan {
    <#
    .SYNOPSIS
        Detects advanced persistence mechanisms beyond basic Run keys.
        Covers: WMI events, BITS jobs, Scheduled Tasks, Services hijacking,
                Office add-ins, LNK hijacking, COM hijacking
    #>
    Write-SOCLog -Message "=== ADVANCED PERSISTENCE SCAN ===" -Level "Info" -Category "Persistence"

    # 1. WMI Event Subscriptions (T1546.003)
    Write-SOCLog -Message "Checking WMI Event Subscriptions..." -Level "Info" -Category "Persistence"
    try {
        $wmiBindings = Get-CimInstance -ClassName __FilterToConsumerBinding -Namespace "root\subscription" -ErrorAction SilentlyContinue
        $wmiFilters = Get-CimInstance -ClassName __EventFilter -Namespace "root\subscription" -ErrorAction SilentlyContinue
        $wmiConsumers = Get-CimInstance -ClassName __EventConsumer -Namespace "root\subscription" -ErrorAction SilentlyContinue

        if ($wmiBindings -or $wmiFilters -or $wmiConsumers) {
            foreach ($binding in $wmiBindings) {
                # Windows ships with this subscription.
                if ($binding.Filter.Name -eq "SCM Event Log Filter" -and $binding.Consumer.Name -eq "SCM Event Log Consumer") { continue }
                $filter = $wmiFilters | Where-Object { $_.Name -eq $binding.Filter.Name }
                $consumer = $wmiConsumers | Where-Object { $_.Name -eq $binding.Consumer.Name }

                Add-Finding -Title "WMI Event Subscription: $($binding.Filter.Name)" `
                    -Description "Filter: $($filter.Name)`nQuery: $($filter.Query)`nConsumer: $($consumer.Name)`nCommand: $($consumer.CommandLineTemplate)" `
                    -Severity "High" `
                    -Category "Persistence" `
                    -Remediation "Some management tools use these. Remove it if you cannot tie it to one." `
                    -MITRE "T1546.003" `
                    -Data ([PSCustomObject]@{
                        Filter = $filter.Name
                        Query = $filter.Query
                        Consumer = $consumer.Name
                        Command = $consumer.CommandLineTemplate
                    })
            }
        } else {
            Write-SOCLog -Message "No WMI persistence found." -Level "Success" -Category "Persistence"
        }
    } catch {
        Write-SOCLog -Message "Cannot query WMI events: $_" -Level "Low" -Category "Persistence"
    }

    # 2. BITS Jobs (T1197)
    Write-SOCLog -Message "Checking BITS Jobs..." -Level "Info" -Category "Persistence"
    $bitsJobs = @()
    try {
        $bitsJobs = @(Get-BitsTransfer -AllUsers -ErrorAction Stop)
    } catch {
        Write-SOCLog -Message "Cannot list BITS jobs: $($_.Exception.Message)" -Level "Low" -Category "Persistence"
    }
    $suspiciousBITS = $bitsJobs | Where-Object {
        $_.FilesTotal -gt 0 -and ($_.JobState -eq 'Suspended' -or $_.FileList.RemoteName -match 'http')
    }

    foreach ($job in $suspiciousBITS) {
        Add-Finding -Title "BITS Download Job: $($job.DisplayName)" `
            -Description "State: $($job.JobState)`nOwner: $($job.OwnerAccountId)`nFiles: $(($job.FileList | ForEach-Object { $_.RemoteName }) -join ', ')" `
            -Severity "Low" `
            -Category "Persistence" `
            -Remediation "Windows and browsers use BITS for updates. Cancel jobs you do not recognise." `
            -MITRE "T1197" `
            -Data $job
    }

    # 3. Scheduled Tasks (T1053.005)
    Write-SOCLog -Message "Checking Scheduled Tasks..." -Level "Info" -Category "Persistence"
    $scheduledTasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.State -ne "Disabled" }

    $hiddenTasks = @()

    foreach ($task in $scheduledTasks) {
        if ($task.TaskName -match "[\x00-\x1f]") { $hiddenTasks += $task }

        foreach ($action in ($task.Actions | Where-Object { $_.Execute })) {
            $command = "$($action.Execute) $($action.Arguments)".Trim()
            $path = Resolve-CommandPath $action.Execute
            $reason = Test-SuspiciousCommand $command
            if (-not $reason -and $path -match '\\appdata\\' -and (Test-Path -LiteralPath $path -ErrorAction SilentlyContinue) -and
                (Get-SignatureStatus $path) -ne "Valid") {
                $reason = "unsigned program in a user folder"
            }
            if ($reason) {
                Add-Finding -Title "Suspicious Scheduled Task: $($task.TaskName)" `
                    -Description "Command: $command`nReason: $reason`nAuthor: $($task.Author)" `
                    -Severity "High" -Category "Persistence" -MITRE "T1053.005" `
                    -Remediation "Disable the task if you do not recognise it." `
                    -Data ([PSCustomObject]@{ TaskName = $task.TaskName; TaskPath = $task.TaskPath; Command = $command; Author = $task.Author })
            }
        }
    }

    if ($hiddenTasks.Count -gt 0) {
        foreach ($ht in $hiddenTasks) {
            Add-Finding -Title "HIDDEN SCHEDULED TASK DETECTED!" `
                -Description "Task name contains control characters: $($ht.TaskName)`nThis is a known evasion technique." `
                -Severity "Critical" `
                -Category "Persistence" `
                -Remediation "Delete hidden task immediately using schtasks.exe" `
                -MITRE "T1053.005" `
                -Data $ht
        }
    }

    # 4. COM Hijacking (T1546.015)
    Write-SOCLog -Message "Checking COM Hijacking..." -Level "Info" -Category "Persistence"
    # Read through .NET: the registry provider needs minutes for thousands of classes.
    $comRoots = @(
        @{ Hive = [Microsoft.Win32.Registry]::LocalMachine; Name = "HKLM" },
        @{ Hive = [Microsoft.Win32.Registry]::CurrentUser; Name = "HKCU" }
    )
    foreach ($root in $comRoots) {
        $classes = $root.Hive.OpenSubKey("SOFTWARE\Classes\CLSID")
        if (-not $classes) { continue }
        foreach ($clsid in $classes.GetSubKeyNames()) {
            $server = $null
            try { $server = $classes.OpenSubKey("$clsid\InprocServer32") } catch { continue }
            if (-not $server) { continue }
            $dllPath = [string]$server.GetValue("")
            $server.Close()
            if ($dllPath -notmatch '\\(temp|tmp)\\|\\appdata\\|\\users\\public\\') { continue }

            $dllPath = Resolve-CommandPath $dllPath
            $signature = if (Test-Path -LiteralPath $dllPath -PathType Leaf) { Get-SignatureStatus $dllPath } else { "File not found" }
            if ($signature -eq "Valid") { continue }
            Add-Finding -Title "COM Class Loads From a User Folder: $clsid" `
                -Description "Registry: $($root.Name)\SOFTWARE\Classes\CLSID`nDLL: $dllPath`nSignature: $signature" `
                -Severity "High" -Category "Persistence" -MITRE "T1546.015" `
                -Remediation "Per-user apps do this too. Remove the entry if you do not recognise the DLL." `
                -Data ([PSCustomObject]@{ CLSID = $clsid; DLL = $dllPath; Signature = $signature })
        }
        $classes.Close()
    }

    # 5. Office Add-ins & WLL Templates (T1137)
    Write-SOCLog -Message "Checking Office Add-ins..." -Level "Info" -Category "Persistence"
    $officeAddinPaths = @(
        "HKCU:\SOFTWARE\Microsoft\Office\*\Word\Addins",
        "HKCU:\SOFTWARE\Microsoft\Office\*\Excel\Addins",
        "HKCU:\SOFTWARE\Microsoft\Office\*\PowerPoint\Addins",
        "HKLM:\SOFTWARE\Microsoft\Office\*\Word\Addins",
        "HKLM:\SOFTWARE\Microsoft\Office\*\Excel\Addins"
    )

    foreach ($addinPath in $officeAddinPaths) {
        Get-ChildItem -Path $addinPath -ErrorAction SilentlyContinue | ForEach-Object {
            $props = Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue
            if ($props.'(Default)' -or $props.FriendlyName) {
                Add-Finding -Title "Office Add-in: $($_.PSChildName)" `
                    -Description "Path: $addinPath`nFriendlyName: $($props.FriendlyName)`nLoadBehavior: $($props.LoadBehavior)" `
                    -Severity "Medium" `
                    -Category "Persistence" `
                    -Remediation "Review and remove unauthorized Office add-ins." `
                    -MITRE "T1137" `
                    -Data $props
            }
        }
    }

    # 6. AppInit_DLLs and KnownDlls
    Write-SOCLog -Message "Checking AppInit DLLs..." -Level "Info" -Category "Persistence"
    $appInit = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" -ErrorAction SilentlyContinue
    if ($appInit.AppInit_DLLs) {
        Add-Finding -Title "AppInit_DLLs Configured!" `
            -Description "DLLs: $($appInit.AppInit_DLLs)`nLoadAppInit_DLLs: $($appInit.LoadAppInit_DLLs)" `
            -Severity "High" `
            -Category "Persistence" `
            -Remediation "Remove unauthorized AppInit DLLs unless required by security software." `
            -MITRE "T1546.010" `
            -Data $appInit
    }

    # 7. BootExecute and SetupExecute
    $bootExecute = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -ErrorAction SilentlyContinue
    if ($bootExecute.BootExecute -and ($bootExecute.BootExecute | Where-Object { $_ -ne 'autocheck autochk *' })) {
        Add-Finding -Title "BootExecute Modified!" `
            -Description "Value: $($bootExecute.BootExecute -join ', ')" `
            -Severity "Critical" `
            -Category "Persistence" `
            -Remediation "Restore default BootExecute value unless change is authorized." `
            -MITRE "T1547.001" `
            -Data $bootExecute
    }

    # 8. Winlogon Notify and Shell values
    $winlogon = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue
    if ($winlogon.Notify) {
        Add-Finding -Title "Winlogon Notification Package!" `
            -Description "Notify: $($winlogon.Notify)" `
            -Severity "High" `
            -Category "Persistence" `
            -Remediation "Remove unauthorized Winlogon notification packages." `
            -MITRE "T1547.004" `
            -Data $winlogon
    }
    if ($winlogon.Userinit -and $winlogon.Userinit -notmatch '^(C:\\Windows\\system32\\)?userinit\.exe,?\s*$') {
        Add-Finding -Title "Winlogon Userinit Modified!" `
            -Description "Userinit: $($winlogon.Userinit)`nExpected: C:\Windows\system32\userinit.exe," `
            -Severity "Critical" -Category "Persistence" -MITRE "T1547.004" `
            -Remediation "Restore the default value unless the change is authorised."
    }
    if ($winlogon.Shell -and $winlogon.Shell -ne "explorer.exe") {
        Add-Finding -Title "Winlogon Shell Modified!" `
            -Description "Shell: $($winlogon.Shell)`nExpected: explorer.exe" `
            -Severity "Critical" `
            -Category "Persistence" `
            -Remediation "Restore default shell to explorer.exe unless change is authorized." `
            -MITRE "T1547.004" `
            -Data $winlogon
    }

    # 9. LSA packages: DLLs that can see passwords at logon
    $lsa = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue
    $lsaChecks = @(
        @{ Name = "Security Packages"; MITRE = "T1547.005"; Default = @("", '""', "kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u", "cloudap") },
        @{ Name = "Authentication Packages"; MITRE = "T1547.002"; Default = @("", "msv1_0") },
        @{ Name = "Notification Packages"; MITRE = "T1547.002"; Default = @("", "scecli", "rassfm") }
    )
    foreach ($check in $lsaChecks) {
        $extra = @($lsa.($check.Name) | Where-Object { $_ -and $_ -notin $check.Default })
        if ($extra.Count) {
            Add-Finding -Title "Extra LSA $($check.Name)" `
                -Description "Not part of a default Windows install: $($extra -join ', ')" `
                -Severity "High" -Category "Persistence" -MITRE $check.MITRE `
                -Remediation "Confirm which product installed it. Attackers use these to capture passwords."
        }
    }

    Write-SOCLog -Message "Advanced persistence scan complete." -Level "Success" -Category "Persistence"
}

# ===============================================================
# MODULE 4: PROCESS & DRIVER ANALYSIS
# ===============================================================

function Invoke-MemoryAnalysis {
    <#
    .SYNOPSIS
        Reviews running processes: location, signature, parent process and known attack tools.
    #>
    Write-SOCLog -Message "=== PROCESS ANALYSIS ===" -Level "Info" -Category "Processes"

    $processes = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    $byId = @{}
    foreach ($process in $processes) { $byId[[int]$process.ProcessId] = $process }

    $system32 = "$env:SystemRoot\System32"
    $expectedParent = @{
        "services.exe" = "wininit.exe"
        "lsass.exe"    = "wininit.exe"
        "svchost.exe"  = "services.exe"
        "spoolsv.exe"  = "services.exe"
    }
    $systemNames = @("smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe", "spoolsv.exe")
    $attackTools = "^(mimikatz|pypykatz|sharpkatz|rubeus|seatbelt|sharphound|lazagne)"
    $office = "^(winword|excel|powerpnt|outlook)\.exe$"
    $shells = "^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32)\.exe$"

    foreach ($process in $processes) {
        $name = $process.Name
        $path = $process.ExecutablePath
        $parent = $byId[[int]$process.ParentProcessId]
        # Windows reuses process IDs, so a parent must be older than its child.
        if ($parent -and $parent.CreationDate -gt $process.CreationDate) { $parent = $null }
        $data = [PSCustomObject]@{
            Process     = $name
            PID         = $process.ProcessId
            Path        = $path
            CommandLine = $process.CommandLine
            Parent      = if ($parent) { $parent.Name } else { $null }
        }
        $summary = "PID: $($process.ProcessId)`nPath: $path`nParent: $($data.Parent)"

        if ($name -match $attackTools) {
            Add-Finding -Title "Known Attack Tool Running: $name" -Description $summary `
                -Severity "Critical" -Category "Processes" -MITRE "T1003.001" `
                -Remediation "Isolate the machine, then reset passwords used on it." -Data $data
        }
        if ($path -and $name -in $systemNames -and (Split-Path $path) -notin @($system32, "$env:SystemRoot\SysWOW64")) {
            Add-Finding -Title "System Process Name in the Wrong Folder: $name" -Description $summary `
                -Severity "Critical" -Category "Processes" -MITRE "T1036.005" `
                -Remediation "Treat it as malware posing as a Windows process." -Data $data
        }
        if ($parent -and $expectedParent.ContainsKey($name) -and $parent.Name -ne $expectedParent[$name]) {
            Add-Finding -Title "Unexpected Parent for $name" `
                -Description "$summary`nExpected parent: $($expectedParent[$name])" `
                -Severity "High" -Category "Processes" -MITRE "T1036.005" `
                -Remediation "Investigate the parent process." -Data $data
        }
        if ($parent -and $parent.Name -match $office -and $name -match $shells) {
            Add-Finding -Title "Office Application Started $name" `
                -Description "$summary`nCommand: $($process.CommandLine)" `
                -Severity "Critical" -Category "Processes" -MITRE "T1204.002" `
                -Remediation "Check recently opened documents and email attachments for macros." -Data $data
        }
        if ($path -match '\\(temp|tmp|downloads)\\|\\users\\public\\') {
            $signed = (Get-SignatureStatus $path) -eq "Valid"
            Add-Finding -Title "Process From a Risky Folder: $name" `
                -Description "$summary`nSigned: $signed" `
                -Severity $(if ($signed) { "Low" } else { "High" }) -Category "Processes" -MITRE "T1204.002" `
                -Remediation "Confirm you started this program." -Data $data
        } elseif ($path -and $path -notlike "$env:SystemRoot\*" -and (Get-SignatureStatus $path) -ne "Valid") {
            Add-Finding -Title "Unsigned Process: $name" -Description $summary `
                -Severity "Low" -Category "Processes" -MITRE "T1204.002" `
                -Remediation "Common for open-source tools. Confirm you recognise it." -Data $data
        }
    }

    Write-SOCLog -Message "Process analysis complete. Checked: $($processes.Count)" -Level "Success" -Category "Processes"
}

function Invoke-DriverAudit {
    <#
    .SYNOPSIS
        Checks the signatures of running kernel drivers.
    #>
    Write-SOCLog -Message "=== DRIVER SECURITY AUDIT ===" -Level "Info" -Category "Drivers"

    $drivers = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue |
        Where-Object { $_.State -eq "Running" -and $_.PathName })
    $checked = 0
    foreach ($driver in $drivers) {
        $path = Resolve-CommandPath $driver.PathName
        if (-not (Test-Path -LiteralPath $path -PathType Leaf -ErrorAction SilentlyContinue)) { continue }
        $checked++
        $signature = Get-SignatureStatus $path
        if ($signature -ne "Valid") {
            Add-Finding -Title "Unsigned Driver: $($driver.Name)" `
                -Description "Path: $path`nSignature: $signature" `
                -Severity "High" -Category "Drivers" -MITRE "T1014" `
                -Remediation "Drivers run with full system rights. Confirm the vendor or remove it." `
                -Data ([PSCustomObject]@{ Name = $driver.Name; Path = $path; Signature = $signature })
        }
    }

    Write-SOCLog -Message "Driver audit complete. Checked: $checked of $($drivers.Count)" -Level "Success" -Category "Drivers"
}

# ===============================================================
# MODULE 5: CREDENTIAL & PRIVILEGE AUDIT
# ===============================================================

function Invoke-CredentialAudit {
    <#
    .SYNOPSIS
        Searches for unsecured credentials and privilege escalation paths.
        Detects: Cleartext passwords, cached creds, UAC bypass, token abuse
    #>
    Write-SOCLog -Message "=== CREDENTIAL SECURITY AUDIT ===" -Level "Info" -Category "Credentials"

    # 1. Search for cleartext credentials in common locations
    $searchPaths = @(
        "$env:USERPROFILE\Documents",
        "$env:USERPROFILE\Desktop",
        "$env:USERPROFILE\Downloads",
        $env:TEMP,
        "C:\inetpub",
        "C:\xampp",
        "C:\wamp"
    )

    foreach ($path in $searchPaths) {
        if (-not (Test-Path $path)) { continue }

        Get-ChildItem -Path $path -File -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.Length -lt 1MB -and $_.FullName -notmatch '\\(node_modules|site-packages|\.git)\\' -and
                ($_.Name -like ".env*" -or $_.Extension -match "^\.(txt|config|xml|json|ini|yaml|yml|ps1|bat|cmd|vbs)$") } |
            ForEach-Object {
                try {
                    $content = Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue
                    $keyName = Find-StoredCredential $content
                    if ($keyName) {
                        Add-Finding -Title "Possible Stored Credential: $($_.Name)" `
                            -Description "File: $($_.FullName)`nSetting: $keyName = [REDACTED]" `
                            -Severity "Medium" `
                            -Category "Credentials" `
                            -Remediation "Move the secret to a credential store, then change it." `
                            -MITRE "T1552.001" `
                            -Data ([PSCustomObject]@{ File = $_.FullName; Setting = $keyName })
                    }
                } catch {}
            }
    }

    # 2. Registry credential search
    Write-SOCLog -Message "Checking registry for stored credentials..." -Level "Info" -Category "Credentials"
    $regCreds = @(
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    )

    foreach ($regPath in $regCreds) {
        $props = Get-ItemProperty $regPath -ErrorAction SilentlyContinue
        if ($props.DefaultPassword) {
            Add-Finding -Title "Cleartext Password in Registry!" `
                -Description "DefaultPassword found in $regPath`nAccount: $($props.DefaultUserName)" `
                -Severity "Critical" `
                -Category "Credentials" `
                -Remediation "Remove DefaultPassword from registry. Use secure authentication methods." `
                -MITRE "T1552.002" `
                -Data ([PSCustomObject]@{ RegistryPath = $regPath; Account = $props.DefaultUserName })
        }
    }

    # 3. UAC configuration check
    Write-SOCLog -Message "Checking UAC configuration..." -Level "Info" -Category "Credentials"
    $uacKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    $uacSettings = Get-ItemProperty $uacKey -ErrorAction SilentlyContinue

    if ($uacSettings.EnableLUA -eq 0) {
        Add-Finding -Title "UAC COMPLETELY DISABLED!" `
            -Description "EnableLUA is set to 0. UAC is disabled system-wide." `
            -Severity "Critical" `
            -Category "Credentials" `
            -Remediation "Re-enable UAC immediately. Set EnableLUA to 1." `
            -MITRE "T1548.002" `
            -Data $uacSettings
    } elseif ($uacSettings.ConsentPromptBehaviorAdmin -eq 0) {
        Add-Finding -Title "UAC Elevate Without Prompting!" `
            -Description "ConsentPromptBehaviorAdmin is 0. Admin elevation occurs without prompting." `
            -Severity "High" `
            -Category "Credentials" `
            -Remediation "Set ConsentPromptBehaviorAdmin to 2 (prompt for consent)." `
            -MITRE "T1548.002" `
            -Data $uacSettings
    }

    # 4. Credential Guard check
    $deviceGuard = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace "root\Microsoft\Windows\DeviceGuard" -ErrorAction SilentlyContinue
    if ($deviceGuard -and 1 -notin $deviceGuard.SecurityServicesRunning) {
        Add-Finding -Title "Credential Guard Not Enabled" `
            -Description "Credential Guard is not running. It needs Windows Enterprise or Education." `
            -Severity "Low" `
            -Category "Credentials" `
            -Remediation "Enable Credential Guard via GPO or registry (LsaCfgFlags = 1)." `
            -MITRE "T1003.001"
    }

    Write-SOCLog -Message "Credential audit complete." -Level "Success" -Category "Credentials"
}

# ===============================================================
# MODULE 6: WINDOWS EVENT LOG AUDIT
# ===============================================================

function Invoke-EventLogAudit {
    <#
    .SYNOPSIS
        Audits Windows Event Logs for security incidents and tampering.
    #>
    Write-SOCLog -Message "=== WINDOWS EVENT LOG AUDIT ===" -Level "Info" -Category "EventLogs"

    # Check for event log clearing (T1070.001)
    $clearEvents = Get-WinEvent -FilterHashtable @{
        LogName   = 'Security'
        ID        = 1102
        StartTime = (Get-Date).AddDays(-7)
    } -ErrorAction SilentlyContinue

    foreach ($evt in $clearEvents) {
        Add-Finding -Title "EVENT LOG CLEARED!" `
            -Description "Security log was cleared at $($evt.TimeCreated)`nAccount: $($evt.Properties[1].Value)" `
            -Severity "Critical" `
            -Category "EventLogs" `
            -Remediation "Investigate who cleared logs. This is a strong indicator of compromise." `
            -MITRE "T1070.001" `
            -Data $evt
    }

    # Check for service installation (possible malware)
    $serviceInstalls = Get-WinEvent -FilterHashtable @{
        LogName   = 'System'
        ID        = 7045
        StartTime = (Get-Date).AddDays(-7)
    } -ErrorAction SilentlyContinue

    foreach ($svc in $serviceInstalls) {
        $svcName = $svc.Properties[0].Value
        $svcPath = $svc.Properties[1].Value

        if ($svcPath -match '\\(temp|tmp)\\|\\appdata\\|\\users\\public\\|powershell|cmd(\.exe)?\s+/c|wscript') {
            Add-Finding -Title "Suspicious Service Installed: $svcName" `
                -Description "Path: $svcPath`nInstalled at: $($svc.TimeCreated)" `
                -Severity "High" `
                -Category "EventLogs" `
                -Remediation "Remove service immediately. Investigate installer." `
                -MITRE "T1543.003" `
                -Data ([PSCustomObject]@{ ServiceName = $svcName; Path = $svcPath; Time = $svc.TimeCreated })
        }
    }

    # PowerShell execution
    $psEvents = Get-WinEvent -FilterHashtable @{
        LogName   = 'Microsoft-Windows-PowerShell/Operational'
        ID        = 4104
        StartTime = (Get-Date).AddDays(-1)
    } -MaxEvents 500 -ErrorAction SilentlyContinue |
        Where-Object { $_.Properties[4].Value -ne $PSCommandPath }

    foreach ($psEvt in $psEvents) {
        $scriptBlock = $psEvt.Properties[2].Value
        if ($scriptBlock -match "Invoke-Mimikatz|Invoke-Shellcode|Invoke-ReflectivePEInjection|DownloadString|Net.WebClient|FromBase64String") {
            Add-Finding -Title "PowerShell Script to Review" `
                -Description "Ran at: $($psEvt.TimeCreated)`nMatched: $($Matches[0])`nScript: $(if ($psEvt.Properties[4].Value) { $psEvt.Properties[4].Value } else { "inline command, see event 4104 in Event Viewer" })" `
                -Severity "High" `
                -Category "EventLogs" `
                -Remediation "Investigate PowerShell execution. Check for malware." `
                -MITRE "T1059.001" `
                -Data ([PSCustomObject]@{ Time = $psEvt.TimeCreated; ScriptBlock = $scriptBlock.Substring(0, [Math]::Min(200, $scriptBlock.Length)) })
        }
    }

    Write-SOCLog -Message "Event log audit complete." -Level "Success" -Category "EventLogs"
}

# ===============================================================
# MODULE 7: REAL-TIME MONITORING ENGINE
# ===============================================================

function Get-MonitorSnapshot {
    <#
    .SYNOPSIS
        Current autorun registry values and processes, for comparison between checks.
    #>
    $registry = @{}
    foreach ($key in $Script:MonitoredKeys) {
        $values = Get-RegistryValues $key
        foreach ($name in $values.Keys) { $registry["$key|$name"] = $values[$name] }
    }
    foreach ($item in $Script:MonitoredValues) {
        $value = (Get-ItemProperty $item.Key -ErrorAction SilentlyContinue).($item.Name)
        if ($null -ne $value) { $registry["$($item.Key)|$($item.Name)"] = @($value) -join ', ' }
    }
    $processes = @{}
    foreach ($process in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
        $processes["$($process.ProcessId)|$($process.CreationDate)"] = $process
    }
    return @{ Registry = $registry; Processes = $processes }
}

function Compare-MonitorSnapshot {
    <#
    .SYNOPSIS
        Raises an alert for every registry change and risky new process between two snapshots.
    #>
    param([hashtable]$Before, [hashtable]$After)

    foreach ($id in $After.Registry.Keys) {
        $value = $After.Registry[$id]
        if ($Before.Registry.ContainsKey($id) -and $Before.Registry[$id] -eq $value) { continue }
        $action = if ($Before.Registry.ContainsKey($id)) { "changed" } else { "added" }
        $reason = Test-SuspiciousCommand $value
        Add-Alert -Message "Autorun value ${action}: $($id -replace '\|', ' -> ') = $value$(if ($reason) { " ($reason)" })" `
            -Severity $(if ($reason) { "Critical" } else { "Medium" }) -Category "RegistryMonitor"
    }
    foreach ($id in $Before.Registry.Keys) {
        if (-not $After.Registry.ContainsKey($id)) {
            Add-Alert -Message "Autorun value removed: $($id -replace '\|', ' -> ')" -Severity "Low" -Category "RegistryMonitor"
        }
    }
    foreach ($id in $After.Processes.Keys) {
        if ($Before.Processes.ContainsKey($id)) { continue }
        $process = $After.Processes[$id]
        $reason = Test-SuspiciousCommand "$($process.CommandLine) $($process.ExecutablePath)"
        if ($reason) {
            Add-Alert -Message "New process $($process.Name) (PID $($process.ProcessId)): $reason`n   $($process.CommandLine)" `
                -Severity "High" -Category "ProcessMonitor"
        }
    }
}

function Start-RealtimeMonitor {
    <#
    .SYNOPSIS
        Watches autorun registry values, new processes and, optionally, new files in temp folders.
    #>
    param(
        [int]$Interval = 10,
        [switch]$EnableFileWatcher,
        [int]$MaxCycles = 0
    )

    Write-SOCLog -Message "=== REAL-TIME SECURITY MONITOR ===" -Level "Info" -Category "Monitor"
    $snapshot = Get-MonitorSnapshot
    $watchers = @()
    $cycle = 0

    try {
        if ($EnableFileWatcher) {
            foreach ($path in (@($env:TEMP, "$env:SystemRoot\Temp", "$env:PUBLIC") | Where-Object { Test-Path $_ })) {
                $watcher = [System.IO.FileSystemWatcher]::new($path)
                $watcher.IncludeSubdirectories = $true
                try {
                    $watcher.EnableRaisingEvents = $true
                    Register-ObjectEvent -InputObject $watcher -EventName Created -SourceIdentifier "SOCToolkit.$($watchers.Count)" -ErrorAction Stop
                    $watchers += $watcher
                } catch {
                    $watcher.Dispose()
                    Write-SOCLog -Message "Cannot watch ${path}: $($_.Exception.Message)" -Level "Low" -Category "Monitor"
                }
            }
        }
        Write-SOCLog -Message "Checking every ${Interval}s. Press Ctrl+C to stop." -Level "Success" -Category "Monitor"

        while ($MaxCycles -eq 0 -or $cycle -lt $MaxCycles) {
            Start-Sleep -Seconds $Interval
            $cycle++
            $current = Get-MonitorSnapshot
            Compare-MonitorSnapshot -Before $snapshot -After $current
            $snapshot = $current

            foreach ($fileEvent in @(Get-Event -ErrorAction SilentlyContinue | Where-Object { $_.SourceIdentifier -like "SOCToolkit.*" })) {
                $created = $fileEvent.SourceEventArgs.FullPath
                if ($created -match '\.(exe|dll|ps1|bat|cmd|vbs|js|hta|scr)$') {
                    Add-Alert -Message "New program or script file: $created" -Severity "Medium" -Category "FileMonitor"
                }
                Remove-Event -EventIdentifier $fileEvent.EventIdentifier
            }

            if ($cycle % 60 -eq 0) {
                Invoke-BruteForceDetection -Threshold $Threshold -TimeWindow $TimeWindow
            }
        }
    } finally {
        for ($i = 0; $i -lt $watchers.Count; $i++) {
            Unregister-Event -SourceIdentifier "SOCToolkit.$i" -ErrorAction SilentlyContinue
            $watchers[$i].Dispose()
        }
        Get-Event -ErrorAction SilentlyContinue | Where-Object { $_.SourceIdentifier -like "SOCToolkit.*" } | Remove-Event
        Write-SOCLog -Message "Monitoring stopped after $cycle checks. Alerts: $($Script:Alerts.Count)" -Level "Info" -Category "Monitor"
    }
}

# ===============================================================
# MODULE 8: ADVANCED THREAT DETECTION
# ===============================================================

function Invoke-AdvancedThreatDetection {
    <#
    .SYNOPSIS
        Advanced threat hunting heuristics.
        Detects: Lateral movement, living-off-the-land binaries, AMSI bypass,
                 reflective loading, suspicious PowerShell
    #>
    Write-SOCLog -Message "=== ADVANCED THREAT DETECTION ===" -Level "Info" -Category "ThreatHunt"

    # 1. Built-in Windows tools started with risky arguments
    foreach ($process in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
        if ($process.ProcessId -eq $PID -or $process.Name -notmatch '^(certutil|bitsadmin|mshta|rundll32|regsvr32|wmic|curl|powershell|pwsh|cmd)\.exe$') { continue }
        $reason = Test-SuspiciousCommand $process.CommandLine
        if ($reason) {
            Add-Finding -Title "Risky Use of $($process.Name)" `
                -Description "PID: $($process.ProcessId)`nReason: $reason`nCommand: $($process.CommandLine)" `
                -Severity "High" -Category "ThreatHunt" -MITRE "T1218" `
                -Remediation "Find out what started it. Stop it if it is not expected." `
                -Data ([PSCustomObject]@{ Process = $process.Name; PID = $process.ProcessId; CommandLine = $process.CommandLine })
        }
    }

    # 2. AMSI bypass detection in PowerShell history
    $psHistoryPaths = @(
        "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
    )

    foreach ($histPath in $psHistoryPaths) {
        if (Test-Path $histPath) {
            $history = Get-Content $histPath -ErrorAction SilentlyContinue
            $amsiPatterns = @(
                "amsiInitFailed", "amsiSession", "AmsiScanBuffer", "AmsiScanString",
                "System.Management.Automation.AmsiUtils", "Invoke-Obfuscation"
            )

            foreach ($line in $history) {
                foreach ($pattern in $amsiPatterns) {
                    if ($line -match $pattern) {
                        Add-Finding -Title "AMSI BYPASS IN HISTORY!" `
                            -Description "Pattern: $pattern`nLine: $($line.Substring(0, [Math]::Min(150, $line.Length)))" `
                            -Severity "Critical" `
                            -Category "ThreatHunt" `
                            -Remediation "INVESTIGATE IMMEDIATELY. AMSI bypass indicates active evasion." `
                            -MITRE "T1562.001" `
                            -Data ([PSCustomObject]@{ Pattern = $pattern; Line = $line })
                        break
                    }
                }
            }
        }
    }

    # 3. PowerShell transcript detection
    $transcriptPaths = @(
        "$env:USERPROFILE\Documents",
        "C:\Transcripts"
    )

    foreach ($tpath in $transcriptPaths) {
        if (-not (Test-Path $tpath)) { continue }
        Get-ChildItem -Path $tpath -Filter "PowerShell_transcript*.txt" -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 5 |
            ForEach-Object {
                Add-Finding -Title "PowerShell Transcript Found: $($_.Name)" `
                    -Description "Path: $($_.FullName)`nCreated: $($_.CreationTime)`nModified: $($_.LastWriteTime)" `
                    -Severity "Info" `
                    -Category "ThreatHunt" `
                    -Remediation "Review transcripts for unauthorized PowerShell activity." `
                    -MITRE "T1059.001" `
                    -Data (Get-FileInfo $_.FullName)
            }
    }

    # 4. Check for suspicious named pipes
    $namedPipes = Get-ChildItem -Path "\\.\pipe\" -ErrorAction SilentlyContinue | Select-Object Name
    $suspiciousPipes = $namedPipes | Where-Object {
        $_.Name -match '^(msagent_|MSSE-|postex_|meterpreter|gruntsvc)'
    }

    foreach ($pipe in $suspiciousPipes) {
        Add-Finding -Title "Suspicious Named Pipe: $($pipe.Name)" `
            -Description "Potentially associated with C2 frameworks." `
            -Severity "Critical" `
            -Category "ThreatHunt" `
            -Remediation "Investigate process owning named pipe. Likely C2 implant." `
            -MITRE "T1071" `
            -Data $pipe
    }

    # 5. RDP and remote access check
    $rdpSettings = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -ErrorAction SilentlyContinue
    if ($rdpSettings.fDenyTSConnections -eq 0) {
        Add-Finding -Title "RDP is Enabled" `
            -Description "Remote Desktop is enabled on this system.`nPort: $((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -ErrorAction SilentlyContinue).PortNumber)" `
            -Severity "Medium" `
            -Category "ThreatHunt" `
            -Remediation "Disable RDP if not required. Use VPN for remote access." `
            -MITRE "T1021.001" `
            -Data $rdpSettings
    }

    # Shadow RDP check
    $shadowKey = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" -ErrorAction SilentlyContinue
    if ($shadowKey -and $shadowKey.Shadow -eq 2) {
        Add-Finding -Title "RDP Shadowing Enabled Without Consent!" `
            -Description "Administrators can shadow RDP sessions without user consent." `
            -Severity "High" `
            -Category "ThreatHunt" `
            -Remediation "Set Shadow = 0 (disabled) or 1 (with consent) via GPO." `
            -MITRE "T1021.001"
    }

    Write-SOCLog -Message "Advanced threat detection complete." -Level "Success" -Category "ThreatHunt"
}

# ===============================================================
# MODULE 9: SYSTEM HARDENING CHECK
# ===============================================================

function Invoke-HardeningCheck {
    <#
    .SYNOPSIS
        Checks system security configuration against best practices.
    #>
    Write-SOCLog -Message "=== SYSTEM HARDENING CHECK ===" -Level "Info" -Category "Hardening"

    # 1. Windows Defender status
    $defender = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($defender) {
        if (-not $defender.AntivirusEnabled -or -not $defender.RealTimeProtectionEnabled) {
            Add-Finding -Title "Microsoft Defender Real-Time Protection Is Off" `
                -Description "Antivirus enabled: $($defender.AntivirusEnabled)`nReal-time protection: $($defender.RealTimeProtectionEnabled)`nThis is expected if another antivirus is installed." `
                -Severity "High" `
                -Category "Hardening" `
                -Remediation "Turn on real-time protection, or confirm another antivirus is active." `
                -MITRE "T1562.001"
        }
        if ($defender.RealTimeProtectionEnabled) {
            Write-SOCLog -Message "Windows Defender is active." -Level "Success" -Category "Hardening"
        }
    }

    # 2. Firewall status
    $fwProfiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue
    foreach ($fwProfile in $fwProfiles) {
        if (-not $fwProfile.Enabled) {
            Add-Finding -Title "Firewall Profile Disabled: $($fwProfile.Name)" `
                -Description "The $($fwProfile.Name) firewall profile is disabled." `
                -Severity "High" `
                -Category "Hardening" `
                -Remediation "Enable firewall profile via: Set-NetFirewallProfile -Name $($fwProfile.Name) -Enabled True"
        }
    }

    # 3. SMBv1 check (deprecated protocol)
    $smb1 = $null
    try {
        $smb1 = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop
    } catch {
        Write-SOCLog -Message "Cannot check SMBv1: $($_.Exception.Message)" -Level "Low" -Category "Hardening"
    }
    if ($smb1 -and $smb1.State -eq "Enabled") {
        Add-Finding -Title "SMBv1 is ENABLED!" `
            -Description "SMBv1 is a deprecated protocol with known vulnerabilities (EternalBlue)." `
            -Severity "Critical" `
            -Category "Hardening" `
            -Remediation "Disable SMBv1: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol" `
            -MITRE "T1021.002"
    }

    # 4. LLMNR/NBT-NS check (responder attack vector)
    $llmnr = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -ErrorAction SilentlyContinue
    if ($null -eq $llmnr -or $llmnr.EnableMulticast -ne 0) {
        Add-Finding -Title "LLMNR Is Not Disabled" `
            -Description "LLMNR can be abused on a local network to capture password hashes." `
            -Severity "Medium" `
            -Category "Hardening" `
            -Remediation "Disable LLMNR via GPO: Computer Configuration > Administrative Templates > Network > DNS Client > Turn off multicast name resolution"
    }

    # 5. WDigest cleartext credentials
    $wdigest = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -ErrorAction SilentlyContinue
    if ($wdigest.UseLogonCredential -eq 1) {
        Add-Finding -Title "WDigest Cleartext Passwords Enabled!" `
            -Description "UseLogonCredential = 1. Passwords stored in cleartext in LSASS." `
            -Severity "Critical" `
            -Category "Hardening" `
            -Remediation "Set UseLogonCredential = 0 and reboot." `
            -MITRE "T1003.001"
    }

    # 6. PowerShell logging
    $psLogging = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -ErrorAction SilentlyContinue
    if (-not $psLogging.EnableScriptBlockLogging) {
        Add-Finding -Title "PowerShell Script Block Logging Not Enabled" `
            -Description "PowerShell activity is not being logged for security analysis." `
            -Severity "Medium" `
            -Category "Hardening" `
            -Remediation "Enable via GPO: Administrative Templates > Windows Components > Windows PowerShell > Turn on PowerShell Script Block Logging"
    }

    # 7. Office macro settings
    $macroSettings = @(
        "HKCU:\SOFTWARE\Microsoft\Office\*\Word\Security",
        "HKCU:\SOFTWARE\Microsoft\Office\*\Excel\Security"
    )
    foreach ($mpath in $macroSettings) {
        $macro = Get-ItemProperty $mpath -ErrorAction SilentlyContinue
        if ($macro.VBAWarnings -eq 1) {
            Add-Finding -Title "Office Macros Enabled Without Warning!" `
                -Description "VBAWarnings = 1 in $mpath`nMacros execute without user notification." `
                -Severity "High" `
                -Category "Hardening" `
                -Remediation "Set VBAWarnings = 2 (disable) or 3 (notify) via GPO." `
                -MITRE "T1204.002"
        }
    }

    Write-SOCLog -Message "Hardening check complete." -Level "Success" -Category "Hardening"
}

# ===============================================================
# MODULE 10: REPORT GENERATION
# ===============================================================

function Export-SecurityReport {
    <#
    .SYNOPSIS
        Generates security reports in multiple formats.
    #>
    param(
        [ValidateSet("HTML", "JSON", "CSV", "All")]
        [string]$Format = "HTML",

        [string]$ReportPath = (Get-Location).Path
    )

    $findings = @($Script:Findings | Where-Object { Test-SeverityIncluded $_.Severity } |
        Sort-Object @{ Expression = { Get-SeverityRank $_.Severity } }, Category, Title)
    if ($findings.Count -eq 0) {
        Write-SOCLog -Message "No findings to report." -Level "Info" -Category "Report"
        return
    }

    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $computerName = $env:COMPUTERNAME

    Write-SOCLog -Message "Generating reports in: $ReportPath" -Level "Info" -Category "Report"

    # Ensure output directory exists
    if (-not (Test-Path $ReportPath)) {
        New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null
    }

    # HTML Report
    if ($Format -in @("HTML", "All")) {
        $htmlPath = Join-Path $ReportPath "SecurityReport_${computerName}_${timestamp}.html"

        # Group findings by severity for summary
        $severityCounts = $findings | Group-Object Severity |
            Sort-Object { Get-SeverityRank $_.Name }

        $categoryCounts = $findings | Group-Object Category |
            Select-Object Name, Count | Sort-Object Count -Descending

        $htmlContent = @"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Audit Report - $computerName</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            color: #e0e0e0;
            min-height: 100vh;
        }
        .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
        .header {
            text-align: center;
            padding: 40px 20px;
            background: linear-gradient(135deg, #0f3460 0%, #16537e 100%);
            border-radius: 12px;
            margin-bottom: 30px;
            box-shadow: 0 8px 32px rgba(0,0,0,0.3);
        }
        .header h1 { font-size: 2.5em; margin-bottom: 10px; color: #00d4ff; }
        .header .meta { color: #8892b0; font-size: 1.1em; }
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        .summary-card {
            background: rgba(255,255,255,0.05);
            border-radius: 10px;
            padding: 20px;
            text-align: center;
            border: 1px solid rgba(255,255,255,0.1);
            backdrop-filter: blur(10px);
        }
        .summary-card.critical { border-color: #ff0040; }
        .summary-card.high { border-color: #ff6b35; }
        .summary-card.medium { border-color: #ffd93d; }
        .summary-card.low { border-color: #6bcb77; }
        .summary-card.info { border-color: #4d96ff; }
        .summary-card h3 { font-size: 2.5em; margin-bottom: 5px; }
        .summary-card.critical h3 { color: #ff0040; }
        .summary-card.high h3 { color: #ff6b35; }
        .summary-card.medium h3 { color: #ffd93d; }
        .summary-card.low h3 { color: #6bcb77; }
        .summary-card.info h3 { color: #4d96ff; }
        .summary-card p { color: #8892b0; font-size: 0.9em; }
        .section {
            background: rgba(255,255,255,0.03);
            border-radius: 12px;
            padding: 25px;
            margin-bottom: 20px;
            border: 1px solid rgba(255,255,255,0.08);
        }
        .section h2 {
            color: #00d4ff;
            margin-bottom: 20px;
            padding-bottom: 10px;
            border-bottom: 2px solid rgba(0,212,255,0.3);
        }
        table { width: 100%; border-collapse: collapse; }
        th {
            background: rgba(0,212,255,0.15);
            padding: 14px;
            text-align: left;
            font-weight: 600;
            color: #00d4ff;
            font-size: 0.85em;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        td {
            padding: 12px 14px;
            border-bottom: 1px solid rgba(255,255,255,0.05);
            font-size: 0.9em;
        }
        tr:hover { background: rgba(255,255,255,0.03); }
        .severity-badge {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 0.8em;
            font-weight: 600;
            text-transform: uppercase;
        }
        .severity-critical { background: rgba(255,0,64,0.2); color: #ff0040; }
        .severity-high { background: rgba(255,107,53,0.2); color: #ff6b35; }
        .severity-medium { background: rgba(255,217,61,0.2); color: #ffd93d; }
        .severity-low { background: rgba(107,203,119,0.2); color: #6bcb77; }
        .severity-info { background: rgba(77,150,255,0.2); color: #4d96ff; }
        .finding-title { font-weight: 600; color: #ccd6f6; }
        .finding-desc { color: #8892b0; font-size: 0.85em; margin-top: 4px; }
        .mitre-tag {
            display: inline-block;
            background: rgba(0,212,255,0.1);
            color: #00d4ff;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 0.8em;
            font-family: monospace;
        }
        .timestamp { color: #8892b0; font-size: 0.85em; }
        .category-tag {
            display: inline-block;
            background: rgba(136,146,176,0.15);
            color: #a8b2d1;
            padding: 2px 10px;
            border-radius: 12px;
            font-size: 0.8em;
        }
        .footer {
            text-align: center;
            padding: 30px;
            color: #8892b0;
            font-size: 0.9em;
            border-top: 1px solid rgba(255,255,255,0.08);
            margin-top: 40px;
        }
        .category-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 15px;
        }
        .category-item {
            background: rgba(255,255,255,0.03);
            padding: 15px;
            border-radius: 8px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        .category-item .count {
            background: rgba(0,212,255,0.15);
            color: #00d4ff;
            padding: 4px 12px;
            border-radius: 20px;
            font-weight: 600;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>WinSOC Security Report</h1>
            <p class="meta">$computerName | Generated: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss") | Findings: $($findings.Count)</p>
        </div>

        <div class="summary-grid">
            $(foreach ($sev in $severityCounts) {
                $class = $sev.Name.ToLower()
                "<div class='summary-card $class'><h3>$($sev.Count)</h3><p>$($sev.Name) Severity</p></div>"
            })
        </div>

        <div class="section">
            <h2>Findings by Category</h2>
            <div class="category-grid">
                $(foreach ($cat in $categoryCounts) {
                    "<div class='category-item'><span>$($cat.Name)</span><span class='count'>$($cat.Count)</span></div>"
                })
            </div>
        </div>

        <div class="section">
            <h2>Detailed Findings</h2>
            <table>
                <thead>
                    <tr>
                        <th>Time</th>
                        <th>Severity</th>
                        <th>Category</th>
                        <th>Finding</th>
                        <th>Description</th>
                        <th>MITRE</th>
                    </tr>
                </thead>
                <tbody>
"@

        foreach ($finding in $findings) {
            $sevClass = "severity-$($finding.Severity.ToLower())"
            $htmlContent += @"
                    <tr>
                        <td class="timestamp">$($finding.Timestamp.ToString("HH:mm:ss"))</td>
                        <td><span class="severity-badge $sevClass">$($finding.Severity)</span></td>
                        <td><span class="category-tag">$($finding.Category)</span></td>
                        <td class="finding-title">$([System.Net.WebUtility]::HtmlEncode($finding.Title))</td>
                        <td class="finding-desc">$([System.Net.WebUtility]::HtmlEncode($finding.Description).Replace("`n", "<br>"))</td>
                        <td>$(if ($finding.MITRE) { "<span class='mitre-tag'>$([System.Net.WebUtility]::HtmlEncode($finding.MITRE))</span>" } else { "-" })</td>
                    </tr>
"@
        }

        $htmlContent += @"
                </tbody>
            </table>
        </div>

        <div class="footer">
            <p>WinSOC v$Script:Version | Report generated on $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")</p>
            <p>This report contains security-sensitive information. Handle with care.</p>
        </div>
    </div>
</body>
</html>
"@

        $htmlContent | Out-File -FilePath $htmlPath -Encoding UTF8
        Write-SOCLog -Message "HTML report saved: $htmlPath" -Level "Success" -Category "Report"
    }

    # JSON Report
    if ($Format -in @("JSON", "All")) {
        $jsonPath = Join-Path $ReportPath "SecurityReport_${computerName}_${timestamp}.json"
        $reportData = [PSCustomObject]@{
            ReportMetadata = [PSCustomObject]@{
                ComputerName   = $computerName
                GeneratedAt    = (Get-Date -Format "o")
                Version        = $Script:Version
                TotalFindings  = $findings.Count
                ExecutionTime  = ((Get-Date) - $Script:StartTime).ToString()
                Parameters     = @{
                    Mode           = $Mode
                    SeverityFilter = $SeverityFilter
                    MITREMapping   = [bool]$MITREMapping
                }
            }
            Summary        = @{
                BySeverity = @($findings | Group-Object Severity | Select-Object Name, Count)
                ByCategory = @($findings | Group-Object Category | Select-Object Name, Count)
            }
            Findings       = @($findings | Select-Object Timestamp, Title, Description, Severity, Category, Remediation, MITRE, @{N='Data';E={
                if ($_.Data) {
                    try { $_.Data | ConvertTo-Json -Depth 2 -Compress -ErrorAction SilentlyContinue } catch { "ComplexObject" }
                } else { $null }
            }})
            Alerts         = @($Script:Alerts | Select-Object Timestamp, Message, Severity, Category)
        }
        $reportData | ConvertTo-Json -Depth 5 | Out-File -FilePath $jsonPath -Encoding UTF8
        Write-SOCLog -Message "JSON report saved: $jsonPath" -Level "Success" -Category "Report"
    }

    # CSV Report
    if ($Format -in @("CSV", "All")) {
        $csvPath = Join-Path $ReportPath "SecurityReport_${computerName}_${timestamp}.csv"
        $findings | Select-Object Timestamp, Severity, Category, Title, Description, Remediation, MITRE |
            Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
        Write-SOCLog -Message "CSV report saved: $csvPath" -Level "Success" -Category "Report"
    }

    Write-SOCLog -Message "Report generation complete." -Level "Success" -Category "Report"
}

# ===============================================================
# MODULE 11: INTERACTIVE MENU
# ===============================================================

function Show-InteractiveMenu {
    <#
    .SYNOPSIS
        Displays an interactive menu for the security toolkit.
    #>

    function Show-Header {
        Clear-Host
        Write-Host ""
        Write-Host "  WinSOC v$Script:Version" -ForegroundColor Cyan
        Write-Host "  Security auditing and monitoring for Windows" -ForegroundColor DarkCyan
        Write-Host "  Computer: $env:COMPUTERNAME | User: $env:USERNAME | Time: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor DarkGray
        Write-Host "  -------------------------------------------------------------------------" -ForegroundColor DarkGray
        Write-Host ""
    }

    function Show-MainMenu {
        Show-Header
        Write-Host "  MAIN MENU" -ForegroundColor Yellow
        Write-Host ""
        Write-Host "  [1] Full Security Audit" -ForegroundColor White
        Write-Host "  [2] Persistence and Autorun Audit" -ForegroundColor White
        Write-Host "  [3] Advanced Threat Detection" -ForegroundColor White
        Write-Host "  [4] Brute Force Attack Detection" -ForegroundColor White
        Write-Host "  [5] Process and Driver Analysis" -ForegroundColor White
        Write-Host "  [6] Network Forensics Audit" -ForegroundColor White
        Write-Host "  [7] Credential and Privilege Audit" -ForegroundColor White
        Write-Host "  [8] System Hardening Check" -ForegroundColor White
        Write-Host "  [9] Event Log Audit" -ForegroundColor White
        Write-Host "  [10] Real-Time Monitor" -ForegroundColor White
        Write-Host ""
        Write-Host "  [R] Generate Report" -ForegroundColor Green
        Write-Host "  [S] Settings" -ForegroundColor Green
        Write-Host "  [Q] Quit" -ForegroundColor Red
        Write-Host ""
        Write-Host "  -------------------------------------------------------------------------" -ForegroundColor DarkGray
    }

    function Show-SettingsMenu {
        Show-Header
        Write-Host "  SETTINGS" -ForegroundColor Yellow
        Write-Host ""
        Write-Host "  Current Settings:" -ForegroundColor Cyan
        Write-Host "    Output Format:    $OutputFormat" -ForegroundColor White
        Write-Host "    Output Path:      $OutputPath" -ForegroundColor White
        Write-Host "    Severity Filter:  $SeverityFilter" -ForegroundColor White
        Write-Host "    MITRE Mapping:    $(if ($MITREMapping) { 'Enabled' } else { 'Disabled' })" -ForegroundColor White
        Write-Host "    Threshold:        $Threshold" -ForegroundColor White
        Write-Host "    Time Window:      $TimeWindow minutes" -ForegroundColor White
        Write-Host "    Monitor Interval: $MonitorInterval seconds" -ForegroundColor White
        Write-Host ""
        Write-Host "  [1] Change Output Format" -ForegroundColor White
        Write-Host "  [2] Change Output Path" -ForegroundColor White
        Write-Host "  [3] Toggle Severity Filter" -ForegroundColor White
        Write-Host "  [4] Toggle MITRE Mapping" -ForegroundColor White
        Write-Host "  [5] Change Brute Force Threshold" -ForegroundColor White
        Write-Host "  [6] Change Time Window" -ForegroundColor White
        Write-Host "  [7] Change Monitor Interval" -ForegroundColor White
        Write-Host ""
        Write-Host "  [B] Back to Main Menu" -ForegroundColor Green
        Write-Host ""
    }

    # Main loop
    $running = $true
    while ($running) {
        Show-MainMenu
        $choice = Read-Host "  Enter your choice"

        switch ($choice) {
            '1' {
                Show-Header
                Write-Host "  Running FULL SECURITY AUDIT..." -ForegroundColor Cyan
                $Script:Findings.Clear()
                Invoke-AutorunAudit
                Invoke-ServiceAudit
                Invoke-AdminAudit
                Invoke-NetworkAudit
                Invoke-FileSystemAudit
                Invoke-AdvancedPersistenceScan
                Invoke-MemoryAnalysis
                Invoke-DriverAudit
                Invoke-CredentialAudit
                Invoke-EventLogAudit
                Invoke-AdvancedThreatDetection
                Invoke-HardeningCheck
                Write-Host "`n  Press Enter to continue..." -ForegroundColor DarkGray
                Read-Host
            }
            '2' {
                Show-Header
                Write-Host "  Running PERSISTENCE & AUTORUN AUDIT..." -ForegroundColor Cyan
                $Script:Findings.Clear()
                Invoke-AutorunAudit
                Invoke-ServiceAudit
                Invoke-AdvancedPersistenceScan
                Write-Host "`n  Press Enter to continue..." -ForegroundColor DarkGray
                Read-Host
            }
            '3' {
                Show-Header
                Write-Host "  Running ADVANCED THREAT DETECTION..." -ForegroundColor Cyan
                $Script:Findings.Clear()
                Invoke-AdvancedThreatDetection
                Invoke-EventLogAudit
                Write-Host "`n  Press Enter to continue..." -ForegroundColor DarkGray
                Read-Host
            }
            '4' {
                Show-Header
                Write-Host "  Running BRUTE FORCE DETECTION..." -ForegroundColor Cyan
                $Script:Findings.Clear()
                Invoke-BruteForceDetection -Threshold $Threshold -TimeWindow $TimeWindow
                Write-Host "`n  Press Enter to continue..." -ForegroundColor DarkGray
                Read-Host
            }
            '5' {
                Show-Header
                Write-Host "  Running PROCESS & DRIVER ANALYSIS..." -ForegroundColor Cyan
                $Script:Findings.Clear()
                Invoke-MemoryAnalysis
                Invoke-DriverAudit
                Write-Host "`n  Press Enter to continue..." -ForegroundColor DarkGray
                Read-Host
            }
            '6' {
                Show-Header
                Write-Host "  Running NETWORK FORENSICS AUDIT..." -ForegroundColor Cyan
                $Script:Findings.Clear()
                Invoke-NetworkAudit
                Write-Host "`n  Press Enter to continue..." -ForegroundColor DarkGray
                Read-Host
            }
            '7' {
                Show-Header
                Write-Host "  Running CREDENTIAL & PRIVILEGE AUDIT..." -ForegroundColor Cyan
                $Script:Findings.Clear()
                Invoke-CredentialAudit
                Write-Host "`n  Press Enter to continue..." -ForegroundColor DarkGray
                Read-Host
            }
            '8' {
                Show-Header
                Write-Host "  Running SYSTEM HARDENING CHECK..." -ForegroundColor Cyan
                $Script:Findings.Clear()
                Invoke-HardeningCheck
                Write-Host "`n  Press Enter to continue..." -ForegroundColor DarkGray
                Read-Host
            }
            '9' {
                Show-Header
                Write-Host "  Running EVENT LOG AUDIT..." -ForegroundColor Cyan
                $Script:Findings.Clear()
                Invoke-EventLogAudit
                Write-Host "`n  Press Enter to continue..." -ForegroundColor DarkGray
                Read-Host
            }
            '10' {
                Show-Header
                Write-Host "  Starting REAL-TIME MONITOR..." -ForegroundColor Cyan
                Write-Host "  Press Ctrl+C to stop monitoring." -ForegroundColor Yellow
                Start-Sleep -Seconds 2
                $Script:Findings.Clear()
                Start-RealtimeMonitor -Interval $MonitorInterval -EnableFileWatcher:$EnableRealtime
            }
            'R' {
                Show-Header
                Write-Host "  GENERATING REPORT..." -ForegroundColor Cyan
                if ($Script:Findings.Count -eq 0) {
                    Write-Host "  No findings to report. Run an audit first." -ForegroundColor Yellow
                } else {
                    Export-SecurityReport -Format $(if ($OutputFormat -eq "Console") { "HTML" } else { $OutputFormat }) -ReportPath $OutputPath
                }
                Write-Host "`n  Press Enter to continue..." -ForegroundColor DarkGray
                Read-Host
            }
            'S' {
                $settingsRunning = $true
                while ($settingsRunning) {
                    Show-SettingsMenu
                    $setChoice = Read-Host "  Enter your choice"

                    switch ($setChoice) {
                        '1' {
                            Write-Host "`n  Select format: Console, HTML, JSON, CSV, All" -ForegroundColor Cyan
                            $newFormat = Read-Host "  Enter format"
                            if ($newFormat -in @("Console", "HTML", "JSON", "CSV", "All")) {
                                $script:OutputFormat = $newFormat
                                Write-Host "  Output format set to: $newFormat" -ForegroundColor Green
                            } else {
                                Write-Host "  Invalid format." -ForegroundColor Red
                            }
                            Start-Sleep -Seconds 1
                        }
                        '2' {
                            $newPath = Read-Host "  Enter output path"
                            if (Test-Path $newPath) {
                                $script:OutputPath = $newPath
                                Write-Host "  Output path set to: $newPath" -ForegroundColor Green
                            } else {
                                Write-Host "  Path does not exist." -ForegroundColor Red
                            }
                            Start-Sleep -Seconds 1
                        }
                        '3' {
                            Write-Host "`n  Options: All, Critical, High, Medium, Low" -ForegroundColor Cyan
                            $newFilter = Read-Host "  Enter severity filter"
                            if ($newFilter -in @("All", "Critical", "High", "Medium", "Low")) {
                                $script:SeverityFilter = $newFilter
                                Write-Host "  Severity filter set to: $newFilter" -ForegroundColor Green
                            } else {
                                Write-Host "  Invalid filter." -ForegroundColor Red
                            }
                            Start-Sleep -Seconds 1
                        }
                        '4' {
                            $script:MITREMapping = -not $MITREMapping
                            Write-Host "  MITRE mapping: $(if ($MITREMapping) { 'Enabled' } else { 'Disabled' })" -ForegroundColor Green
                            Start-Sleep -Seconds 1
                        }
                        '5' {
                            $newThreshold = Read-Host "  Enter new threshold (default: 5)"
                            if ([int]::TryParse($newThreshold, [ref]$null)) {
                                $script:Threshold = [int]$newThreshold
                                Write-Host "  Threshold set to: $newThreshold" -ForegroundColor Green
                            }
                            Start-Sleep -Seconds 1
                        }
                        '6' {
                            $newWindow = Read-Host "  Enter new time window in minutes (default: 60)"
                            if ([int]::TryParse($newWindow, [ref]$null)) {
                                $script:TimeWindow = [int]$newWindow
                                Write-Host "  Time window set to: $newWindow minutes" -ForegroundColor Green
                            }
                            Start-Sleep -Seconds 1
                        }
                        '7' {
                            $newInterval = Read-Host "  Enter new monitor interval in seconds (default: 10)"
                            if ([int]::TryParse($newInterval, [ref]$null)) {
                                $script:MonitorInterval = [int]$newInterval
                                Write-Host "  Monitor interval set to: $newInterval seconds" -ForegroundColor Green
                            }
                            Start-Sleep -Seconds 1
                        }
                        'B' { $settingsRunning = $false }
                    }
                }
            }
            'Q' { $running = $false }
            default {
                Write-Host "`n  Invalid choice. Press Enter to continue..." -ForegroundColor Red
                Read-Host
            }
        }
    }

    Write-Host "`n  WinSOC closed." -ForegroundColor Cyan
}

# ===============================================================
# MAIN EXECUTION ENTRY POINT
# ===============================================================

function Start-SecurityOperations {
    <#
    .SYNOPSIS
        Main entry point for the Security Operations Toolkit.
    #>

    if (-not (Test-IsAdmin)) {
        Write-Host "ERROR: This script must be run as Administrator!" -ForegroundColor Red
        Write-Host "Right-click PowerShell and select 'Run as Administrator'." -ForegroundColor Yellow
        exit 1
    }

    # Banner
    if (-not $Quiet) {
        Write-Host ""
        Write-Host "  WinSOC v$Script:Version" -ForegroundColor Cyan
        Write-Host "  Computer: $env:COMPUTERNAME | User: $env:USERNAME" -ForegroundColor DarkGray
        Write-Host "  Mode: $Mode | Output: $OutputFormat | Filter: $SeverityFilter" -ForegroundColor DarkGray
        Write-Host "  $(if ($MITREMapping) { 'MITRE ATT&CK mapping enabled' })" -ForegroundColor DarkCyan
        Write-Host "  --------------------------------------------------" -ForegroundColor DarkGray
        Write-Host ""
    }

    # Load config if provided
    if ($ConfigPath -and (Test-Path $ConfigPath)) {
        try {
            $config = Get-Content $ConfigPath -Raw | ConvertFrom-Json
            if ($config.Threshold) { $script:Threshold = $config.Threshold }
            if ($config.TimeWindow) { $script:TimeWindow = $config.TimeWindow }
            if ($config.MonitorInterval) { $script:MonitorInterval = $config.MonitorInterval }
            Write-SOCLog -Message "Configuration loaded from: $ConfigPath" -Level "Success" -Category "Config"
        } catch {
            Write-SOCLog -Message "Failed to load config: $_" -Level "Medium" -Category "Config"
        }
    }

    # Execute based on mode
    switch ($Mode) {
        "Audit" {
            Invoke-AutorunAudit
            Invoke-ServiceAudit
            Invoke-AdminAudit
            Invoke-NetworkAudit
            Invoke-FileSystemAudit
            if ($OutputFormat -ne "Console") {
                Export-SecurityReport -Format $OutputFormat -ReportPath $OutputPath
            }
        }
        "BruteForce" {
            Invoke-BruteForceDetection -Threshold $Threshold -TimeWindow $TimeWindow
            if ($OutputFormat -ne "Console") {
                Export-SecurityReport -Format $OutputFormat -ReportPath $OutputPath
            }
        }
        "Monitor" {
            Start-RealtimeMonitor -Interval $MonitorInterval -EnableFileWatcher:$EnableRealtime
        }
        "Full" {
            # Run everything
            Invoke-AutorunAudit
            Invoke-ServiceAudit
            Invoke-AdminAudit
            Invoke-NetworkAudit
            Invoke-FileSystemAudit
            Invoke-AdvancedPersistenceScan
            Invoke-MemoryAnalysis
            Invoke-DriverAudit
            Invoke-CredentialAudit
            Invoke-EventLogAudit
            Invoke-AdvancedThreatDetection
            Invoke-HardeningCheck
            Invoke-BruteForceDetection -Threshold $Threshold -TimeWindow $TimeWindow

            if ($OutputFormat -ne "Console") {
                Export-SecurityReport -Format $OutputFormat -ReportPath $OutputPath
            }
        }
        "Interactive" {
            Show-InteractiveMenu
        }
    }

    # Summary
    $duration = (Get-Date) - $Script:StartTime
    if (-not $Quiet -and $Mode -ne "Interactive") {
        Write-Host ""
        Write-Host "  --------------------------------------------------" -ForegroundColor DarkGray
        Write-SOCLog -Message "Scan complete in $($duration.ToString('hh\:mm\:ss'))" -Level "Success" -Category "Summary"
        Write-SOCLog -Message "Total findings: $($Script:Findings.Count)" -Level "Info" -Category "Summary"

        $severitySummary = $Script:Findings | Group-Object Severity | Select-Object Name, Count
        foreach ($sev in $severitySummary) {
            $color = $Script:SeverityColors[$sev.Name]
            Write-Host "    [$($sev.Name)] $($sev.Count) findings" -ForegroundColor $color
        }
    }
}

# ===============================================================
# SCRIPT ENTRY POINT
# ===============================================================

# Dot-sourcing the script loads the functions without starting a scan.
if ($MyInvocation.InvocationName -ne ".") { Start-SecurityOperations }
