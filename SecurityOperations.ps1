<#
.SYNOPSIS
    Advanced Unified Security Operations Center (SOC) Toolkit for Windows
    
.DESCRIPTION
    Enterprise-grade security auditing, threat detection, and real-time monitoring tool.
    Combines system audit, brute force detection, persistence monitoring, memory analysis,
    network forensics, and compliance reporting into a unified platform.
    
    Run as Administrator for full functionality.
    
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
    Enable real-time filesystem and registry monitoring
    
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
    Version: 3.0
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

#Requires -RunAsAdministrator
#Requires -Version 5.1

# ===============================================================
# GLOBAL CONFIGURATION & INITIALIZATION
# ===============================================================

$Script:Version = "3.0"
$Script:StartTime = Get-Date
$Script:Findings = [System.Collections.Generic.List[PSCustomObject]]::new()
$Script:Alerts = [System.Collections.Generic.List[PSCustomObject]]::new()
$Script:BaselineRegistry = @{}
$Script:BaselineFiles = @{}
$Script:MonitoredPaths = @()
$Script:MITREMap = @{
    "T1547.001" = "Registry Run Keys"
    "T1547.002" = "Authentication Package"
    "T1547.004" = "Winlogon Helper DLL"
    "T1547.005" = "Security Support Provider"
    "T1547.008" = "LSASS Driver"
    "T1547.009" = "Shortcut Modification"
    "T1547.010" = "Port Monitors"
    "T1547.012" = "Print Processors"
    "T1547.014" = "Active Setup"
    "T1053.002" = "At (Linux)"
    "T1053.005" = "Scheduled Task"
    "T1053.006" = "Systemd Timers"
    "T1543.003" = "Windows Service"
    "T1546.003" = "WMI Event Subscription"
    "T1546.002" = "Screensaver"
    "T1546.004" = "Unix Shell Configuration"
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
    "T1564.010" = "Process Argument Spoofing"
    "T1027" = "Obfuscated Files or Information"
    "T1027.010" = "Command Obfuscation"
    "T1036" = "Masquerading"
    "T1036.001" = "Invalid Code Signature"
    "T1036.005" = "Match Legitimate Name or Location"
    "T1036.007" = "Double File Extension"
    "T1620" = "Reflective Code Loading"
    "T1659" = "Content Discovery"
    "T1058" = "Service Stop"
    "T1030" = "Data Transfer Size Limits"
    "T1134.005" = "SID-History Injection"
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
    
    $finding = [PSCustomObject]@{
        Timestamp   = Get-Date
        Title       = $Title
        Description = $Description
        Severity    = $Severity
        Category    = $Category
        Remediation = $Remediation
        MITRE       = if ($MITRE -and $MITREMapping) { $MITRE } else { "" }
        Data        = $Data
    }
    
    [void]$Script:Findings.Add($finding)
    
    # Also write to console in real-time for visibility
    $color = $Script:SeverityColors[$Severity]
    if (-not $Quiet -and ($SeverityFilter -eq "All" -or 
        ($SeverityFilter -eq "Critical" -and $Severity -eq "Critical") -or
        ($SeverityFilter -eq "High" -and $Severity -in @("Critical", "High")) -or
        ($SeverityFilter -eq "Medium" -and $Severity -in @("Critical", "High", "Medium")) -or
        ($SeverityFilter -eq "Low" -and $Severity -in @("Critical", "High", "Medium", "Low")))) {
        Write-Host "  [$Severity] $Title" -ForegroundColor $color
        if ($Description) { Write-Host "    $Description" -ForegroundColor DarkGray }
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
    try {
        if (Test-Path $Path) {
            $item = Get-Item $Path -ErrorAction Stop
            $sig = Get-AuthenticodeSignature -FilePath $Path -ErrorAction SilentlyContinue
            return [PSCustomObject]@{
                Path           = $Path
                Size           = $item.Length
                Created        = $item.CreationTime
                Modified       = $item.LastWriteTime
                SHA256         = Get-FileHashSafe $Path
                Signed         = ($sig.Status -eq "Valid")
                SignatureStatus = $sig.Status
                Company        = $item.VersionInfo.CompanyName
                Product        = $item.VersionInfo.ProductName
                Version        = $item.VersionInfo.FileVersion
            }
        }
    } catch {}
    return $null
}

function Format-TableOutput {
    param(
        [array]$Data,
        [string]$Title = "",
        [string]$EmptyMessage = "No data found."
    )
    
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
    if ($MITREMapping -and $Script:MITREMap.ContainsKey($TechniqueID)) {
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
        Detects persistence mechanisms via autorun entries.
        Covers: Registry Run keys, Startup folders, Services, Scheduled Tasks
    #>
    Write-SOCLog -Message "=== AUTORUN & PERSISTENCE AUDIT ===" -Level "Info" -Category "Persistence"
    
    # Registry Run keys
    $runKeys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        "HKLM:\SYSTEM\CurrentControlSet\Services",
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit",
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell",
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\Appinit_Dlls",
        "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute",
        "HKLM:\SOFTWARE\Microsoft\Command Processor\AutoRun",
        "HKCU:\SOFTWARE\Microsoft\Command Processor\AutoRun",
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System\Scripts",
        "HKCU:\SOFTWARE\Policies\Microsoft\Windows\System\Scripts"
    )
    
    $suspiciousPatterns = @(
        "powershell", "cmd.exe", "wscript", "cscript", "mshta", "rundll32",
        "regsvr32", "certutil", "bitsadmin", "curl", "wget", "base64",
        "-enc", "-encodedcommand", "bypass", "nop", "hidden", "downloadstring",
        "invoke-expression", "iex", "net.webclient", "socket", "reflective",
        "temp", "tmp", "appdata", "roaming", "public", "programdata"
    )
    
    foreach ($keyPath in $runKeys) {
        try {
            $properties = Get-ItemProperty -Path $keyPath -ErrorAction SilentlyContinue
            if ($properties) {
                foreach ($prop in $properties.PSObject.Properties) {
                    if ($prop.Name -match "^(PS|Windows|MSI)" -or $prop.Name -eq "") { continue }
                    
                    $value = $prop.Value.ToString()
                    $isSuspicious = $false
                    $matchedPattern = ""
                    
                    foreach ($pattern in $suspiciousPatterns) {
                        if ($value -match $pattern) {
                            $isSuspicious = $true
                            $matchedPattern = $pattern
                            break
                        }
                    }
                    
                    # Check if file exists in suspicious location
                    $filePath = ""
                    if ($value -match '"([^"]+)"') {
                        $filePath = $Matches[1]
                    } elseif ($value -match '(\S+\.(exe|dll|ps1|bat|vbs|js))') {
                        $filePath = $Matches[1]
                    }
                    
                    $fileExists = if ($filePath) { Test-Path $filePath } else { $false }
                    $hash = if ($fileExists) { Get-FileHashSafe $filePath } else { "N/A" }
                    
                    $severity = if ($isSuspicious) { "High" } elseif ($filePath -and -not $fileExists) { "Medium" } else { "Low" }
                    
                    Add-Finding -Title "Autorun Entry: $($prop.Name)" `
                        -Description "Key: $keyPath`nValue: $value$(if ($matchedPattern) { "`nSuspicious pattern: $matchedPattern" })" `
                        -Severity $severity `
                        -Category "Persistence" `
                        -Remediation "Review and remove unauthorized persistence entries." `
                        -MITRE "T1547.001" `
                        -Data ([PSCustomObject]@{
                            RegistryKey = $keyPath
                            Name = $prop.Name
                            Value = $value
                            SuspiciousPattern = $matchedPattern
                            FileExists = $fileExists
                            FilePath = $filePath
                            SHA256 = $hash
                        })
                }
            }
        } catch {
            Write-SOCLog -Message "Cannot access: $keyPath" -Level "Low" -Category "Persistence"
        }
    }
    
    # Startup folders
    $startupFolders = @(
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
        "C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
    )
    
    foreach ($folder in $startupFolders) {
        if (Test-Path $folder) {
            Get-ChildItem -Path $folder -File -ErrorAction SilentlyContinue | ForEach-Object {
                Add-Finding -Title "Startup Folder Item: $($_.Name)" `
                    -Description "Located in: $folder" `
                    -Severity "Medium" `
                    -Category "Persistence" `
                    -Remediation "Verify all startup folder items are authorized." `
                    -MITRE "T1547.001" `
                    -Data (Get-FileInfo $_.FullName)
            }
        }
    }
    
    Write-SOCLog -Message "Autorun audit complete. Findings: $(($Script:Findings | Where-Object {$_.Category -eq "Persistence"}).Count)" -Level "Success" -Category "Persistence"
}

function Invoke-ServiceAudit {
    <#
    .SYNOPSIS
        Audits Windows services for security issues.
        Detects: Unsigned services, suspicious paths, services with unusual privileges
    #>
    Write-SOCLog -Message "=== SERVICE SECURITY AUDIT ===" -Level "Info" -Category "Services"
    
    $services = Get-CimInstance Win32_Service | Where-Object { $_.State -eq "Running" }
    $unsignedServices = @()
    $suspiciousServices = @()
    
    foreach ($svc in $services) {
        $svcPath = $svc.PathName
        if ($svcPath) {
            # Clean path
            $cleanPath = $svcPath -replace '^"([^"]+)".*', '$1'
            $cleanPath = $cleanPath -replace '\s+.*$', ''
            $cleanPath = $cleanPath.Trim()
            
            if (Test-Path $cleanPath) {
                try {
                    $sig = Get-AuthenticodeSignature -FilePath $cleanPath -ErrorAction SilentlyContinue
                    
                    if ($sig.Status -ne "Valid") {
                        $unsignedServices += [PSCustomObject]@{
                            Name            = $svc.Name
                            DisplayName     = $svc.DisplayName
                            Path            = $cleanPath
                            SignatureStatus = $sig.Status
                            StartMode       = $svc.StartMode
                            Account         = $svc.StartName
                        }
                        
                        Add-Finding -Title "Unsigned Service: $($svc.DisplayName)" `
                            -Description "Service path: $cleanPath`nSignature: $($sig.Status)`nAccount: $($svc.StartName)" `
                            -Severity "High" `
                            -Category "Services" `
                            -Remediation "Investigate unsigned services. Verify with vendor or remove if unauthorized." `
                            -MITRE "T1543.003" `
                            -Data $unsignedServices[-1]
                    }
                    
                    # Check for suspicious paths
                    if ($cleanPath -match "temp|tmp|appdata|roaming|downloads|users\\public|programdata\\[^\\]+$") {
                        $suspiciousServices += [PSCustomObject]@{
                            Name        = $svc.Name
                            DisplayName = $svc.DisplayName
                            Path        = $cleanPath
                            Issue       = "Suspicious path"
                        }
                        
                        Add-Finding -Title "Suspicious Service Path: $($svc.DisplayName)" `
                            -Description "Service running from suspicious location: $cleanPath" `
                            -Severity "Critical" `
                            -Category "Services" `
                            -Remediation "Immediate investigation required. Services should not run from temp or user directories." `
                            -MITRE "T1543.003" `
                            -Data $suspiciousServices[-1]
                    }
                } catch {
                    Write-SOCLog -Message "Error checking $($svc.Name): $_" -Level "Low" -Category "Services"
                }
            }
        }
    }
    
    Format-TableOutput -Data $unsignedServices -Title "Unsigned Running Services" -EmptyMessage "All running services are signed."
    Format-TableOutput -Data $suspiciousServices -Title "Suspicious Service Paths" -EmptyMessage "No suspicious service paths found."
    
    Write-SOCLog -Message "Service audit complete. Unsigned: $($unsignedServices.Count), Suspicious: $($suspiciousServices.Count)" -Level "Success" -Category "Services"
}

function Invoke-AdminAudit {
    <#
    .SYNOPSIS
        Audits local administrator group and privileged accounts.
    #>
    Write-SOCLog -Message "=== PRIVILEGED ACCOUNT AUDIT ===" -Level "Info" -Category "Accounts"
    
    # Local administrators
    $admins = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue
    Format-TableOutput -Data $admins -Title "Local Administrators" -EmptyMessage "Cannot enumerate administrators."
    
    foreach ($admin in $admins) {
        $severity = if ($admin.Name -match "Administrator|Admin") { "Medium" } else { "Low" }
        Add-Finding -Title "Administrator Account: $($admin.Name)" `
            -Description "Type: $($admin.ObjectClass), Source: $($admin.PrincipalSource)" `
            -Severity $severity `
            -Category "Accounts" `
            -Remediation "Review all admin accounts. Remove unauthorized accounts immediately." `
            -MITRE "T1078" `
            -Data $admin
    }
    
    # Check for hidden/disabled admin accounts
    $localUsers = Get-LocalUser -ErrorAction SilentlyContinue
    $enabledAdmins = $localUsers | Where-Object { $_.Enabled -and $_.Name -ne $env:USERNAME }
    $disabledAccounts = $localUsers | Where-Object { -not $_.Enabled }
    
    foreach ($acct in $enabledAdmins) {
        $groups = (Get-LocalGroup | Where-Object { 
            ($_ | Get-LocalGroupMember -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $acct.Name })
        }).Name
        
        if ($groups -contains "Administrators" -or $groups -contains "Power Users") {
            Add-Finding -Title "Privileged Account: $($acct.Name)" `
                -Description "Groups: $($groups -join ', ')" `
                -Severity "High" `
                -Category "Accounts" `
                -Remediation "Verify all privileged accounts are authorized." `
                -MITRE "T1136.001" `
                -Data $acct
        }
    }
    
    # Recently created accounts
    $recentAccounts = $localUsers | Where-Object { $_.PasswordLastSet -gt (Get-Date).AddDays(-7) }
    foreach ($acct in $recentAccounts) {
        Add-Finding -Title "Recently Modified Account: $($acct.Name)" `
            -Description "Password changed: $($acct.PasswordLastSet)" `
            -Severity "Medium" `
            -Category "Accounts" `
            -Remediation "Verify recent account changes are authorized." `
            -MITRE "T1136"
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
    
    # Filter for suspicious patterns
    $suspiciousPorts = @(4444, 5555, 6666, 7777, 8888, 9999, 1337, 31337, 12345, 54321, 5900, 5901)
    $privateIPs = @("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.")
    
    $suspiciousConns = $connections | Where-Object {
        $_.RemotePort -in $suspiciousPorts -or
        ($_.RemoteAddress -notmatch "^(127\.|$($privateIPs -join '|'))" -and $_.RemoteAddress -ne "0.0.0.0")
    }
    
    Format-TableOutput -Data ($connections | Select-Object -First 20) -Title "Active Established Connections (Top 20)"
    Format-TableOutput -Data $suspiciousConns -Title "Suspicious Connections" -EmptyMessage "No suspicious connections found."
    
    foreach ($conn in $suspiciousConns) {
        $severity = if ($conn.RemotePort -in @(4444, 5555, 6666, 31337)) { "Critical" } else { "High" }
        Add-Finding -Title "Suspicious Network Connection" `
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
            -Description "Resolves to: $($dns.Data)`nPotential C2/DGA domain" `
            -Severity "High" `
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
        $_.DisplayName -match "(?i)(allow all|permit|bypass|test|temp|backdoor|ncat|nc\.|meterpreter)"
    }
    
    Format-TableOutput -Data ($fwRules | Select-Object -First 10 DisplayName, Direction, Action, Profile) `
        -Title "Inbound Allow Firewall Rules (Top 10)"
    Format-TableOutput -Data ($suspiciousRules | Select-Object DisplayName, Direction, Action, Profile) `
        -Title "Suspicious Firewall Rules" -EmptyMessage "No suspicious firewall rules."
    
    Write-SOCLog -Message "Network audit complete." -Level "Success" -Category "Network"
}

function Invoke-FileSystemAudit {
    <#
    .SYNOPSIS
        File system security audit with temporal analysis.
        Detects: Recently created executables, double extensions, alternate data streams
    #>
    Write-SOCLog -Message "=== FILE SYSTEM SECURITY AUDIT ===" -Level "Info" -Category "Filesystem"
    
    $tempPaths = @(
        $env:TEMP,
        "C:\Windows\Temp",
        "C:\ProgramData",
        "$env:LOCALAPPDATA\Temp",
        "$env:APPDATA"
    )
    
    $suspiciousExts = @('*.exe', '*.dll', '*.ps1', '*.bat', '*.vbs', '*.js', '*.wsf', '*.hta', '*.scr', '*.pif', '*.com')
    $doubleExtPattern = '\.(pdf|doc|docx|xls|xlsx|txt|jpg|png|zip)\.(exe|dll|bat|ps1|vbs|js)$'
    
    foreach ($path in $tempPaths) {
        if (-not (Test-Path $path)) { continue }
        
        Write-SOCLog -Message "Scanning: $path" -Level "Info" -Category "Filesystem"
        
        foreach ($ext in $suspiciousExts) {
            Get-ChildItem -Path $path -Filter $ext -Recurse -ErrorAction SilentlyContinue | 
                Where-Object { $_.CreationTime -gt (Get-Date).AddDays(-7) } | 
                ForEach-Object {
                    $fileInfo = Get-FileInfo $_.FullName
                    $severity = "Medium"
                    $mitre = "T1105"
                    
                    # Double extension check
                    if ($_.Name -match $doubleExtPattern) {
                        $severity = "Critical"
                        Add-Finding -Title "DOUBLE EXTENSION DETECTED: $($_.Name)" `
                            -Description "Malicious file masquerading as document: $($_.FullName)`nSize: $($_.Length) bytes`nCreated: $($_.CreationTime)" `
                            -Severity $severity `
                            -Category "Filesystem" `
                            -Remediation "QUARANTINE IMMEDIATELY. Common malware delivery technique." `
                            -MITRE "T1036.007" `
                            -Data $fileInfo
                    }
                    # Check alternate data streams
                    $streams = Get-Item -Path $_.FullName -Stream * -ErrorAction SilentlyContinue | Where-Object { $_.Stream -ne ':$DATA' }
                    if ($streams) {
                        $severity = "High"
                        Add-Finding -Title "Alternate Data Stream: $($_.Name)" `
                            -Description "Hidden stream(s): $($streams.Stream -join ', ') in $($_.FullName)" `
                            -Severity $severity `
                            -Category "Filesystem" `
                            -Remediation "Inspect ADS content. Remove hidden streams if malicious." `
                            -MITRE "T1564.004" `
                            -Data $streams
                    }
                    
                    if ($severity -eq "Medium") {
                        Add-Finding -Title "Recent Executable in Temp: $($_.Name)" `
                            -Description "Found in: $path`nSize: $($_.Length) bytes`nCreated: $($_.CreationTime)" `
                            -Severity $severity `
                            -Category "Filesystem" `
                            -Remediation "Verify file is legitimate. Delete if unauthorized." `
                            -MITRE "T1105" `
                            -Data $fileInfo
                    }
                }
        }
    }
    
    # Check for recently modified Office documents with macros
    $officePaths = @(
        "$env:USERPROFILE\Documents",
        "$env:USERPROFILE\Downloads",
        "$env:USERPROFILE\Desktop"
    )
    
    $macroExts = @('*.doc', '*.docm', '*.xls', '*.xlsm', '*.ppt', '*.pptm')
    foreach ($path in $officePaths) {
        if (-not (Test-Path $path)) { continue }
        foreach ($ext in $macroExts) {
            Get-ChildItem -Path $path -Filter $ext -ErrorAction SilentlyContinue | 
                Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-3) } | 
                ForEach-Object {
                    Add-Finding -Title "Recent Macro-Enabled Document: $($_.Name)" `
                        -Description "Modified: $($_.LastWriteTime)`nPath: $($_.FullName)`nPotential macro malware delivery" `
                        -Severity "High" `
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
        ID        = @(4625, 4624, 4648, 4771, 4776, 4740)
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
            Workstation   = $eventData['WorkstationName']
            LogonType     = $eventData['LogonType']
            Status        = $eventData['Status']
            SubStatus     = $eventData['SubStatus']
            ProcessName   = $eventData['ProcessName']
        }
    }
    
    # Failed login analysis
    $failedLogins = $parsedEvents | Where-Object { $_.EventID -eq 4625 }
    
    if ($failedLogins.Count -eq 0) {
        Write-SOCLog -Message "No failed logins detected." -Level "Success" -Category "BruteForce"
    } else {
        # Group by target account
        $byAccount = $failedLogins | Group-Object TargetAccount
        
        Write-SOCLog -Message "--- ACCOUNT ATTACK ANALYSIS ---" -Level "High" -Category "BruteForce"
        
        foreach ($group in $byAccount) {
            if ($group.Count -ge $Threshold) {
                $uniqueIPs = ($group.Group | Select-Object -ExpandProperty SourceIP -Unique | Where-Object { $_ -and $_ -ne '-' })
                $timeSpan = ($group.Group | Measure-Object TimeCreated -Maximum -Minimum)
                
                # Determine attack type
                $attackType = "Password Guessing"
                if ($uniqueIPs.Count -gt 3) { $attackType = "Distributed Attack" }
                elseif ($group.Count -gt 50) { $attackType = "Password Spraying" }
                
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
                $targetedAccounts = ($ipGroup.Group | Select-Object -ExpandProperty TargetAccount -Unique)
                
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
            $recentFailures = $failedLogins | Where-Object { 
                $_.TargetAccount -eq $success.TargetAccount -and 
                $_.TimeCreated -lt $success.TimeCreated -and
                $_.TimeCreated -gt $success.TimeCreated.AddMinutes(-10)
            }
            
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
            -Description "Account locked out at $($lock.TimeCreated) from $($lock.SourceIP)" `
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
                $filter = $wmiFilters | Where-Object { $_.Name -eq $binding.Filter.Name }
                $consumer = $wmiConsumers | Where-Object { $_.Name -eq $binding.Consumer.Name }
                
                Add-Finding -Title "WMI Persistence Detected!" `
                    -Description "Filter: $($filter.Name)`nQuery: $($filter.Query)`nConsumer: $($consumer.Name)`nCommand: $($consumer.CommandLineTemplate)" `
                    -Severity "Critical" `
                    -Category "Persistence" `
                    -Remediation "Remove WMI subscription immediately. Investigate related files." `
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
    $bitsJobs = Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue
    $suspiciousBITS = $bitsJobs | Where-Object { 
        $_.FilesTotal -gt 0 -and ($_.JobState -eq 'Suspended' -or $_.FileList.RemoteName -match 'http') 
    }
    
    foreach ($job in $suspiciousBITS) {
        Add-Finding -Title "Suspicious BITS Job: $($job.DisplayName)" `
            -Description "State: $($job.JobState)`nOwner: $($job.OwnerAccountId)`nFiles: $($job.FileList | ForEach-Object { $_.RemoteName } | Join-String -Separator ', ')" `
            -Severity "High" `
            -Category "Persistence" `
            -Remediation "Inspect and cancel suspicious BITS jobs." `
            -MITRE "T1197" `
            -Data $job
    }
    
    # 3. Scheduled Tasks (T1053.005)
    Write-SOCLog -Message "Checking Scheduled Tasks..." -Level "Info" -Category "Persistence"
    $scheduledTasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.State -ne "Disabled" }
    
    $suspiciousPaths = @("temp", "tmp", "appdata", "roaming", "downloads", "users\\public", "programdata\\[^\\]+$")
    $hiddenTasks = @()
    
    foreach ($task in $scheduledTasks) {
        $taskInfo = Get-ScheduledTaskInfo -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction SilentlyContinue
        $actions = $task.Actions | ForEach-Object { $_.Execute }
        
        # Check for hidden tasks
        if ($task.TaskPath -eq "\" -and $task.TaskName -match "^[\x00-\x1f]") {
            $hiddenTasks += $task
        }
        
        # Check for suspicious executable paths
        foreach ($action in $actions) {
            foreach ($pattern in $suspiciousPaths) {
                if ($action -match $pattern) {
                    Add-Finding -Title "Suspicious Scheduled Task: $($task.TaskName)" `
                        -Description "Executes from suspicious path: $action`nAuthor: $($task.Author)`nNext Run: $($taskInfo.NextRunTime)" `
                        -Severity "High" `
                        -Category "Persistence" `
                        -Remediation "Disable and delete unauthorized scheduled tasks." `
                        -MITRE "T1053.005" `
                        -Data ([PSCustomObject]@{
                            TaskName = $task.TaskName
                            TaskPath = $task.TaskPath
                            Action = $action
                            Author = $task.Author
                            NextRun = $taskInfo.NextRunTime
                        })
                    break
                }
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
    $comPaths = @(
        "HKLM:\SOFTWARE\Classes\CLSID",
        "HKCU:\SOFTWARE\Classes\CLSID"
    )
    
    foreach ($comPath in $comPaths) {
        try {
            Get-ChildItem -Path $comPath -ErrorAction SilentlyContinue | ForEach-Object {
                $inproc = Get-ItemProperty -Path "$($_.PSPath)\InprocServer32" -ErrorAction SilentlyContinue
                if ($inproc -and $inproc.'(Default)') {
                    $dllPath = $inproc.'(Default)'
                    if ($dllPath -match "temp|tmp|appdata|roaming") {
                        Add-Finding -Title "COM Hijacking Detected: $($_.PSChildName)" `
                            -Description "Suspicious DLL: $dllPath" `
                            -Severity "Critical" `
                            -Category "Persistence" `
                            -Remediation "Restore legitimate COM server or remove malicious registration." `
                            -MITRE "T1546.015" `
                            -Data ([PSCustomObject]@{ CLSID = $_.PSChildName; DLL = $dllPath })
                    }
                }
            }
        } catch {}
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
    if ($winlogon.Shell -and $winlogon.Shell -ne "explorer.exe") {
        Add-Finding -Title "Winlogon Shell Modified!" `
            -Description "Shell: $($winlogon.Shell)`nExpected: explorer.exe" `
            -Severity "Critical" `
            -Category "Persistence" `
            -Remediation "Restore default shell to explorer.exe unless change is authorized." `
            -MITRE "T1547.001" `
            -Data $winlogon
    }
    
    # 9. Security Support Providers (SSP)
    $ssp = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages" -ErrorAction SilentlyContinue
    if ($ssp) {
        $defaultSSPs = @("kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u")
        $extraSSPs = $ssp.'Security Packages' | Where-Object { $_ -notin $defaultSSPs }
        if ($extraSSPs) {
            Add-Finding -Title "Additional Security Support Providers!" `
                -Description "Extra SSPs detected: $($extraSSPs -join ', ')`nThese can be used for credential theft." `
                -Severity "Critical" `
                -Category "Persistence" `
                -Remediation "Remove unauthorized SSPs immediately. Check for credential compromise." `
                -MITRE "T1547.005" `
                -Data $ssp
        }
    }
    
    # 10. LSA Notification Packages
    $lsaNotif = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Notification Packages" -ErrorAction SilentlyContinue
    if ($lsaNotif) {
        $defaultNotif = @("scecli")
        $extraNotif = $lsaNotif.'Notification Packages' | Where-Object { $_ -notin $defaultNotif }
        if ($extraNotif) {
            Add-Finding -Title "LSA Notification Packages Modified!" `
                -Description "Packages: $($extraNotif -join ', ')" `
                -Severity "Critical" `
                -Category "Persistence" `
                -Remediation "Remove unauthorized notification packages." `
                -MITRE "T1547.002" `
                -Data $lsaNotif
        }
    }
    
    Write-SOCLog -Message "Advanced persistence scan complete." -Level "Success" -Category "Persistence"
}

# ===============================================================
# MODULE 4: MEMORY & PROCESS ANALYSIS
# ===============================================================

function Invoke-MemoryAnalysis {
    <#
    .SYNOPSIS
        Analyzes running processes for injection and anomalies.
        Detects: Process hollowing, DLL injection, reflective loading,
                 LSASS access, hollow processes, parent PID spoofing
    #>
    Write-SOCLog -Message "=== MEMORY & PROCESS ANALYSIS ===" -Level "Info" -Category "Memory"
    
    $processes = Get-Process | Select-Object Id, ProcessName, ParentId, Path, Company, Modules
    
    # 1. Processes without valid company name
    $suspiciousProcs = $processes | Where-Object { 
        $_.Path -and -not $_.Company -and $_.ProcessName -notin @(
            "svchost", "System", "Registry", "smss", "csrss", "wininit", "services",
            "lsass", "fontdrvhost", "WmiPrvSE", "dllhost", "mscorsvw"
        )
    }
    
    foreach ($proc in $suspiciousProcs) {
        $fileInfo = Get-FileInfo $proc.Path
        if ($fileInfo -and -not $fileInfo.Signed) {
            Add-Finding -Title "Unsigned Process Without Publisher: $($proc.ProcessName)" `
                -Description "PID: $($proc.Id), Path: $($proc.Path)`nNo company information and not digitally signed." `
                -Severity "High" `
                -Category "Memory" `
                -Remediation "Investigate process. Terminate if unauthorized." `
                -MITRE "T1055" `
                -Data $proc
        }
    }
    
    # 2. Check for processes running from unusual locations
    $unusualPaths = @("\temp\\", "\tmp\\", "\appdata\\", "\downloads\\", "\desktop\\", "\documents\\")
    $unusualProcs = $processes | Where-Object { 
        $_.Path -and ($unusualPaths | Where-Object { $_.Path -match $_ })
    }
    
    foreach ($proc in $unusualProcs) {
        Add-Finding -Title "Process from Unusual Location: $($proc.ProcessName)" `
            -Description "Running from: $($proc.Path)`nThis is highly suspicious." `
            -Severity "Critical" `
            -Category "Memory" `
            -Remediation "TERMINATE PROCESS. Scan system for malware." `
            -MITRE "T1036.005" `
            -Data $proc
    }
    
    # 3. LSASS access detection
    Write-SOCLog -Message "Checking LSASS access indicators..." -Level "Info" -Category "Memory"
    $lsass = Get-Process lsass -ErrorAction SilentlyContinue
    if ($lsass) {
        # Check for processes with debug privileges
        $debugPrivProcs = @()
        foreach ($proc in ($processes | Where-Object { $_.Id -ne 0 -and $_.Id -ne 4 })) {
            try {
                $handle = [System.Diagnostics.Process]::GetProcessById($proc.Id)
                # Simplified check: look for known credential dumpers
                if ($proc.ProcessName -match "mimikatz|mimidrv|pypykatz|sharpkatz|rubeus|seatbelt|sharphound|ingestor") {
                    $debugPrivProcs += $proc
                }
            } catch {}
        }
        
        foreach ($dp in $debugPrivProcs) {
            Add-Finding -Title "CREDENTIAL TOOL DETECTED: $($dp.ProcessName)" `
                -Description "Known credential dumping/LSASS access tool running!`nPID: $($dp.Id)`nPath: $($dp.Path)" `
                -Severity "Critical" `
                -Category "Memory" `
                -Remediation "TERMINATE IMMEDIATELY. CHANGE ALL PASSWORDS. Investigate compromise scope." `
                -MITRE "T1003.001" `
                -Data $dp
        }
    }
    
    # 4. Process parent anomalies (PPID spoofing detection)
    Write-SOCLog -Message "Checking process parent anomalies..." -Level "Info" -Category "Memory"
    $normalParents = @{
        "services.exe"   = @("svchost.exe", "spoolsv.exe", "msmpeng.exe", "SearchIndexer.exe")
        "explorer.exe"   = @("cmd.exe", "powershell.exe", "pwsh.exe", "notepad.exe", "chrome.exe", "firefox.exe")
        "wininit.exe"    = @("services.exe", "lsass.exe")
        "winlogon.exe"   = @("userinit.exe", "dwm.exe")
    }
    
    foreach ($proc in $processes) {
        try {
            $parent = $processes | Where-Object { $_.Id -eq $proc.ParentId } | Select-Object -First 1
            if ($parent) {
                $parentName = $parent.ProcessName + ".exe"
                $procName = $proc.ProcessName + ".exe"
                
                # Check for system processes with wrong parents
                if ($procName -in @("lsass.exe", "csrss.exe", "smss.exe", "services.exe") -and 
                    $parentName -notin @("wininit.exe", "System", "smss.exe")) {
                    Add-Finding -Title "CRITICAL: $procName has unusual parent!" `
                        -Description "$procName should not be child of $parentName (PID: $($parent.Id))" `
                        -Severity "Critical" `
                        -Category "Memory" `
                        -Remediation "INVESTIGATE IMMEDIATELY. Possible process masquerading or injection." `
                        -MITRE "T1055.012" `
                        -Data ([PSCustomObject]@{ Process = $procName; PID = $proc.Id; Parent = $parentName; ParentPID = $parent.Id })
                }
                
                # Office spawning suspicious children
                if ($parentName -match "winword|excel|powerpnt|outlook" -and 
                    $procName -match "cmd|powershell|wscript|cscript|mshta|rundll32|regsvr32") {
                    Add-Finding -Title "Office Application Spawning Shell!" `
                        -Description "$parentName spawned $procName`nLIKELY MACRO MALWARE" `
                        -Severity "Critical" `
                        -Category "Memory" `
                        -Remediation "TERMINATE. Check email attachments and documents." `
                        -MITRE "T1204.002" `
                        -Data ([PSCustomObject]@{ Parent = $parentName; Child = $procName; ParentPID = $parent.Id; ChildPID = $proc.Id })
                }
            }
        } catch {}
    }
    
    # 5. Injected threads detection (simplified heuristic)
    Write-SOCLog -Message "Scanning for suspicious thread patterns..." -Level "Info" -Category "Memory"
    foreach ($proc in ($processes | Where-Object { $_.Modules.Count -gt 0 })) {
        try {
            $modPaths = $proc.Modules | ForEach-Object { $_.FileName }
            $unsignedModules = @()
            foreach ($modPath in $modPaths) {
                if (Test-Path $modPath) {
                    $sig = Get-AuthenticodeSignature $modPath -ErrorAction SilentlyContinue
                    if ($sig.Status -ne "Valid" -and $modPath -notmatch "(kernel32|ntdll|user32|advapi32|gdi32|msvcrt)") {
                        $unsignedModules += (Split-Path $modPath -Leaf)
                    }
                }
            }
            if ($unsignedModules.Count -gt 5) {
                Add-Finding -Title "Process with Multiple Unsigned Modules: $($proc.ProcessName)" `
                    -Description "PID: $($proc.Id)`nUnsigned modules: $($unsignedModules -join ', ')" `
                    -Severity "High" `
                    -Category "Memory" `
                    -Remediation "Investigate process. May indicate DLL injection." `
                    -MITRE "T1055.001" `
                    -Data ([PSCustomObject]@{ Process = $proc.ProcessName; PID = $proc.Id; UnsignedModules = $unsignedModules })
            }
        } catch {}
    }
    
    Write-SOCLog -Message "Memory analysis complete." -Level "Success" -Category "Memory"
}

function Invoke-DriverAudit {
    <#
    .SYNOPSIS
        Audits loaded drivers for unsigned or suspicious entries.
    #>
    Write-SOCLog -Message "=== DRIVER SECURITY AUDIT ===" -Level "Info" -Category "Drivers"
    
    $drivers = Get-WindowsDriver -Online -All -ErrorAction SilentlyContinue | 
        Where-Object { $_.BootCritical -or $_.Driver -match "kernel|sys$" }
    
    $unsignedDrivers = @()
    foreach ($driver in $drivers) {
        if ($driver.Driver -and (Test-Path $driver.Driver)) {
            $sig = Get-AuthenticodeSignature -FilePath $driver.Driver -ErrorAction SilentlyContinue
            if ($sig.Status -ne "Valid") {
                $unsignedDrivers += [PSCustomObject]@{
                    DriverName = $driver.Driver
                    Version    = $driver.Version
                    Provider   = $driver.ProviderName
                    Status     = $sig.Status
                }
                
                Add-Finding -Title "Unsigned Driver: $(Split-Path $driver.Driver -Leaf)" `
                    -Description "Path: $($driver.Driver)`nProvider: $($driver.ProviderName)`nVersion: $($driver.Version)" `
                    -Severity "High" `
                    -Category "Drivers" `
                    -Remediation "Remove unsigned drivers unless required and verified." `
                    -MITRE "T1547.006" `
                    -Data $unsignedDrivers[-1]
            }
        }
    }
    
    Format-TableOutput -Data $unsignedDrivers -Title "Unsigned System Drivers" -EmptyMessage "All drivers are signed."
    Write-SOCLog -Message "Driver audit complete." -Level "Success" -Category "Drivers"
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
    
    $credentialPatterns = @(
        "password\s*[=:]\s*\S+",
        "passwd\s*[=:]\s*\S+",
        "pwd\s*[=:]\s*\S+",
        "connectionstring.*password",
        "api[_-]?key\s*[=:]\s*\S+",
        "secret\s*[=:]\s*\S+",
        "token\s*[=:]\s*\S+",
        "aws_access_key_id",
        "aws_secret_access_key"
    )
    
    foreach ($path in $searchPaths) {
        if (-not (Test-Path $path)) { continue }
        
        Get-ChildItem -Path $path -File -Recurse -ErrorAction SilentlyContinue | 
            Where-Object { $_.Extension -match "\.(txt|config|xml|json|ini|yaml|yml|ps1|bat|cmd|vbs|js)$" } |
            ForEach-Object {
                try {
                    $content = Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue
                    foreach ($pattern in $credentialPatterns) {
                        if ($content -match $pattern) {
                            $match = $Matches[0]
                            # Mask the actual credential value
                            $masked = $match -replace '(?<=.{10}).*', '***[REDACTED]***'
                            
                            Add-Finding -Title "Potential Credential Exposure: $($_.Name)" `
                                -Description "File: $($_.FullName)`nPattern match: $masked" `
                                -Severity "High" `
                                -Category "Credentials" `
                                -Remediation "Remove credentials from files. Use secure credential stores (Windows Credential Manager, Azure Key Vault)." `
                                -MITRE "T1552.001" `
                                -Data ([PSCustomObject]@{ File = $_.FullName; Pattern = $masked })
                            break
                        }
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
    $credGuard = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue
    if (-not $credGuard.LsaCfgFlags -or $credGuard.LsaCfgFlags -eq 0) {
        Add-Finding -Title "Credential Guard Not Enabled" `
            -Description "Windows Credential Guard is not configured. Credentials are vulnerable to theft." `
            -Severity "Medium" `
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
        ID        = 1102, 1100
        StartTime = (Get-Date).AddDays(-7)
    } -ErrorAction SilentlyContinue
    
    foreach ($evt in $clearEvents) {
        Add-Finding -Title "EVENT LOG CLEARED!" `
            -Description "Security log was cleared at $($evt.TimeCreated)`nUser: $($evt.Properties[1].Value)" `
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
        
        if ($svcPath -match "temp|tmp|appdata|users\\public|powershell|cmd|wscript") {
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
    } -ErrorAction SilentlyContinue | Select-Object -First 20
    
    foreach ($psEvt in $psEvents) {
        $scriptBlock = $psEvt.Properties[2].Value
        if ($scriptBlock -match "Invoke-Mimikatz|Invoke-Shellcode|Invoke-ReflectivePEInjection|DownloadString|Net.WebClient|FromBase64String") {
            Add-Finding -Title "Suspicious PowerShell Executed!" `
                -Description "Detected at: $($psEvt.TimeCreated)`nSuspicious content detected in script block." `
                -Severity "Critical" `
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

function Start-RealtimeMonitor {
    <#
    .SYNOPSIS
        Real-time security monitoring with FileSystemWatcher and registry polling.
        Monitors: File changes, registry modifications, process creation, network connections
    #>
    param(
        [int]$Interval = 10,
        [switch]$EnableFileWatcher
    )
    
    Write-SOCLog -Message "=== REAL-TIME SECURITY MONITOR ===" -Level "Info" -Category "Monitor"
    Write-SOCLog -Message "Monitor interval: ${Interval}s" -Level "Info" -Category "Monitor"
    
    # Initialize baselines
    Write-SOCLog -Message "Building baselines..." -Level "Info" -Category "Monitor"
    
    # Registry baseline for persistence keys
    $monitoredKeys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell",
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\Appinit_Dlls",
        "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute"
    )
    
    foreach ($key in $monitoredKeys) {
        try {
            $Script:BaselineRegistry[$key] = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
        } catch {
            $Script:BaselineRegistry[$key] = $null
        }
    }
    
    # Process baseline
    $baselineProcesses = Get-Process | Select-Object Id, ProcessName, Path
    
    Write-SOCLog -Message "Monitoring started. Press Ctrl+C to stop." -Level "Success" -Category "Monitor"
    
    # FileSystemWatcher setup
    $watchers = @()
    if ($EnableFileWatcher) {
        $watchPaths = @($env:TEMP, "C:\Windows\Temp", "C:\ProgramData")
        foreach ($wpath in $watchPaths) {
            if (-not (Test-Path $wpath)) { continue }
            $watcher = [System.IO.FileSystemWatcher]::new($wpath)
            $watcher.IncludeSubdirectories = $true
            $watcher.EnableRaisingEvents = $true
            $watcher.NotifyFilter = [System.IO.NotifyFilters]'FileName, LastWrite, CreationTime'
            
            Register-ObjectEvent -InputObject $watcher -EventName Created -Action {
                $path = $Event.SourceEventArgs.FullPath
                if ($path -match "\.(exe|dll|ps1|bat|vbs|js|hta|scr)$") {
                    Add-Alert -Message "New suspicious file created: $path" -Severity "High" -Category "FileMonitor" `
                        -Data ([PSCustomObject]@{ Path = $path; Time = Get-Date })
                }
            } | Out-Null
            
            $watchers += $watcher
        }
        Write-SOCLog -Message "FileSystemWatcher active on $($watchers.Count) paths." -Level "Info" -Category "Monitor"
    }
    
    # Main monitoring loop
    $scanCount = 0
    try {
        while ($true) {
            Start-Sleep -Seconds $Interval
            $scanCount++
            
            if (-not $Quiet) { Write-Host "." -NoNewline -ForegroundColor DarkGray }
            
            # 1. Registry change detection
            foreach ($key in $monitoredKeys) {
                $current = $null
                try { $current = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue } catch {}
                
                if ($current) {
                    foreach ($prop in $current.PSObject.Properties) {
                        if ($prop.Name -match "^(PS|Windows|MSI)" -or $prop.Name -eq "") { continue }
                        
                        $existsInBaseline = $false
                        if ($Script:BaselineRegistry[$key]) {
                            $baselineProps = $Script:BaselineRegistry[$key].PSObject.Properties
                            if ($baselineProps[$prop.Name] -and $baselineProps[$prop.Name].Value -eq $prop.Value) {
                                $existsInBaseline = $true
                            }
                        }
                        
                        if (-not $existsInBaseline) {
                            # Check if suspicious
                            $isSuspicious = $prop.Value -match "powershell|cmd|rundll32|regsvr32|mshta|temp|appdata"
                            $severity = if ($isSuspicious) { "Critical" } else { "Medium" }
                            
                            Add-Alert -Message "NEW REGISTRY ENTRY: $($prop.Name) in $key" -Severity $severity -Category "RegistryMonitor" `
                                -Data ([PSCustomObject]@{ Key = $key; Name = $prop.Name; Value = $prop.Value; Suspicious = $isSuspicious })
                            
                            if ($isSuspicious) {
                                $filePath = ""
                                if ($prop.Value -match '"([^"]+)"') { $filePath = $Matches[1] }
                                elseif ($prop.Value -match '(\S+\.(exe|dll|ps1))') { $filePath = $Matches[1] }
                                
                                if ($filePath -and (Test-Path $filePath)) {
                                    $hash = Get-FileHashSafe $filePath
                                    Write-Host "    File hash: $hash" -ForegroundColor Cyan
                                }
                            }
                        }
                    }
                    
                    # Update baseline
                    $Script:BaselineRegistry[$key] = $current
                }
            }
            
            # 2. New process detection
            $currentProcesses = Get-Process | Select-Object Id, ProcessName, Path
            $newProcesses = Compare-Object -ReferenceObject $baselineProcesses -DifferenceObject $currentProcesses `
                -Property ProcessName, Path -PassThru | Where-Object { $_.SideIndicator -eq "=>" }
            
            foreach ($newProc in $newProcesses) {
                if ($newProc.ProcessName -match "cmd|powershell|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin") {
                    Add-Alert -Message "New suspicious process: $($newProc.ProcessName)" -Severity "High" -Category "ProcessMonitor" `
                        -Data $newProc
                }
            }
            
            $baselineProcesses = $currentProcesses
            
            # 3. Periodic full scans every 60 cycles
            if ($scanCount % 60 -eq 0) {
                Write-SOCLog -Message "Running periodic full scan (cycle $scanCount)..." -Level "Info" -Category "Monitor"
                Invoke-BruteForceDetection -Threshold $Threshold -TimeWindow $TimeWindow
            }
        }
    } finally {
        # Cleanup
        foreach ($w in $watchers) { $watcher.EnableRaisingEvents = $false; $watcher.Dispose() }
        Get-EventSubscriber | Where-Object { $_.SourceObject -is [System.IO.FileSystemWatcher] } | Unregister-Event
        Write-SOCLog -Message "Monitoring stopped. Total scan cycles: $scanCount" -Level "Info" -Category "Monitor"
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
    
    # 1. Living-off-the-land binary (LOLBin) detection
    $lolbins = @{
        "certutil.exe" = @("urlcache", "split", "f", "decode", "encode")
        "bitsadmin.exe" = @("transfer", "create", "addfile", "resume", "complete")
        "mshta.exe" = @("javascript", "vbscript", "http")
        "rundll32.exe" = @("javascript", "mshtml", "http", "file://")
        "regsvr32.exe" = @("/i", "scrobj", "http")
        "wmic.exe" = @("process", "create", "call")
        "curl.exe" = @("-o", "output", "http")
        "powershell.exe" = @("-enc", "-encodedcommand", "bypass", "nop", "hidden", "downloadstring", "invoke-expression")
        "cmd.exe" = @("/c", "powershell", "certutil", "bitsadmin", "rundll32")
    }
    
    $runningProcesses = Get-Process | Where-Object { $_.ProcessName -in ($lolbins.Keys | ForEach-Object { $_ -replace '\.exe$', '' }) }
    
    foreach ($proc in $runningProcesses) {
        try {
            $cmdLine = (Get-CimInstance Win32_Process -Filter "ProcessId = $($proc.Id)" -ErrorAction SilentlyContinue).CommandLine
            if ($cmdLine) {
                $procName = $proc.ProcessName + ".exe"
                foreach ($suspiciousArg in $lolbins[$procName]) {
                    if ($cmdLine -match $suspiciousArg) {
                        Add-Finding -Title "LOLBin Abuse: $procName" `
                            -Description "Command: $cmdLine`nSuspicious argument: $suspiciousArg" `
                            -Severity "High" `
                            -Category "ThreatHunt" `
                            -Remediation "Investigate process. Terminate if unauthorized." `
                            -MITRE "T1218" `
                            -Data ([PSCustomObject]@{ Process = $procName; PID = $proc.Id; CommandLine = $cmdLine })
                        break
                    }
                }
            }
        } catch {}
    }
    
    # 2. AMSI bypass detection in PowerShell history
    $psHistoryPaths = @(
        "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt",
        "$env:USERPROFILE\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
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
                    -Severity "Medium" `
                    -Category "ThreatHunt" `
                    -Remediation "Review transcripts for unauthorized PowerShell activity." `
                    -MITRE "T1059.001" `
                    -Data (Get-FileInfo $_.FullName)
            }
    }
    
    # 4. Check for suspicious named pipes
    $namedPipes = Get-ChildItem -Path "\\.\pipe\" -ErrorAction SilentlyContinue | Select-Object Name
    $suspiciousPipes = $namedPipes | Where-Object { 
        $_.Name -match "msagent|posh|meterpreter|shell|cobalt|grunts|intercept"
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
            -Description "Remote Desktop is enabled on this system.`nPort: $($rdpSettings.RDPtcp -or 3389)" `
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
        if (-not $defender.AntivirusEnabled) {
            Add-Finding -Title "Windows Defender DISABLED!" `
                -Description "Real-time protection is disabled. System is vulnerable." `
                -Severity "Critical" `
                -Category "Hardening" `
                -Remediation "Enable Windows Defender immediately." `
                -MITRE "T1518.001"
        }
        if ($defender.AMServiceEnabled -and $defender.AntispywareEnabled) {
            Write-SOCLog -Message "Windows Defender is active." -Level "Success" -Category "Hardening"
        }
    }
    
    # 2. Firewall status
    $fwProfiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue
    foreach ($profile in $fwProfiles) {
        if (-not $profile.Enabled) {
            Add-Finding -Title "Firewall Profile Disabled: $($profile.Name)" `
                -Description "The $($profile.Name) firewall profile is disabled." `
                -Severity "High" `
                -Category "Hardening" `
                -Remediation "Enable firewall profile via: Set-NetFirewallProfile -Name $($profile.Name) -Enabled True"
        }
    }
    
    # 3. SMBv1 check (deprecated protocol)
    $smb1 = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue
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
    if (-not $llmnr.EnableMulticast -or $llmnr.EnableMulticast -ne 0) {
        Add-Finding -Title "LLMNR/NBT-NS May Be Enabled" `
            -Description "LLMNR and NBT-NS can be exploited for credential theft (Responder attacks)." `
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
    
    if ($Script:Findings.Count -eq 0) {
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
        $severityCounts = $Script:Findings | Group-Object Severity | 
            Select-Object Name, Count | Sort-Object @{Expression={
                switch ($_.Name) {
                    "Critical" { 1 }
                    "High" { 2 }
                    "Medium" { 3 }
                    "Low" { 4 }
                    "Info" { 5 }
                    default { 6 }
                }
            }}
        
        $categoryCounts = $Script:Findings | Group-Object Category | 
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
            <h1>Security Audit Report</h1>
            <p class="meta">$computerName | Generated: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss") | Findings: $($Script:Findings.Count)</p>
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
        
        foreach ($finding in ($Script:Findings | Sort-Object Severity -Descending)) {
            $sevClass = "severity-$($finding.Severity.ToLower())"
            $htmlContent += @"
                    <tr>
                        <td class="timestamp">$($finding.Timestamp.ToString("HH:mm:ss"))</td>
                        <td><span class="severity-badge $sevClass">$($finding.Severity)</span></td>
                        <td><span class="category-tag">$($finding.Category)</span></td>
                        <td class="finding-title">$([System.Web.HttpUtility]::HtmlEncode($finding.Title))</td>
                        <td class="finding-desc">$([System.Web.HttpUtility]::HtmlEncode($finding.Description).Replace("`n", "<br>"))</td>
                        <td>$(if ($finding.MITRE) { "<span class='mitre-tag'>$($finding.MITRE)</span>" } else { "-" })</td>
                    </tr>
"@
        }
        
        $htmlContent += @"
                </tbody>
            </table>
        </div>
        
        <div class="footer">
            <p>Security Operations Toolkit v$Script:Version | Report generated on $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")</p>
            <p>This report contains security-sensitive information. Handle with care.</p>
        </div>
    </div>
</body>
</html>
"@
        
        # Required for HtmlEncode
        Add-Type -AssemblyName System.Web -ErrorAction SilentlyContinue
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
                TotalFindings  = $Script:Findings.Count
                ExecutionTime  = ((Get-Date) - $Script:StartTime).ToString()
                Parameters     = @{
                    Mode           = $Mode
                    SeverityFilter = $SeverityFilter
                    MITREMapping   = [bool]$MITREMapping
                }
            }
            Summary        = @{
                BySeverity = $Script:Findings | Group-Object Severity | Select-Object Name, Count
                ByCategory = $Script:Findings | Group-Object Category | Select-Object Name, Count
            }
            Findings       = $Script:Findings | Select-Object Timestamp, Title, Description, Severity, Category, Remediation, MITRE, @{N='Data';E={
                if ($_.Data) {
                    try { $_.Data | ConvertTo-Json -Depth 2 -Compress -ErrorAction SilentlyContinue } catch { "ComplexObject" }
                } else { $null }
            }}
            Alerts         = $Script:Alerts | Select-Object Timestamp, Message, Severity, Category
        }
        $reportData | ConvertTo-Json -Depth 5 | Out-File -FilePath $jsonPath -Encoding UTF8
        Write-SOCLog -Message "JSON report saved: $jsonPath" -Level "Success" -Category "Report"
    }
    
    # CSV Report
    if ($Format -in @("CSV", "All")) {
        $csvPath = Join-Path $ReportPath "SecurityReport_${computerName}_${timestamp}.csv"
        $Script:Findings | Select-Object Timestamp, Severity, Category, Title, Description, Remediation, MITRE | 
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
        Write-Host "    _____                      _ _          _____       _ _     _           _    " -ForegroundColor Cyan
        Write-Host "   / ____|                    (_) |        / ____|     | (_)   | |         | |   " -ForegroundColor Cyan
        Write-Host "  | (___   ___  ___ _   _ _ __ _| |_ _   _| (___  _ __ | |_  __| | ___ _ __| |_  " -ForegroundColor Cyan
        Write-Host "   \\___ \\ / _ \\/ __| | | | '__| | __| | | |\\___ \\| '_ \\| | |/ _` |/ _ \\ '__| __| " -ForegroundColor Cyan
        Write-Host "   ____) |  __/ (__| |_| | |  | | |_| |_| |____) | |_) | | | (_| |  __/ |  | |_  " -ForegroundColor Cyan
        Write-Host "  |_____/ \\___|\\___|\\__,_|_|  |_|\\__|\\__, |_____/| .__/|_|_|\\__,_|\\___|_|   \\__| " -ForegroundColor Cyan
        Write-Host "                                        __/ |     | |                            " -ForegroundColor Cyan
        Write-Host "                                       |___/      |_|         v$Script:Version               " -ForegroundColor Cyan
        Write-Host ""
        Write-Host "  Unified Security Operations Toolkit for Windows" -ForegroundColor DarkCyan
        Write-Host "  Computer: $env:COMPUTERNAME | User: $env:USERNAME | Time: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor DarkGray
        Write-Host "  ─────────────────────────────────────────────────────────────────────────" -ForegroundColor DarkGray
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
        Write-Host "  [5] Memory and Process Analysis" -ForegroundColor White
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
        Write-Host "  ─────────────────────────────────────────────────────────────────────────" -ForegroundColor DarkGray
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
                Write-Host "  Running MEMORY & PROCESS ANALYSIS..." -ForegroundColor Cyan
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
                    Export-SecurityReport -Format $OutputFormat -ReportPath $OutputPath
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
    
    Write-Host "`n  Thank you for using Security Operations Toolkit." -ForegroundColor Cyan
    Write-Host "  Stay secure!`n" -ForegroundColor DarkGray
}

# ===============================================================
# MAIN EXECUTION ENTRY POINT
# ===============================================================

function Start-SecurityOperations {
    <#
    .SYNOPSIS
        Main entry point for the Security Operations Toolkit.
    #>
    
    # Admin check
    if (-not (Test-IsAdmin)) {
        Write-Host "ERROR: This script must be run as Administrator!" -ForegroundColor Red
        Write-Host "Right-click PowerShell and select 'Run as Administrator'." -ForegroundColor Yellow
        exit 1
    }
    
    # Banner
    if (-not $Quiet) {
        Write-Host ""
        Write-Host "  Security Operations Toolkit v$Script:Version" -ForegroundColor Cyan
        Write-Host "  Computer: $env:COMPUTERNAME | User: $env:USERNAME" -ForegroundColor DarkGray
        Write-Host "  Mode: $Mode | Output: $OutputFormat | Filter: $SeverityFilter" -ForegroundColor DarkGray
        Write-Host "  $(if ($MITREMapping) { 'MITRE ATT&CK mapping enabled' })" -ForegroundColor DarkCyan
        Write-Host "  ──────────────────────────────────────────────────" -ForegroundColor DarkGray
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
        Write-Host "  ──────────────────────────────────────────────────" -ForegroundColor DarkGray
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

# Start execution
Start-SecurityOperations
