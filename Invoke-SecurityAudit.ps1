#Requires -Version 5.1
<#
.SYNOPSIS
    Comprehensive Windows Server & Database Server Security Audit Script

.DESCRIPTION
    Audits every major security aspect of a Windows Server and SQL Server environment.
    Generates a detailed HTML report with findings, severity ratings, and remediation steps.

.PARAMETER OutputPath
    Path where the HTML report will be saved. Default: Desktop\SecurityAudit_<timestamp>.html

.PARAMETER SQLInstance
    SQL Server instance to audit (e.g., ".\SQLEXPRESS", "SERVER\INSTANCE"). 
    Leave blank to skip SQL audits.

.PARAMETER SQLCredential
    PSCredential for SQL authentication. Leave blank to use Windows Authentication.

.PARAMETER SkipSQL
    Switch to skip all SQL Server checks.

.EXAMPLE
    .\Invoke-SecurityAudit.ps1
    .\Invoke-SecurityAudit.ps1 -SQLInstance ".\SQLEXPRESS"
    .\Invoke-SecurityAudit.ps1 -SQLInstance "DBSERVER\PROD" -OutputPath "C:\Reports\audit.html"

.NOTES
    Run as Administrator for full results.
    Author: Security Audit Tool
    Version: 2.0
#>

[CmdletBinding()]
param(
    [string]$OutputPath = "$env:USERPROFILE\Desktop\SecurityAudit_$(Get-Date -Format 'yyyyMMdd_HHmmss').html",
    [string]$SQLInstance = "",
    [System.Management.Automation.PSCredential]$SQLCredential = $null,
    [switch]$SkipSQL
)

# ─────────────────────────────────────────────
#  INITIALIZATION
# ─────────────────────────────────────────────
$ErrorActionPreference = "SilentlyContinue"
$script:Findings = [System.Collections.Generic.List[PSObject]]::new()
$script:Stats    = @{ Critical=0; High=0; Medium=0; Low=0; Info=0; Pass=0 }
$script:StartTime = Get-Date

function Write-AuditLog {
    param([string]$Message, [string]$Color = "Cyan")
    Write-Host "  [$(Get-Date -Format 'HH:mm:ss')] $Message" -ForegroundColor $Color
}

function Add-Finding {
    param(
        [string]$Category,
        [string]$Check,
        [string]$Status,        # PASS | FAIL | INFO | WARN
        [string]$Severity,      # Critical | High | Medium | Low | Info
        [string]$Detail,
        [string]$Remediation = "N/A"
    )
    $script:Findings.Add([PSCustomObject]@{
        Category    = $Category
        Check       = $Check
        Status      = $Status
        Severity    = $Severity
        Detail      = $Detail
        Remediation = $Remediation
    })
    if ($Status -eq "PASS") { $script:Stats.Pass++ }
    else { $script:Stats[$Severity]++ }
}

# ─────────────────────────────────────────────
#  ADMIN CHECK
# ─────────────────────────────────────────────
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]"Administrator")

Write-Host ""
Write-Host "  ╔══════════════════════════════════════════════════════════╗" -ForegroundColor DarkCyan
Write-Host "  ║        WINDOWS SECURITY AUDIT - FULL ASSESSMENT          ║" -ForegroundColor DarkCyan
Write-Host "  ╚══════════════════════════════════════════════════════════╝" -ForegroundColor DarkCyan
Write-Host ""
if (-not $IsAdmin) {
    Write-Host "  [!] WARNING: Not running as Administrator. Some checks will be limited." -ForegroundColor Yellow
}
Write-Host "  Target: $env:COMPUTERNAME  |  User: $env:USERNAME  |  Time: $(Get-Date)" -ForegroundColor Gray
Write-Host ""


# ════════════════════════════════════════════════════════════
#  SECTION 1 — SYSTEM INFORMATION
# ════════════════════════════════════════════════════════════
Write-Host "  [1/12] Gathering System Information..." -ForegroundColor Cyan

$OS   = Get-CimInstance Win32_OperatingSystem
$BIOS = Get-CimInstance Win32_BIOS
$CS   = Get-CimInstance Win32_ComputerSystem

$script:SysInfo = [ordered]@{
    Hostname        = $env:COMPUTERNAME
    Domain          = $CS.Domain
    OS              = $OS.Caption
    OSVersion       = $OS.Version
    BuildNumber     = $OS.BuildNumber
    Architecture    = $OS.OSArchitecture
    InstallDate     = $OS.InstallDate
    LastBoot        = $OS.LastBootUpTime
    Manufacturer    = $CS.Manufacturer
    Model           = $CS.Model
    BIOSVersion     = $BIOS.SMBIOSBIOSVersion
    TotalRAM_GB     = [math]::Round($CS.TotalPhysicalMemory / 1GB, 2)
    AuditedBy       = $env:USERNAME
    AuditTime       = Get-Date
}

# OS support status
$EOLDates = @{
    "2008" = [datetime]"2020-01-14"; "2012" = [datetime]"2023-10-10"
    "2016" = [datetime]"2027-01-12"; "2019" = [datetime]"2029-01-09"
    "2022" = [datetime]"2031-10-14"
}
$osYear = ($EOLDates.Keys | Where-Object { $OS.Caption -like "*$_*" } | Select-Object -First 1)
if ($osYear) {
    $eol = $EOLDates[$osYear]
    if ($eol -lt (Get-Date)) {
        Add-Finding "System" "OS Support Status" "FAIL" "Critical" "OS '$($OS.Caption)' reached End of Life on $($eol.ToString('yyyy-MM-dd')). No security patches are being issued." "Upgrade to a supported Windows Server version immediately."
    } else {
        Add-Finding "System" "OS Support Status" "PASS" "Info" "OS '$($OS.Caption)' is supported until $($eol.ToString('yyyy-MM-dd'))." "N/A"
    }
}

# Uptime
$uptime = (Get-Date) - $OS.LastBootUpTime
if ($uptime.Days -gt 90) {
    Add-Finding "System" "System Uptime" "FAIL" "Medium" "System has been running for $($uptime.Days) days without a reboot. Pending patches may not be applied." "Schedule a maintenance reboot to apply pending updates."
} else {
    Add-Finding "System" "System Uptime" "PASS" "Info" "System uptime: $($uptime.Days) days $($uptime.Hours) hours." "N/A"
}


# ════════════════════════════════════════════════════════════
#  SECTION 2 — WINDOWS UPDATES & PATCHES
# ════════════════════════════════════════════════════════════
Write-Host "  [2/12] Checking Windows Updates & Patches..." -ForegroundColor Cyan

try {
    $UpdateSession  = New-Object -ComObject Microsoft.Update.Session
    $UpdateSearcher = $UpdateSession.CreateUpdateSearcher()
    $SearchResult   = $UpdateSearcher.Search("IsInstalled=0 and Type='Software'")
    $MissingUpdates = $SearchResult.Updates.Count
    $CriticalMissing = ($SearchResult.Updates | Where-Object { $_.MsrcSeverity -eq "Critical" }).Count

    if ($CriticalMissing -gt 0) {
        Add-Finding "Patch Management" "Critical Windows Updates" "FAIL" "Critical" "$CriticalMissing critical update(s) missing out of $MissingUpdates total pending updates." "Apply all critical Windows updates immediately via Windows Update or WSUS."
    } elseif ($MissingUpdates -gt 0) {
        Add-Finding "Patch Management" "Pending Windows Updates" "FAIL" "High" "$MissingUpdates non-critical update(s) are pending installation." "Schedule patch installation during next maintenance window."
    } else {
        Add-Finding "Patch Management" "Windows Updates" "PASS" "Info" "All Windows updates are installed. System is fully patched." "N/A"
    }
} catch {
    Add-Finding "Patch Management" "Windows Updates" "INFO" "Info" "Unable to query Windows Update COM object. Check if Windows Update service is running." "Manually verify update status via Settings > Windows Update."
}

# Last patch date
$HotFixes = Get-HotFix | Sort-Object InstalledOn -Descending
if ($HotFixes) {
    $LastPatch = $HotFixes[0].InstalledOn
    $DaysSince = ((Get-Date) - $LastPatch).Days
    if ($DaysSince -gt 60) {
        Add-Finding "Patch Management" "Last Patch Date" "FAIL" "High" "Last hotfix installed $DaysSince days ago ($LastPatch). System may be missing recent patches." "Ensure Windows Update is configured and patches are applied regularly."
    } else {
        Add-Finding "Patch Management" "Last Patch Date" "PASS" "Info" "Most recent hotfix applied $DaysSince days ago ($LastPatch)." "N/A"
    }
}


# ════════════════════════════════════════════════════════════
#  SECTION 3 — USER ACCOUNTS & PASSWORD POLICY
# ════════════════════════════════════════════════════════════
Write-Host "  [3/12] Auditing User Accounts & Password Policy..." -ForegroundColor Cyan

# Local users
$LocalUsers = Get-LocalUser
$EnabledUsers   = $LocalUsers | Where-Object { $_.Enabled }
$DisabledUsers  = $LocalUsers | Where-Object { -not $_.Enabled }
$PwdNeverExpire = $LocalUsers | Where-Object { $_.PasswordNeverExpires -and $_.Enabled }
$NoPassword     = $LocalUsers | Where-Object { -not $_.PasswordRequired -and $_.Enabled }

Add-Finding "User Accounts" "Local User Inventory" "INFO" "Info" "Total: $($LocalUsers.Count) | Enabled: $($EnabledUsers.Count) | Disabled: $($DisabledUsers.Count)" "Review all enabled accounts and disable unused ones."

if ($PwdNeverExpire.Count -gt 0) {
    $names = ($PwdNeverExpire.Name) -join ", "
    Add-Finding "User Accounts" "Passwords Never Expire" "FAIL" "High" "$($PwdNeverExpire.Count) enabled account(s) have passwords set to never expire: $names" "Configure password expiration for all non-service accounts."
} else {
    Add-Finding "User Accounts" "Passwords Never Expire" "PASS" "Info" "No enabled accounts have password expiration disabled." "N/A"
}

if ($NoPassword.Count -gt 0) {
    $names = ($NoPassword.Name) -join ", "
    Add-Finding "User Accounts" "Accounts Without Password" "FAIL" "Critical" "$($NoPassword.Count) enabled account(s) have no password required: $names" "Require passwords on all accounts immediately."
} else {
    Add-Finding "User Accounts" "Accounts Without Password" "PASS" "Info" "All enabled accounts require a password." "N/A"
}

# Administrator account
$AdminAccount = Get-LocalUser -Name "Administrator" -ErrorAction SilentlyContinue
if ($AdminAccount -and $AdminAccount.Enabled) {
    Add-Finding "User Accounts" "Default Administrator Account" "FAIL" "High" "The built-in 'Administrator' account is enabled. This is a common attack target." "Rename and/or disable the built-in Administrator account. Use a named admin account instead."
} else {
    Add-Finding "User Accounts" "Default Administrator Account" "PASS" "Info" "Built-in Administrator account is disabled or renamed." "N/A"
}

# Guest account
$GuestAccount = Get-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
if ($GuestAccount -and $GuestAccount.Enabled) {
    Add-Finding "User Accounts" "Guest Account" "FAIL" "High" "The Guest account is enabled. This provides unauthenticated access." "Disable the Guest account immediately."
} else {
    Add-Finding "User Accounts" "Guest Account" "PASS" "Info" "Guest account is disabled." "N/A"
}

# Password policy via net accounts
$NetAccounts = net accounts 2>$null
if ($NetAccounts) {
    $MinPwdLen  = ($NetAccounts | Select-String "Minimum password length").ToString() -replace "\D",""
    $MaxPwdAge  = ($NetAccounts | Select-String "Maximum password age").ToString() -replace "[^\d]",""
    $LockoutThresh = ($NetAccounts | Select-String "Lockout threshold").ToString()

    if ([int]$MinPwdLen -lt 12) {
        Add-Finding "Password Policy" "Minimum Password Length" "FAIL" "High" "Minimum password length is $MinPwdLen characters. Recommended minimum is 12+." "Set minimum password length to at least 12 characters via Group Policy."
    } else {
        Add-Finding "Password Policy" "Minimum Password Length" "PASS" "Info" "Minimum password length is $MinPwdLen characters (meets recommended threshold)." "N/A"
    }

    if ($LockoutThresh -match "Never") {
        Add-Finding "Password Policy" "Account Lockout Policy" "FAIL" "High" "No account lockout threshold configured. Allows unlimited brute-force attempts." "Set lockout threshold to 5 failed attempts via Group Policy (secpol.msc)."
    } else {
        Add-Finding "Password Policy" "Account Lockout Policy" "PASS" "Info" "Account lockout is configured: $($LockoutThresh.Trim())" "N/A"
    }
}

# Admins group members
$AdminGroupMembers = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue
if ($AdminGroupMembers.Count -gt 3) {
    $members = ($AdminGroupMembers.Name) -join ", "
    Add-Finding "User Accounts" "Local Administrators Group" "FAIL" "Medium" "$($AdminGroupMembers.Count) members in local Administrators group: $members. Principle of least privilege may be violated." "Remove unnecessary accounts from the Administrators group."
} else {
    Add-Finding "User Accounts" "Local Administrators Group" "PASS" "Info" "$($AdminGroupMembers.Count) member(s) in local Administrators group." "N/A"
}


# ════════════════════════════════════════════════════════════
#  SECTION 4 — FIREWALL
# ════════════════════════════════════════════════════════════
Write-Host "  [4/12] Auditing Windows Firewall..." -ForegroundColor Cyan

$FWProfiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue
foreach ($Profile in $FWProfiles) {
    if (-not $Profile.Enabled) {
        Add-Finding "Firewall" "Firewall Profile: $($Profile.Name)" "FAIL" "Critical" "Windows Firewall is DISABLED for the '$($Profile.Name)' profile." "Enable Windows Firewall for all profiles immediately."
    } else {
        $inbound = if ($Profile.DefaultInboundAction -eq "Block") { "Block (secure)" } else { "Allow (insecure)" }
        Add-Finding "Firewall" "Firewall Profile: $($Profile.Name)" "PASS" "Info" "Firewall ENABLED. Default Inbound: $inbound | Default Outbound: $($Profile.DefaultOutboundAction)" "N/A"
    }
}

# Dangerous open inbound rules
$DangerousPorts = @(21, 23, 25, 135, 139, 445, 1433, 3389, 5985, 5986)
$EnabledInboundRules = Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction SilentlyContinue
$RiskyRules = @()
foreach ($Rule in $EnabledInboundRules) {
    $portFilter = $Rule | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
    if ($portFilter.LocalPort -in $DangerousPorts) {
        $RiskyRules += "$($Rule.DisplayName) [Port: $($portFilter.LocalPort)]"
    }
}
if ($RiskyRules.Count -gt 0) {
    Add-Finding "Firewall" "Risky Inbound Rules" "FAIL" "High" "Firewall rules allow inbound connections on sensitive ports: $($RiskyRules -join '; ')" "Review and restrict these rules. Limit source IPs where possible."
} else {
    Add-Finding "Firewall" "Risky Inbound Rules" "PASS" "Info" "No obviously dangerous inbound firewall rules detected on common attack ports." "N/A"
}


# ════════════════════════════════════════════════════════════
#  SECTION 5 — ANTIVIRUS & WINDOWS DEFENDER
# ════════════════════════════════════════════════════════════
Write-Host "  [5/12] Checking Antivirus & Defender Status..." -ForegroundColor Cyan

$DefenderStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
if ($DefenderStatus) {
    if ($DefenderStatus.RealTimeProtectionEnabled) {
        Add-Finding "Antivirus" "Real-Time Protection" "PASS" "Info" "Windows Defender real-time protection is enabled." "N/A"
    } else {
        Add-Finding "Antivirus" "Real-Time Protection" "FAIL" "Critical" "Windows Defender real-time protection is DISABLED." "Enable real-time protection immediately or ensure a third-party AV is active."
    }

    $DefVersion  = $DefenderStatus.AntivirusSignatureVersion
    $DefLastUpdate = $DefenderStatus.AntivirusSignatureLastUpdated
    $DaysSinceDef = ((Get-Date) - $DefLastUpdate).Days
    if ($DaysSinceDef -gt 3) {
        Add-Finding "Antivirus" "Signature Definitions" "FAIL" "High" "Defender signatures are $DaysSinceDef days old (last updated: $DefLastUpdate). Signatures should be updated daily." "Run 'Update-MpSignature' or enable automatic definition updates."
    } else {
        Add-Finding "Antivirus" "Signature Definitions" "PASS" "Info" "Defender signatures updated $DaysSinceDef days ago. Version: $DefVersion" "N/A"
    }

    if (-not $DefenderStatus.IoavProtectionEnabled) {
        Add-Finding "Antivirus" "IOAV Protection (Download Scanning)" "FAIL" "Medium" "Scanning of downloaded files is disabled." "Enable IOAV protection via Defender settings."
    }
    if (-not $DefenderStatus.BehaviorMonitorEnabled) {
        Add-Finding "Antivirus" "Behavior Monitoring" "FAIL" "Medium" "Behavior-based malware detection is disabled." "Enable behavior monitoring for advanced threat detection."
    }
} else {
    Add-Finding "Antivirus" "Windows Defender" "INFO" "Info" "Windows Defender not available or not responding. Verify a third-party AV solution is installed and active." "Install and configure a supported Antivirus solution."
}


# ════════════════════════════════════════════════════════════
#  SECTION 6 — SERVICES & SCHEDULED TASKS
# ════════════════════════════════════════════════════════════
Write-Host "  [6/12] Auditing Services & Scheduled Tasks..." -ForegroundColor Cyan

# Dangerous or legacy services
$DangerousServices = @(
    @{Name="Telnet";      Service="TlntSvr";    Risk="Telnet transmits credentials in plaintext"},
    @{Name="FTP";         Service="FTPSVC";     Risk="FTP transmits credentials in plaintext"},
    @{Name="SNMP";        Service="SNMP";       Risk="SNMPv1/v2 is insecure and easily exploited"},
    @{Name="Remote Registry"; Service="RemoteRegistry"; Risk="Allows remote modification of the registry"},
    @{Name="LLMNR (DNS Client)"; Service="Dnscache"; Risk="LLMNR can be abused for credential theft via NBNS poisoning"},
    @{Name="Spooler (Print Spooler)"; Service="Spooler"; Risk="Print Spooler has known RCE vulnerabilities (PrintNightmare)"}
)

foreach ($SvcEntry in $DangerousServices) {
    $Svc = Get-Service -Name $SvcEntry.Service -ErrorAction SilentlyContinue
    if ($Svc -and $Svc.Status -eq "Running") {
        $severity = if ($SvcEntry.Service -in @("Spooler","TlntSvr")) { "High" } else { "Medium" }
        Add-Finding "Services" "Running: $($SvcEntry.Name)" "FAIL" $severity "$($SvcEntry.Name) service is running. Risk: $($SvcEntry.Risk)" "Disable this service if not required. Set startup type to Disabled."
    }
}

# Services running as SYSTEM with non-Microsoft executables
$SystemServices = Get-WmiObject Win32_Service | Where-Object { $_.StartName -eq "LocalSystem" -and $_.State -eq "Running" -and $_.PathName -notmatch "system32|SysWOW64|Microsoft" }
if ($SystemServices.Count -gt 0) {
    $svcList = ($SystemServices | Select-Object -First 5 -ExpandProperty Name) -join ", "
    Add-Finding "Services" "Non-Microsoft SYSTEM Services" "FAIL" "Medium" "$($SystemServices.Count) non-Microsoft service(s) running as LocalSystem: $svcList (showing first 5)" "Review these services. Run with least-privilege service accounts instead of SYSTEM."
}

# Suspicious scheduled tasks
$Tasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.State -eq "Ready" -and $_.TaskPath -notmatch "\\Microsoft\\" }
if ($Tasks.Count -gt 0) {
    Add-Finding "Scheduled Tasks" "Non-Microsoft Scheduled Tasks" "FAIL" "Medium" "$($Tasks.Count) non-Microsoft scheduled task(s) found in enabled state. Review for unauthorized persistence." "Audit each task: $(($Tasks | Select-Object -First 3 -ExpandProperty TaskName) -join ', ')..."
} else {
    Add-Finding "Scheduled Tasks" "Non-Microsoft Scheduled Tasks" "PASS" "Info" "No suspicious non-Microsoft scheduled tasks found." "N/A"
}


# ════════════════════════════════════════════════════════════
#  SECTION 7 — NETWORK SECURITY
# ════════════════════════════════════════════════════════════
Write-Host "  [7/12] Analyzing Network Security..." -ForegroundColor Cyan

# Open listening ports
$ListeningPorts = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue
$HighRiskPorts  = $ListeningPorts | Where-Object { $_.LocalPort -in @(21,23,25,79,110,135,139,445,512,513,514,1433,1434,3306,3389,5432,5900,5985,5986,8080,8443) }
if ($HighRiskPorts) {
    $portList = ($HighRiskPorts | ForEach-Object { "$($_.LocalPort)/TCP ($($_.LocalAddress))" } | Sort-Object -Unique) -join "; "
    Add-Finding "Network" "High-Risk Listening Ports" "FAIL" "High" "Sensitive ports are listening: $portList" "Restrict access to these ports via firewall rules. Close any unnecessary services."
}

# SMBv1
$SMBv1 = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
if ($SMBv1.EnableSMB1Protocol) {
    Add-Finding "Network" "SMBv1 Protocol" "FAIL" "Critical" "SMBv1 is ENABLED. This legacy protocol is exploited by WannaCry, NotPetya, and similar ransomware." "Disable SMBv1: Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"
} else {
    Add-Finding "Network" "SMBv1 Protocol" "PASS" "Info" "SMBv1 is disabled. Good." "N/A"
}

# SMB Signing
if ($SMBv1 -and -not $SMBv1.RequireSecuritySignature) {
    Add-Finding "Network" "SMB Signing" "FAIL" "Medium" "SMB signing is not required. This allows NTLM relay attacks." "Enable SMB signing: Set-SmbServerConfiguration -RequireSecuritySignature $true"
} elseif ($SMBv1) {
    Add-Finding "Network" "SMB Signing" "PASS" "Info" "SMB packet signing is required." "N/A"
}

# RDP status
$RDPEnabled = (Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -ErrorAction SilentlyContinue).fDenyTSConnections
if ($RDPEnabled -eq 0) {
    # Check NLA
    $NLA = (Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name "UserAuthentication" -ErrorAction SilentlyContinue).UserAuthentication
    if ($NLA -ne 1) {
        Add-Finding "Network" "RDP - Network Level Authentication" "FAIL" "High" "RDP is enabled but Network Level Authentication (NLA) is NOT enforced. Allows pre-auth attacks." "Enable NLA: Set UserAuthentication=1 in RDP-Tcp registry key or via Group Policy."
    } else {
        Add-Finding "Network" "RDP - Network Level Authentication" "PASS" "Info" "RDP is enabled with NLA enforced." "N/A"
    }

    # RDP port
    $RDPPort = (Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name "PortNumber" -ErrorAction SilentlyContinue).PortNumber
    if ($RDPPort -eq 3389) {
        Add-Finding "Network" "RDP Default Port" "FAIL" "Low" "RDP is running on default port 3389. Default ports are actively scanned by attackers." "Consider changing RDP port via Group Policy or registry (security through obscurity — always combine with NLA and firewall rules)."
    }
} else {
    Add-Finding "Network" "RDP Status" "PASS" "Info" "Remote Desktop Protocol is disabled." "N/A"
}

# LLMNR
$LLMNRKey = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast" -ErrorAction SilentlyContinue
if ($LLMNRKey.EnableMulticast -ne 0) {
    Add-Finding "Network" "LLMNR Protocol" "FAIL" "Medium" "LLMNR (Link-Local Multicast Name Resolution) is enabled. Can be abused for credential theft via MITM attacks." "Disable via GPO: Computer Config > Admin Templates > Network > DNS Client > Turn off multicast name resolution = Enabled"
} else {
    Add-Finding "Network" "LLMNR Protocol" "PASS" "Info" "LLMNR is disabled via Group Policy." "N/A"
}


# ════════════════════════════════════════════════════════════
#  SECTION 8 — AUDIT POLICY & EVENT LOGGING
# ════════════════════════════════════════════════════════════
Write-Host "  [8/12] Checking Audit & Logging Configuration..." -ForegroundColor Cyan

$AuditPolicies = @(
    @{Name="Logon Events";          Category="Logon/Logoff"},
    @{Name="Account Logon Events";  Category="Account Logon"},
    @{Name="Object Access";         Category="Object Access"},
    @{Name="Privilege Use";         Category="Privilege Use"},
    @{Name="Process Tracking";      Category="Detailed Tracking"},
    @{Name="Policy Change";         Category="Policy Change"},
    @{Name="Account Management";    Category="Account Management"},
    @{Name="System Events";         Category="System"}
)

$AuditOutput = (auditpol /get /category:* 2>$null)
$MissingAudits = @()
foreach ($Policy in $AuditPolicies) {
    $Line = $AuditOutput | Select-String $Policy.Category | Select-Object -First 1
    if (-not $Line -or $Line -match "No Auditing") {
        $MissingAudits += $Policy.Name
    }
}
if ($MissingAudits.Count -gt 0) {
    Add-Finding "Audit Policy" "Missing Audit Categories" "FAIL" "High" "The following audit categories are not configured: $($MissingAudits -join ', ')" "Enable audit policies via: auditpol /set or Group Policy > Advanced Audit Policy Configuration."
} else {
    Add-Finding "Audit Policy" "Audit Policy Coverage" "PASS" "Info" "Core audit policy categories are configured." "N/A"
}

# Event log sizes
$LogChecks = @(
    @{Name="Security"; MinSizeMB=256},
    @{Name="System";   MinSizeMB=64},
    @{Name="Application"; MinSizeMB=64}
)
foreach ($Log in $LogChecks) {
    $LogObj = Get-WinEvent -ListLog $Log.Name -ErrorAction SilentlyContinue
    if ($LogObj) {
        $MaxSizeMB = [math]::Round($LogObj.MaximumSizeInBytes / 1MB)
        if ($MaxSizeMB -lt $Log.MinSizeMB) {
            Add-Finding "Audit Policy" "Event Log Size: $($Log.Name)" "FAIL" "Medium" "$($Log.Name) log maximum size is $MaxSizeMB MB. Recommended minimum: $($Log.MinSizeMB) MB. Small logs lead to evidence loss." "Increase $($Log.Name) log size via Event Viewer or Group Policy."
        } else {
            Add-Finding "Audit Policy" "Event Log Size: $($Log.Name)" "PASS" "Info" "$($Log.Name) log maximum size: $MaxSizeMB MB." "N/A"
        }
    }
}

# Windows Event Log service
$WinLogSvc = Get-Service "EventLog" -ErrorAction SilentlyContinue
if ($WinLogSvc.Status -ne "Running") {
    Add-Finding "Audit Policy" "Event Log Service" "FAIL" "Critical" "The Windows Event Log service is NOT running. Security events are not being recorded." "Start the EventLog service immediately: Start-Service EventLog"
}


# ════════════════════════════════════════════════════════════
#  SECTION 9 — ENCRYPTION & TLS
# ════════════════════════════════════════════════════════════
Write-Host "  [9/12] Checking Encryption & TLS Configuration..." -ForegroundColor Cyan

# BitLocker
$BitLockerStatus = Get-BitLockerVolume -ErrorAction SilentlyContinue
if ($BitLockerStatus) {
    $SystemVol = $BitLockerStatus | Where-Object { $_.VolumeType -eq "OperatingSystem" }
    if ($SystemVol.ProtectionStatus -eq "On") {
        Add-Finding "Encryption" "BitLocker (OS Volume)" "PASS" "Info" "BitLocker is enabled on the OS volume. Encryption: $($SystemVol.EncryptionMethod)" "N/A"
    } else {
        Add-Finding "Encryption" "BitLocker (OS Volume)" "FAIL" "High" "BitLocker is NOT enabled on the OS drive. Data is unprotected if drive is removed." "Enable BitLocker on the OS drive via 'manage-bde -on C: -recoverypassword'."
    }
} else {
    Add-Finding "Encryption" "BitLocker" "INFO" "Info" "Unable to query BitLocker status. May not be applicable on VMs." "Verify encryption via manage-bde -status."
}

# Weak TLS/SSL protocols in registry
$WeakProtos = @("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1")
foreach ($Proto in $WeakProtos) {
    $RegPath = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$Proto\Server"
    $Enabled = (Get-ItemProperty $RegPath -Name "Enabled" -ErrorAction SilentlyContinue).Enabled
    $Disabled = (Get-ItemProperty $RegPath -Name "DisabledByDefault" -ErrorAction SilentlyContinue).DisabledByDefault
    if ($Enabled -eq 1 -or ($null -eq $Enabled -and $Proto -in @("SSL 2.0","SSL 3.0"))) {
        Add-Finding "Encryption" "Weak Protocol: $Proto" "FAIL" "High" "$Proto is enabled. This protocol is cryptographically broken and must not be used." "Disable $Proto via registry: Set Enabled=0 and DisabledByDefault=1 under SCHANNEL\Protocols\$Proto\Server"
    } else {
        Add-Finding "Encryption" "Weak Protocol: $Proto" "PASS" "Info" "$Proto appears disabled or not explicitly enabled." "N/A"
    }
}

# Weak cipher suites
$WeakCiphers = @("RC4 40/128","RC4 56/128","RC4 64/128","RC4 128/128","DES 56/56","NULL")
foreach ($Cipher in $WeakCiphers) {
    $CPath = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\$Cipher"
    $CEnabled = (Get-ItemProperty $CPath -Name "Enabled" -ErrorAction SilentlyContinue).Enabled
    if ($CEnabled -eq 0xffffffff) {
        Add-Finding "Encryption" "Weak Cipher: $Cipher" "FAIL" "High" "Weak cipher '$Cipher' is explicitly enabled." "Disable this cipher via SCHANNEL registry or IIS Crypto tool."
    }
}


# ════════════════════════════════════════════════════════════
#  SECTION 10 — SHARED FOLDERS & PERMISSIONS
# ════════════════════════════════════════════════════════════
Write-Host "  [10/12] Auditing Shared Folders & File Permissions..." -ForegroundColor Cyan

$Shares = Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '\$$' }
if ($Shares.Count -gt 0) {
    Add-Finding "File System" "Non-Admin Network Shares" "FAIL" "Medium" "$($Shares.Count) non-hidden share(s) found: $(($Shares.Name) -join ', '). Review each for appropriate permissions." "Audit share permissions. Remove Everyone/Anonymous access. Use specific security groups."
}

# World-writable directories check (C:\, C:\Windows, etc.)
$SensitiveDirs = @("C:\", "C:\Windows\Temp", "C:\Temp")
foreach ($Dir in $SensitiveDirs) {
    if (Test-Path $Dir) {
        $ACL = Get-Acl $Dir -ErrorAction SilentlyContinue
        $EveryoneAccess = $ACL.Access | Where-Object { $_.IdentityReference -match "Everyone" -and $_.FileSystemRights -match "Write|FullControl" }
        if ($EveryoneAccess) {
            Add-Finding "File System" "World-Writable: $Dir" "FAIL" "High" "'Everyone' has Write/FullControl on $Dir. This allows malware planting and privilege escalation." "Remove 'Everyone' write permissions from $Dir."
        }
    }
}


# ════════════════════════════════════════════════════════════
#  SECTION 11 — ADDITIONAL HARDENING CHECKS
# ════════════════════════════════════════════════════════════
Write-Host "  [11/12] Checking System Hardening Settings..." -ForegroundColor Cyan

# UAC
$UACLevel = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction SilentlyContinue)
if ($UACLevel.EnableLUA -eq 0) {
    Add-Finding "Hardening" "User Account Control (UAC)" "FAIL" "Critical" "UAC is completely DISABLED. All processes run with admin privileges by default." "Enable UAC immediately: Set EnableLUA=1 in HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
} elseif ($UACLevel.ConsentPromptBehaviorAdmin -eq 0) {
    Add-Finding "Hardening" "UAC Prompt Behavior" "FAIL" "High" "UAC is set to elevate without prompting for Admins. Malware can silently elevate." "Set ConsentPromptBehaviorAdmin to 2 (prompt on secure desktop)."
} else {
    Add-Finding "Hardening" "User Account Control (UAC)" "PASS" "Info" "UAC is enabled. Prompt behavior: $($UACLevel.ConsentPromptBehaviorAdmin)" "N/A"
}

# AutoRun / AutoPlay
$AutoRun = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name "NoDriveTypeAutoRun" -ErrorAction SilentlyContinue).NoDriveTypeAutoRun
if ($AutoRun -ne 255) {
    Add-Finding "Hardening" "AutoRun / AutoPlay" "FAIL" "Medium" "AutoRun is not fully disabled (value: $AutoRun). Removable media can auto-execute malware." "Disable AutoRun: Set NoDriveTypeAutoRun=255 via Group Policy or registry."
} else {
    Add-Finding "Hardening" "AutoRun / AutoPlay" "PASS" "Info" "AutoRun is fully disabled for all drive types." "N/A"
}

# Secure Boot
$SecureBoot = Confirm-SecureBootUEFI -ErrorAction SilentlyContinue
if ($null -eq $SecureBoot) {
    Add-Finding "Hardening" "Secure Boot" "INFO" "Info" "Unable to determine Secure Boot status (may be a VM or legacy BIOS system)." "Verify Secure Boot is enabled in UEFI firmware settings."
} elseif ($SecureBoot -eq $true) {
    Add-Finding "Hardening" "Secure Boot" "PASS" "Info" "UEFI Secure Boot is enabled." "N/A"
} else {
    Add-Finding "Hardening" "Secure Boot" "FAIL" "Medium" "Secure Boot is disabled. Boot-level malware (bootkits, rootkits) can load before the OS." "Enable Secure Boot in UEFI/BIOS firmware settings."
}

# PowerShell Execution Policy
$ExecPolicy = Get-ExecutionPolicy -Scope LocalMachine
if ($ExecPolicy -in @("Unrestricted","Bypass")) {
    Add-Finding "Hardening" "PowerShell Execution Policy" "FAIL" "High" "PowerShell execution policy is '$ExecPolicy'. Unsigned/untrusted scripts run without restriction." "Set execution policy to AllSigned or RemoteSigned: Set-ExecutionPolicy RemoteSigned -Scope LocalMachine"
} else {
    Add-Finding "Hardening" "PowerShell Execution Policy" "PASS" "Info" "PowerShell execution policy: $ExecPolicy" "N/A"
}

# PowerShell Logging
$PSLogging = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -ErrorAction SilentlyContinue
if ($PSLogging.EnableScriptBlockLogging -ne 1) {
    Add-Finding "Hardening" "PowerShell Script Block Logging" "FAIL" "Medium" "PowerShell Script Block Logging is not enabled. Malicious PS commands go undetected." "Enable via GPO: Computer Config > Admin Templates > Windows Components > Windows PowerShell > Turn on Script Block Logging"
} else {
    Add-Finding "Hardening" "PowerShell Script Block Logging" "PASS" "Info" "PowerShell Script Block Logging is enabled." "N/A"
}

# Credential Guard
$DevGuard = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" -ErrorAction SilentlyContinue
if ($DevGuard.EnableVirtualizationBasedSecurity -ne 1) {
    Add-Finding "Hardening" "Credential Guard / VBS" "FAIL" "Medium" "Virtualization-Based Security (VBS/Credential Guard) is not enabled. Credentials can be extracted from LSASS memory." "Enable Credential Guard via Group Policy or Device Guard configuration."
} else {
    Add-Finding "Hardening" "Credential Guard / VBS" "PASS" "Info" "Virtualization-Based Security is enabled (Credential Guard active)." "N/A"
}

# LAPS (Local Admin Password Solution)
$LAPSInstalled = Get-Command "Get-AdmPwdPassword" -ErrorAction SilentlyContinue
$LAPSReg = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd" -ErrorAction SilentlyContinue
if (-not $LAPSInstalled -and -not $LAPSReg) {
    Add-Finding "Hardening" "LAPS (Local Admin Password Solution)" "FAIL" "High" "LAPS does not appear to be installed. Local admin passwords may be identical across systems, enabling lateral movement." "Deploy Microsoft LAPS or Windows LAPS (built into Server 2019+) to manage local admin passwords."
} else {
    Add-Finding "Hardening" "LAPS (Local Admin Password Solution)" "PASS" "Info" "LAPS appears to be configured." "N/A"
}

# WDigest (credential caching)
$WDigest = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -ErrorAction SilentlyContinue).UseLogonCredential
if ($WDigest -eq 1) {
    Add-Finding "Hardening" "WDigest Authentication" "FAIL" "Critical" "WDigest is enabled (UseLogonCredential=1). Plaintext credentials are cached in LSASS memory — trivially extracted by Mimikatz." "Disable WDigest: Set UseLogonCredential=0 in HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
} else {
    Add-Finding "Hardening" "WDigest Authentication" "PASS" "Info" "WDigest plaintext credential caching is disabled." "N/A"
}


# ════════════════════════════════════════════════════════════
#  SECTION 12 — SQL SERVER SECURITY
# ════════════════════════════════════════════════════════════
if (-not $SkipSQL -and $SQLInstance -ne "") {
    Write-Host "  [12/12] Auditing SQL Server: $SQLInstance ..." -ForegroundColor Cyan

    # Test connectivity
    try {
        if ($SQLCredential) {
            $conn = New-Object System.Data.SqlClient.SqlConnection
            $conn.ConnectionString = "Server=$SQLInstance;User Id=$($SQLCredential.UserName);Password=$($SQLCredential.GetNetworkCredential().Password);Connection Timeout=5;"
        } else {
            $conn = New-Object System.Data.SqlClient.SqlConnection
            $conn.ConnectionString = "Server=$SQLInstance;Integrated Security=True;Connection Timeout=5;"
        }
        $conn.Open()

        function Invoke-SQLQuery {
            param([string]$Query)
            $cmd = $conn.CreateCommand()
            $cmd.CommandText = $Query
            $adapter = New-Object System.Data.SqlClient.SqlDataAdapter $cmd
            $ds = New-Object System.Data.DataSet
            $adapter.Fill($ds) | Out-Null
            return $ds.Tables[0]
        }

        # SQL Version
        $verResult = Invoke-SQLQuery "SELECT @@VERSION AS ver, SERVERPROPERTY('ProductVersion') AS pv, SERVERPROPERTY('Edition') AS ed"
        $sqlVer    = $verResult.Rows[0]["pv"].ToString()
        $sqlEd     = $verResult.Rows[0]["ed"].ToString()
        Add-Finding "SQL Server" "SQL Version" "INFO" "Info" "Version: $sqlVer | Edition: $sqlEd" "Ensure SQL Server is on the latest cumulative update."

        # SA account
        $saResult = Invoke-SQLQuery "SELECT name, is_disabled FROM sys.server_principals WHERE name='sa'"
        if ($saResult.Rows.Count -gt 0 -and $saResult.Rows[0]["is_disabled"] -eq $false) {
            Add-Finding "SQL Server" "SA Account Status" "FAIL" "Critical" "The 'sa' (System Administrator) account is ENABLED. This is a prime target for brute-force attacks." "Disable the sa account: ALTER LOGIN [sa] DISABLE; Rename it as an additional step."
        } else {
            Add-Finding "SQL Server" "SA Account Status" "PASS" "Info" "The 'sa' account is disabled." "N/A"
        }

        # Authentication mode
        $authResult = Invoke-SQLQuery "SELECT SERVERPROPERTY('IsIntegratedSecurityOnly') AS WinAuth"
        $authMode   = $authResult.Rows[0]["WinAuth"].ToString()
        if ($authMode -eq "0") {
            Add-Finding "SQL Server" "Authentication Mode" "FAIL" "High" "SQL Server is configured for Mixed Mode authentication (SQL + Windows). SQL logins bypass Windows password policies." "Switch to Windows Authentication only if SQL logins are not required."
        } else {
            Add-Finding "SQL Server" "Authentication Mode" "PASS" "Info" "SQL Server uses Windows Authentication only (most secure)." "N/A"
        }

        # Sysadmin members
        $sysAdmins = Invoke-SQLQuery "SELECT name FROM sys.server_principals WHERE IS_SRVROLEMEMBER('sysadmin', name) = 1 AND type IN ('S','U','G')"
        if ($sysAdmins.Rows.Count -gt 3) {
            $admins = ($sysAdmins.Rows | ForEach-Object { $_["name"] }) -join ", "
            Add-Finding "SQL Server" "Sysadmin Role Members" "FAIL" "High" "$($sysAdmins.Rows.Count) sysadmin(s): $admins. Excessive sysadmin accounts increase attack surface." "Remove unnecessary sysadmin privileges. Grant only required roles."
        } else {
            Add-Finding "SQL Server" "Sysadmin Role Members" "PASS" "Info" "$($sysAdmins.Rows.Count) sysadmin login(s) configured." "N/A"
        }

        # xp_cmdshell
        $xpCmd = Invoke-SQLQuery "SELECT value_in_use FROM sys.configurations WHERE name = 'xp_cmdshell'"
        if ($xpCmd.Rows[0]["value_in_use"] -eq 1) {
            Add-Finding "SQL Server" "xp_cmdshell" "FAIL" "Critical" "xp_cmdshell is ENABLED. Allows SQL Server to execute OS commands — critical privilege escalation risk." "Disable: EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE;"
        } else {
            Add-Finding "SQL Server" "xp_cmdshell" "PASS" "Info" "xp_cmdshell is disabled." "N/A"
        }

        # Ole Automation Procedures
        $oleAuto = Invoke-SQLQuery "SELECT value_in_use FROM sys.configurations WHERE name = 'Ole Automation Procedures'"
        if ($oleAuto.Rows[0]["value_in_use"] -eq 1) {
            Add-Finding "SQL Server" "OLE Automation Procedures" "FAIL" "High" "Ole Automation Procedures are enabled. Can be abused to run code outside SQL Server." "Disable: EXEC sp_configure 'Ole Automation Procedures', 0; RECONFIGURE;"
        } else {
            Add-Finding "SQL Server" "OLE Automation Procedures" "PASS" "Info" "OLE Automation Procedures are disabled." "N/A"
        }

        # CLR
        $clrEnabled = Invoke-SQLQuery "SELECT value_in_use FROM sys.configurations WHERE name = 'clr enabled'"
        if ($clrEnabled.Rows[0]["value_in_use"] -eq 1) {
            Add-Finding "SQL Server" "CLR Integration" "FAIL" "Medium" "CLR Integration is enabled. .NET assemblies can execute arbitrary code in SQL Server." "Disable if not needed: EXEC sp_configure 'clr enabled', 0; RECONFIGURE;"
        } else {
            Add-Finding "SQL Server" "CLR Integration" "PASS" "Info" "CLR Integration is disabled." "N/A"
        }

        # Remote access
        $remAccess = Invoke-SQLQuery "SELECT value_in_use FROM sys.configurations WHERE name = 'remote access'"
        if ($remAccess.Rows[0]["value_in_use"] -eq 1) {
            Add-Finding "SQL Server" "Remote Access" "FAIL" "Medium" "Remote Access is enabled. Allows linked server remote procedure calls." "Disable: EXEC sp_configure 'remote access', 0; RECONFIGURE; (restart required)"
        }

        # Databases with Trustworthy ON
        $trustworthyDBs = Invoke-SQLQuery "SELECT name FROM sys.databases WHERE is_trustworthy_on = 1 AND name != 'msdb'"
        if ($trustworthyDBs.Rows.Count -gt 0) {
            $dbNames = ($trustworthyDBs.Rows | ForEach-Object { $_["name"] }) -join ", "
            Add-Finding "SQL Server" "Trustworthy Databases" "FAIL" "High" "Database(s) with TRUSTWORTHY=ON: $dbNames. Can be used for privilege escalation." "Disable: ALTER DATABASE [dbname] SET TRUSTWORTHY OFF;"
        } else {
            Add-Finding "SQL Server" "Trustworthy Databases" "PASS" "Info" "No non-system databases with TRUSTWORTHY flag set." "N/A"
        }

        # SQL Logins with password policy off
        $noPwdPolicy = Invoke-SQLQuery "SELECT name FROM sys.sql_logins WHERE is_policy_checked = 0 AND is_disabled = 0"
        if ($noPwdPolicy.Rows.Count -gt 0) {
            $logins = ($noPwdPolicy.Rows | ForEach-Object { $_["name"] }) -join ", "
            Add-Finding "SQL Server" "SQL Logins - Password Policy" "FAIL" "High" "SQL login(s) with password policy enforcement disabled: $logins" "ALTER LOGIN [loginname] WITH CHECK_POLICY=ON, CHECK_EXPIRATION=ON"
        } else {
            Add-Finding "SQL Server" "SQL Logins - Password Policy" "PASS" "Info" "All SQL logins enforce Windows password policy." "N/A"
        }

        # SQL Server Agent (dangerous jobs)
        $agentJobs = Invoke-SQLQuery "SELECT COUNT(*) as cnt FROM msdb.dbo.sysjobs WHERE enabled = 1"
        $jobCount   = $agentJobs.Rows[0]["cnt"]
        Add-Finding "SQL Server" "SQL Agent Jobs" "INFO" "Info" "$jobCount enabled SQL Agent job(s). Review for unauthorized or suspicious jobs." "Audit all SQL Agent jobs for unauthorized scripts or OS commands."

        # Default trace
        $defTrace = Invoke-SQLQuery "SELECT value_in_use FROM sys.configurations WHERE name = 'default trace enabled'"
        if ($defTrace.Rows[0]["value_in_use"] -eq 0) {
            Add-Finding "SQL Server" "Default Trace" "FAIL" "Low" "Default SQL Server trace is disabled. Security events may not be logged." "Enable: EXEC sp_configure 'default trace enabled', 1; RECONFIGURE;"
        } else {
            Add-Finding "SQL Server" "Default Trace" "PASS" "Info" "Default trace is enabled for security event logging." "N/A"
        }

        $conn.Close()
        Add-Finding "SQL Server" "Connectivity Test" "PASS" "Info" "Successfully connected to SQL Server instance: $SQLInstance" "N/A"

    } catch {
        Add-Finding "SQL Server" "Connectivity Test" "FAIL" "High" "Could not connect to SQL Server '$SQLInstance': $($_.Exception.Message)" "Verify instance name, port (1433), firewall rules, and authentication credentials."
    }
} elseif (-not $SkipSQL -and $SQLInstance -eq "") {
    Write-Host "  [12/12] Skipping SQL Server checks (no -SQLInstance specified)" -ForegroundColor DarkGray
    Add-Finding "SQL Server" "SQL Audit" "INFO" "Info" "SQL Server audit was skipped. Re-run with -SQLInstance parameter to include SQL Server checks." "Run: .\Invoke-SecurityAudit.ps1 -SQLInstance 'SERVER\INSTANCE'"
} else {
    Write-Host "  [12/12] SQL Server checks skipped (-SkipSQL flag set)" -ForegroundColor DarkGray
}


# ════════════════════════════════════════════════════════════
#  GENERATE HTML REPORT
# ════════════════════════════════════════════════════════════
Write-Host ""
Write-Host "  Generating HTML Report..." -ForegroundColor Green

$SysInfoRows = ($script:SysInfo.GetEnumerator() | ForEach-Object {
    "<tr><td>$($_.Key)</td><td>$($_.Value)</td></tr>"
}) -join ""

$FindingRows = ($script:Findings | ForEach-Object {
    $statusClass = switch ($_.Status) {
        "PASS" { "pass" }; "FAIL" { "fail" }; "INFO" { "info" }; "WARN" { "warn" }; default { "info" }
    }
    $severityClass = switch ($_.Severity) {
        "Critical" { "sev-critical" }; "High" { "sev-high" }; "Medium" { "sev-medium" }
        "Low" { "sev-low" }; "Info" { "sev-info" }; default { "sev-info" }
    }
    $icon = switch ($_.Status) { "PASS" { "✔" }; "FAIL" { "✖" }; "INFO" { "ℹ" }; default { "⚠" } }
    @"
<tr class='finding-row $statusClass' data-category='$($_.Category)'>
  <td><span class='status-icon $statusClass'>$icon</span></td>
  <td class='cat-cell'>$($_.Category)</td>
  <td>$($_.Check)</td>
  <td><span class='sev-badge $severityClass'>$($_.Severity)</span></td>
  <td class='detail-cell'>$($_.Detail)</td>
  <td class='rem-cell'>$($_.Remediation)</td>
</tr>
"@
}) -join ""

$TotalFindings = $script:Findings.Count
$TotalFail     = $script:Stats.Critical + $script:Stats.High + $script:Stats.Medium + $script:Stats.Low
$ElapsedSec    = [math]::Round(((Get-Date) - $script:StartTime).TotalSeconds, 1)

# Risk score (0-100)
$RiskScore = [math]::Min(100, ($script:Stats.Critical * 25 + $script:Stats.High * 10 + $script:Stats.Medium * 4 + $script:Stats.Low * 1))
$RiskLabel = if ($RiskScore -ge 70) { "CRITICAL RISK" } elseif ($RiskScore -ge 40) { "HIGH RISK" } elseif ($RiskScore -ge 20) { "MEDIUM RISK" } else { "LOW RISK" }
$RiskColor = if ($RiskScore -ge 70) { "#ff3b3b" } elseif ($RiskScore -ge 40) { "#ff8c00" } elseif ($RiskScore -ge 20) { "#ffd700" } else { "#00c853" }

$Categories = ($script:Findings.Category | Sort-Object -Unique) -join '","'

$HTML = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Audit Report — $($script:SysInfo.Hostname)</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;600;700&family=Inter:wght@300;400;500;600;700&display=swap');
  :root {
    --bg: #0a0e1a; --bg2: #0f1525; --bg3: #151c35;
    --border: #1e2d50; --border2: #243060;
    --text: #c8d3f0; --text2: #7a8ab5; --text3: #4a5a8a;
    --accent: #4f8fff; --accent2: #6fa3ff;
    --critical: #ff3b3b; --high: #ff8c00; --medium: #ffd700; --low: #00c853; --info-c: #4f8fff;
    --pass: #00c853; --fail: #ff3b3b; --warn: #ff8c00; --info-s: #4f8fff;
    --mono: 'JetBrains Mono', monospace; --sans: 'Inter', sans-serif;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: var(--sans); font-size: 13px; line-height: 1.6; min-height: 100vh; }
  
  /* HEADER */
  .header { background: linear-gradient(135deg, #040812 0%, var(--bg3) 60%, #0d1f45 100%); padding: 40px 48px 32px; border-bottom: 1px solid var(--border); position: relative; overflow: hidden; }
  .header::before { content: ''; position: absolute; top: -60px; right: -60px; width: 300px; height: 300px; background: radial-gradient(circle, rgba(79,143,255,.08) 0%, transparent 70%); border-radius: 50%; }
  .header-grid { display: grid; grid-template-columns: 1fr auto; gap: 32px; align-items: center; max-width: 1400px; margin: 0 auto; }
  .report-label { font-family: var(--mono); font-size: 10px; color: var(--accent); letter-spacing: 3px; text-transform: uppercase; margin-bottom: 10px; }
  .report-title { font-size: 26px; font-weight: 700; color: #e8eeff; letter-spacing: -0.5px; }
  .report-meta { margin-top: 12px; font-size: 12px; color: var(--text2); display: flex; gap: 24px; flex-wrap: wrap; }
  .report-meta span::before { content: '// '; color: var(--text3); font-family: var(--mono); }
  
  /* RISK SCORE */
  .risk-dial { text-align: center; }
  .risk-number { font-family: var(--mono); font-size: 56px; font-weight: 700; line-height: 1; color: $RiskColor; text-shadow: 0 0 30px ${RiskColor}55; }
  .risk-label { font-family: var(--mono); font-size: 10px; letter-spacing: 2px; color: $RiskColor; margin-top: 4px; }
  .risk-sub { font-size: 11px; color: var(--text3); margin-top: 2px; }
  
  /* STATS GRID */
  .stats-bar { background: var(--bg2); border-bottom: 1px solid var(--border); padding: 20px 48px; }
  .stats-inner { max-width: 1400px; margin: 0 auto; display: grid; grid-template-columns: repeat(7, 1fr); gap: 12px; }
  .stat-card { background: var(--bg3); border: 1px solid var(--border); border-radius: 8px; padding: 14px 12px; text-align: center; }
  .stat-num { font-family: var(--mono); font-size: 24px; font-weight: 700; }
  .stat-label { font-size: 10px; color: var(--text2); text-transform: uppercase; letter-spacing: 1px; margin-top: 4px; }
  .stat-card.crit .stat-num { color: var(--critical); } .stat-card.high .stat-num { color: var(--high); }
  .stat-card.med  .stat-num { color: var(--medium);   } .stat-card.low  .stat-num { color: var(--low); }
  .stat-card.info .stat-num { color: var(--info-c);   } .stat-card.pass .stat-num { color: var(--pass); }
  .stat-card.total .stat-num { color: var(--text); }
  
  /* MAIN CONTENT */
  .main { max-width: 1400px; margin: 0 auto; padding: 32px 48px; }
  
  /* FILTER BAR */
  .filter-bar { display: flex; gap: 10px; margin-bottom: 24px; flex-wrap: wrap; align-items: center; }
  .filter-bar label { font-size: 11px; color: var(--text2); font-family: var(--mono); letter-spacing: 1px; }
  .filter-btn { background: var(--bg3); border: 1px solid var(--border); color: var(--text2); padding: 6px 14px; border-radius: 5px; cursor: pointer; font-size: 11px; font-family: var(--mono); transition: all 0.15s; }
  .filter-btn:hover, .filter-btn.active { background: var(--accent); border-color: var(--accent); color: #fff; }
  .search-box { margin-left: auto; background: var(--bg3); border: 1px solid var(--border); color: var(--text); padding: 7px 14px; border-radius: 5px; font-size: 12px; font-family: var(--mono); width: 220px; outline: none; }
  .search-box:focus { border-color: var(--accent); }
  
  /* TABLE */
  .table-wrap { background: var(--bg2); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; }
  table { width: 100%; border-collapse: collapse; }
  thead tr { background: var(--bg3); border-bottom: 2px solid var(--border2); }
  th { padding: 12px 14px; text-align: left; font-family: var(--mono); font-size: 10px; letter-spacing: 1.5px; text-transform: uppercase; color: var(--text2); font-weight: 600; }
  tbody tr { border-bottom: 1px solid var(--border); transition: background 0.1s; }
  tbody tr:hover { background: rgba(79,143,255,.04); }
  tbody tr:last-child { border-bottom: none; }
  td { padding: 11px 14px; vertical-align: top; }
  
  .status-icon { font-size: 13px; font-weight: 700; }
  .status-icon.pass { color: var(--pass); } .status-icon.fail { color: var(--fail); }
  .status-icon.info { color: var(--info-c); } .status-icon.warn { color: var(--warn); }
  
  .cat-cell { font-family: var(--mono); font-size: 11px; color: var(--text2); white-space: nowrap; }
  .detail-cell { max-width: 380px; font-size: 12px; }
  .rem-cell { max-width: 280px; font-size: 11px; color: var(--text2); font-family: var(--mono); }
  
  .sev-badge { font-family: var(--mono); font-size: 9px; letter-spacing: 1px; text-transform: uppercase; font-weight: 700; padding: 3px 8px; border-radius: 4px; white-space: nowrap; }
  .sev-critical { background: rgba(255,59,59,.15); color: var(--critical); border: 1px solid rgba(255,59,59,.3); }
  .sev-high     { background: rgba(255,140,0,.15);  color: var(--high);     border: 1px solid rgba(255,140,0,.3);  }
  .sev-medium   { background: rgba(255,215,0,.1);   color: var(--medium);   border: 1px solid rgba(255,215,0,.25); }
  .sev-low      { background: rgba(0,200,83,.1);    color: var(--low);      border: 1px solid rgba(0,200,83,.25);  }
  .sev-info     { background: rgba(79,143,255,.1);  color: var(--info-c);   border: 1px solid rgba(79,143,255,.25);}
  
  tr.pass { } tr.fail { border-left: 3px solid var(--fail); } tr.info { } tr.warn { border-left: 3px solid var(--warn); }
  
  /* FOOTER */
  .footer { max-width: 1400px; margin: 32px auto 0; padding: 0 48px 40px; border-top: 1px solid var(--border); padding-top: 20px; display: flex; justify-content: space-between; align-items: center; font-size: 11px; color: var(--text3); font-family: var(--mono); }
  
  /* PRINT */
  @media print { body { background: #fff; color: #111; } .header { background: #f0f4ff; } .filter-bar { display: none; } .table-wrap { border: 1px solid #ccc; } }
</style>
</head>
<body>

<div class="header">
  <div class="header-grid">
    <div>
      <div class="report-label">Security Audit Report</div>
      <div class="report-title">Windows Server Security Assessment<br>$($script:SysInfo.Hostname)</div>
      <div class="report-meta">
        <span>Host: $($script:SysInfo.Hostname) ($($script:SysInfo.Domain))</span>
        <span>OS: $($script:SysInfo.OS)</span>
        <span>Auditor: $($script:SysInfo.AuditedBy)</span>
        <span>Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm')</span>
        <span>Duration: ${ElapsedSec}s</span>
      </div>
    </div>
    <div class="risk-dial">
      <div class="risk-number">$RiskScore</div>
      <div class="risk-label">$RiskLabel</div>
      <div class="risk-sub">/ 100 risk score</div>
    </div>
  </div>
</div>

<div class="stats-bar">
  <div class="stats-inner">
    <div class="stat-card total"><div class="stat-num">$TotalFindings</div><div class="stat-label">Total Checks</div></div>
    <div class="stat-card pass"><div class="stat-num">$($script:Stats.Pass)</div><div class="stat-label">Passed</div></div>
    <div class="stat-card crit"><div class="stat-num">$($script:Stats.Critical)</div><div class="stat-label">Critical</div></div>
    <div class="stat-card high"><div class="stat-num">$($script:Stats.High)</div><div class="stat-label">High</div></div>
    <div class="stat-card med"><div class="stat-num">$($script:Stats.Medium)</div><div class="stat-label">Medium</div></div>
    <div class="stat-card low"><div class="stat-num">$($script:Stats.Low)</div><div class="stat-label">Low</div></div>
    <div class="stat-card info"><div class="stat-num">$($script:Stats.Info)</div><div class="stat-label">Info</div></div>
  </div>
</div>

<div class="main">
  <div class="filter-bar">
    <label>FILTER:</label>
    <button class="filter-btn active" onclick="filterTable('all')">All</button>
    <button class="filter-btn" onclick="filterTable('fail')" style="color:#ff3b3b;">Failures</button>
    <button class="filter-btn" onclick="filterTable('pass')" style="color:#00c853;">Passed</button>
    <button class="filter-btn" onclick="filterTable('info')">Info</button>
    <input class="search-box" type="text" id="searchBox" placeholder="Search findings..." oninput="searchTable()">
  </div>
  
  <div class="table-wrap">
    <table id="findingsTable">
      <thead>
        <tr>
          <th style="width:36px;"></th>
          <th style="width:120px;">Category</th>
          <th>Check</th>
          <th style="width:90px;">Severity</th>
          <th>Finding Detail</th>
          <th>Remediation</th>
        </tr>
      </thead>
      <tbody>
        $FindingRows
      </tbody>
    </table>
  </div>
</div>

<div class="footer">
  <span>Generated by Invoke-SecurityAudit.ps1 v2.0</span>
  <span>$($script:SysInfo.Hostname) // $($script:SysInfo.OS) // Build $($script:SysInfo.BuildNumber)</span>
  <span>$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') UTC+5:30</span>
</div>

<script>
  let currentFilter = 'all';
  function filterTable(f) {
    currentFilter = f;
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    event.target.classList.add('active');
    applyFilters();
  }
  function searchTable() { applyFilters(); }
  function applyFilters() {
    const q = document.getElementById('searchBox').value.toLowerCase();
    document.querySelectorAll('.finding-row').forEach(row => {
      const matchFilter = (currentFilter === 'all') || row.classList.contains(currentFilter);
      const matchSearch = !q || row.textContent.toLowerCase().includes(q);
      row.style.display = (matchFilter && matchSearch) ? '' : 'none';
    });
  }
</script>
</body>
</html>
"@

$HTML | Out-File -FilePath $OutputPath -Encoding UTF8 -Force

Write-Host ""
Write-Host "  ╔══════════════════════════════════════════════════════════╗" -ForegroundColor Green
Write-Host "  ║                  AUDIT COMPLETE                          ║" -ForegroundColor Green
Write-Host "  ╚══════════════════════════════════════════════════════════╝" -ForegroundColor Green
Write-Host ""
Write-Host "  Total Checks : $TotalFindings" -ForegroundColor White
Write-Host "  Passed       : $($script:Stats.Pass)" -ForegroundColor Green
Write-Host "  Critical     : $($script:Stats.Critical)" -ForegroundColor Red
Write-Host "  High         : $($script:Stats.High)" -ForegroundColor DarkYellow
Write-Host "  Medium       : $($script:Stats.Medium)" -ForegroundColor Yellow
Write-Host "  Low          : $($script:Stats.Low)" -ForegroundColor DarkGreen
Write-Host "  Risk Score   : $RiskScore / 100  ($RiskLabel)" -ForegroundColor $(if ($RiskScore -ge 70) {"Red"} elseif ($RiskScore -ge 40) {"DarkYellow"} else {"Green"})
Write-Host ""
Write-Host "  Report saved to:" -ForegroundColor Cyan
Write-Host "  $OutputPath" -ForegroundColor White
Write-Host ""
