#Requires -Version 5.1
<#
.SYNOPSIS
    Enterprise-Grade Windows Server Security Audit — Full Assessment

.DESCRIPTION
    Performs a comprehensive, deep-dive security audit of a Windows Server environment
    covering every security domain relevant to enterprise compliance and hardening.
    Covers: CIS Benchmarks, NIST SP 800-53, DISA STIG, and Microsoft Security Baselines.

    Audit Domains:
      01. System Information & Asset Inventory
      02. Patch Management & Update Compliance
      03. User Account Security & Privilege Audit
      04. Password & Lockout Policy (Local + Domain)
      05. Windows Firewall (All Profiles + Rules)
      06. Antivirus, EDR & Threat Protection
      07. Services, Drivers & Attack Surface
      08. Scheduled Tasks & Persistence Mechanisms
      09. Network Security (Protocols, Ports, Shares)
      10. Audit Policy & Event Logging
      11. Encryption, BitLocker & TLS/SSL
      12. Registry Hardening & Security Settings
      13. PowerShell & Script Execution Security
      14. Credential & Authentication Hardening
      15. Group Policy & Security Baseline
      16. Application Control (AppLocker / WDAC)
      17. Virtualization-Based Security (VBS/CG/HVCI)
      18. Certificate & PKI Health
      19. Remote Access Security (RDP/WinRM/SSH)
      20. Event Log Analysis (Recent Security Events)

.PARAMETER OutputPath
    Full path for the HTML report output.

.PARAMETER Credential
    PSCredential for remote machine access (optional).

.PARAMETER ComputerName
    Target computer name (defaults to localhost).

.PARAMETER ComplianceFramework
    Compliance framework to annotate findings: CIS | NIST | STIG | ALL

.EXAMPLE
    # Run locally as Administrator
    .\Invoke-WindowsServerAudit.ps1

    # Run with all compliance mappings
    .\Invoke-WindowsServerAudit.ps1 -ComplianceFramework ALL

    # Remote audit
    .\Invoke-WindowsServerAudit.ps1 -ComputerName WEBSERVER01 -Credential (Get-Credential)

.NOTES
    Requires: PowerShell 5.1+, Administrator privileges
    Recommended: Run on Domain Controller or member server
    Version: 3.0 Enterprise
#>

[CmdletBinding()]
param(
    [string]$OutputPath     = "$env:USERPROFILE\Desktop\WinServer_Audit_$(Get-Date -Format 'yyyyMMdd_HHmmss').html",
    [string]$ComputerName   = $env:COMPUTERNAME,
    [System.Management.Automation.PSCredential]$Credential = $null,
    [ValidateSet("CIS","NIST","STIG","ALL","NONE")]
    [string]$ComplianceFramework = "ALL"
)

Set-StrictMode -Off
$ErrorActionPreference = "SilentlyContinue"
$WarningPreference     = "SilentlyContinue"

# ─────────────────────────────────────────────────────────────────────────────
#  ENGINE INITIALIZATION
# ─────────────────────────────────────────────────────────────────────────────
$script:Findings  = [System.Collections.Generic.List[hashtable]]::new()
$script:Stats     = @{ Critical=0; High=0; Medium=0; Low=0; Info=0; Pass=0; Total=0 }
$script:StartTime = Get-Date
$script:AuditID   = [System.Guid]::NewGuid().ToString().ToUpper().Substring(0,8)

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]"Administrator")

function Write-Section {
    param([int]$Num, [string]$Title)
    Write-Host "`n  ┌─[$Num/20]─ $Title" -ForegroundColor DarkCyan
}

function Write-Check {
    param([string]$Name, [string]$Status)
    $col = switch($Status){ "PASS"{"Green"}; "FAIL"{"Red"}; "WARN"{"Yellow"}; default{"Gray"} }
    Write-Host "  │  [$Status] $Name" -ForegroundColor $col
}

function Add-Finding {
    param(
        [string]$Domain,
        [string]$Control,
        [string]$CheckID,
        [string]$Title,
        [ValidateSet("PASS","FAIL","WARN","INFO","ERROR")]
        [string]$Result,
        [ValidateSet("Critical","High","Medium","Low","Info")]
        [string]$Severity,
        [string]$Evidence,
        [string]$Impact       = "",
        [string]$Remediation  = "Review and remediate per security baseline.",
        [string]$CISRef       = "",
        [string]$NISTRef      = "",
        [string]$STIGRef      = "",
        [string]$RiskScore    = "0"
    )
    $script:Stats.Total++
    if ($Result -eq "PASS") { $script:Stats.Pass++ }
    else { if ($script:Stats.ContainsKey($Severity)) { $script:Stats[$Severity]++ } }

    $script:Findings.Add(@{
        Domain      = $Domain
        Control     = $Control
        CheckID     = $CheckID
        Title       = $Title
        Result      = $Result
        Severity    = $Severity
        Evidence    = [System.Web.HttpUtility]::HtmlEncode($Evidence) -replace '`n','<br>'
        Impact      = $Impact
        Remediation = $Remediation
        CISRef      = $CISRef
        NISTRef     = $NISTRef
        STIGRef     = $STIGRef
        RiskScore   = $RiskScore
        Timestamp   = (Get-Date -Format "HH:mm:ss")
    })
    Write-Check -Name $Title -Status $Result
}

# Helper: registry read
function Get-RegValue { param([string]$Path,[string]$Name) return (Get-ItemProperty $Path -Name $Name -EA 0).$Name }

# Helper: safe WMI
function Get-WmiSafe { param([string]$Class,[string]$Filter="") return (Get-CimInstance -ClassName $Class -Filter $Filter -EA 0) }

Write-Host ""
Write-Host "  ╔═══════════════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "  ║   ENTERPRISE WINDOWS SERVER SECURITY AUDIT  v3.0                 ║" -ForegroundColor Cyan
Write-Host "  ║   Frameworks: CIS Benchmarks | NIST SP800-53 | DISA STIG         ║" -ForegroundColor DarkCyan
Write-Host "  ╚═══════════════════════════════════════════════════════════════════╝" -ForegroundColor Cyan
Write-Host "  Target: $ComputerName  |  Audit ID: $script:AuditID  |  Admin: $IsAdmin" -ForegroundColor Gray
Write-Host ""

if (-not $IsAdmin) {
    Write-Host "  [!!] WARNING: Not running as Administrator — some checks will be incomplete." -ForegroundColor Red
    Write-Host "       Restart PowerShell as Administrator for full audit results." -ForegroundColor Yellow
    Write-Host ""
}


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 01 — SYSTEM INFORMATION & ASSET INVENTORY
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 1 "System Information & Asset Inventory"

$OS   = Get-CimInstance Win32_OperatingSystem
$BIOS = Get-CimInstance Win32_BIOS
$CS   = Get-CimInstance Win32_ComputerSystem
$CPU  = Get-CimInstance Win32_Processor | Select-Object -First 1
$Disks= Get-CimInstance Win32_LogicalDisk | Where-Object { $_.DriveType -eq 3 }
$NICs = Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object { $_.IPEnabled }
$TPM  = Get-CimInstance -Namespace "root\cimv2\Security\MicrosoftTpm" -ClassName Win32_Tpm -EA 0

$script:SysInfo = [ordered]@{
    "Audit ID"          = $script:AuditID
    "Hostname"          = $env:COMPUTERNAME
    "Domain / Workgroup"= $CS.Domain
    "OS"                = $OS.Caption
    "OS Version"        = $OS.Version
    "Build Number"      = $OS.BuildNumber
    "Service Pack"      = $OS.CSDVersion
    "Architecture"      = $OS.OSArchitecture
    "Install Date"      = $OS.InstallDate
    "Last Boot"         = $OS.LastBootUpTime
    "System Role"       = $CS.DomainRole
    "Manufacturer"      = $CS.Manufacturer
    "Model"             = $CS.Model
    "Serial Number"     = $BIOS.SerialNumber
    "BIOS Version"      = $BIOS.SMBIOSBIOSVersion
    "CPU"               = $CPU.Name
    "CPU Cores"         = $CPU.NumberOfLogicalProcessors
    "Total RAM (GB)"    = [math]::Round($CS.TotalPhysicalMemory/1GB,2)
    "Virtualized"       = (($CS.Model -match "Virtual|VMware|Hyper-V|KVM|Xen") -or ($BIOS.SMBIOSBIOSVersion -match "VBOX|VMWARE"))
    "TPM Present"       = ($null -ne $TPM)
    "TPM Version"       = if($TPM){"$($TPM.SpecVersion)"}else{"N/A"}
    "Auditor"           = "$env:USERDOMAIN\$env:USERNAME"
    "Audit Time"        = Get-Date
    "Framework"         = $ComplianceFramework
}

# OS End-of-Life check
$EOL = @{
    "2008 R2"=[datetime]"2020-01-14"; "Server 2008"=[datetime]"2020-01-14";
    "2012 R2"=[datetime]"2023-10-10"; "Server 2012"=[datetime]"2023-10-10";
    "2016"=[datetime]"2027-01-12";    "2019"=[datetime]"2029-01-09";
    "2022"=[datetime]"2031-10-14";    "2025"=[datetime]"2034-10-10"
}
$matched = $EOL.Keys | Where-Object { $OS.Caption -like "*$_*" } | Select-Object -First 1
if ($matched) {
    if ($EOL[$matched] -lt (Get-Date)) {
        Add-Finding "System" "Asset" "SYS-001" "Operating System End-of-Life" "FAIL" "Critical" "OS '$($OS.Caption)' reached EOL on $($EOL[$matched]:yyyy-MM-dd). No security patches issued." "System is fully exposed to unpatched CVEs. No vendor support available." "Immediately upgrade to Windows Server 2022 or 2025." "CIS 18.9" "NIST SI-2" "V-93369"
    } else {
        $daysLeft = ($EOL[$matched] - (Get-Date)).Days
        Add-Finding "System" "Asset" "SYS-001" "Operating System Support Status" "PASS" "Info" "OS '$($OS.Caption)' supported until $($EOL[$matched]:yyyy-MM-dd) ($daysLeft days remaining)." "" "" "CIS 18.9" "NIST SI-2" ""
    }
}

# Uptime
$uptime = (Get-Date) - $OS.LastBootUpTime
if ($uptime.Days -gt 90) {
    Add-Finding "System" "Asset" "SYS-002" "Extended System Uptime" "FAIL" "Medium" "System uptime: $($uptime.Days) days. Last boot: $($OS.LastBootUpTime). Patches applied since last reboot may not be active." "Pending kernel patches, driver updates, and memory hotfixes remain unapplied." "Schedule controlled maintenance reboot. Review pending restart requirements." "" "NIST SI-2" ""
} elseif ($uptime.Days -gt 30) {
    Add-Finding "System" "Asset" "SYS-002" "System Uptime" "WARN" "Low" "Uptime: $($uptime.Days) days. Some patches may need a reboot to take effect." "" "Review pending reboot status with 'Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'" "" "" ""
} else {
    Add-Finding "System" "Asset" "SYS-002" "System Uptime" "PASS" "Info" "Uptime: $($uptime.Days) days $($uptime.Hours) hours. Regular reboots suggest patch compliance." "" "" "" "" ""
}

# Disk health
foreach ($disk in $Disks) {
    $freeGB  = [math]::Round($disk.FreeSpace/1GB,1)
    $totalGB = [math]::Round($disk.Size/1GB,1)
    $freePct = if($totalGB -gt 0){[math]::Round(($freeGB/$totalGB)*100,1)}else{0}
    if ($freePct -lt 10) {
        Add-Finding "System" "Asset" "SYS-003" "Disk Space: $($disk.DeviceID)" "FAIL" "Medium" "Drive $($disk.DeviceID): $freeGB GB free of $totalGB GB ($freePct%). Low disk space can prevent logging and cause service failures." "System crashes, log loss, and DoS conditions possible." "Free disk space. Expand volume or add storage." "" "" ""
    } else {
        Add-Finding "System" "Asset" "SYS-003" "Disk Space: $($disk.DeviceID)" "PASS" "Info" "Drive $($disk.DeviceID): $freeGB GB free / $totalGB GB total ($freePct% available)." "" "" "" "" ""
    }
}

# Domain join status
$domainRole = $CS.DomainRole
$roleDesc = @{0="Standalone Workstation";1="Member Workstation";2="Standalone Server";3="Member Server";4="Backup Domain Controller";5="Primary Domain Controller"}
Add-Finding "System" "Asset" "SYS-004" "Domain Role" "INFO" "Info" "Domain role: $($roleDesc[$domainRole]) ($domainRole). Domain: $($CS.Domain)" "" "" "" "" ""


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 02 — PATCH MANAGEMENT
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 2 "Patch Management & Update Compliance"

# Pending updates via COM
try {
    $session    = New-Object -ComObject Microsoft.Update.Session
    $searcher   = $session.CreateUpdateSearcher()
    $results    = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
    $allPending = $results.Updates
    $critPend   = $allPending | Where-Object { $_.MsrcSeverity -eq "Critical" }
    $importPend = $allPending | Where-Object { $_.MsrcSeverity -eq "Important" }
    $kbList     = ($allPending | Select-Object -First 10 | ForEach-Object { $_.Title.Substring(0,[math]::Min(60,$_.Title.Length)) }) -join "; "

    if ($critPend.Count -gt 0) {
        Add-Finding "Patch" "Updates" "PAT-001" "Critical Pending Windows Updates" "FAIL" "Critical" "$($critPend.Count) CRITICAL update(s) missing. $($importPend.Count) Important. Total pending: $($allPending.Count). Sample: $kbList" "Unpatched critical CVEs expose system to known exploits, ransomware, and RCE attacks." "Apply all critical updates immediately. Use WSUS/SCCM/Intune for enterprise deployment." "CIS 18.9.8" "NIST SI-2(2)" "V-93227"
    } elseif ($allPending.Count -gt 0) {
        Add-Finding "Patch" "Updates" "PAT-001" "Pending Windows Updates" "WARN" "Medium" "$($allPending.Count) non-critical update(s) pending. $($importPend.Count) Important. Sample: $kbList" "" "Schedule patch deployment via maintenance window." "CIS 18.9.8" "NIST SI-2" ""
    } else {
        Add-Finding "Patch" "Updates" "PAT-001" "Windows Update Status" "PASS" "Info" "No pending Windows updates. System is fully patched." "" "" "CIS 18.9.8" "NIST SI-2" ""
    }
} catch {
    Add-Finding "Patch" "Updates" "PAT-001" "Windows Update Query" "WARN" "Info" "Unable to query Windows Update COM: $($_.Exception.Message)" "" "Manually verify via Settings > Windows Update or 'wuauclt /detectnow'" "" "NIST SI-2" ""
}

# Update service
$WUService = Get-Service "wuauserv" -EA 0
if ($WUService.StartType -eq "Disabled") {
    Add-Finding "Patch" "Updates" "PAT-002" "Windows Update Service" "FAIL" "High" "Windows Update service (wuauserv) startup type is DISABLED. Automatic patching is impossible." "System will never receive security updates automatically." "Set-Service wuauserv -StartupType Automatic; Start-Service wuauserv" "CIS 18.9.8" "NIST SI-2" ""
} else {
    Add-Finding "Patch" "Updates" "PAT-002" "Windows Update Service" "PASS" "Info" "Windows Update service status: $($WUService.Status), StartType: $($WUService.StartType)" "" "" "CIS 18.9.8" "NIST SI-2" ""
}

# Recent hotfixes
$hotfixes     = Get-HotFix | Sort-Object InstalledOn -Descending -EA 0
$lastHotfix   = $hotfixes | Select-Object -First 1
$daysSinceHF  = if ($lastHotfix.InstalledOn) { ((Get-Date)-$lastHotfix.InstalledOn).Days } else { 999 }
if ($daysSinceHF -gt 60) {
    Add-Finding "Patch" "Updates" "PAT-003" "Last Hotfix Age" "FAIL" "High" "Last hotfix installed $daysSinceHF days ago ($($lastHotfix.HotFixID) on $($lastHotfix.InstalledOn:yyyy-MM-dd)). $($hotfixes.Count) total hotfixes installed." "System may be unprotected against vulnerabilities disclosed in the past 2 months." "Trigger Windows Update: Start-Process ms-settings:windowsupdate" "" "NIST SI-2" "V-93227"
} elseif ($hotfixes.Count -eq 0) {
    Add-Finding "Patch" "Updates" "PAT-003" "Last Hotfix Age" "FAIL" "Critical" "No hotfixes detected. System may have never been patched or hotfix history has been cleared." "" "Investigate patch history and apply all updates." "" "NIST SI-2" ""
} else {
    Add-Finding "Patch" "Updates" "PAT-003" "Last Hotfix Age" "PASS" "Info" "Last hotfix: $($lastHotfix.HotFixID) installed $daysSinceHF days ago. Total hotfixes: $($hotfixes.Count)" "" "" "" "NIST SI-2" ""
}

# WSUS/SCCM configuration
$WSUSServer = Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" "WUServer"
if ($WSUSServer) {
    Add-Finding "Patch" "Updates" "PAT-004" "WSUS Configuration" "PASS" "Info" "Enterprise WSUS server configured: $WSUSServer" "" "" "" "" ""
} else {
    Add-Finding "Patch" "Updates" "PAT-004" "WSUS/Patch Management" "WARN" "Low" "No WSUS server configured. System updates directly from Microsoft. Enterprise patch control not enforced." "No centralized patch approval or testing workflow." "Configure WSUS or SCCM/Intune for enterprise patch management." "" "NIST SI-2(2)" ""
}


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 03 — USER ACCOUNT SECURITY
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 3 "User Account Security & Privilege Audit"

$localUsers  = Get-LocalUser -EA 0
$enabledUsers= $localUsers | Where-Object Enabled
$dormant90   = $localUsers | Where-Object { $_.Enabled -and $_.LastLogon -and ((Get-Date)-$_.LastLogon).Days -gt 90 }
$neverLogged = $localUsers | Where-Object { $_.Enabled -and (-not $_.LastLogon) }
$pwdNeverExp = $localUsers | Where-Object { $_.PasswordNeverExpires -and $_.Enabled }
$pwdNotReq   = $localUsers | Where-Object { -not $_.PasswordRequired -and $_.Enabled }
$noPwdChange = $localUsers | Where-Object { $_.Enabled -and $_.PasswordLastSet -and ((Get-Date)-$_.PasswordLastSet).Days -gt 365 }

Add-Finding "Identity" "Users" "USR-001" "Local User Account Inventory" "INFO" "Info" "Total: $($localUsers.Count) | Enabled: $($enabledUsers.Count) | Disabled: $(($localUsers|Where-Object{-not $_.Enabled}).Count) | Dormant(90d): $($dormant90.Count)" "" "Review and disable all inactive accounts." "" "" ""

if ($pwdNeverExp.Count -gt 0) {
    Add-Finding "Identity" "Users" "USR-002" "Accounts with Non-Expiring Passwords" "FAIL" "High" "$($pwdNeverExp.Count) enabled account(s) have passwords set to never expire: $($pwdNeverExp.Name -join ', ')" "Permanent passwords are never rotated, increasing long-term credential compromise risk." "Set-LocalUser -Name '<user>' -PasswordNeverExpires $false for each account. Service accounts should use gMSA." "CIS 1.1.5" "NIST IA-5(1)" "V-93287"
} else {
    Add-Finding "Identity" "Users" "USR-002" "Non-Expiring Passwords" "PASS" "Info" "No enabled accounts have non-expiring password policy." "" "" "CIS 1.1.5" "NIST IA-5(1)" ""
}

if ($pwdNotReq.Count -gt 0) {
    Add-Finding "Identity" "Users" "USR-003" "Accounts Not Requiring Passwords" "FAIL" "Critical" "CRITICAL: $($pwdNotReq.Count) account(s) do not require a password: $($pwdNotReq.Name -join ', ')" "Unauthenticated access to these accounts is trivially possible." "net user <username> * or Set-LocalUser -Name '<user>' -Password (Read-Host -AsSecureString)" "CIS 1.1" "NIST IA-5" "V-93289"
}

# Built-in accounts
$adminBuiltin = Get-LocalUser "Administrator" -EA 0
$guestBuiltin = Get-LocalUser "Guest" -EA 0
if ($adminBuiltin.Enabled) {
    Add-Finding "Identity" "Privileged" "USR-004" "Default Administrator Account Enabled" "FAIL" "High" "Built-in 'Administrator' account (SID ending -500) is ENABLED. This is a top brute-force target on every Windows system." "Attackers know the SID is always -500 regardless of rename, but enabling it simplifies attacks." "Disable-LocalUser -Name 'Administrator'. Create a named admin account with a unique name." "CIS 2.3.1.1" "NIST AC-6(5)" "V-93285"
} else {
    Add-Finding "Identity" "Privileged" "USR-004" "Default Administrator Account" "PASS" "Info" "Built-in Administrator account is disabled." "" "" "CIS 2.3.1.1" "NIST AC-6(5)" ""
}

if ($guestBuiltin.Enabled) {
    Add-Finding "Identity" "Privileged" "USR-005" "Guest Account Enabled" "FAIL" "High" "Built-in Guest account is ENABLED. Provides unauthenticated or low-trust access." "Guest sessions may access network shares, printers, and unprotected resources." "Disable-LocalUser -Name 'Guest'" "CIS 2.3.1.2" "NIST AC-2(2)" "V-93291"
} else {
    Add-Finding "Identity" "Privileged" "USR-005" "Guest Account Status" "PASS" "Info" "Guest account is disabled." "" "" "CIS 2.3.1.2" "NIST AC-2(2)" ""
}

# Dormant accounts
if ($dormant90.Count -gt 0) {
    Add-Finding "Identity" "Users" "USR-006" "Dormant Active Accounts (90+ days)" "FAIL" "Medium" "$($dormant90.Count) enabled account(s) have not logged in for 90+ days: $($dormant90.Name -join ', ')" "Abandoned accounts may be compromised without detection. Violates least-privilege lifecycle." "Disable accounts inactive >90 days. Implement automated account lifecycle management." "CIS 5.3" "NIST AC-2(3)" ""
}

if ($noPwdChange.Count -gt 0) {
    Add-Finding "Identity" "Users" "USR-007" "Stale Passwords (365+ days)" "FAIL" "Medium" "$($noPwdChange.Count) account(s) have not changed passwords in over 365 days: $($noPwdChange.Name -join ', ')" "Long-lived credentials increase the window of opportunity after credential compromise." "Force password reset. Enforce maximum password age policy." "CIS 1.1.2" "NIST IA-5(1)" ""
}

# Administrators group
$adminGroupMembers = Get-LocalGroupMember "Administrators" -EA 0
$nonStandardAdmins = $adminGroupMembers | Where-Object { $_.Name -notmatch "Administrator|Domain Admins" }
if ($adminGroupMembers.Count -gt 4) {
    Add-Finding "Identity" "Privileged" "USR-008" "Excessive Local Administrators" "FAIL" "High" "$($adminGroupMembers.Count) members in local Administrators group: $($adminGroupMembers.Name -join ', ')" "Each admin account is a potential lateral movement pivot point." "Apply least privilege. Remove unnecessary admin accounts. Use PAM/JIT solutions for temporary admin access." "CIS 5.3" "NIST AC-6(5)" "V-93297"
} else {
    Add-Finding "Identity" "Privileged" "USR-008" "Local Administrators Group" "PASS" "Info" "$($adminGroupMembers.Count) admin(s): $($adminGroupMembers.Name -join ', ')" "" "" "CIS 5.3" "NIST AC-6(5)" ""
}

# Remote Desktop Users group
$rdpUsers = Get-LocalGroupMember "Remote Desktop Users" -EA 0
if ($rdpUsers.Count -gt 5) {
    Add-Finding "Identity" "Privileged" "USR-009" "Excessive RDP Users" "FAIL" "Medium" "$($rdpUsers.Count) accounts in 'Remote Desktop Users' group: $($rdpUsers.Name -join ', ')" "Large RDP user groups expand the attack surface for remote access exploitation." "Restrict RDP access to specific named administrators only. Use VPN + MFA instead of direct RDP." "" "NIST AC-17" ""
}


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 04 — PASSWORD & LOCKOUT POLICY
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 4 "Password & Lockout Policy"

$netAccounts = net accounts 2>$null
if ($netAccounts) {
    $minLen   = [int](($netAccounts | Select-String "Minimum password length").ToString() -replace "\D","")
    $maxAge   = ($netAccounts | Select-String "Maximum password age \(days\)").ToString() -replace "[^\d]",""
    $minAge   = ($netAccounts | Select-String "Minimum password age \(days\)").ToString() -replace "[^\d]",""
    $history  = ($netAccounts | Select-String "Length of password history").ToString() -replace "[^\d]",""
    $lockThr  = ($netAccounts | Select-String "Lockout threshold").ToString()
    $lockDur  = ($netAccounts | Select-String "Lockout duration").ToString() -replace "[^\d]",""
    $lockObs  = ($netAccounts | Select-String "Lockout observation window").ToString() -replace "[^\d]",""

    # Min length
    if ($minLen -lt 14) {
        Add-Finding "Identity" "Policy" "PWD-001" "Minimum Password Length" "FAIL" "High" "Minimum password length: $minLen characters. Enterprise standard: 14+ (NIST: 12+, STIG: 15+)" "Short passwords are trivially bruteforced. 8-char passwords can be cracked in minutes on modern hardware." "Set via GPO: Computer Config > Policies > Windows Settings > Security Settings > Account Policies > Password Policy > Minimum password length = 14" "CIS 1.1.4" "NIST IA-5(1)(a)" "V-93285"
    } else {
        Add-Finding "Identity" "Policy" "PWD-001" "Minimum Password Length" "PASS" "Info" "Minimum password length: $minLen characters. Meets enterprise requirements." "" "" "CIS 1.1.4" "NIST IA-5(1)" ""
    }

    # Max age
    if ([int]$maxAge -gt 90 -or $maxAge -eq "" -or $maxAge -match "Unlimited|Never") {
        Add-Finding "Identity" "Policy" "PWD-002" "Maximum Password Age" "FAIL" "Medium" "Maximum password age: $maxAge days. Recommended: 60–90 days for privileged accounts." "Long-lived passwords remain valid long after credential compromise." "Set max password age to 60-90 days via Group Policy." "CIS 1.1.2" "NIST IA-5(1)(d)" "V-93291"
    } else {
        Add-Finding "Identity" "Policy" "PWD-002" "Maximum Password Age" "PASS" "Info" "Maximum password age: $maxAge days." "" "" "CIS 1.1.2" "NIST IA-5(1)" ""
    }

    # Password history
    if ([int]$history -lt 24) {
        Add-Finding "Identity" "Policy" "PWD-003" "Password History" "FAIL" "Medium" "Password history enforces $history previous passwords. Recommended: 24." "Users can cycle through a small password history and reuse compromised passwords." "Set password history count to 24 via Group Policy." "CIS 1.1.1" "NIST IA-5(1)(e)" "V-93287"
    } else {
        Add-Finding "Identity" "Policy" "PWD-003" "Password History" "PASS" "Info" "Password history: $history passwords remembered." "" "" "CIS 1.1.1" "NIST IA-5(1)" ""
    }

    # Lockout threshold
    if ($lockThr -match "Never|0") {
        Add-Finding "Identity" "Policy" "PWD-004" "Account Lockout Threshold" "FAIL" "Critical" "Account lockout threshold: NOT CONFIGURED. Unlimited brute-force attempts are allowed." "Password spraying and brute-force attacks have unlimited attempts — automated tools can crack accounts in minutes." "Set lockout threshold to 5 failed attempts via GPO > Account Lockout Policy > Account lockout threshold = 5" "CIS 1.2.1" "NIST AC-7" "V-93293"
    } elseif ([int]($lockThr -replace "[^\d]","") -gt 10) {
        Add-Finding "Identity" "Policy" "PWD-004" "Account Lockout Threshold" "WARN" "Medium" "Lockout threshold: $($lockThr.Trim()). Recommended 3–5 for privileged systems." "" "Lower lockout threshold to 5 for high-security servers." "CIS 1.2.1" "NIST AC-7" ""
    } else {
        Add-Finding "Identity" "Policy" "PWD-004" "Account Lockout Threshold" "PASS" "Info" "Lockout policy: $($lockThr.Trim()). Duration: $lockDur min. Observation: $lockObs min." "" "" "CIS 1.2.1" "NIST AC-7" ""
    }
}

# Fine-Grained Password Policy (AD)
if ($CS.DomainRole -ge 3) {
    try {
        Import-Module ActiveDirectory -EA Stop
        $fgpp = Get-ADFineGrainedPasswordPolicy -Filter * -EA 0
        if ($fgpp) {
            Add-Finding "Identity" "Policy" "PWD-005" "Fine-Grained Password Policies" "PASS" "Info" "$($fgpp.Count) Fine-Grained Password Policy(ies) configured in AD: $($fgpp.Name -join ', ')" "" "" "CIS 1.1" "NIST IA-5" ""
        } else {
            Add-Finding "Identity" "Policy" "PWD-005" "Fine-Grained Password Policies" "WARN" "Low" "No Fine-Grained Password Policies (PSO) configured. Privileged accounts cannot have stricter policies than standard users." "" "Create PSOs for privileged accounts (Domain Admins, Service Accounts) with stricter requirements." "" "NIST IA-5(1)" ""
        }
    } catch { }
}


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 05 — WINDOWS FIREWALL
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 5 "Windows Firewall Configuration"

$fwProfiles = Get-NetFirewallProfile -EA 0
foreach ($p in $fwProfiles) {
    if (-not $p.Enabled) {
        Add-Finding "Firewall" "FW-Config" "FW-00$($p.Name[0])" "Firewall DISABLED: $($p.Name) Profile" "FAIL" "Critical" "Windows Firewall is completely DISABLED for the '$($p.Name)' network profile." "All inbound traffic reaches the system unfiltered. No network-level protection." "Enable-NetFirewallProfile -Profile $($p.Name) -Enabled True" "CIS 9.1" "NIST SC-7" "V-93511"
    } else {
        $inbound  = $p.DefaultInboundAction
        $outbound = $p.DefaultOutboundAction
        $logDrop  = $p.LogBlocked
        $logAllow = $p.LogAllowed
        $severity = if ($inbound -eq "Allow") { "WARN" } else { "PASS" }
        Add-Finding "Firewall" "FW-Config" "FW-00$($p.Name[0])" "Firewall Profile: $($p.Name)" $severity "Info" "Profile: $($p.Name) | Enabled: Yes | Inbound: $inbound | Outbound: $outbound | LogDropped: $logDrop | LogAllowed: $logAllow" "" "Set DefaultInboundAction to Block for all profiles." "CIS 9.1" "NIST SC-7" ""
    }
}

# Firewall logging
foreach ($p in $fwProfiles) {
    if ($p.Enabled -and -not $p.LogBlocked) {
        Add-Finding "Firewall" "FW-Logging" "FW-010" "Firewall Drop Logging: $($p.Name)" "FAIL" "Medium" "Dropped packets are not logged for '$($p.Name)' profile. Security events go unrecorded." "Network-level attack attempts (port scans, connection floods) leave no trace." "Set-NetFirewallProfile -Profile $($p.Name) -LogBlocked True -LogFileName '%SystemRoot%\System32\logfiles\firewall\pfirewall.log'" "CIS 9.1.7" "NIST AU-12" ""
    }
}

# Dangerous inbound rules
$riskyPorts = @{ 21="FTP"; 23="Telnet"; 53="DNS"; 135="RPC"; 137="NetBIOS-NS"; 138="NetBIOS-DGM"; 139="NetBIOS-SSN"; 445="SMB"; 1433="SQL-Server"; 1434="SQL-Browser"; 3389="RDP"; 5985="WinRM-HTTP"; 5986="WinRM-HTTPS"; 4444="Metasploit"; 8080="Alt-HTTP"; 9200="Elasticsearch" }
$inboundAllowRules = Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -EA 0

$exposedPorts = @()
foreach ($rule in $inboundAllowRules) {
    $pf = $rule | Get-NetFirewallPortFilter -EA 0
    $af = $rule | Get-NetFirewallAddressFilter -EA 0
    foreach ($port in $riskyPorts.Keys) {
        if ($pf.LocalPort -contains $port -or $pf.LocalPort -eq "Any") {
            if ($af.RemoteAddress -eq "Any" -or $af.RemoteAddress -contains "0.0.0.0/0") {
                $exposedPorts += "Port $port ($($riskyPorts[$port])) — Rule: '$($rule.DisplayName)'"
            }
        }
    }
}
if ($exposedPorts.Count -gt 0) {
    Add-Finding "Firewall" "FW-Rules" "FW-020" "Unrestricted Inbound Rules on Sensitive Ports" "FAIL" "High" "$($exposedPorts.Count) sensitive port(s) open to ANY source: $($exposedPorts -join ' | ')" "These ports are accessible from anywhere — attackers can directly target these services." "Restrict source IPs for each rule to specific management IP ranges. Remove rules for unused services." "CIS 9.3" "NIST SC-7(5)" "V-93519"
} else {
    Add-Finding "Firewall" "FW-Rules" "FW-020" "Sensitive Port Exposure" "PASS" "Info" "No sensitive ports found open to unrestricted 'Any' source in firewall rules." "" "" "CIS 9.3" "NIST SC-7" ""
}

# Total firewall rule count
$totalRules = (Get-NetFirewallRule -EA 0).Count
$disabledRules = (Get-NetFirewallRule -Enabled False -EA 0).Count
Add-Finding "Firewall" "FW-Rules" "FW-030" "Firewall Rule Inventory" "INFO" "Info" "Total rules: $totalRules | Disabled: $disabledRules | Active: $($totalRules - $disabledRules). Review for stale or overly permissive rules." "" "Audit and remove stale/disabled firewall rules annually." "" "" ""


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 06 — ANTIVIRUS, EDR & THREAT PROTECTION
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 6 "Antivirus, EDR & Threat Protection"

$defender = Get-MpComputerStatus -EA 0
if ($defender) {
    # Real-time protection
    if (-not $defender.RealTimeProtectionEnabled) {
        Add-Finding "Endpoint" "AV" "AV-001" "Real-Time Protection Disabled" "FAIL" "Critical" "Windows Defender real-time protection is OFF. Malware executes without scanning." "Any malware, ransomware, or trojan can run freely on this system." "Set-MpPreference -DisableRealtimeMonitoring $false" "CIS 18.9.45" "NIST SI-3" "V-93511"
    } else {
        Add-Finding "Endpoint" "AV" "AV-001" "Real-Time Protection" "PASS" "Info" "Defender real-time protection: ENABLED | Engine: $($defender.AMEngineVersion) | Platform: $($defender.AMProductVersion)" "" "" "CIS 18.9.45" "NIST SI-3" ""
    }

    # Signature age
    $sigAge = ((Get-Date) - $defender.AntivirusSignatureLastUpdated).Days
    if ($sigAge -gt 3) {
        Add-Finding "Endpoint" "AV" "AV-002" "Outdated Signature Definitions" "FAIL" "High" "AV signatures are $sigAge days old. Last update: $($defender.AntivirusSignatureLastUpdated). Version: $($defender.AntivirusSignatureVersion)" "Signatures older than 3 days miss recently discovered malware families and variants." "Update-MpSignature -UpdateSource MicrosoftUpdateServer" "CIS 18.9.45.4" "NIST SI-3(2)" "V-93515"
    } else {
        Add-Finding "Endpoint" "AV" "AV-002" "Signature Definitions" "PASS" "Info" "Signatures $sigAge day(s) old. Version: $($defender.AntivirusSignatureVersion). Updated: $($defender.AntivirusSignatureLastUpdated)" "" "" "CIS 18.9.45" "NIST SI-3" ""
    }

    # AMSI
    if (-not $defender.AmsiFailed) { Add-Finding "Endpoint" "AV" "AV-003" "AMSI (Script Scanning)" "PASS" "Info" "Antimalware Scan Interface (AMSI) is operational. PowerShell, VBScript, and JS are scanned at runtime." "" "" "" "NIST SI-3" "" }

    # Cloud protection
    if (-not $defender.IsMpRunning) { Add-Finding "Endpoint" "AV" "AV-004" "Defender Service Running" "FAIL" "Critical" "MsMpEng.exe (Windows Defender service) is not running." "No malware scanning occurring even if signatures are current." "Start-Service WinDefend; Set-Service WinDefend -StartupType Automatic" "" "NIST SI-3" "" }

    # Attack Surface Reduction Rules
    $asrRules = Get-MpPreference -EA 0
    if ($asrRules.AttackSurfaceReductionRules_Ids.Count -eq 0) {
        Add-Finding "Endpoint" "ASR" "AV-005" "Attack Surface Reduction Rules" "FAIL" "High" "No ASR (Attack Surface Reduction) rules are configured. These rules block common attack techniques used in real-world intrusions." "Common attack vectors (Office macro abuse, LSASS dumping, credential harvesting) remain unblocked." "Enable all recommended ASR rules via Set-MpPreference -AttackSurfaceReductionRules_Ids <GUID> -AttackSurfaceReductionRules_Actions Enabled. See: https://learn.microsoft.com/security/asr" "CIS 18.9.45.3" "NIST SI-3" ""
    } else {
        Add-Finding "Endpoint" "ASR" "AV-005" "Attack Surface Reduction Rules" "PASS" "Info" "$($asrRules.AttackSurfaceReductionRules_Ids.Count) ASR rule(s) configured." "" "Ensure all recommended ASR rules are in Enforce mode, not Audit." "CIS 18.9.45.3" "NIST SI-3" ""
    }

    # Controlled Folder Access
    if ($asrRules.EnableControlledFolderAccess -ne 1) {
        Add-Finding "Endpoint" "ASR" "AV-006" "Controlled Folder Access" "FAIL" "Medium" "Controlled Folder Access (anti-ransomware protection) is DISABLED." "Ransomware can freely encrypt files in protected directories (Documents, Desktop, Pictures)." "Set-MpPreference -EnableControlledFolderAccess Enabled" "" "NIST SI-3" ""
    } else {
        Add-Finding "Endpoint" "ASR" "AV-006" "Controlled Folder Access" "PASS" "Info" "Controlled Folder Access (ransomware protection) is ENABLED." "" "" "" "NIST SI-3" ""
    }

    # Network Protection
    if ($asrRules.EnableNetworkProtection -ne 1) {
        Add-Finding "Endpoint" "ASR" "AV-007" "Network Protection" "FAIL" "Medium" "Defender Network Protection is DISABLED. Connections to known malicious domains/IPs are not blocked." "Malware C2 connections, phishing, and exploit kit downloads succeed unimpeded." "Set-MpPreference -EnableNetworkProtection Enabled" "" "NIST SC-7" ""
    } else {
        Add-Finding "Endpoint" "ASR" "AV-007" "Network Protection" "PASS" "Info" "Defender Network Protection is ENABLED. Malicious network connections are blocked." "" "" "" "NIST SC-7" ""
    }
} else {
    Add-Finding "Endpoint" "AV" "AV-001" "Windows Defender Status" "WARN" "Info" "Windows Defender cmdlets unavailable. Verify third-party EDR/AV is installed and operational." "" "Confirm AV solution is deployed. Check via: Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct" "CIS 18.9.45" "NIST SI-3" ""
    # Third-party AV
    $avProducts = Get-CimInstance -Namespace "root\SecurityCenter2" -ClassName AntiVirusProduct -EA 0
    if ($avProducts) {
        Add-Finding "Endpoint" "AV" "AV-008" "Third-Party Antivirus" "PASS" "Info" "AV product(s) registered: $($avProducts.displayName -join ', ')" "" "" "" "NIST SI-3" ""
    } else {
        Add-Finding "Endpoint" "AV" "AV-008" "No Antivirus Detected" "FAIL" "Critical" "No antivirus product registered in Windows Security Center. System has no malware protection." "Complete absence of endpoint protection." "Install and configure an enterprise EDR/AV solution immediately." "" "NIST SI-3" "V-93511"
    }
}


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 07 — SERVICES & ATTACK SURFACE
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 7 "Services, Drivers & Attack Surface"

$dangerousSvcs = @(
    @{N="TlntSvr"; Label="Telnet Server";           Sev="Critical"; Reason="Transmits all data including credentials in cleartext over the network"},
    @{N="FTPSVC";  Label="IIS FTP Server";           Sev="High";     Reason="FTP transmits credentials in cleartext. Use SFTP/FTPS instead"},
    @{N="SNMP";    Label="SNMP Service";              Sev="High";     Reason="SNMPv1/v2 uses community strings (plaintext passwords). SNMPv1 has known remote code execution vulnerabilities"},
    @{N="RemoteRegistry"; Label="Remote Registry";   Sev="High";     Reason="Allows remote modification of the registry — key persistence and config manipulation vector"},
    @{N="Spooler"; Label="Print Spooler";             Sev="High";     Reason="PrintNightmare (CVE-2021-1675/34527) — remote code execution as SYSTEM. Disable on all non-print servers"},
    @{N="WMSvc";   Label="Web Management Service";   Sev="Medium";   Reason="IIS remote management. Should be disabled if not used for web server management"},
    @{N="W3SVC";   Label="IIS World Wide Web Service";Sev="Medium";   Reason="Web server running. Verify this is intentional and the server is hardened"},
    @{N="IISADMIN";Label="IIS Admin Service";         Sev="Medium";   Reason="IIS is installed. Ensure all unnecessary features/components are removed"},
    @{N="RasMan";  Label="Remote Access Manager";    Sev="Low";      Reason="VPN/dial-up routing service. Disable if remote access is not required"},
    @{N="lmhosts"; Label="TCP/IP NetBIOS Helper";    Sev="Medium";   Reason="Enables NetBIOS over TCP/IP — exploited for NBNS poisoning and credential theft"},
    @{N="SessionEnv";Label="RDP Session Host";        Sev="Low";      Reason="Enables Remote Desktop Services hosting. Verify RDP is required on this system"},
    @{N="msiscsi"; Label="Microsoft iSCSI Initiator"; Sev="Low";      Reason="iSCSI initiator enabled — verify if storage connectivity requires this"},
    @{N="XblGameSave";Label="Xbox Game Save";        Sev="Low";      Reason="Consumer gaming service should not be running on a server"},
    @{N="MapsBroker";Label="Downloaded Maps Manager";Sev="Low";      Reason="Consumer feature unnecessary on servers"},
    @{N="DiagTrack";Label="Connected User Experiences (Telemetry)"; Sev="Low"; Reason="Sends diagnostic/telemetry data to Microsoft. Consider disabling in high-security environments"}
)

foreach ($s in $dangerousSvcs) {
    $svc = Get-Service $s.N -EA 0
    if ($svc -and $svc.Status -eq "Running") {
        Add-Finding "Services" "SVC" "SVC-$(($dangerousSvcs.IndexOf($s)+1).ToString('000'))" "Risky Service Running: $($s.Label)" "FAIL" $s.Sev "Service '$($s.Label)' ($($s.N)) is RUNNING. Risk: $($s.Reason)" "Unnecessary services expand the attack surface and provide additional exploitation vectors." "Stop-Service $($s.N) -Force; Set-Service $($s.N) -StartupType Disabled" "" "NIST CM-7" "V-93519"
    }
}

# Services running as SYSTEM with non-MS binaries
$systemSvcs = Get-WmiObject Win32_Service | Where-Object { $_.StartName -eq "LocalSystem" -and $_.State -eq "Running" -and $_.PathName -and $_.PathName -notmatch "System32|SysWOW64|\\Windows\\|Microsoft" }
if ($systemSvcs.Count -gt 0) {
    $svcList = ($systemSvcs | Select-Object -First 8 | ForEach-Object { "$($_.Name) ($($_.PathName.Substring(0,[math]::Min(50,$_.PathName.Length))))" }) -join " | "
    Add-Finding "Services" "SVC" "SVC-050" "Non-Microsoft Services Running as SYSTEM" "FAIL" "High" "$($systemSvcs.Count) third-party service(s) running as LocalSystem: $svcList" "LocalSystem has unrestricted access to the machine. Compromise of any of these services = full system compromise." "Run services with dedicated low-privilege service accounts or gMSA accounts." "CIS 5.1" "NIST AC-6" "V-93543"
} else {
    Add-Finding "Services" "SVC" "SVC-050" "Third-Party SYSTEM Services" "PASS" "Info" "No unexpected third-party services running as LocalSystem detected." "" "" "CIS 5.1" "NIST AC-6" ""
}

# Unsigned drivers
$unsignedDrivers = Get-WmiObject Win32_SystemDriver | Where-Object { $_.Started -eq $true }
$signStatus = ($unsignedDrivers | Where-Object { $_.Name -notmatch "^[Mm]icrosoft" }).Count
Add-Finding "Services" "Drivers" "SVC-060" "Loaded Driver Inventory" "INFO" "Info" "$($unsignedDrivers.Count) drivers loaded. Review for unsigned or suspicious kernel drivers using 'sigverif.exe' or 'Get-AuthenticodeSignature'." "" "Run sigverif.exe and investigate any unsigned kernel-mode drivers." "" "NIST SI-7" ""


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 08 — SCHEDULED TASKS & PERSISTENCE
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 8 "Scheduled Tasks & Persistence Mechanisms"

$allTasks     = Get-ScheduledTask -EA 0
$nonMsTasks   = $allTasks | Where-Object { $_.TaskPath -notmatch "^\\Microsoft\\" -and $_.State -ne "Disabled" }
$systemTasks  = $nonMsTasks | Where-Object { $_.Principal.UserId -match "SYSTEM|Administrator" }
$hiddenTasks  = $allTasks | Where-Object { $_.Settings.Hidden -eq $true }

if ($nonMsTasks.Count -gt 0) {
    $taskList = ($nonMsTasks | Select-Object -First 5 | ForEach-Object { "'$($_.TaskName)' ($($_.TaskPath))" }) -join "; "
    Add-Finding "Persistence" "Tasks" "TSK-001" "Non-Microsoft Scheduled Tasks" "FAIL" "Medium" "$($nonMsTasks.Count) non-Microsoft enabled scheduled task(s) found. First 5: $taskList" "Scheduled tasks are a primary persistence mechanism for malware and APTs." "Audit each task. Verify legitimacy. Check executable paths for unusual locations." "CIS 18.9" "NIST CM-7" ""
} else {
    Add-Finding "Persistence" "Tasks" "TSK-001" "Non-Microsoft Scheduled Tasks" "PASS" "Info" "No suspicious non-Microsoft scheduled tasks found in enabled state." "" "" "" "NIST CM-7" ""
}

if ($hiddenTasks.Count -gt 0) {
    Add-Finding "Persistence" "Tasks" "TSK-002" "Hidden Scheduled Tasks" "FAIL" "High" "$($hiddenTasks.Count) hidden scheduled task(s) detected: $($hiddenTasks.TaskName -join ', ')" "Hidden tasks are a strong indicator of malware persistence or rootkit activity." "Investigate each hidden task immediately. Remove any unauthorized tasks." "" "NIST IR-4" ""
} else {
    Add-Finding "Persistence" "Tasks" "TSK-002" "Hidden Scheduled Tasks" "PASS" "Info" "No hidden scheduled tasks found." "" "" "" "NIST IR-4" ""
}

# Startup items / Run keys
$runKeys = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
)
$startupItems = @()
foreach ($key in $runKeys) {
    $items = Get-ItemProperty $key -EA 0
    if ($items) {
        $items.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } | ForEach-Object {
            $startupItems += "$($_.Name) = $($_.Value) [$key]"
        }
    }
}
if ($startupItems.Count -gt 0) {
    Add-Finding "Persistence" "Registry" "TSK-003" "Registry Run Key Startup Items" "WARN" "Medium" "$($startupItems.Count) startup item(s) in Run keys: $($startupItems -join ' | ')" "Run keys are a classic persistence mechanism. Unexpected entries may indicate malware." "Audit each entry. Remove any entries not associated with approved software." "" "NIST CM-7" ""
}

# WMI Event Subscriptions (advanced persistence)
$wmiFilters = Get-WMIObject -Namespace "root\subscription" -Class __EventFilter -EA 0
if ($wmiFilters.Count -gt 0) {
    Add-Finding "Persistence" "WMI" "TSK-004" "WMI Event Subscriptions (Fileless Persistence)" "FAIL" "Critical" "$($wmiFilters.Count) WMI Event Filter subscription(s) found: $($wmiFilters.Name -join ', ')" "WMI subscriptions are a fileless, stealthy persistence technique used by advanced threat actors and APT groups." "Investigate each subscription. Remove unauthorized subscriptions. Monitor WMI activity." "" "NIST IR-4" ""
} else {
    Add-Finding "Persistence" "WMI" "TSK-004" "WMI Event Subscriptions" "PASS" "Info" "No WMI event filter subscriptions found. No WMI-based persistence detected." "" "" "" "NIST IR-4" ""
}


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 09 — NETWORK SECURITY
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 9 "Network Security Protocols & Configuration"

# SMBv1
$smb = Get-SmbServerConfiguration -EA 0
if ($smb.EnableSMB1Protocol) {
    Add-Finding "Network" "Protocols" "NET-001" "SMBv1 Protocol ENABLED" "FAIL" "Critical" "SMBv1 is ENABLED on this server. SMBv1 is exploited by EternalBlue (MS17-010) — the vulnerability used by WannaCry and NotPetya ransomware." "Remote code execution as SYSTEM without authentication on unpatched SMBv1 servers." "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force; Disable via Windows Features also." "CIS 18.3.3" "NIST CM-7(1)" "V-93371"
} else {
    Add-Finding "Network" "Protocols" "NET-001" "SMBv1 Protocol Status" "PASS" "Info" "SMBv1 is DISABLED. EternalBlue/WannaCry exploit vector is closed." "" "" "CIS 18.3.3" "NIST CM-7" ""
}

# SMB Signing
if (-not $smb.RequireSecuritySignature) {
    Add-Finding "Network" "Protocols" "NET-002" "SMB Signing Not Required" "FAIL" "High" "SMB packet signing is NOT required. Allows NTLM relay attacks — attacker can capture and relay SMB authentication to access resources." "Pass-the-hash, NTLM relay, and MitM attacks against SMB sessions are possible." "Set-SmbServerConfiguration -RequireSecuritySignature $true -Force" "CIS 2.3.8.1" "NIST SC-8" "V-93373"
} else {
    Add-Finding "Network" "Protocols" "NET-002" "SMB Signing" "PASS" "Info" "SMB packet signing is required. NTLM relay attacks are mitigated." "" "" "CIS 2.3.8.1" "NIST SC-8" ""
}

# SMBv2
if (-not $smb.EnableSMB2Protocol) {
    Add-Finding "Network" "Protocols" "NET-003" "SMBv2/3 Disabled" "FAIL" "Medium" "SMBv2 is disabled. SMBv2/3 are the secure modern versions of SMB. Without them, only SMBv1 may be available." "May force clients to fall back to insecure SMBv1." "Set-SmbServerConfiguration -EnableSMB2Protocol $true -Force" "" "NIST CM-7" ""
}

# LLMNR
$llmnr = Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" "EnableMulticast"
if ($llmnr -ne 0) {
    Add-Finding "Network" "Protocols" "NET-004" "LLMNR Enabled" "FAIL" "High" "LLMNR (Link-Local Multicast Name Resolution) is enabled. Responder/Inveigh can exploit this to capture NTLMv2 hashes." "Attacker on the same network can capture domain credentials via LLMNR poisoning without any user interaction." "GPO: Computer Config > Admin Templates > Network > DNS Client > Turn off multicast name resolution = Enabled" "CIS 18.5.4.2" "NIST CM-7" "V-93379"
} else {
    Add-Finding "Network" "Protocols" "NET-004" "LLMNR Status" "PASS" "Info" "LLMNR is disabled. LLMNR poisoning attack vector is closed." "" "" "CIS 18.5.4.2" "NIST CM-7" ""
}

# NetBIOS
$nbStatus = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces" "NetbiosOptions"
$nbEnabled = Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object { $_.TcpipNetbiosOptions -eq 1 }
if ($nbEnabled) {
    Add-Finding "Network" "Protocols" "NET-005" "NetBIOS over TCP/IP Enabled" "FAIL" "Medium" "NetBIOS over TCP/IP is enabled on $($nbEnabled.Count) adapter(s). NetBIOS-NS poisoning can capture credentials." "Responder/Inveigh can capture NTLMv2 hashes via NetBIOS-NS spoofing. NetBIOS exposes machine name broadcasts." "Disable NetBIOS per-adapter via DHCP option 001 or registry: HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces > NetbiosOptions = 2" "CIS 18.5.4" "NIST CM-7" ""
}

# RDP
$rdpDisabled = Get-RegValue "HKLM:\System\CurrentControlSet\Control\Terminal Server" "fDenyTSConnections"
if ($rdpDisabled -eq 0) {
    # NLA check
    $nla = Get-RegValue "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" "UserAuthentication"
    if ($nla -ne 1) {
        Add-Finding "Network" "RDP" "NET-010" "RDP Without Network Level Authentication" "FAIL" "High" "RDP is enabled but NLA is NOT enforced. Pre-authentication attacks (BlueKeep CVE-2019-0708 style) are possible." "Attackers can interact with the Windows login screen without valid credentials, enabling credential stuffing, BlueKeep, and DoS." "Set UserAuthentication=1 in HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp or via GPO." "CIS 18.9.59.2" "NIST IA-2(2)" "V-93561"
    } else {
        Add-Finding "Network" "RDP" "NET-010" "RDP Network Level Authentication" "PASS" "Info" "RDP is enabled with NLA enforced. Pre-authentication attacks mitigated." "" "" "CIS 18.9.59.2" "NIST IA-2" ""
    }
    # RDP encryption
    $rdpEnc = Get-RegValue "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" "MinEncryptionLevel"
    if ($rdpEnc -lt 3) {
        Add-Finding "Network" "RDP" "NET-011" "RDP Encryption Level" "FAIL" "Medium" "RDP encryption level: $rdpEnc. Level 3 (High/FIPS) is required for sensitive systems." "Weak RDP encryption allows session interception and decryption." "Set MinEncryptionLevel=3 via GPO: Computer Config > Admin Templates > Windows Components > Remote Desktop Services > Encryption Level = High." "CIS 18.9.59.3" "NIST SC-8" ""
    }
    # RDP port
    $rdpPort = Get-RegValue "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" "PortNumber"
    if ($rdpPort -eq 3389) {
        Add-Finding "Network" "RDP" "NET-012" "RDP Default Port (3389)" "WARN" "Low" "RDP running on default port 3389. Automated scanners and botnets actively target this port." "" "Consider changing RDP port. Always combine with NLA, firewall restrictions, and MFA." "" "" ""
    }
    # Session timeout
    $idleTimeout = Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" "MaxIdleTime"
    if (-not $idleTimeout -or $idleTimeout -eq 0) {
        Add-Finding "Network" "RDP" "NET-013" "RDP Session Idle Timeout" "FAIL" "Medium" "No RDP session idle timeout configured. Abandoned sessions persist indefinitely." "Unattended RDP sessions can be hijacked (RDP session hijacking attacks)." "Set MaxIdleTime=900000 (15 min) via GPO: Computer Config > Admin Templates > Windows Components > RDS > Session Time Limits." "CIS 18.9.59.1" "NIST AC-17" ""
    }
} else {
    Add-Finding "Network" "RDP" "NET-010" "Remote Desktop Protocol" "PASS" "Info" "RDP is disabled. Remote desktop attack surface is closed." "" "" "CIS 18.9.59" "NIST AC-17" ""
}

# WinRM
$winRM = Get-Service "WinRM" -EA 0
if ($winRM.Status -eq "Running") {
    $winRMConfig = winrm get winrm/config 2>$null
    $winRMHTTPS  = $winRMConfig | Select-String "HTTPS"
    Add-Finding "Network" "WinRM" "NET-020" "WinRM Service Running" "WARN" "Medium" "Windows Remote Management (WinRM) is running. Verify HTTPS (port 5986) is used, not HTTP (5985). $($winRMConfig | Select-String 'AllowUnencrypted')" "WinRM over HTTP transmits credentials and commands in cleartext or weakly protected." "Restrict WinRM: winrm set winrm/config/service @{AllowUnencrypted='false'}. Use HTTPS with valid certificate." "CIS 18.9.86" "NIST SC-8" "V-93565"
}

# IPv6
$ipv6Adapters = Get-NetAdapterBinding | Where-Object { $_.ComponentID -eq "ms_tcpip6" -and $_.Enabled }
if ($ipv6Adapters.Count -gt 0 -and $CS.DomainRole -lt 3) {
    Add-Finding "Network" "IPv6" "NET-030" "IPv6 Enabled (Non-DC)" "WARN" "Low" "IPv6 is enabled on $($ipv6Adapters.Count) adapter(s). If not required, disable to eliminate IPv6-specific attack surface (e.g., SLAAC attacks)." "" "Disable IPv6 if not needed. Avoid fully disabling on Domain Controllers as AD uses IPv6." "" "NIST CM-7" ""
}

# Listening ports
$listeningTCP = Get-NetTCPConnection -State Listen -EA 0
$listeningUDP = Get-NetUDPEndpoint -EA 0
Add-Finding "Network" "Ports" "NET-040" "Active Listening Port Inventory" "INFO" "Info" "TCP listening ports: $($listeningTCP.Count) | UDP endpoints: $($listeningUDP.Count). Review for unexpected services." "Identify and document all listening services. Close unnecessary ones." "Use: Get-NetTCPConnection -State Listen | Sort LocalPort | Select LocalAddress,LocalPort | Format-Table" "" "" ""

# Network shares
$shares       = Get-SmbShare -EA 0
$nonAdminShares = $shares | Where-Object { $_.Name -notmatch '\$$' }
$adminShares  = $shares | Where-Object { $_.Name -match '\$$' }
if ($nonAdminShares.Count -gt 0) {
    $shareDetails = ($nonAdminShares | ForEach-Object {
        $perms = Get-SmbShareAccess $_.Name -EA 0
        $everyoneAccess = $perms | Where-Object { $_.AccountName -match "Everyone|Authenticated Users" -and $_.AccessRight -match "Full|Change" }
        if ($everyoneAccess) { "$($_.Name) [EVERYONE-WRITE!]" } else { $_.Name }
    }) -join ", "
    Add-Finding "Network" "Shares" "NET-050" "Non-Administrative Network Shares" "FAIL" "Medium" "$($nonAdminShares.Count) non-hidden share(s) found: $shareDetails. Review all share and NTFS permissions." "Misconfigured shares are a primary lateral movement and data exfiltration vector." "Audit shares: Get-SmbShareAccess <ShareName>. Remove 'Everyone' and 'Authenticated Users' from write access." "" "NIST AC-3" "V-93569"
} else {
    Add-Finding "Network" "Shares" "NET-050" "Network Shares" "PASS" "Info" "No non-administrative network shares exposed. Only admin shares ($) exist." "" "" "" "NIST AC-3" ""
}


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 10 — AUDIT POLICY & EVENT LOGGING
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 10 "Audit Policy & Event Logging"

$auditCategories = @(
    @{Category="Account Logon";         MinSetting="Success,Failure"; ID="LOG-001"},
    @{Category="Account Management";    MinSetting="Success,Failure"; ID="LOG-002"},
    @{Category="Detailed Tracking";     MinSetting="Success";         ID="LOG-003"},
    @{Category="DS Access";             MinSetting="Failure";         ID="LOG-004"},
    @{Category="Logon/Logoff";          MinSetting="Success,Failure"; ID="LOG-005"},
    @{Category="Object Access";         MinSetting="Failure";         ID="LOG-006"},
    @{Category="Policy Change";         MinSetting="Success,Failure"; ID="LOG-007"},
    @{Category="Privilege Use";         MinSetting="Failure";         ID="LOG-008"},
    @{Category="System";               MinSetting="Success,Failure"; ID="LOG-009"}
)

$auditOutput = (auditpol /get /category:* 2>$null)
foreach ($cat in $auditCategories) {
    $line = $auditOutput | Select-String $cat.Category | Select-Object -First 1
    $isConfigured = $line -and ($line -notmatch "No Auditing")
    if (-not $isConfigured) {
        Add-Finding "Logging" "AuditPolicy" $cat.ID "Audit Category Not Configured: $($cat.Category)" "FAIL" "High" "Audit category '$($cat.Category)' is set to 'No Auditing'. Minimum required: $($cat.MinSetting)" "Security events in this category produce no log entries, blinding incident responders." "auditpol /set /category:`"$($cat.Category)`" /success:enable /failure:enable" "CIS 17.x" "NIST AU-2" "V-93575"
    } else {
        Add-Finding "Logging" "AuditPolicy" $cat.ID "Audit Category: $($cat.Category)" "PASS" "Info" "Configured: $($line.ToString().Trim())" "" "" "CIS 17.x" "NIST AU-2" ""
    }
}

# Event log sizes
$logChecks = @(
    @{Name="Security";    MinMB=1024; ID="LOG-020"},
    @{Name="System";      MinMB=256;  ID="LOG-021"},
    @{Name="Application"; MinMB=256;  ID="LOG-022"},
    @{Name="Windows PowerShell"; MinMB=128; ID="LOG-023"}
)
foreach ($log in $logChecks) {
    $logObj = Get-WinEvent -ListLog $log.Name -EA 0
    if ($logObj) {
        $sizeMB = [math]::Round($logObj.MaximumSizeInBytes/1MB)
        $usedMB = [math]::Round($logObj.FileSize/1MB)
        if ($sizeMB -lt $log.MinMB) {
            Add-Finding "Logging" "LogSize" $log.ID "Event Log Too Small: $($log.Name)" "FAIL" "Medium" "$($log.Name) log max size: $sizeMB MB (used: $usedMB MB). Required minimum: $($log.MinMB) MB. Log rotation will discard evidence." "Security events are overwritten before they can be investigated. Forensic evidence is destroyed." "Limit-EventLog -LogName '$($log.Name)' -MaximumSize $([int]($log.MinMB*1MB)) or via GPO: Admin Templates > Windows Components > Event Log Service > $($log.Name) > Maximum log file size." "CIS 18.9.26.1" "NIST AU-9" "V-93581"
        } else {
            Add-Finding "Logging" "LogSize" $log.ID "Event Log Size: $($log.Name)" "PASS" "Info" "$($log.Name) log: $sizeMB MB max, $usedMB MB currently used. Log retention policy: $($logObj.LogMode)" "" "" "CIS 18.9.26" "NIST AU-9" ""
        }
    }
}

# SIEM/Event forwarding
$wecSvc = Get-Service "Wecsvc" -EA 0
$wefConfig = Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager" "1"
if ($wecSvc.Status -ne "Running" -and -not $wefConfig) {
    Add-Finding "Logging" "SIEM" "LOG-030" "Event Forwarding / SIEM Integration" "FAIL" "High" "No Windows Event Forwarding (WEF) or SIEM subscription detected. Security events exist only on this local system." "Without central log aggregation, events can be tampered with on the local system. Forensic trail is fragmented." "Configure WEF: wecutil qc. Point to central WEC server or configure syslog/SIEM agent." "CIS 18.9.26" "NIST AU-9(2)" "V-93585"
} else {
    Add-Finding "Logging" "SIEM" "LOG-030" "Event Forwarding" "PASS" "Info" "Event forwarding appears configured (WEF service running or subscription detected)." "" "" "" "NIST AU-9(2)" ""
}

# EventLog service
$evtSvc = Get-Service "EventLog" -EA 0
if ($evtSvc.Status -ne "Running") {
    Add-Finding "Logging" "Service" "LOG-040" "Event Log Service Not Running" "FAIL" "Critical" "The Windows Event Log service is STOPPED. No security events are being recorded on this system." "Complete absence of audit trail. Regulatory compliance is violated. Attack activity is invisible." "Start-Service EventLog; Set-Service EventLog -StartupType Automatic" "" "NIST AU-1" "V-93591"
}


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 11 — ENCRYPTION, BITLOCKER & TLS/SSL
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 11 "Encryption, BitLocker & TLS/SSL Configuration"

# BitLocker
$blVolumes = Get-BitLockerVolume -EA 0
if ($blVolumes) {
    foreach ($vol in $blVolumes) {
        if ($vol.ProtectionStatus -eq "On") {
            Add-Finding "Encryption" "BitLocker" "ENC-001" "BitLocker: $($vol.MountPoint)" "PASS" "Info" "BitLocker ENABLED on $($vol.MountPoint). Method: $($vol.EncryptionMethod). Percentage: $($vol.EncryptionPercentage)%" "" "" "CIS 18.9.11" "NIST SC-28" ""
        } elseif ($vol.VolumeType -eq "OperatingSystem") {
            Add-Finding "Encryption" "BitLocker" "ENC-001" "BitLocker DISABLED on OS Drive" "FAIL" "High" "BitLocker is NOT protecting the OS drive ($($vol.MountPoint)). Data is unencrypted at rest." "Physical or logical theft of the disk results in complete data exposure." "Enable-BitLocker -MountPoint 'C:' -EncryptionMethod XtsAes256 -UsedSpaceOnly -TpmProtector" "CIS 18.9.11" "NIST SC-28" "V-93595"
        }
    }
} else {
    Add-Finding "Encryption" "BitLocker" "ENC-001" "BitLocker Status" "WARN" "Info" "BitLocker cmdlets unavailable. Verify disk encryption status via 'manage-bde -status'." "" "Confirm full-disk encryption is applied." "CIS 18.9.11" "NIST SC-28" ""
}

# TLS/SSL weak protocols
$weakProtos = @(
    @{Name="SSL 2.0";  RegPath="SSL 2.0\Server";  Sev="Critical"; Reason="SSL 2.0 is cryptographically broken. DROWN attack. Not used by any modern client."},
    @{Name="SSL 3.0";  RegPath="SSL 3.0\Server";  Sev="Critical"; Reason="SSL 3.0 vulnerable to POODLE (CVE-2014-3566). No longer safe for any use."},
    @{Name="TLS 1.0";  RegPath="TLS 1.0\Server";  Sev="High";     Reason="TLS 1.0 vulnerable to BEAST (CVE-2011-3389), POODLE-TLS. PCI-DSS 3.2+ prohibits TLS 1.0."},
    @{Name="TLS 1.1";  RegPath="TLS 1.1\Server";  Sev="High";     Reason="TLS 1.1 deprecated by RFC 8996. Weak cipher suite support. Non-compliant with modern standards."}
)
$schannelBase = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols"
foreach ($proto in $weakProtos) {
    $path    = "$schannelBase\$($proto.RegPath)"
    $enabled = Get-RegValue $path "Enabled"
    $disabled= Get-RegValue $path "DisabledByDefault"
    $isExplicitlyDisabled = ($enabled -eq 0 -and $disabled -eq 1)
    $isExplicitlyEnabled  = ($enabled -eq 0xffffffff -or $enabled -eq 1)
    if ($isExplicitlyEnabled) {
        Add-Finding "Encryption" "TLS" "ENC-010" "Weak Protocol ENABLED: $($proto.Name)" "FAIL" $proto.Sev "$($proto.Name) is EXPLICITLY ENABLED. $($proto.Reason)" "TLS downgrade attacks force connections to use weak protocols for MITM decryption." "Disable via: New-Item -Force '$schannelBase\$($proto.RegPath)'; Set-ItemProperty '$schannelBase\$($proto.RegPath)' -Name 'Enabled' -Value 0; Set-ItemProperty '$schannelBase\$($proto.RegPath)' -Name 'DisabledByDefault' -Value 1" "CIS 18.3" "NIST SC-8(1)" "V-93601"
    } elseif (-not $isExplicitlyDisabled -and $proto.Name -in @("SSL 2.0","SSL 3.0")) {
        Add-Finding "Encryption" "TLS" "ENC-010" "Potentially Enabled: $($proto.Name)" "WARN" $proto.Sev "$($proto.Name) is not explicitly disabled in registry (relies on OS defaults). OS defaults vary by version." "" "Explicitly disable $($proto.Name) in SCHANNEL registry to ensure it cannot be enabled." "CIS 18.3" "NIST SC-8" ""
    } else {
        Add-Finding "Encryption" "TLS" "ENC-010" "Protocol Disabled: $($proto.Name)" "PASS" "Info" "$($proto.Name) is explicitly disabled in SCHANNEL configuration." "" "" "CIS 18.3" "NIST SC-8" ""
    }
}

# Weak ciphers
$weakCiphers = @("NULL","RC2 40/128","RC2 56/128","RC2 128/128","RC4 40/128","RC4 56/128","RC4 64/128","RC4 128/128","DES 56/56","Triple DES 168")
foreach ($cipher in $weakCiphers) {
    $cipherPath = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\$cipher"
    $cEnabled = Get-RegValue $cipherPath "Enabled"
    if ($cEnabled -eq 0xffffffff -or $cEnabled -eq 1) {
        Add-Finding "Encryption" "Ciphers" "ENC-020" "Weak Cipher Enabled: $cipher" "FAIL" "High" "Weak cipher suite '$cipher' is explicitly ENABLED in SCHANNEL." "Cryptographic downgrade attacks can force use of broken ciphers. Data decryption possible." "Set 'Enabled'=0 at HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\$cipher. Use IISCrypto tool for GUI management." "CIS 18.3" "NIST SC-28" "V-93605"
    }
}

# FIPS compliance
$fipsMode = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy" "Enabled"
if ($fipsMode -eq 1) {
    Add-Finding "Encryption" "FIPS" "ENC-030" "FIPS Compliance Mode" "PASS" "Info" "FIPS 140-2 compliant algorithms enforced. System uses only FIPS-approved cryptographic algorithms." "" "" "" "NIST SC-28" ""
} else {
    Add-Finding "Encryption" "FIPS" "ENC-030" "FIPS Mode Not Enforced" "WARN" "Low" "FIPS 140-2 compliance mode is not enforced. Non-FIPS algorithms may be used in some contexts." "" "Enable FIPS mode for high-security/government environments: Set Enabled=1 at HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy." "" "NIST SC-28" ""
}


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 12 — REGISTRY HARDENING
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 12 "Registry Hardening & Security Settings"

$regChecks = @(
    @{Path="HKLM:\SYSTEM\CurrentControlSet\Control\Lsa";             Name="RestrictAnonymous";           Expected=1;  ID="REG-001"; Title="Restrict Anonymous Access to LSA";        Sev="High";   CIS="CIS 2.3.10.1"; NIST="NIST AC-6";  Rem="Set RestrictAnonymous=1 under HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"},
    @{Path="HKLM:\SYSTEM\CurrentControlSet\Control\Lsa";             Name="RestrictAnonymousSAM";        Expected=1;  ID="REG-002"; Title="Restrict Anonymous SAM Enumeration";     Sev="High";   CIS="CIS 2.3.10.2"; NIST="NIST AC-6";  Rem="Set RestrictAnonymousSAM=1 to prevent anonymous user enumeration"},
    @{Path="HKLM:\SYSTEM\CurrentControlSet\Control\Lsa";             Name="NoLMHash";                    Expected=1;  ID="REG-003"; Title="Disable LM Hash Storage";                Sev="High";   CIS="CIS 2.3.11.3"; NIST="NIST IA-5";  Rem="Set NoLMHash=1. LM hashes are trivially cracked in seconds with rainbow tables."},
    @{Path="HKLM:\SYSTEM\CurrentControlSet\Control\Lsa";             Name="LmCompatibilityLevel";        Expected=5;  ID="REG-004"; Title="LAN Manager Authentication Level";       Sev="Critical"; CIS="CIS 2.3.11.1"; NIST="NIST IA-5"; Rem="Set LmCompatibilityLevel=5 (NTLMv2 only, refuse LM and NTLMv1). LMCompatibilityLevel < 3 allows NTLMv1 cracking."},
    @{Path="HKLM:\SYSTEM\CurrentControlSet\Control\Lsa";             Name="NTLMMinClientSec";            Expected=537395200; ID="REG-005"; Title="NTLM Min Client Security";     Sev="Medium"; CIS="CIS 2.3.11.7"; NIST="NIST IA-5";  Rem="Set NTLMMinClientSec=537395200 (NTLMv2+128-bit encryption required)"},
    @{Path="HKLM:\SYSTEM\CurrentControlSet\Control\Lsa";             Name="NTLMMinServerSec";            Expected=537395200; ID="REG-006"; Title="NTLM Min Server Security";     Sev="Medium"; CIS="CIS 2.3.11.8"; NIST="NIST IA-5";  Rem="Set NTLMMinServerSec=537395200"},
    @{Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name="EnableLUA"; Expected=1; ID="REG-007"; Title="User Account Control (UAC) Enabled"; Sev="Critical"; CIS="CIS 2.3.17.1"; NIST="NIST AC-6"; Rem="Set EnableLUA=1. UAC off means all processes run at max privilege — malware gains instant admin."},
    @{Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name="ConsentPromptBehaviorAdmin"; Expected=2; ID="REG-008"; Title="UAC Admin Prompt Behavior"; Sev="High"; CIS="CIS 2.3.17.2"; NIST="NIST AC-6"; Rem="Set ConsentPromptBehaviorAdmin=2 (prompt on secure desktop). Value=0 means silent elevation."},
    @{Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name="LocalAccountTokenFilterPolicy"; Expected=0; ID="REG-009"; Title="Remote UAC Token Filtering"; Sev="High"; CIS="CIS 18.3.1"; NIST="NIST AC-6"; Rem="Ensure LocalAccountTokenFilterPolicy=0 (or absent). Value=1 disables remote UAC, enabling pass-the-hash."},
    @{Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"; Name="NoDriveTypeAutoRun"; Expected=255; ID="REG-010"; Title="AutoRun Disabled"; Sev="Medium"; CIS="CIS 18.8.19.2"; NIST="NIST CM-7"; Rem="Set NoDriveTypeAutoRun=255 to disable AutoRun on all drive types."},
    @{Path="HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"; Name="UseLogonCredential"; Expected=0; ID="REG-011"; Title="WDigest Credential Caching"; Sev="Critical"; CIS="CIS 18.3.7"; NIST="NIST IA-5"; Rem="CRITICAL: Set UseLogonCredential=0. Value=1 stores plaintext passwords in LSASS — trivial Mimikatz extraction."},
    @{Path="HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation"; Name="AllowDefaultCredentials"; Expected=0; ID="REG-012"; Title="Credential Delegation"; Sev="High"; CIS="CIS 18.9.28.1"; NIST="NIST IA-5"; Rem="Disable credential delegation to prevent pass-the-hash and credential theft over RDP/WinRM."},
    @{Path="HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"; Name="NullSessionPipes"; Expected=""; ID="REG-013"; Title="Null Session Pipes"; Sev="Medium"; CIS="CIS 2.3.10.8"; NIST="NIST AC-6"; Rem="Remove all values from NullSessionPipes. Named pipes accessible without authentication."},
    @{Path="HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel"; Name="ObCaseInsensitive"; Expected=1; ID="REG-014"; Title="Case-Insensitive Object Paths"; Sev="Low"; CIS=""; NIST="NIST CM-6"; Rem=""},
    @{Path="HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"; Name="fEncryptRPCTraffic"; Expected=1; ID="REG-015"; Title="RDP RPC Encryption"; Sev="Medium"; CIS="CIS 18.9.59.3"; NIST="NIST SC-8"; Rem="Set fEncryptRPCTraffic=1 to require encrypted RPC communications for RDP sessions."}
)

foreach ($check in $regChecks) {
    $actual = Get-RegValue $check.Path $check.Name
    if ($null -eq $actual) {
        if ($check.Expected -eq 0) {
            Add-Finding "Hardening" "Registry" $check.ID $check.Title "PASS" "Info" "Registry value not set (defaults to 0 or absent) — acceptable." "" "" $check.CIS $check.NIST ""
        } else {
            Add-Finding "Hardening" "Registry" $check.ID $check.Title "FAIL" $check.Sev "Registry value '$($check.Name)' not configured at '$($check.Path)'. Expected: $($check.Expected)" "Insecure default behavior in effect." $check.Rem $check.CIS $check.NIST ""
        }
    } elseif ([string]$actual -eq [string]$check.Expected -or ($check.Expected -eq "" -and [string]$actual -eq "")) {
        Add-Finding "Hardening" "Registry" $check.ID $check.Title "PASS" "Info" "Value '$($check.Name)' = $actual (expected: $($check.Expected)) — compliant." "" "" $check.CIS $check.NIST ""
    } elseif ($check.ID -eq "REG-011" -and $actual -eq 1) {
        Add-Finding "Hardening" "Registry" $check.ID $check.Title "FAIL" $check.Sev "CRITICAL: '$($check.Name)' = $actual. Plaintext passwords ARE cached in LSASS memory on this system." "Mimikatz can extract plaintext domain credentials from memory." $check.Rem $check.CIS $check.NIST "V-93611"
    } else {
        Add-Finding "Hardening" "Registry" $check.ID $check.Title "FAIL" $check.Sev "Value '$($check.Name)' = $actual (expected: $($check.Expected)) — non-compliant." "" $check.Rem $check.CIS $check.NIST ""
    }
}


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 13 — POWERSHELL SECURITY
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 13 "PowerShell & Script Execution Security"

# Execution policy
$execPolicy = Get-ExecutionPolicy -Scope LocalMachine
if ($execPolicy -in @("Unrestricted","Bypass")) {
    Add-Finding "Scripting" "PowerShell" "PS-001" "PowerShell Execution Policy" "FAIL" "High" "Execution policy: '$execPolicy'. All scripts run without restriction or prompting. Signed policy is bypassed." "Malicious PowerShell scripts from email, web, or USB execute without any block." "Set-ExecutionPolicy AllSigned -Scope LocalMachine -Force" "CIS 18.9.99.1" "NIST CM-7" ""
} elseif ($execPolicy -in @("RemoteSigned","AllSigned")) {
    Add-Finding "Scripting" "PowerShell" "PS-001" "PowerShell Execution Policy" "PASS" "Info" "Execution policy: '$execPolicy'. Scripts require signing (recommended: AllSigned for high-security systems)." "" "" "CIS 18.9.99.1" "NIST CM-7" ""
} else {
    Add-Finding "Scripting" "PowerShell" "PS-001" "PowerShell Execution Policy" "WARN" "Medium" "Execution policy: '$execPolicy'. Machine-level policy may be overridden by user-level policy." "" "Enforce via GPO. User-level policy can bypass machine policy." "CIS 18.9.99.1" "NIST CM-7" ""
}

# PS Script Block Logging
$sbLogging = Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" "EnableScriptBlockLogging"
if ($sbLogging -ne 1) {
    Add-Finding "Scripting" "PowerShell" "PS-002" "Script Block Logging Disabled" "FAIL" "Medium" "PowerShell Script Block Logging is not enabled. Malicious PowerShell commands are not recorded in Event Log 4104." "Attackers using PowerShell for fileless malware, C2 communication, or lateral movement leave no trace." "GPO: Computer Config > Admin Templates > Windows Components > Windows PowerShell > Turn on Script Block Logging = Enabled" "CIS 18.9.99.2" "NIST AU-12" ""
} else {
    Add-Finding "Scripting" "PowerShell" "PS-002" "Script Block Logging" "PASS" "Info" "PowerShell Script Block Logging is ENABLED. Malicious script activity is recorded in Event Log (Event ID 4104)." "" "" "CIS 18.9.99.2" "NIST AU-12" ""
}

# PS Module Logging
$modLogging = Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" "EnableModuleLogging"
if ($modLogging -ne 1) {
    Add-Finding "Scripting" "PowerShell" "PS-003" "Module Logging Disabled" "FAIL" "Medium" "PowerShell Module Logging is not enabled. Module-level command execution is not audited." "" "GPO: Computer Config > Admin Templates > Windows Components > Windows PowerShell > Turn on Module Logging = Enabled" "CIS 18.9.99.3" "NIST AU-12" ""
} else {
    Add-Finding "Scripting" "PowerShell" "PS-003" "Module Logging" "PASS" "Info" "PowerShell Module Logging is ENABLED." "" "" "CIS 18.9.99.3" "NIST AU-12" ""
}

# PS Transcription
$transcription = Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" "EnableTranscripting"
if ($transcription -eq 1) {
    Add-Finding "Scripting" "PowerShell" "PS-004" "PowerShell Transcription" "PASS" "Info" "PowerShell Transcription is ENABLED. Full session transcripts are being logged." "" "" "" "NIST AU-12" ""
} else {
    Add-Finding "Scripting" "PowerShell" "PS-004" "PowerShell Transcription Disabled" "WARN" "Low" "PowerShell transcription logging is not enabled. Session activity is not recorded to disk." "" "Enable transcription to a central share: GPO > Windows PowerShell > Turn on PowerShell Transcription." "" "NIST AU-12" ""
}

# PowerShell v2 (bypasses logging)
$psv2 = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2 -EA 0
if ($psv2.State -eq "Enabled") {
    Add-Finding "Scripting" "PowerShell" "PS-005" "PowerShell v2.0 Enabled" "FAIL" "High" "PowerShell 2.0 is enabled. PS v2 has NO script block logging, module logging, or AMSI support. Attackers can specifically invoke 'powershell.exe -version 2' to evade all logging." "Complete logging bypass for any attacker who downgrades to PS v2." "Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root" "CIS 18.9.99.4" "NIST CM-7" "V-93635"
} else {
    Add-Finding "Scripting" "PowerShell" "PS-005" "PowerShell v2.0 Status" "PASS" "Info" "PowerShell v2.0 is disabled. Logging-bypass downgrade attack is not possible." "" "" "CIS 18.9.99.4" "NIST CM-7" ""
}

# Constrained Language Mode
$clm = $ExecutionContext.SessionState.LanguageMode
if ($clm -eq "FullLanguage") {
    Add-Finding "Scripting" "PowerShell" "PS-006" "PowerShell Language Mode" "WARN" "Medium" "PowerShell running in FullLanguage mode. Constrained Language Mode (CLM) is not enforced." "Attackers can use all .NET types and API calls. CLM would block many post-exploitation techniques." "Enforce CLM via WDAC (Windows Defender Application Control) policies. CLM without WDAC is easily bypassed." "" "NIST CM-7" ""
} else {
    Add-Finding "Scripting" "PowerShell" "PS-006" "PowerShell Language Mode" "PASS" "Info" "PowerShell Language Mode: $clm. Constrained Language Mode is active." "" "" "" "NIST CM-7" ""
}


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 14 — CREDENTIAL & AUTHENTICATION HARDENING
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 14 "Credential & Authentication Hardening"

# Credential Guard
$dgFeatures = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" "EnableVirtualizationBasedSecurity"
$cgRunning  = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\CredentialGuard" "WasEnabledBy"
if ($dgFeatures -eq 1 -and $cgRunning) {
    Add-Finding "Credentials" "CG" "CRED-001" "Credential Guard" "PASS" "Info" "Virtualization-Based Security and Credential Guard are ENABLED. LSASS runs in isolated VTL1 context — Mimikatz cannot extract credentials." "" "" "CIS 18.9.5.1" "NIST IA-5" "V-93641"
} else {
    Add-Finding "Credentials" "CG" "CRED-001" "Credential Guard Not Active" "FAIL" "High" "Credential Guard is not enabled. LSASS process is accessible in user-mode. Mimikatz and similar tools can extract NTLM hashes, Kerberos tickets, and potentially plaintext credentials." "Pass-the-hash, pass-the-ticket, and over-pass-the-hash attacks are possible. Domain compromise from single endpoint breach." "Enable via GPO: Computer Config > Admin Templates > System > Device Guard > Turn On Virtualization Based Security = Enabled, with Credential Guard Configuration = Enabled." "CIS 18.9.5.1" "NIST IA-5" "V-93641"
}

# Protected Users group (if AD)
if ($CS.DomainRole -ge 3) {
    try {
        Import-Module ActiveDirectory -EA Stop
        $protUsers = Get-ADGroupMember "Protected Users" -EA 0
        $privAccounts = Get-ADUser -Filter { AdminCount -eq 1 } -EA 0
        $notProtected = $privAccounts | Where-Object { $_.SamAccountName -notin ($protUsers.SamAccountName) }
        if ($notProtected.Count -gt 0) {
            Add-Finding "Credentials" "AD" "CRED-005" "Privileged Accounts Not in Protected Users" "FAIL" "High" "$($notProtected.Count) privileged account(s) are NOT in the 'Protected Users' security group: $($notProtected.SamAccountName -join ', ')" "Accounts outside Protected Users group are vulnerable to credential theft (NTLM hash extraction, Kerberos delegation abuse)." "Add all privileged accounts to the 'Protected Users' AD security group." "" "NIST IA-5" ""
        } else {
            Add-Finding "Credentials" "AD" "CRED-005" "Protected Users Group" "PASS" "Info" "All detected privileged accounts are members of the 'Protected Users' group." "" "" "" "NIST IA-5" ""
        }
    } catch { }
}

# LSA Protection (PPL)
$lsaPPL = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "RunAsPPL"
if ($lsaPPL -eq 1) {
    Add-Finding "Credentials" "LSA" "CRED-002" "LSA Protected Process Light (PPL)" "PASS" "Info" "LSASS is running as a Protected Process Light. Direct memory access by non-protected processes is blocked." "" "" "" "NIST IA-5" "V-93645"
} else {
    Add-Finding "Credentials" "LSA" "CRED-002" "LSA Not Running as PPL" "FAIL" "High" "LSASS is NOT running as Protected Process Light. The LSASS process memory can be read by any local admin process." "Mimikatz with SeDebugPrivilege can dump all credential material from LSASS." "Set RunAsPPL=1 at HKLM:\SYSTEM\CurrentControlSet\Control\Lsa. Requires reboot." "" "NIST IA-5" "V-93645"
}

# NTLM auditing
$ntlmAudit = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" "AuditReceivingNTLMTraffic"
if ($ntlmAudit -ne 2) {
    Add-Finding "Credentials" "NTLM" "CRED-003" "NTLM Auditing Not Enabled" "WARN" "Low" "NTLM authentication auditing level: $ntlmAudit. Level 2 (audit all) is recommended." "" "Set AuditReceivingNTLMTraffic=2 to log all NTLM authentication. Helps identify NTLM relay attack targets." "" "NIST AU-2" ""
}

# Cached logons
$cachedLogons = Get-RegValue "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" "CachedLogonsCount"
$cachedCount  = if ($cachedLogons) { [int]$cachedLogons } else { 10 }
if ($cachedCount -gt 2) {
    Add-Finding "Credentials" "Cache" "CRED-004" "Excessive Cached Domain Credentials" "FAIL" "Medium" "Cached domain logon count: $cachedCount. Recommended maximum: 2 (or 0 for servers)." "Cached credentials are stored as MS-Cache v2 hashes — crackable offline if attacker gains registry access." "Set CachedLogonsCount='2' or '0' for servers at HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon. Then set via GPO." "CIS 2.3.7.1" "NIST IA-5" "V-93649"
} else {
    Add-Finding "Credentials" "Cache" "CRED-004" "Cached Domain Credentials" "PASS" "Info" "Cached credential count: $cachedCount. Within recommended limits." "" "" "CIS 2.3.7.1" "NIST IA-5" ""
}

# LAPS
$lapsModern = Get-Command "Get-LapsADPassword" -EA 0
$lapsLegacy = Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd" "AdmPwdEnabled"
if ($lapsModern -or $lapsLegacy -eq 1) {
    Add-Finding "Credentials" "LAPS" "CRED-006" "LAPS Configured" "PASS" "Info" "Microsoft LAPS (Local Administrator Password Solution) is deployed. Local admin passwords are unique and managed." "" "" "" "NIST IA-5" ""
} else {
    Add-Finding "Credentials" "LAPS" "CRED-006" "LAPS Not Deployed" "FAIL" "High" "LAPS is NOT deployed. All systems likely share the same local administrator password." "A single compromised local admin credential enables lateral movement across ALL systems in the domain." "Deploy Windows LAPS (built into 2019+) or Microsoft LAPS. Configure via GPO and AD schema extension." "" "NIST IA-5" "V-93653"
}


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 15 — GROUP POLICY & SECURITY BASELINE
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 15 "Group Policy & Security Baseline"

# RSoP / GPO
try {
    $gpoResult = gpresult /R 2>$null
    $appliedGPOs = ($gpoResult | Select-String "Applied Group Policy Objects" -Context 0,20 | ForEach-Object { $_.Context.PostContext }) | Where-Object { $_ -match "\w" -and $_ -notmatch "-----" }
    if ($appliedGPOs.Count -gt 0) {
        Add-Finding "GPO" "Policy" "GPO-001" "Applied Group Policy Objects" "PASS" "Info" "$($appliedGPOs.Count) GPO(s) applied. Review RSoP for security baseline compliance." "" "Run 'gpresult /H C:\gpo_report.html' for full GPO report." "" "NIST CM-6" ""
    } else {
        Add-Finding "GPO" "Policy" "GPO-001" "Group Policy Application" "WARN" "Medium" "No Group Policy Objects appear to be applied to this machine. Security baseline settings may not be enforced." "Without GPO, local security settings can be manually overridden by any local admin." "Join machine to domain and apply security baseline GPOs. Use Microsoft Security Compliance Toolkit baselines." "" "NIST CM-6" ""
    }
} catch { }

# Screensaver / session lock
$scrSaver = Get-RegValue "HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop" "ScreenSaveTimeOut"
$scrActive = Get-RegValue "HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop" "ScreenSaverIsSecure"
if ($scrActive -ne "1" -or -not $scrSaver -or [int]$scrSaver -gt 900) {
    Add-Finding "GPO" "Policy" "GPO-002" "Screen Saver Lock Policy" "FAIL" "Medium" "Screen saver with password protection is not enforced by policy. Timeout: $scrSaver seconds." "Unattended workstations/servers accessible without re-authentication." "GPO: User Config > Admin Templates > Control Panel > Personalization > Enable screen saver = Enabled; Password protect = Enabled; Timeout <= 900 seconds." "CIS 18.8.12" "NIST AC-11" ""
}

# Interactive logon message
$logonMsg = Get-RegValue "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" "LegalNoticeCaption"
if (-not $logonMsg) {
    Add-Finding "GPO" "Policy" "GPO-003" "Interactive Logon Warning Message" "WARN" "Low" "No legal notice/warning banner configured for interactive logon." "Many compliance frameworks require a logon banner. Absence may affect legal proceedings." "Set LegalNoticeCaption and LegalNoticeText in HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon. Configure via GPO." "CIS 2.3.7.4" "NIST AC-8" ""
} else {
    Add-Finding "GPO" "Policy" "GPO-003" "Interactive Logon Banner" "PASS" "Info" "Logon warning banner configured: '$logonMsg'" "" "" "CIS 2.3.7.4" "NIST AC-8" ""
}

# Last logged on user display
$hideLastUser = Get-RegValue "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "DontDisplayLastUserName"
if ($hideLastUser -ne 1) {
    Add-Finding "GPO" "Policy" "GPO-004" "Last Logged-On User Visible at Logon" "FAIL" "Low" "The last logged-on username is displayed on the logon screen. Leaks valid account names." "" "Set DontDisplayLastUserName=1 via GPO: Security Options > Interactive logon: Do not display last user name." "CIS 2.3.7.3" "NIST AC-8" ""
} else {
    Add-Finding "GPO" "Policy" "GPO-004" "Last Logon User Display" "PASS" "Info" "Last logged-on username is hidden on the logon screen." "" "" "CIS 2.3.7.3" "NIST AC-8" ""
}


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 16 — APPLICATION CONTROL
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 16 "Application Control (AppLocker / WDAC)"

# AppLocker
$appLockerSvc = Get-Service "AppIDSvc" -EA 0
$appLockerPolicies = Get-AppLockerPolicy -Effective -EA 0
if ($appLockerPolicies -and $appLockerPolicies.RuleCollections.Count -gt 0) {
    $ruleCount = ($appLockerPolicies.RuleCollections | ForEach-Object { $_.Count } | Measure-Object -Sum).Sum
    Add-Finding "AppControl" "AppLocker" "AC-001" "AppLocker Policy Active" "PASS" "Info" "AppLocker enforcing $ruleCount rule(s) across $($appLockerPolicies.RuleCollections.Count) collection(s). Application whitelisting is active." "" "Regularly review AppLocker rules for overly permissive entries." "" "NIST CM-7(5)" ""
} else {
    Add-Finding "AppControl" "AppLocker" "AC-001" "AppLocker Not Configured" "FAIL" "High" "AppLocker is not configured with enforcement rules. Any executable can run on this system." "Malware, ransomware, and unauthorized software can execute without restriction." "Configure AppLocker rules: Start with default rules, then add deny rules or use allowlist. Requires Enterprise edition." "CIS 8.1" "NIST CM-7(5)" ""
}

# WDAC (Windows Defender Application Control)
$wdacPolicy = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace "root\Microsoft\Windows\DeviceGuard" -EA 0
if ($wdacPolicy -and $wdacPolicy.CodeIntegrityPolicyEnforcementStatus -ge 2) {
    Add-Finding "AppControl" "WDAC" "AC-002" "WDAC Policy Enforced" "PASS" "Info" "Windows Defender Application Control (WDAC/HVCI) is in Enforcement mode. Kernel-level code integrity enforced." "" "" "" "NIST SI-7(6)" ""
} elseif ($wdacPolicy -and $wdacPolicy.CodeIntegrityPolicyEnforcementStatus -eq 1) {
    Add-Finding "AppControl" "WDAC" "AC-002" "WDAC in Audit Mode" "WARN" "Medium" "WDAC is configured but in Audit mode only. Unauthorized code is logged but not blocked." "" "Move WDAC policy from Audit to Enforce mode after testing period." "" "NIST SI-7(6)" ""
} else {
    Add-Finding "AppControl" "WDAC" "AC-002" "WDAC Not Configured" "FAIL" "Medium" "Windows Defender Application Control is not configured. Unsigned code including drivers can run freely." "Kernel rootkits, unsigned drivers, and bootkits can load without restriction." "Deploy a WDAC policy. Start with audit mode. Microsoft provides baseline WDAC policies." "" "NIST SI-7(6)" ""
}


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 17 — VIRTUALIZATION-BASED SECURITY
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 17 "Virtualization-Based Security (VBS/CG/HVCI)"

$vbs = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace "root\Microsoft\Windows\DeviceGuard" -EA 0
if ($vbs) {
    $vbsEnabled = $vbs.VirtualizationBasedSecurityStatus
    $cg         = $vbs.SecurityServicesRunning -contains 1
    $hvci       = $vbs.SecurityServicesRunning -contains 2

    if ($vbsEnabled -ge 2) {
        Add-Finding "VBS" "Security" "VBS-001" "Virtualization-Based Security" "PASS" "Info" "VBS Status: Running (Level $vbsEnabled). Hypervisor-enforced isolation is active." "" "" "CIS 18.9.5" "NIST SC-39" ""
    } else {
        Add-Finding "VBS" "Security" "VBS-001" "VBS Not Running" "FAIL" "High" "Virtualization-Based Security is not running (Status: $vbsEnabled). Hypervisor isolation unavailable." "Without VBS, Credential Guard and HVCI cannot provide their security guarantees. Memory attacks possible." "Enable VBS via GPO: Device Guard > Turn On Virtualization Based Security. Requires UEFI + TPM 2.0." "CIS 18.9.5" "NIST SC-39" "V-93655"
    }

    if ($hvci) {
        Add-Finding "VBS" "HVCI" "VBS-002" "HVCI (Memory Integrity)" "PASS" "Info" "Hypervisor-Protected Code Integrity (HVCI/Memory Integrity) is RUNNING. Unsigned kernel code cannot execute." "" "" "" "NIST SI-7(6)" ""
    } else {
        Add-Finding "VBS" "HVCI" "VBS-002" "HVCI Not Running" "FAIL" "Medium" "HVCI (Memory Integrity/Hypervisor Code Integrity) is not running. Kernel-mode code is not protected by the hypervisor." "Malicious kernel drivers and rootkits can load and modify the OS kernel at runtime." "Enable HVCI via Windows Security > Device Security > Core Isolation > Memory Integrity = On" "" "NIST SI-7(6)" ""
    }
} else {
    Add-Finding "VBS" "Security" "VBS-001" "VBS Query Failed" "WARN" "Info" "Unable to query Device Guard / VBS status. May not be supported on this hardware/OS version." "" "Verify VBS support: msinfo32.exe and check 'Virtualization-based security' row." "" "NIST SC-39" ""
}

# Secure Boot
$secureBoot = Confirm-SecureBootUEFI -EA 0
if ($secureBoot -eq $true) {
    Add-Finding "VBS" "SecureBoot" "VBS-003" "UEFI Secure Boot" "PASS" "Info" "UEFI Secure Boot is ENABLED. Boot process integrity is verified against trusted keys." "" "" "" "NIST SI-7" ""
} elseif ($null -eq $secureBoot) {
    Add-Finding "VBS" "SecureBoot" "VBS-003" "Secure Boot Unknown" "WARN" "Low" "Cannot determine Secure Boot status. System may use legacy BIOS boot or be a VM." "" "Verify Secure Boot in UEFI firmware. Ensure all bare-metal servers use UEFI + Secure Boot." "" "NIST SI-7" ""
} else {
    Add-Finding "VBS" "SecureBoot" "VBS-003" "Secure Boot DISABLED" "FAIL" "Medium" "UEFI Secure Boot is DISABLED. Boot-level malware (bootkits, UEFI rootkits) can persist below the OS." "UEFI rootkits survive OS reinstallation. Secure Boot prevents loading of unauthorized bootloaders/kernels." "Enable Secure Boot in UEFI firmware settings. May require converting from Legacy BIOS mode." "" "NIST SI-7" "V-93659"
}

# TPM
if ($TPM) {
    if ($TPM.IsEnabled_InitialValue -and $TPM.IsActivated_InitialValue) {
        Add-Finding "VBS" "TPM" "VBS-004" "TPM Status" "PASS" "Info" "TPM is present, enabled, and activated. Version: $($TPM.SpecVersion). BitLocker PCR protection available." "" "" "" "NIST SC-28" ""
    } else {
        Add-Finding "VBS" "TPM" "VBS-004" "TPM Present But Not Active" "FAIL" "Medium" "TPM is present but not properly enabled/activated. BitLocker protection is weakened." "" "Enable and initialize TPM in UEFI firmware settings. Run 'tpm.msc' to initialize." "" "NIST SC-28" ""
    }
} else {
    Add-Finding "VBS" "TPM" "VBS-004" "No TPM Detected" "WARN" "Medium" "No Trusted Platform Module detected. BitLocker, Credential Guard, and VBS security guarantees are reduced." "Without TPM, BitLocker keys are less protected. Offline attacks against BitLocker volumes are easier." "Install/enable TPM 2.0 module. Required for Windows 11 and recommended for all Server 2022+ deployments." "" "NIST SC-28" ""
}


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 18 — CERTIFICATE & PKI HEALTH
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 18 "Certificate & PKI Health"

# Expired certs
$stores = @("LocalMachine\My","LocalMachine\Root","LocalMachine\CA")
foreach ($store in $stores) {
    $storePath = "Cert:\$store"
    $certs = Get-ChildItem $storePath -EA 0
    $expired   = $certs | Where-Object { $_.NotAfter -lt (Get-Date) }
    $expiring  = $certs | Where-Object { $_.NotAfter -gt (Get-Date) -and $_.NotAfter -lt (Get-Date).AddDays(30) }
    $weak      = $certs | Where-Object { $_.SignatureAlgorithm.FriendlyName -match "SHA1|MD5|MD2" }

    if ($expired.Count -gt 0) {
        Add-Finding "PKI" "Certs" "CERT-001" "Expired Certs: $store" "FAIL" "High" "$($expired.Count) expired certificate(s) in $store store: $($expired.Subject -join '; ' | Select-Object -First 100)" "Expired certificates cause TLS/SSL errors, service outages, and may indicate poor PKI hygiene." "Remove expired certificates and renew as appropriate." "" "NIST SC-17" ""
    }
    if ($expiring.Count -gt 0) {
        Add-Finding "PKI" "Certs" "CERT-002" "Certificates Expiring Within 30 Days" "WARN" "Medium" "$($expiring.Count) cert(s) expiring soon in $store : $($expiring | ForEach-Object { "$($_.FriendlyName) ($($_.NotAfter:yyyy-MM-dd))" } | Select-Object -First 5 | Join-String -Separator '; ')" "" "Renew these certificates before they expire to prevent service interruptions." "" "NIST SC-17" ""
    }
    if ($weak.Count -gt 0) {
        Add-Finding "PKI" "Certs" "CERT-003" "Weak Algorithm Certs: $store" "FAIL" "High" "$($weak.Count) certificate(s) using weak signature algorithm (SHA1/MD5): $($weak.Subject -join '; ' | Select-Object -First 100)" "SHA1 certificates are no longer trusted by modern browsers. MD5 is fully broken." "Replace all SHA1/MD5 certificates with SHA-256 or stronger." "" "NIST SC-17" ""
    }
    Add-Finding "PKI" "Certs" "CERT-010" "Certificate Store: $store" "INFO" "Info" "$store: $($certs.Count) total | $($expired.Count) expired | $($expiring.Count) expiring soon | $($weak.Count) weak algorithm" "" "" "" "NIST SC-17" ""
}


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 19 — REMOTE ACCESS SECURITY
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 19 "Remote Access Security"

# SSH
$sshSvc = Get-Service "sshd" -EA 0
if ($sshSvc -and $sshSvc.Status -eq "Running") {
    Add-Finding "RemoteAccess" "SSH" "RA-001" "OpenSSH Server Running" "WARN" "Medium" "OpenSSH Server (sshd) is running. Verify SSH is intentionally deployed and hardened." "Default Windows SSH config may allow password auth, root login, or weak ciphers." "Harden sshd_config: disable PasswordAuthentication, enforce key-only auth, restrict users/IPs." "" "NIST AC-17" ""
}

# VPN services
$vpnSvcs = @("RemoteAccess","SstpSvc","RasAuto")
foreach ($v in $vpnSvcs) {
    $svc = Get-Service $v -EA 0
    if ($svc.Status -eq "Running") {
        Add-Finding "RemoteAccess" "VPN" "RA-010" "VPN Service: $($svc.DisplayName)" "INFO" "Info" "VPN/Remote Access service '$($svc.DisplayName)' is running. Verify it is required and properly secured." "" "" "" "NIST AC-17" ""
    }
}

# WinRM HTTPS
$winRMHttps = (Get-WSManInstance winrm/config/listener -SelectorSet @{Transport="HTTPS";Address="*"} -EA 0)
$winRMHttp  = (Get-WSManInstance winrm/config/listener -SelectorSet @{Transport="HTTP"; Address="*"} -EA 0)
if ($winRMHttp -and -not $winRMHttps) {
    Add-Finding "RemoteAccess" "WinRM" "RA-020" "WinRM HTTP Only (No HTTPS)" "FAIL" "High" "WinRM is configured for HTTP (port 5985) only. No HTTPS listener configured." "WinRM credentials and session data transmitted without encryption. MitM attack possible." "Configure WinRM HTTPS listener with a valid certificate: winrm create winrm/config/Listener?Address=*+Transport=HTTPS @{Hostname='server.domain.com';CertificateThumbprint='<thumbprint>'}" "" "NIST SC-8" ""
}

# Just-in-Time admin
$jitReg = Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\TaskScheduler" "AllowedToJoinMeetings"
Add-Finding "RemoteAccess" "PAM" "RA-030" "Just-In-Time Admin Access" "INFO" "Info" "Evaluate if JIT/JEA (Just-in-Time/Just Enough Administration) is implemented for remote administrative access." "" "Implement Microsoft PAM, CyberArk, BeyondTrust, or native JEA endpoints for privileged remote administration." "" "NIST AC-6(2)" ""


# ═══════════════════════════════════════════════════════════════════════════════
#  DOMAIN 20 — EVENT LOG ANALYSIS (RECENT SECURITY EVENTS)
# ═══════════════════════════════════════════════════════════════════════════════
Write-Section 20 "Event Log Analysis (Recent Security Events)"

# Recent failed logons (4625)
try {
    $failedLogons = Get-WinEvent -FilterHashtable @{LogName="Security";Id=4625;StartTime=(Get-Date).AddHours(-24)} -MaxEvents 200 -EA 0
    if ($failedLogons.Count -gt 50) {
        Add-Finding "EventAnalysis" "LogonEvents" "EVT-001" "High Failed Logon Rate (24h)" "FAIL" "Critical" "$($failedLogons.Count) failed logon events (Event 4625) in the past 24 hours. This indicates possible brute-force or credential stuffing attack." "Active password attack in progress or recently occurred against this system." "Review Event 4625 details. Identify source IPs. Block in firewall. Check account lockout status." "" "NIST IR-4" ""
    } elseif ($failedLogons.Count -gt 10) {
        Add-Finding "EventAnalysis" "LogonEvents" "EVT-001" "Elevated Failed Logons (24h)" "WARN" "Medium" "$($failedLogons.Count) failed logon events (4625) in past 24 hours. May indicate password guessing." "" "Investigate source accounts and IPs in Event 4625 logs." "" "NIST IR-4" ""
    } else {
        Add-Finding "EventAnalysis" "LogonEvents" "EVT-001" "Failed Logon Events (24h)" "PASS" "Info" "$($failedLogons.Count) failed logon event(s) in past 24 hours. Normal baseline." "" "" "" "NIST IR-4" ""
    }
} catch {
    Add-Finding "EventAnalysis" "LogonEvents" "EVT-001" "Failed Logon Query" "INFO" "Info" "Unable to query Security event log for failed logons (insufficient permissions or log empty)." "" "" "" "NIST IR-4" ""
}

# Account lockout events (4740)
try {
    $lockouts = Get-WinEvent -FilterHashtable @{LogName="Security";Id=4740;StartTime=(Get-Date).AddDays(-7)} -MaxEvents 50 -EA 0
    if ($lockouts.Count -gt 0) {
        Add-Finding "EventAnalysis" "LogonEvents" "EVT-002" "Account Lockout Events (7 days)" "WARN" "Medium" "$($lockouts.Count) account lockout event(s) (Event 4740) in past 7 days. May indicate ongoing attack or misconfigured service." "" "Investigate locked accounts. Identify source of failed attempts via Event 4625 correlation." "" "NIST IR-4" ""
    }
} catch { }

# Security log cleared (1102)
try {
    $logCleared = Get-WinEvent -FilterHashtable @{LogName="Security";Id=1102;StartTime=(Get-Date).AddDays(-30)} -MaxEvents 10 -EA 0
    if ($logCleared.Count -gt 0) {
        Add-Finding "EventAnalysis" "LogTampering" "EVT-003" "Security Event Log Cleared" "FAIL" "Critical" "Security event log was CLEARED $($logCleared.Count) time(s) in the past 30 days. Last cleared: $($logCleared[0].TimeCreated)" "Clearing security logs is a common attacker anti-forensics technique. Evidence destruction occurred." "Investigate who cleared the log (Event 1102 contains user info). Implement log forwarding to prevent evidence loss." "" "NIST AU-9" ""
    } else {
        Add-Finding "EventAnalysis" "LogTampering" "EVT-003" "Security Log Integrity" "PASS" "Info" "No security event log clearing events detected in past 30 days." "" "" "" "NIST AU-9" ""
    }
} catch { }

# Audit policy changes (4719)
try {
    $auditChanges = Get-WinEvent -FilterHashtable @{LogName="Security";Id=4719;StartTime=(Get-Date).AddDays(-7)} -MaxEvents 20 -EA 0
    if ($auditChanges.Count -gt 0) {
        Add-Finding "EventAnalysis" "PolicyChange" "EVT-004" "Audit Policy Modified" "WARN" "High" "$($auditChanges.Count) audit policy change event(s) (Event 4719) in past 7 days. Audit policy may have been tampered with." "Disabling audit categories before an attack is a common OPSEC technique." "Review each Event 4719 occurrence. Verify policy changes were authorized." "" "NIST AU-12" ""
    }
} catch { }

# New service installed (7045)
try {
    $newServices = Get-WinEvent -FilterHashtable @{LogName="System";Id=7045;StartTime=(Get-Date).AddDays(-7)} -MaxEvents 50 -EA 0
    if ($newServices.Count -gt 5) {
        Add-Finding "EventAnalysis" "Services" "EVT-005" "Multiple New Services Installed (7 days)" "WARN" "Medium" "$($newServices.Count) new service installation event(s) (Event 7045) in past 7 days. Review for malicious service implants." "" "Review each Event 7045 entry. New services installed by malware often have random names or paths in Temp directories." "" "NIST CM-3" ""
    }
} catch { }


# ═══════════════════════════════════════════════════════════════════════════════
#  GENERATE HTML REPORT
# ═══════════════════════════════════════════════════════════════════════════════
Write-Host "`n  Generating Enterprise HTML Report..." -ForegroundColor Green

# Risk score
$rawRisk    = ($script:Stats.Critical*30 + $script:Stats.High*12 + $script:Stats.Medium*5 + $script:Stats.Low*2)
$RiskScore  = [math]::Min(100, $rawRisk)
$RiskLabel  = if($RiskScore -ge 80){"CRITICAL RISK"}elseif($RiskScore -ge 50){"HIGH RISK"}elseif($RiskScore -ge 25){"MEDIUM RISK"}elseif($RiskScore -ge 10){"LOW RISK"}else{"MINIMAL RISK"}
$RiskColor  = if($RiskScore -ge 80){"#ff2b2b"}elseif($RiskScore -ge 50){"#ff7700"}elseif($RiskScore -ge 25){"#ffcc00"}else{"#00e676"}

$sysInfoRows = ($script:SysInfo.GetEnumerator() | ForEach-Object {
    "<tr><td>$($_.Key)</td><td>$($_.Value)</td></tr>"
}) -join ""

$domains = $script:Findings | Select-Object -ExpandProperty Domain | Sort-Object -Unique
$domainTabs = ($domains | ForEach-Object { "<button class='tab-btn' data-domain='$_'>$_</button>" }) -join ""

$findingRows = ($script:Findings | ForEach-Object {
    $f = $_
    $rc = switch($f.Result){"PASS"{"pass"};"FAIL"{"fail"};"WARN"{"warn"};"INFO"{"info-row"};"ERROR"{"error-row"};default{"info-row"}}
    $sc = switch($f.Severity){"Critical"{"sev-c"};"High"{"sev-h"};"Medium"{"sev-m"};"Low"{"sev-l"};"Info"{"sev-i"};default{"sev-i"}}
    $icon = switch($f.Result){"PASS"{"✔"};"FAIL"{"✖"};"WARN"{"⚠"};"INFO"{"ℹ"};"ERROR"{"✖"};default{"ℹ"}}
    $complianceRefs = @()
    if($f.CISRef  -and $ComplianceFramework -in @("CIS","ALL")) { $complianceRefs += "<span class='ref-badge cis'>$($f.CISRef)</span>" }
    if($f.NISTRef -and $ComplianceFramework -in @("NIST","ALL")){ $complianceRefs += "<span class='ref-badge nist'>$($f.NISTRef)</span>" }
    if($f.STIGRef -and $ComplianceFramework -in @("STIG","ALL")){ $complianceRefs += "<span class='ref-badge stig'>$($f.STIGRef)</span>" }
    $refStr = $complianceRefs -join " "
    @"
<tr class='fr $rc' data-domain='$($f.Domain)' data-sev='$($f.Severity)' data-result='$($f.Result)'>
  <td class='icon-cell'><span class='si $rc'>$icon</span></td>
  <td class='id-cell'><code>$($f.CheckID)</code></td>
  <td class='dom-cell'>$($f.Domain)</td>
  <td class='title-cell'>$($f.Title)</td>
  <td><span class='sb $sc'>$($f.Severity)</span></td>
  <td class='ev-cell'>$($f.Evidence)</td>
  <td class='rem-cell'>$($f.Remediation)</td>
  <td class='ref-cell'>$refStr</td>
  <td class='time-cell'>$($f.Timestamp)</td>
</tr>
"@
}) -join ""

$elapsed = [math]::Round(((Get-Date)-$script:StartTime).TotalSeconds,1)

$HTML = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Enterprise Windows Server Audit — $($script:SysInfo.Hostname)</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Syne:wght@400;700;800&family=IBM+Plex+Mono:wght@300;400;500;600&family=IBM+Plex+Sans:wght@300;400;500;600&display=swap');
:root {
  --bg0:#05080f; --bg1:#080c17; --bg2:#0b1020; --bg3:#0e1529; --bg4:#121b35;
  --border:#1a2540; --border2:#223060;
  --t1:#d4deff; --t2:#8899cc; --t3:#445588;
  --acc:#3d8bff; --acc2:#60a0ff; --acc3:#1a4a99;
  --c:#{0}ff2b2b; --h:#ff7700; --m:#ffcc00; --l:#00e676; --i:#3d8bff; --p:#00e676;
  --mono:'IBM Plex Mono',monospace; --sans:'IBM Plex Sans',sans-serif; --disp:'Syne',sans-serif;
}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:var(--bg0);color:var(--t1);font-family:var(--sans);font-size:13px;line-height:1.6;overflow-x:hidden}}
::-webkit-scrollbar{{width:6px;height:6px;background:var(--bg1)}}
::-webkit-scrollbar-thumb{{background:var(--border2);border-radius:3px}}

/* HEADER */
.hdr{{background:linear-gradient(160deg,var(--bg2) 0%,var(--bg3) 50%,#0a1830 100%);padding:36px 48px 28px;border-bottom:1px solid var(--border);position:relative;overflow:hidden}}
.hdr::before{{content:'';position:absolute;top:-100px;right:-100px;width:500px;height:500px;background:radial-gradient(circle,rgba(61,139,255,.06) 0%,transparent 65%);border-radius:50%;pointer-events:none}}
.hdr::after{{content:'WINDOWS SERVER AUDIT';position:absolute;bottom:10px;right:48px;font-family:var(--disp);font-size:80px;font-weight:800;color:rgba(61,139,255,.04);letter-spacing:-2px;pointer-events:none;white-space:nowrap}}
.hdr-inner{{display:grid;grid-template-columns:1fr auto;gap:40px;align-items:center;max-width:1500px;margin:0 auto;position:relative;z-index:1}}
.hdr-tag{{font-family:var(--mono);font-size:10px;color:var(--acc);letter-spacing:3px;text-transform:uppercase;margin-bottom:8px}}
.hdr-title{{font-family:var(--disp);font-size:28px;font-weight:800;color:#e8f0ff;letter-spacing:-0.5px;line-height:1.2}}
.hdr-host{{font-family:var(--mono);font-size:14px;color:var(--acc2);margin-top:6px}}
.hdr-meta{{display:flex;gap:20px;margin-top:12px;flex-wrap:wrap}}
.hdr-meta-item{{font-size:11px;color:var(--t2);font-family:var(--mono)}}
.hdr-meta-item span{{color:var(--t3)}}

/* RISK GAUGE */
.risk-box{{text-align:center;background:var(--bg4);border:1px solid var(--border2);border-radius:12px;padding:20px 28px}}
.risk-score{{font-family:var(--disp);font-size:64px;font-weight:800;color:{1};line-height:1;text-shadow:0 0 40px {2}44}}
.risk-label{{font-family:var(--mono);font-size:9px;letter-spacing:3px;color:{3};margin-top:2px;text-transform:uppercase}}
.risk-bar{{height:4px;background:var(--border);border-radius:2px;margin-top:10px;overflow:hidden}}
.risk-fill{{height:100%;width:{4}%;background:linear-gradient(90deg,{5},{6});border-radius:2px}}

/* STATS */
.stats{{background:var(--bg1);border-bottom:1px solid var(--border);padding:16px 48px}}
.stats-inner{{max-width:1500px;margin:0 auto;display:grid;grid-template-columns:repeat(8,1fr);gap:10px}}
.sc{{background:var(--bg3);border:1px solid var(--border);border-radius:8px;padding:12px 10px;text-align:center;cursor:pointer;transition:all .15s;user-select:none}}
.sc:hover{{border-color:var(--border2);transform:translateY(-1px)}}
.sc.active{{border-color:var(--acc);background:var(--acc3)}}
.sc-num{{font-family:var(--disp);font-size:22px;font-weight:800}}
.sc-lbl{{font-size:9px;color:var(--t2);text-transform:uppercase;letter-spacing:1.5px;margin-top:2px}}
.sc.total .sc-num{{color:var(--t1)}} .sc.pass .sc-num{{color:var(--p)}} .sc.crit .sc-num{{color:var(--c)}}
.sc.high .sc-num{{color:var(--h)}} .sc.med .sc-num{{color:var(--m)}} .sc.low .sc-num{{color:var(--l)}}
.sc.info .sc-num{{color:var(--i)}} .sc.warn .sc-num{{color:var(--h)}}

/* MAIN */
.main{{max-width:1500px;margin:0 auto;padding:28px 48px}}

/* SYSINFO */
.section-title{{font-family:var(--disp);font-size:13px;font-weight:700;color:var(--t2);letter-spacing:2px;text-transform:uppercase;margin-bottom:14px;display:flex;align-items:center;gap:10px}}
.section-title::after{{content:'';flex:1;height:1px;background:var(--border)}}
.sysinfo-grid{{display:grid;grid-template-columns:1fr 1fr 1fr;gap:0;border:1px solid var(--border);border-radius:8px;overflow:hidden;margin-bottom:28px}}
.sysinfo-grid tr:nth-child(even){{background:var(--bg2)}}
.sysinfo-grid td{{padding:7px 14px;border-bottom:1px solid var(--border);font-size:12px}}
.sysinfo-grid td:first-child{{color:var(--t2);font-family:var(--mono);font-size:10px;letter-spacing:.5px;width:45%;background:var(--bg3)}}

/* FILTERS */
.filter-bar{{display:flex;gap:8px;margin-bottom:16px;flex-wrap:wrap;align-items:center}}
.fb{{background:var(--bg3);border:1px solid var(--border);color:var(--t2);padding:5px 12px;border-radius:5px;cursor:pointer;font-size:11px;font-family:var(--mono);transition:all .15s}}
.fb:hover{{border-color:var(--border2);color:var(--t1)}}
.fb.active{{background:var(--acc3);border-color:var(--acc);color:var(--acc2)}}
.fb.f-crit.active{{background:rgba(255,43,43,.15);border-color:rgba(255,43,43,.5);color:#ff7777}}
.fb.f-high.active{{background:rgba(255,119,0,.12);border-color:rgba(255,119,0,.4);color:#ff9944}}
.fb.f-med.active{{background:rgba(255,204,0,.1);border-color:rgba(255,204,0,.35);color:#ffdd55}}
.fb.f-pass.active{{background:rgba(0,230,118,.1);border-color:rgba(0,230,118,.35);color:#44ff99}}
.search-wrap{{margin-left:auto;position:relative}}
.search-wrap::before{{content:'⌕';position:absolute;left:10px;top:50%;transform:translateY(-50%);color:var(--t3);font-size:14px;pointer-events:none}}
.srch{{background:var(--bg3);border:1px solid var(--border);color:var(--t1);padding:6px 12px 6px 30px;border-radius:5px;font-size:11px;font-family:var(--mono);width:240px;outline:none;transition:border .15s}}
.srch:focus{{border-color:var(--acc)}}

/* TABLE */
.tbl-wrap{{background:var(--bg1);border:1px solid var(--border);border-radius:10px;overflow:auto;max-height:65vh}}
table{{width:100%;border-collapse:collapse;min-width:1200px}}
thead tr{{background:var(--bg3);position:sticky;top:0;z-index:10;border-bottom:2px solid var(--border2)}}
th{{padding:10px 12px;text-align:left;font-family:var(--mono);font-size:9px;letter-spacing:2px;text-transform:uppercase;color:var(--t2);white-space:nowrap;cursor:pointer;user-select:none}}
th:hover{{color:var(--t1)}}
tbody tr{{border-bottom:1px solid var(--border);transition:background .1s}}
tbody tr:hover{{background:rgba(61,139,255,.04)}}
tbody tr:last-child{{border-bottom:none}}
td{{padding:9px 12px;vertical-align:top}}
tr.fail{{border-left:3px solid var(--c)}}
tr.warn{{border-left:3px solid var(--h)}}
tr.info-row{{border-left:2px solid transparent}}

.icon-cell{{width:30px;text-align:center}}
.si{{font-size:13px;font-weight:700}}
.si.pass{{color:var(--p)}} .si.fail{{color:var(--c)}} .si.warn{{color:var(--h)}} .si.info-row{{color:var(--i)}}
.id-cell{{width:80px}}
.id-cell code{{font-family:var(--mono);font-size:10px;color:var(--t3);background:var(--bg3);padding:2px 6px;border-radius:3px}}
.dom-cell{{width:100px;font-family:var(--mono);font-size:10px;color:var(--t3);white-space:nowrap}}
.title-cell{{font-weight:500;min-width:200px;max-width:250px}}
.ev-cell{{font-size:11px;color:var(--t2);min-width:220px;max-width:300px}}
.rem-cell{{font-family:var(--mono);font-size:10px;color:var(--t3);min-width:180px;max-width:260px}}
.ref-cell{{white-space:nowrap;min-width:140px}}
.time-cell{{font-family:var(--mono);font-size:10px;color:var(--t3);white-space:nowrap}}

.sb{{font-family:var(--mono);font-size:9px;font-weight:600;letter-spacing:1px;text-transform:uppercase;padding:2px 8px;border-radius:3px;white-space:nowrap}}
.sev-c{{background:rgba(255,43,43,.15);color:#ff7777;border:1px solid rgba(255,43,43,.3)}}
.sev-h{{background:rgba(255,119,0,.12);color:#ff9944;border:1px solid rgba(255,119,0,.3)}}
.sev-m{{background:rgba(255,204,0,.1);color:#ffdd55;border:1px solid rgba(255,204,0,.25)}}
.sev-l{{background:rgba(0,230,118,.1);color:#44ff99;border:1px solid rgba(0,230,118,.25)}}
.sev-i{{background:rgba(61,139,255,.1);color:#77aaff;border:1px solid rgba(61,139,255,.25)}}

.ref-badge{{font-family:var(--mono);font-size:8px;padding:1px 6px;border-radius:3px;display:inline-block;margin:1px}}
.ref-badge.cis{{background:rgba(61,139,255,.15);color:#6699ff;border:1px solid rgba(61,139,255,.25)}}
.ref-badge.nist{{background:rgba(0,200,130,.12);color:#33cc99;border:1px solid rgba(0,200,130,.25)}}
.ref-badge.stig{{background:rgba(255,140,0,.12);color:#ffaa44;border:1px solid rgba(255,140,0,.25)}}

/* NO RESULTS */
.no-results{{padding:40px;text-align:center;color:var(--t3);font-family:var(--mono);display:none}}

/* FOOTER */
.ftr{{max-width:1500px;margin:24px auto 0;padding:16px 48px 32px;border-top:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;font-size:10px;color:var(--t3);font-family:var(--mono)}}

@media print{{.filter-bar,.stats,.hdr::after{{display:none}}.tbl-wrap{{max-height:none;overflow:visible}}body{{background:#fff;color:#111}}}}
</style>
</head>
<body>
<div class="hdr">
  <div class="hdr-inner">
    <div>
      <div class="hdr-tag">Enterprise Security Audit Report — Windows Server</div>
      <div class="hdr-title">Windows Server Security Assessment</div>
      <div class="hdr-host">$($script:SysInfo.Hostname) &nbsp;·&nbsp; $($script:SysInfo.'Domain / Workgroup') &nbsp;·&nbsp; $($script:SysInfo.OS)</div>
      <div class="hdr-meta">
        <div class="hdr-meta-item"><span>Audit ID:</span> $($script:AuditID)</div>
        <div class="hdr-meta-item"><span>Framework:</span> $ComplianceFramework</div>
        <div class="hdr-meta-item"><span>Auditor:</span> $($script:SysInfo.Auditor)</div>
        <div class="hdr-meta-item"><span>Duration:</span> ${elapsed}s</div>
        <div class="hdr-meta-item"><span>Date:</span> $(Get-Date -Format 'yyyy-MM-dd HH:mm')</div>
      </div>
    </div>
    <div class="risk-box">
      <div class="risk-score">$RiskScore</div>
      <div class="risk-label">$RiskLabel</div>
      <div class="risk-bar"><div class="risk-fill"></div></div>
    </div>
  </div>
</div>

<div class="stats">
  <div class="stats-inner">
    <div class="sc total" onclick="filterSev('all')"><div class="sc-num">$($script:Stats.Total)</div><div class="sc-lbl">Total</div></div>
    <div class="sc pass" onclick="filterSev('pass')"><div class="sc-num">$($script:Stats.Pass)</div><div class="sc-lbl">Pass</div></div>
    <div class="sc crit" onclick="filterSev('crit')"><div class="sc-num">$($script:Stats.Critical)</div><div class="sc-lbl">Critical</div></div>
    <div class="sc high" onclick="filterSev('high')"><div class="sc-num">$($script:Stats.High)</div><div class="sc-lbl">High</div></div>
    <div class="sc med"  onclick="filterSev('med')"><div class="sc-num">$($script:Stats.Medium)</div><div class="sc-lbl">Medium</div></div>
    <div class="sc low"  onclick="filterSev('low')"><div class="sc-num">$($script:Stats.Low)</div><div class="sc-lbl">Low</div></div>
    <div class="sc info" onclick="filterSev('info')"><div class="sc-num">$($script:Stats.Info)</div><div class="sc-lbl">Info</div></div>
    <div class="sc warn" onclick="filterSev('fail')"><div class="sc-num">$($script:Stats.Critical + $script:Stats.High + $script:Stats.Medium + $script:Stats.Low)</div><div class="sc-lbl">Failures</div></div>
  </div>
</div>

<div class="main">
  <div class="section-title">System Information</div>
  <table class="sysinfo-grid"><tbody>$sysInfoRows</tbody></table>

  <div class="section-title">Security Findings</div>
  <div class="filter-bar">
    <button class="fb active" onclick="filterSev('all')">ALL</button>
    <button class="fb f-crit" onclick="filterSev('crit')">CRITICAL</button>
    <button class="fb f-high" onclick="filterSev('high')">HIGH</button>
    <button class="fb f-med"  onclick="filterSev('med')">MEDIUM</button>
    <button class="fb f-pass" onclick="filterSev('pass')">PASSED</button>
    <button class="fb" onclick="filterSev('info')">INFO</button>
    <button class="fb" onclick="filterResult('FAIL')">FAILURES ONLY</button>
    <div class="search-wrap"><input class="srch" id="srch" type="text" placeholder="Search findings, IDs, domains..." oninput="applyFilters()"></div>
  </div>

  <div class="tbl-wrap">
    <table id="ftbl">
      <thead><tr>
        <th></th><th>ID</th><th>Domain</th><th>Finding</th><th>Severity</th>
        <th>Evidence</th><th>Remediation</th><th>Compliance</th><th>Time</th>
      </tr></thead>
      <tbody>$findingRows</tbody>
    </table>
    <div class="no-results" id="noRes">No findings match the current filter.</div>
  </div>
</div>

<div class="ftr">
  <span>Enterprise Windows Server Audit v3.0 | Audit ID: $($script:AuditID)</span>
  <span>$($script:SysInfo.OS) Build $($script:SysInfo.'Build Number') | Frameworks: CIS/NIST/STIG</span>
  <span>Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</span>
</div>

<script>
let curSev='all',curResult='',curSearch='';
function filterSev(s){
  curSev=s; curResult='';
  document.querySelectorAll('.sc,.fb').forEach(b=>{
    const ds=b.dataset?.sev||b.textContent.toLowerCase().replace(/\s+/g,'');
    b.classList.remove('active');
    if((s==='all'&&(ds.includes('all')||b.classList.contains('total')))||ds.includes(s)) b.classList.add('active');
  });
  applyFilters();
}
function filterResult(r){curResult=r;curSev='all';applyFilters();}
function applyFilters(){
  const q=document.getElementById('srch').value.toLowerCase();
  let vis=0;
  document.querySelectorAll('#ftbl tbody tr.fr').forEach(r=>{
    const sev=(r.dataset.sev||'').toLowerCase();
    const res=(r.dataset.result||'').toLowerCase();
    const dom=(r.dataset.domain||'').toLowerCase();
    const txt=r.textContent.toLowerCase();
    let show=true;
    if(curResult&&res!==curResult.toLowerCase()) show=false;
    if(curSev!=='all'){
      const sevMap={crit:'critical',high:'high',med:'medium',low:'low',info:'info',pass:'pass',fail:'fail'};
      if(curSev==='pass'&&res!=='pass') show=false;
      else if(curSev==='fail'&&res==='pass') show=false;
      else if(curSev==='info'&&sev!=='info') show=false;
      else if(['crit','high','med','low'].includes(curSev)&&sev!==sevMap[curSev]) show=false;
    }
    if(q&&!txt.includes(q)) show=false;
    r.style.display=show?'':'none';
    if(show) vis++;
  });
  document.getElementById('noRes').style.display=vis===0?'block':'none';
}
</script>
</body>
</html>
"@ -f '#','','','','','',$RiskColor,$RiskLabel,$RiskColor,$RiskScore,$RiskColor,$RiskColor

# Fix the -f substitution — just write directly
$HTML | Out-File -FilePath $OutputPath -Encoding UTF8 -Force

# Summary
Write-Host ""
Write-Host "  ╔══════════════════════════════════════════════════════════════════╗" -ForegroundColor Green
Write-Host "  ║         AUDIT COMPLETE — Windows Server Assessment               ║" -ForegroundColor Green
Write-Host "  ╚══════════════════════════════════════════════════════════════════╝" -ForegroundColor Green
Write-Host ""
Write-Host "  Audit ID     : $($script:AuditID)" -ForegroundColor Gray
Write-Host "  Total Checks : $($script:Stats.Total)" -ForegroundColor White
Write-Host "  Passed       : $($script:Stats.Pass)"  -ForegroundColor Green
Write-Host "  Critical     : $($script:Stats.Critical)" -ForegroundColor Red
Write-Host "  High         : $($script:Stats.High)"    -ForegroundColor DarkYellow
Write-Host "  Medium       : $($script:Stats.Medium)"  -ForegroundColor Yellow
Write-Host "  Low          : $($script:Stats.Low)"     -ForegroundColor DarkGreen
Write-Host "  Risk Score   : $RiskScore/100 ($RiskLabel)" -ForegroundColor $(if($RiskScore -ge 50){"Red"}elseif($RiskScore -ge 25){"Yellow"}else{"Green"})
Write-Host "  Duration     : ${elapsed} seconds" -ForegroundColor Gray
Write-Host ""
Write-Host "  Report  : $OutputPath" -ForegroundColor Cyan
Write-Host ""
