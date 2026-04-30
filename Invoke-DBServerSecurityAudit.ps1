#Requires -Version 5.1
<#
.SYNOPSIS
    Comprehensive Security Vulnerability Assessment for SQL Server (serverDB)
.DESCRIPTION
    Performs a full security audit covering network exposure, OS hardening,
    SQL Server configuration, authentication, permissions, and data protection.
    Run this script with Administrator privileges on or against the target server.
.PARAMETER TargetServer
    Hostname or IP of the DB server. Default: "serverDB"
.PARAMETER SQLInstance
    SQL Server instance name. Default: "serverDB\MSSQLSERVER" (default instance)
.PARAMETER OutputPath
    Path to save the HTML report. Default: current directory.
.PARAMETER Credential
    PSCredential for remote WMI/CIM access (optional).
.EXAMPLE
    .\Invoke-DBServerSecurityAudit.ps1 -TargetServer "serverDB" -SQLInstance "serverDB"
.NOTES
    Requires: PowerShell 5.1+, SqlServer module (optional for deep SQL checks),
              Network access to target, Admin rights recommended.
    LEGAL: Only run against systems you own or have written authorization to test.
#>

[CmdletBinding()]
param(
    [string]$TargetServer  = "serverDB",
    [string]$SQLInstance   = "serverDB",
    [string]$OutputPath    = ".",
    [PSCredential]$Credential
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

# ─────────────────────────────────────────────────────────────────────────────
#  GLOBALS
# ─────────────────────────────────────────────────────────────────────────────
$Script:Findings  = [System.Collections.Generic.List[PSCustomObject]]::new()
$Script:StartTime = Get-Date
$ReportFile       = Join-Path $OutputPath "DBSecurityReport_$(Get-Date -f 'yyyyMMdd_HHmmss').html"

function Add-Finding {
    param(
        [ValidateSet("CRITICAL","HIGH","MEDIUM","LOW","INFO")]
        [string]$Severity,
        [string]$Category,
        [string]$Title,
        [string]$Detail,
        [string]$Remediation = ""
    )
    $Script:Findings.Add([PSCustomObject]@{
        Severity    = $Severity
        Category    = $Category
        Title       = $Title
        Detail      = $Detail
        Remediation = $Remediation
        Timestamp   = (Get-Date -f "HH:mm:ss")
    })
    $color = switch ($Severity) {
        "CRITICAL" { "Magenta" }
        "HIGH"     { "Red"     }
        "MEDIUM"   { "Yellow"  }
        "LOW"      { "Cyan"    }
        default    { "Gray"    }
    }
    Write-Host "  [$Severity] $Title" -ForegroundColor $color
}

function Write-Section([string]$Name) {
    Write-Host "`n══════════════════════════════════════════" -ForegroundColor DarkCyan
    Write-Host "  $Name" -ForegroundColor Cyan
    Write-Host "══════════════════════════════════════════" -ForegroundColor DarkCyan
}

# ─────────────────────────────────────────────────────────────────────────────
#  1. NETWORK EXPOSURE
# ─────────────────────────────────────────────────────────────────────────────
function Test-NetworkExposure {
    Write-Section "1. NETWORK EXPOSURE & PORT SCAN"

    # Common DB / OS ports to check
    $ports = @(
        @{Port=1433; Service="SQL Server (default)"},
        @{Port=1434; Service="SQL Server Browser UDP"},
        @{Port=3306; Service="MySQL"},
        @{Port=5432; Service="PostgreSQL"},
        @{Port=1521; Service="Oracle"},
        @{Port=27017;Service="MongoDB"},
        @{Port=6379; Service="Redis"},
        @{Port=445;  Service="SMB"},
        @{Port=139;  Service="NetBIOS"},
        @{Port=22;   Service="SSH"},
        @{Port=3389; Service="RDP"},
        @{Port=23;   Service="Telnet"},
        @{Port=21;   Service="FTP"},
        @{Port=80;   Service="HTTP"},
        @{Port=443;  Service="HTTPS"},
        @{Port=135;  Service="RPC"},
        @{Port=5985; Service="WinRM HTTP"},
        @{Port=5986; Service="WinRM HTTPS"},
        @{Port=8080; Service="HTTP Alt"},
        @{Port=4022; Service="SQL Service Broker"}
    )

    foreach ($p in $ports) {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $async = $tcp.BeginConnect($TargetServer, $p.Port, $null, $null)
        $wait  = $async.AsyncWaitHandle.WaitOne(500)
        if ($wait -and $tcp.Connected) {
            $sev = switch ($p.Port) {
                23     { "CRITICAL" }  # Telnet – plaintext
                21     { "HIGH"     }  # FTP – plaintext
                {$_ -in 445,139} { "HIGH" }
                3389   { "MEDIUM"   }  # RDP exposed
                1433   { "INFO"     }  # expected
                default { "INFO"   }
            }
            $rem = switch ($p.Port) {
                23    { "Disable Telnet immediately; use SSH." }
                21    { "Disable FTP; use SFTP/SCP." }
                445   { "Restrict SMB access via firewall if not required." }
                3389  { "Limit RDP to VPN/jump-host only; enforce NLA." }
                1433  { "Ensure SQL port is not exposed to the internet." }
                default { "Verify this port is intentionally open." }
            }
            Add-Finding -Severity $sev -Category "Network" `
                -Title "Port $($p.Port) open ($($p.Service))" `
                -Detail "TCP port $($p.Port) is reachable on $TargetServer." `
                -Remediation $rem
        }
        $tcp.Close()
    }

    # Ping / ICMP
    $ping = Test-Connection -ComputerName $TargetServer -Count 1 -Quiet
    if ($ping) {
        Add-Finding -Severity "LOW" -Category "Network" `
            -Title "Host responds to ICMP ping" `
            -Detail "Server is discoverable via ping." `
            -Remediation "Consider blocking ICMP on external-facing interfaces."
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  2. OS HARDENING (local or remote via CIM)
# ─────────────────────────────────────────────────────────────────────────────
function Test-OSHardening {
    Write-Section "2. OS HARDENING CHECKS"

    $cimParams = @{ ComputerName = $TargetServer }
    if ($Credential) { $cimParams.Credential = $Credential }

    # --- OS Version / EOL ---
    $os = Get-CimInstance Win32_OperatingSystem @cimParams
    if ($os) {
        $caption = $os.Caption
        Add-Finding -Severity "INFO" -Category "OS" `
            -Title "OS Version: $caption" `
            -Detail "Build: $($os.BuildNumber)  SP: $($os.ServicePackMajorVersion)"

        if ($caption -match "2008|2003|XP|Vista|Windows 7|Windows 8[^.]") {
            Add-Finding -Severity "CRITICAL" -Category "OS" `
                -Title "End-of-Life Operating System detected" `
                -Detail "$caption is no longer supported by Microsoft." `
                -Remediation "Migrate to Windows Server 2022 or later immediately."
        }
        # Check pending reboot (security patches unapplied)
        $reboot = Get-CimInstance Win32_ComputerSystem @cimParams
        if ((Get-Item "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired" -ErrorAction SilentlyContinue)) {
            Add-Finding -Severity "MEDIUM" -Category "OS" `
                -Title "Pending reboot detected (likely security patches)" `
                -Detail "A reboot is required to complete pending updates." `
                -Remediation "Schedule a maintenance window to reboot and apply patches."
        }
    } else {
        Add-Finding -Severity "INFO" -Category "OS" `
            -Title "Could not retrieve OS info via CIM" `
            -Detail "Run locally or provide credentials for remote checks."
    }

    # --- Firewall State ---
    $fwProfiles = netsh advfirewall show allprofiles state 2>$null
    if ($fwProfiles -match "State\s+OFF") {
        Add-Finding -Severity "HIGH" -Category "OS" `
            -Title "Windows Firewall is DISABLED on one or more profiles" `
            -Detail ($fwProfiles -join " ") `
            -Remediation "Enable the Windows Firewall on all profiles."
    } else {
        Add-Finding -Severity "INFO" -Category "OS" -Title "Windows Firewall is enabled" -Detail "All profiles appear active."
    }

    # --- Local Admins ---
    $admins = net localgroup Administrators 2>$null | Where-Object { $_ -match "\\" -or ($_ -ne "" -and $_ -notmatch "^-|^The|^Members|^Alias|^Comment|^command") }
    if ($admins.Count -gt 3) {
        Add-Finding -Severity "MEDIUM" -Category "OS" `
            -Title "Excessive Local Administrator accounts ($($admins.Count))" `
            -Detail "Accounts: $($admins -join ', ')" `
            -Remediation "Apply least-privilege; remove unnecessary local admins."
    }

    # --- Guest account ---
    $guest = net user Guest 2>$null | Select-String "Account active\s+Yes"
    if ($guest) {
        Add-Finding -Severity "HIGH" -Category "OS" `
            -Title "Guest account is ENABLED" `
            -Detail "The built-in Guest account is active." `
            -Remediation "Disable the Guest account: net user Guest /active:no"
    }

    # --- Audit Policy ---
    $audit = auditpol /get /category:* 2>$null
    $noAudit = $audit | Where-Object { $_ -match "No Auditing" -and $_ -match "Logon|Account" }
    if ($noAudit) {
        Add-Finding -Severity "MEDIUM" -Category "OS" `
            -Title "Logon/Account auditing not configured" `
            -Detail "Some audit categories are set to 'No Auditing'." `
            -Remediation "Enable Success and Failure auditing for Logon, Account Logon, and Object Access."
    }

    # --- AutoRun / AutoPlay ---
    $autorun = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -ErrorAction SilentlyContinue
    if (-not $autorun.NoDriveTypeAutoRun -or $autorun.NoDriveTypeAutoRun -ne 255) {
        Add-Finding -Severity "LOW" -Category "OS" `
            -Title "AutoRun/AutoPlay may be enabled" `
            -Detail "NoDriveTypeAutoRun is not set to 0xFF (255)." `
            -Remediation "Set HKLM:\...\Explorer NoDriveTypeAutoRun = 255 via GPO."
    }

    # --- SMB v1 ---
    $smb1 = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue
    if ($smb1 -and $smb1.State -eq "Enabled") {
        Add-Finding -Severity "CRITICAL" -Category "OS" `
            -Title "SMBv1 is ENABLED (EternalBlue / WannaCry risk)" `
            -Detail "SMBv1 is enabled on this host." `
            -Remediation "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol"
    }

    # --- NTP / Time Sync (Kerberos dependency) ---
    $w32tm = w32tm /query /status 2>$null
    if ($w32tm -notmatch "Leap Indicator|Source") {
        Add-Finding -Severity "LOW" -Category "OS" `
            -Title "NTP time sync may not be configured" `
            -Detail "W32TM status unclear. Kerberos auth requires clocks within 5 minutes." `
            -Remediation "Configure NTP: w32tm /config /syncfromflags:domhier /update"
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  3. SQL SERVER CONFIGURATION
# ─────────────────────────────────────────────────────────────────────────────
function Test-SQLServerConfig {
    Write-Section "3. SQL SERVER CONFIGURATION"

    # Check if SqlServer module available
    $sqlMod = Get-Module -ListAvailable -Name SqlServer, SQLPS | Select-Object -First 1
    if (-not $sqlMod) {
        Add-Finding -Severity "INFO" -Category "SQL" `
            -Title "SqlServer PowerShell module not found" `
            -Detail "Install via: Install-Module SqlServer -Force. Deep SQL checks skipped; using sqlcmd fallback." `
            -Remediation "Install-Module SqlServer -Scope CurrentUser"
    }

    # Helper: run a T-SQL query via sqlcmd
    function Invoke-SQL {
        param([string]$Query, [string]$Database = "master")
        $result = sqlcmd -S $SQLInstance -d $Database -Q $Query -h -1 -W 2>$null
        return $result
    }

    # Connectivity check
    $connTest = Invoke-SQL "SELECT @@VERSION"
    if (-not $connTest) {
        Add-Finding -Severity "INFO" -Category "SQL" `
            -Title "Cannot connect to SQL instance '$SQLInstance' via sqlcmd" `
            -Detail "Ensure SQL Server is running and Windows Auth is permitted, or supply credentials." `
            -Remediation "Verify instance name, TCP/IP enabled in SQL Server Configuration Manager."
        return
    }

    Add-Finding -Severity "INFO" -Category "SQL" -Title "SQL Server Version" -Detail ($connTest -join " ").Trim()

    # Version EOL check
    if ($connTest -match "SQL Server 2000|SQL Server 2005|SQL Server 2008|SQL Server 2012|SQL Server 2014") {
        Add-Finding -Severity "CRITICAL" -Category "SQL" `
            -Title "End-of-Life SQL Server version" `
            -Detail "This SQL Server version no longer receives security patches." `
            -Remediation "Upgrade to SQL Server 2019 or 2022."
    }

    # SA account enabled
    $sa = Invoke-SQL "SELECT name, is_disabled FROM sys.server_principals WHERE name = 'sa'"
    if ($sa -match "0$") {
        Add-Finding -Severity "HIGH" -Category "SQL" `
            -Title "SA account is ENABLED" `
            -Detail "The 'sa' superuser account is active." `
            -Remediation "Disable SA: ALTER LOGIN sa DISABLE; or rename it to something obscure."
    }

    # Blank / weak passwords (sys.sql_logins)
    $blankPw = Invoke-SQL "SELECT name FROM sys.sql_logins WHERE PWDCOMPARE('', password_hash) = 1 AND is_disabled = 0"
    if ($blankPw -and $blankPw -notmatch "^\s*$") {
        Add-Finding -Severity "CRITICAL" -Category "SQL" `
            -Title "SQL logins with BLANK passwords detected" `
            -Detail "Accounts: $($blankPw -join ', ')" `
            -Remediation "Immediately set strong passwords for these accounts."
    }

    # Password policy not enforced
    $noPwPolicy = Invoke-SQL "SELECT name FROM sys.sql_logins WHERE is_policy_checked = 0 AND is_disabled = 0"
    if ($noPwPolicy -and $noPwPolicy.Trim()) {
        Add-Finding -Severity "HIGH" -Category "SQL" `
            -Title "SQL logins without password policy enforcement" `
            -Detail "Logins: $($noPwPolicy -join ', ')" `
            -Remediation "ALTER LOGIN [login] WITH CHECK_POLICY = ON, CHECK_EXPIRATION = ON"
    }

    # Mixed mode authentication
    $authMode = Invoke-SQL "SELECT SERVERPROPERTY('IsIntegratedSecurityOnly')"
    if ($authMode -match "^0") {
        Add-Finding -Severity "MEDIUM" -Category "SQL" `
            -Title "Mixed Mode Authentication enabled (SQL + Windows)" `
            -Detail "SQL logins are permitted in addition to Windows Auth." `
            -Remediation "Use Windows Authentication only unless SQL logins are required. Change via SSMS > Server Properties > Security."
    }

    # xp_cmdshell enabled
    $xpcmd = Invoke-SQL "SELECT value_in_use FROM sys.configurations WHERE name = 'xp_cmdshell'"
    if ($xpcmd -match "^1") {
        Add-Finding -Severity "CRITICAL" -Category "SQL" `
            -Title "xp_cmdshell is ENABLED" `
            -Detail "Allows OS command execution from within SQL Server." `
            -Remediation "EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE;"
    }

    # Ole Automation
    $oleAuto = Invoke-SQL "SELECT value_in_use FROM sys.configurations WHERE name = 'Ole Automation Procedures'"
    if ($oleAuto -match "^1") {
        Add-Finding -Severity "HIGH" -Category "SQL" `
            -Title "Ole Automation Procedures ENABLED" `
            -Detail "Enables COM objects within T-SQL, increasing attack surface." `
            -Remediation "EXEC sp_configure 'Ole Automation Procedures', 0; RECONFIGURE;"
    }

    # Remote admin connections (DAC)
    $dac = Invoke-SQL "SELECT value_in_use FROM sys.configurations WHERE name = 'remote admin connections'"
    if ($dac -match "^1") {
        Add-Finding -Severity "MEDIUM" -Category "SQL" `
            -Title "Remote Dedicated Admin Connection (DAC) is ENABLED" `
            -Detail "DAC remotely exposed can be abused if credentials are compromised." `
            -Remediation "EXEC sp_configure 'remote admin connections', 0; RECONFIGURE;"
    }

    # CLR enabled
    $clr = Invoke-SQL "SELECT value_in_use FROM sys.configurations WHERE name = 'clr enabled'"
    if ($clr -match "^1") {
        Add-Finding -Severity "MEDIUM" -Category "SQL" `
            -Title "CLR Integration is ENABLED" `
            -Detail "Allows .NET assemblies to run inside SQL Server." `
            -Remediation "Disable unless required: EXEC sp_configure 'clr enabled', 0; RECONFIGURE;"
    }

    # Linked servers
    $linked = Invoke-SQL "SELECT name, data_source FROM sys.servers WHERE is_linked = 1"
    if ($linked -and $linked.Trim()) {
        Add-Finding -Severity "MEDIUM" -Category "SQL" `
            -Title "Linked Servers configured" `
            -Detail "Linked servers: $($linked -join ' | ')" `
            -Remediation "Review linked servers; remove unused ones. Ensure they use least-privilege accounts."
    }

    # Sysadmin members
    $sysadmins = Invoke-SQL "SELECT l.name FROM sys.server_role_members m JOIN sys.server_principals l ON l.principal_id = m.member_principal_id WHERE m.role_principal_id = SUSER_ID('sysadmin') AND l.name NOT IN ('sa','NT AUTHORITY\SYSTEM','NT SERVICE\MSSQLSERVER','NT SERVICE\SQLSERVERAGENT')"
    if ($sysadmins -and $sysadmins.Trim()) {
        Add-Finding -Severity "HIGH" -Category "SQL" `
            -Title "Non-standard accounts in sysadmin role" `
            -Detail "Accounts: $($sysadmins -join ', ')" `
            -Remediation "Review and remove unnecessary sysadmin grants."
    }

    # SQL Agent jobs running as sysadmin proxies
    $agentJobs = Invoke-SQL "SELECT j.name FROM msdb.dbo.sysjobs j JOIN msdb.dbo.sysjobsteps s ON j.job_id = s.job_id WHERE s.subsystem = 'CmdExec'"
    if ($agentJobs -and $agentJobs.Trim()) {
        Add-Finding -Severity "MEDIUM" -Category "SQL" `
            -Title "SQL Agent jobs with CmdExec steps found" `
            -Detail "Jobs: $($agentJobs -join ', ')" `
            -Remediation "Review CmdExec jobs; ensure they run under least-privilege proxies."
    }

    # Audit / SQL Server Audit
    $auditEnabled = Invoke-SQL "SELECT COUNT(*) FROM sys.server_audits WHERE is_state_enabled = 1"
    if ($auditEnabled -match "^0") {
        Add-Finding -Severity "MEDIUM" -Category "SQL" `
            -Title "No SQL Server Audits are enabled" `
            -Detail "No server-level auditing detected." `
            -Remediation "Configure SQL Server Audit to log logins, schema changes, and privilege use."
    }

    # Transparent Data Encryption
    $tde = Invoke-SQL "SELECT name FROM sys.databases WHERE is_encrypted = 0 AND name NOT IN ('tempdb','model','msdb','master')"
    if ($tde -and $tde.Trim()) {
        Add-Finding -Severity "MEDIUM" -Category "SQL" `
            -Title "Databases without Transparent Data Encryption (TDE)" `
            -Detail "Unencrypted DBs: $($tde -join ', ')" `
            -Remediation "Enable TDE: CREATE DATABASE ENCRYPTION KEY ... WITH ALGORITHM = AES_256; ALTER DATABASE [db] SET ENCRYPTION ON;"
    }

    # Backup encryption check (recent backups)
    $unencBackup = Invoke-SQL "SELECT TOP 5 database_name, backup_finish_date, key_algorithm FROM msdb.dbo.backupset WHERE key_algorithm IS NULL AND backup_finish_date > DATEADD(DAY,-30,GETDATE()) ORDER BY backup_finish_date DESC"
    if ($unencBackup -and $unencBackup.Trim()) {
        Add-Finding -Severity "MEDIUM" -Category "SQL" `
            -Title "Recent backups taken without encryption" `
            -Detail "Unencrypted recent backups: $($unencBackup -join ' | ')" `
            -Remediation "Use WITH ENCRYPTION in BACKUP DATABASE commands."
    }

    # PUBLIC role permissions on system objects
    $pubPerms = Invoke-SQL "SELECT COUNT(*) FROM sys.database_permissions WHERE grantee_principal_id = DATABASE_PRINCIPAL_ID('public') AND permission_name NOT IN ('CONNECT')"
    if ($pubPerms -and [int]($pubPerms.Trim()) -gt 5) {
        Add-Finding -Severity "MEDIUM" -Category "SQL" `
            -Title "Excessive permissions granted to PUBLIC role" `
            -Detail "$($pubPerms.Trim()) non-CONNECT permissions on PUBLIC." `
            -Remediation "Review and revoke unnecessary grants on PUBLIC role."
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  4. AUTHENTICATION & CREDENTIAL HYGIENE
# ─────────────────────────────────────────────────────────────────────────────
function Test-Authentication {
    Write-Section "4. AUTHENTICATION & CREDENTIALS"

    # Password policy via secpol (local)
    $secedit = secedit /export /cfg "$env:TEMP\secpol_export.cfg" /quiet
    if (Test-Path "$env:TEMP\secpol_export.cfg") {
        $pol = Get-Content "$env:TEMP\secpol_export.cfg"

        $minLen = ($pol | Select-String "MinimumPasswordLength").ToString() -replace '.*=\s*',''
        if ([int]$minLen -lt 12) {
            Add-Finding -Severity "MEDIUM" -Category "Auth" `
                -Title "Minimum password length is $minLen (recommend ≥ 14)" `
                -Detail "Policy: MinimumPasswordLength = $minLen" `
                -Remediation "Increase minimum password length to 14+ via Local/Group Policy."
        }

        $maxAge = ($pol | Select-String "MaximumPasswordAge").ToString() -replace '.*=\s*',''
        if ([int]$maxAge -gt 90 -or [int]$maxAge -eq 0) {
            Add-Finding -Severity "MEDIUM" -Category "Auth" `
                -Title "Maximum password age is $maxAge days (recommend 60–90)" `
                -Detail "Passwords may never expire or expire too infrequently." `
                -Remediation "Set MaximumPasswordAge to 60–90 days."
        }

        $lockout = ($pol | Select-String "LockoutBadCount").ToString() -replace '.*=\s*',''
        if ([int]$lockout -eq 0) {
            Add-Finding -Severity "HIGH" -Category "Auth" `
                -Title "Account lockout is DISABLED (brute-force risk)" `
                -Detail "LockoutBadCount = 0 means unlimited login attempts." `
                -Remediation "Set account lockout threshold to 5–10 attempts."
        }

        Remove-Item "$env:TEMP\secpol_export.cfg" -Force
    }

    # Check if WDigest is enabled (credential caching)
    $wdigest = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -ErrorAction SilentlyContinue
    if ($wdigest.UseLogonCredential -eq 1) {
        Add-Finding -Severity "CRITICAL" -Category "Auth" `
            -Title "WDigest credential caching is ENABLED" `
            -Detail "Plaintext credentials cached in LSASS memory (mimikatz target)." `
            -Remediation "Set HKLM:\...\WDigest UseLogonCredential = 0"
    }

    # LSA Protection
    $lsa = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue
    if ($lsa.RunAsPPL -ne 1) {
        Add-Finding -Severity "HIGH" -Category "Auth" `
            -Title "LSA Protected Process Light (PPL) not enabled" `
            -Detail "LSASS is not running as a protected process." `
            -Remediation "Set HKLM:\SYSTEM\CurrentControlSet\Control\Lsa RunAsPPL = 1 (requires reboot)."
    }

    # Credential Guard (Windows 10/Server 2016+)
    $credGuard = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" -ErrorAction SilentlyContinue
    if ($credGuard.EnableVirtualizationBasedSecurity -ne 1) {
        Add-Finding -Severity "MEDIUM" -Category "Auth" `
            -Title "Credential Guard / VBS may not be enabled" `
            -Detail "Virtualization Based Security not confirmed active." `
            -Remediation "Enable Credential Guard via Device Guard GPO or HVCI settings."
    }

    # Anonymous SID/Name translation
    $anon = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue
    if ($anon.RestrictAnonymous -lt 1) {
        Add-Finding -Severity "MEDIUM" -Category "Auth" `
            -Title "Anonymous access to SAM not fully restricted" `
            -Detail "RestrictAnonymous = $($anon.RestrictAnonymous)" `
            -Remediation "Set RestrictAnonymous = 2 and RestrictAnonymousSAM = 1."
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  5. SERVICES & SOFTWARE
# ─────────────────────────────────────────────────────────────────────────────
function Test-ServicesAndSoftware {
    Write-Section "5. SERVICES & INSTALLED SOFTWARE"

    $cimParams = @{ ComputerName = $TargetServer }
    if ($Credential) { $cimParams.Credential = $Credential }

    # Risky running services
    $riskyServices = @("Telnet","RemoteRegistry","ClipSVC","SNMP","SSDPSRV","upnphost","TapiSrv","Fax","WMPNetworkSvc")
    $services = Get-CimInstance Win32_Service @cimParams | Where-Object { $_.State -eq "Running" }

    foreach ($svc in $services) {
        if ($svc.Name -in $riskyServices) {
            Add-Finding -Severity "MEDIUM" -Category "Services" `
                -Title "Risky service running: $($svc.DisplayName)" `
                -Detail "Service '$($svc.Name)' is currently running." `
                -Remediation "Stop and disable '$($svc.Name)' if not required."
        }
        # Services running as SYSTEM with non-MS binaries
        if ($svc.StartName -eq "LocalSystem" -and $svc.PathName -notmatch "system32|SysWOW64|Program Files\\Microsoft") {
            Add-Finding -Severity "LOW" -Category "Services" `
                -Title "Non-Microsoft service running as SYSTEM: $($svc.Name)" `
                -Detail "Path: $($svc.PathName)" `
                -Remediation "Verify legitimacy; consider running as a dedicated service account."
        }
    }

    # SQL Server service account
    $sqlService = $services | Where-Object { $_.Name -match "MSSQL" }
    foreach ($s in $sqlService) {
        if ($s.StartName -match "LocalSystem|Administrator") {
            Add-Finding -Severity "HIGH" -Category "Services" `
                -Title "SQL Server running as $($s.StartName)" `
                -Detail "Service: $($s.Name)" `
                -Remediation "Run SQL Server under a dedicated low-privilege domain service account (MSA/gMSA preferred)."
        }
    }

    # Installed software – look for EOL or risky software
    $software = Get-CimInstance Win32_Product @cimParams | Select-Object Name, Version
    $eolSoftware = @("Java 7","Java 8","Flash","Silverlight","IE 8","IE 9","IE 10","IE 11","Adobe Reader 9","Adobe Reader X","Python 2")
    foreach ($sw in $software) {
        foreach ($eol in $eolSoftware) {
            if ($sw.Name -match [regex]::Escape($eol)) {
                Add-Finding -Severity "HIGH" -Category "Software" `
                    -Title "EOL / Risky software installed: $($sw.Name)" `
                    -Detail "Version: $($sw.Version)" `
                    -Remediation "Uninstall or upgrade $($sw.Name)."
            }
        }
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  6. FILE SYSTEM & DATA PROTECTION
# ─────────────────────────────────────────────────────────────────────────────
function Test-FileSystemAndData {
    Write-Section "6. FILE SYSTEM & DATA PROTECTION"

    # SQL data/log directories permissions
    $sqlPaths = @(
        "C:\Program Files\Microsoft SQL Server",
        "C:\Program Files (x86)\Microsoft SQL Server"
    )
    foreach ($path in $sqlPaths) {
        if (Test-Path $path) {
            $acl = Get-Acl $path
            $everyoneAccess = $acl.Access | Where-Object { $_.IdentityReference -match "Everyone|Authenticated Users|BUILTIN\\Users" -and $_.FileSystemRights -match "FullControl|Write|Modify" }
            if ($everyoneAccess) {
                Add-Finding -Severity "HIGH" -Category "FileSystem" `
                    -Title "Broad write access on SQL Server directory: $path" `
                    -Detail "Groups with Write/FullControl: $($everyoneAccess.IdentityReference -join ', ')" `
                    -Remediation "Restrict directory permissions to SQL service account and Admins only."
            }
        }
    }

    # Check for world-writable shares
    $shares = Get-SmbShare -ErrorAction SilentlyContinue
    foreach ($share in $shares) {
        $shareAccess = Get-SmbShareAccess $share.Name -ErrorAction SilentlyContinue
        $everyoneShare = $shareAccess | Where-Object { $_.AccountName -match "Everyone" -and $_.AccessRight -eq "Full" }
        if ($everyoneShare) {
            Add-Finding -Severity "HIGH" -Category "FileSystem" `
                -Title "Share '$($share.Name)' has Everyone:Full access" `
                -Detail "Path: $($share.Path)" `
                -Remediation "Remove 'Everyone' from share permissions; use specific groups."
        }
    }

    # BitLocker status on OS drive
    $bl = manage-bde -status C: 2>$null
    if ($bl -match "Protection Off|Fully Decrypted") {
        Add-Finding -Severity "MEDIUM" -Category "FileSystem" `
            -Title "BitLocker disk encryption is OFF on C:" `
            -Detail "The OS drive is not encrypted at rest." `
            -Remediation "Enable BitLocker on the OS volume."
    }

    # Sensitive file patterns (config files with passwords)
    $sensitivePatterns = @("*.config","web.config","app.config","*.ini","*.conf","*.env","*.key","*.pem","*.pfx","id_rsa","*.bak")
    $sensitiveLocations = @("C:\inetpub","C:\Program Files\Microsoft SQL Server\MSSQL*\MSSQL\DATA","C:\Users\Public")
    foreach ($loc in $sensitiveLocations) {
        foreach ($pat in $sensitivePatterns) {
            $found = Get-ChildItem -Path $loc -Filter $pat -Recurse -ErrorAction SilentlyContinue | Select-Object -First 3
            foreach ($f in $found) {
                Add-Finding -Severity "MEDIUM" -Category "FileSystem" `
                    -Title "Potentially sensitive file found: $($f.Name)" `
                    -Detail "Path: $($f.FullName)" `
                    -Remediation "Review file contents; ensure no credentials stored in plaintext."
            }
        }
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  7. WINDOWS UPDATE & PATCH STATUS
# ─────────────────────────────────────────────────────────────────────────────
function Test-PatchStatus {
    Write-Section "7. WINDOWS UPDATE & PATCH STATUS"

    $cimParams = @{ ComputerName = $TargetServer }
    if ($Credential) { $cimParams.Credential = $Credential }

    $hotfixes = Get-HotFix -ComputerName $TargetServer -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending
    if ($hotfixes) {
        $latest = $hotfixes | Select-Object -First 1
        $daysSince = ((Get-Date) - [datetime]$latest.InstalledOn).Days
        Add-Finding -Severity "INFO" -Category "Patching" `
            -Title "Last patch installed: $($latest.HotFixID)" `
            -Detail "Installed on: $($latest.InstalledOn) ($daysSince days ago)"

        if ($daysSince -gt 90) {
            Add-Finding -Severity "HIGH" -Category "Patching" `
                -Title "No patches applied in $daysSince days" `
                -Detail "Last hotfix: $($latest.HotFixID) on $($latest.InstalledOn)" `
                -Remediation "Apply pending Windows updates immediately."
        } elseif ($daysSince -gt 30) {
            Add-Finding -Severity "MEDIUM" -Category "Patching" `
                -Title "Patches are $daysSince days old" `
                -Detail "Last hotfix: $($latest.HotFixID) on $($latest.InstalledOn)" `
                -Remediation "Review and apply pending updates."
        }
    } else {
        Add-Finding -Severity "MEDIUM" -Category "Patching" -Title "Could not retrieve hotfix list" -Detail "Check WMI connectivity."
    }

    # Windows Update service
    $wuSvc = Get-Service -ComputerName $TargetServer wuauserv -ErrorAction SilentlyContinue
    if ($wuSvc -and $wuSvc.StartType -eq "Disabled") {
        Add-Finding -Severity "HIGH" -Category "Patching" `
            -Title "Windows Update service is DISABLED" `
            -Detail "Automatic updates cannot function." `
            -Remediation "Enable and start the wuauserv service."
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  8. ANTIVIRUS & ENDPOINT PROTECTION
# ─────────────────────────────────────────────────────────────────────────────
function Test-EndpointProtection {
    Write-Section "8. ANTIVIRUS & ENDPOINT PROTECTION"

    $cimParams = @{ ComputerName = $TargetServer; Namespace = "root\SecurityCenter2" }
    if ($Credential) { $cimParams.Credential = $Credential }

    $av = Get-CimInstance -ClassName AntiVirusProduct @cimParams -ErrorAction SilentlyContinue
    if ($av) {
        foreach ($product in $av) {
            # productState hex: 0x10 = enabled, 0x00 = disabled; up-to-date: 0x00
            $stateHex = "{0:X}" -f $product.productState
            Add-Finding -Severity "INFO" -Category "Endpoint" `
                -Title "AV Product: $($product.displayName)" `
                -Detail "State code: $stateHex"

            if ($stateHex -match "^0+1[1-9A-F]") {
                Add-Finding -Severity "HIGH" -Category "Endpoint" `
                    -Title "AV definitions may be OUT OF DATE: $($product.displayName)" `
                    -Detail "ProductState = $stateHex" `
                    -Remediation "Update AV definitions immediately."
            }
        }
    } else {
        Add-Finding -Severity "HIGH" -Category "Endpoint" `
            -Title "No AV product detected via SecurityCenter2 WMI" `
            -Detail "Either no AV is installed or this is a Server OS (SecurityCenter2 may not apply)." `
            -Remediation "Install and configure endpoint protection (Windows Defender/Crowdstrike/etc.)."
    }

    # Windows Defender real-time protection
    $defender = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($defender) {
        if (-not $defender.RealTimeProtectionEnabled) {
            Add-Finding -Severity "HIGH" -Category "Endpoint" `
                -Title "Windows Defender Real-Time Protection is DISABLED" `
                -Detail "AMServiceEnabled: $($defender.AMServiceEnabled)" `
                -Remediation "Enable Defender real-time protection: Set-MpPreference -DisableRealtimeMonitoring \$false"
        }
        $defAge = ((Get-Date) - $defender.AntivirusSignatureLastUpdated).Days
        if ($defAge -gt 7) {
            Add-Finding -Severity "MEDIUM" -Category "Endpoint" `
                -Title "Defender signatures are $defAge days old" `
                -Detail "Last updated: $($defender.AntivirusSignatureLastUpdated)" `
                -Remediation "Update Defender signatures: Update-MpSignature"
        }
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  9. TLS / ENCRYPTION IN TRANSIT
# ─────────────────────────────────────────────────────────────────────────────
function Test-TLSConfiguration {
    Write-Section "9. TLS / ENCRYPTION IN TRANSIT"

    # Check for weak SSL/TLS protocols in registry
    $protocols = @("SSL 2.0","SSL 3.0","TLS 1.0","TLS 1.1")
    foreach ($proto in $protocols) {
        $key = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$proto\Server"
        $reg = Get-ItemProperty $key -ErrorAction SilentlyContinue
        if ($reg -and $reg.Enabled -eq 1) {
            $sev = if ($proto -match "SSL") { "CRITICAL" } else { "HIGH" }
            Add-Finding -Severity $sev -Category "TLS" `
                -Title "$proto is ENABLED on the server" `
                -Detail "Registry key: $key (Enabled=1)" `
                -Remediation "Disable $proto via registry or IIS Crypto tool. Only TLS 1.2+ should be enabled."
        }
    }

    # Check SQL Server Force Encryption
    $sqlEncReg = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\MSSQLServer\SuperSocketNetLib" -ErrorAction SilentlyContinue
    if ($sqlEncReg -and $sqlEncReg.ForceEncryption -ne 1) {
        Add-Finding -Severity "HIGH" -Category "TLS" `
            -Title "SQL Server 'Force Encryption' is NOT enabled" `
            -Detail "Connections to SQL Server may be unencrypted." `
            -Remediation "Enable 'Force Encryption' in SQL Server Configuration Manager > SQL Server Network Configuration."
    }

    # Weak ciphers
    $weakCiphers = @("RC4 128/128","RC4 64/64","RC4 40/128","DES 56/56","NULL","Triple DES 168")
    foreach ($cipher in $weakCiphers) {
        $cipherKey = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\$cipher"
        $reg = Get-ItemProperty $cipherKey -ErrorAction SilentlyContinue
        if ($reg -and $reg.Enabled -ne 0) {
            Add-Finding -Severity "HIGH" -Category "TLS" `
                -Title "Weak cipher '$cipher' may be enabled" `
                -Detail "Cipher suite registry: $cipherKey" `
                -Remediation "Disable $cipher via SCHANNEL registry or IIS Crypto tool."
        }
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  10. EVENT LOG & MONITORING
# ─────────────────────────────────────────────────────────────────────────────
function Test-EventLogMonitoring {
    Write-Section "10. EVENT LOG & MONITORING"

    # Check log sizes
    $logs = @("Security","System","Application")
    foreach ($log in $logs) {
        $evtLog = Get-EventLog -List | Where-Object { $_.Log -eq $log }
        if ($evtLog -and $evtLog.MaximumKilobytes -lt 102400) {
            Add-Finding -Severity "LOW" -Category "Logging" `
                -Title "Event log '$log' max size is only $($evtLog.MaximumKilobytes) KB" `
                -Detail "Small log sizes cause events to be overwritten quickly." `
                -Remediation "Increase $log log size to at least 100 MB (102400 KB)."
        }
    }

    # Recent failed logins (Event ID 4625)
    $failedLogins = Get-WinEvent -FilterHashtable @{
        LogName   = "Security"
        Id        = 4625
        StartTime = (Get-Date).AddHours(-24)
    } -MaxEvents 100 -ErrorAction SilentlyContinue

    if ($failedLogins.Count -gt 50) {
        Add-Finding -Severity "HIGH" -Category "Logging" `
            -Title "Brute-force indicator: $($failedLogins.Count) failed logins in last 24 hours" `
            -Detail "Event ID 4625 count: $($failedLogins.Count)" `
            -Remediation "Investigate source IPs; consider blocking and enabling account lockout."
    }

    # Cleared security log (Event ID 1102)
    $clearedLog = Get-WinEvent -FilterHashtable @{
        LogName   = "Security"
        Id        = 1102
        StartTime = (Get-Date).AddDays(-30)
    } -MaxEvents 5 -ErrorAction SilentlyContinue

    if ($clearedLog) {
        Add-Finding -Severity "HIGH" -Category "Logging" `
            -Title "Security Event Log was CLEARED in the past 30 days" `
            -Detail "Times: $($clearedLog.TimeCreated -join ', ')" `
            -Remediation "Investigate who cleared the log. Forward logs to a SIEM to prevent tampering."
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  HTML REPORT GENERATION
# ─────────────────────────────────────────────────────────────────────────────
function Export-HTMLReport {
    $counts = @{
        CRITICAL = ($Script:Findings | Where-Object Severity -eq "CRITICAL").Count
        HIGH     = ($Script:Findings | Where-Object Severity -eq "HIGH").Count
        MEDIUM   = ($Script:Findings | Where-Object Severity -eq "MEDIUM").Count
        LOW      = ($Script:Findings | Where-Object Severity -eq "LOW").Count
        INFO     = ($Script:Findings | Where-Object Severity -eq "INFO").Count
    }

    $rows = foreach ($f in $Script:Findings) {
        $color = switch ($f.Severity) {
            "CRITICAL" { "#c0392b" }
            "HIGH"     { "#e67e22" }
            "MEDIUM"   { "#f1c40f" }
            "LOW"      { "#2980b9" }
            default    { "#7f8c8d" }
        }
        @"
        <tr>
            <td><span class="badge" style="background:$color">$($f.Severity)</span></td>
            <td>$($f.Category)</td>
            <td><strong>$($f.Title)</strong></td>
            <td>$($f.Detail)</td>
            <td>$($f.Remediation)</td>
        </tr>
"@
    }

    $duration = [math]::Round(((Get-Date) - $Script:StartTime).TotalSeconds, 1)

    $html = @"
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>DB Security Audit — $TargetServer</title>
<style>
  body { font-family: Consolas,'Courier New',monospace; background:#0d1117; color:#c9d1d9; margin:0; padding:20px; }
  h1   { color:#58a6ff; border-bottom:1px solid #30363d; padding-bottom:10px; }
  h2   { color:#8b949e; font-size:.9em; font-weight:normal; margin-top:0; }
  .summary { display:flex; gap:16px; flex-wrap:wrap; margin:20px 0; }
  .card { border-radius:8px; padding:16px 24px; min-width:120px; text-align:center; }
  .card .num { font-size:2em; font-weight:bold; }
  .card .lbl { font-size:.75em; text-transform:uppercase; letter-spacing:1px; margin-top:4px; }
  table { width:100%; border-collapse:collapse; font-size:.85em; }
  th    { background:#161b22; color:#8b949e; text-align:left; padding:10px 12px; border-bottom:2px solid #30363d; }
  td    { padding:9px 12px; border-bottom:1px solid #21262d; vertical-align:top; max-width:300px; word-break:break-word; }
  tr:hover td { background:#161b22; }
  .badge { color:#fff; padding:2px 8px; border-radius:12px; font-size:.78em; font-weight:bold; white-space:nowrap; }
  .meta  { color:#8b949e; font-size:.8em; margin-bottom:20px; }
</style>
</head>
<body>
<h1>&#x1F512; Database Server Security Audit Report</h1>
<h2>Target: <strong style="color:#58a6ff">$TargetServer</strong> &nbsp;|&nbsp; SQL Instance: <strong style="color:#58a6ff">$SQLInstance</strong></h2>
<p class="meta">Generated: $(Get-Date -f 'yyyy-MM-dd HH:mm:ss') &nbsp;|&nbsp; Scan Duration: ${duration}s &nbsp;|&nbsp; Total Findings: $($Script:Findings.Count)</p>
<div class="summary">
  <div class="card" style="background:#922b21"><div class="num">$($counts.CRITICAL)</div><div class="lbl">Critical</div></div>
  <div class="card" style="background:#7d4e00"><div class="num">$($counts.HIGH)</div><div class="lbl">High</div></div>
  <div class="card" style="background:#5d4037"><div class="num">$($counts.MEDIUM)</div><div class="lbl">Medium</div></div>
  <div class="card" style="background:#1a3a5c"><div class="num">$($counts.LOW)</div><div class="lbl">Low</div></div>
  <div class="card" style="background:#1b2631"><div class="num">$($counts.INFO)</div><div class="lbl">Info</div></div>
</div>
<table>
<thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Detail</th><th>Remediation</th></tr></thead>
<tbody>
$($rows -join "`n")
</tbody>
</table>
</body>
</html>
"@

    $html | Out-File -FilePath $ReportFile -Encoding UTF8
}

# ─────────────────────────────────────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────────────────────────────────────
Write-Host @"

  ██████╗ ██████╗     ██████╗ ██████╗     █████╗ ██╗   ██╗██████╗ ██╗████████╗
  ██╔══██╗██╔══██╗    ██╔══██╗██╔══██╗   ██╔══██╗██║   ██║██╔══██╗██║╚══██╔══╝
  ██║  ██║██████╔╝    ██████╔╝██████╔╝   ███████║██║   ██║██║  ██║██║   ██║   
  ██║  ██║██╔══██╗    ██╔══██╗██╔══██╗   ██╔══██║██║   ██║██║  ██║██║   ██║   
  ██████╔╝██████╔╝    ██║  ██║██████╔╝   ██║  ██║╚██████╔╝██████╔╝██║   ██║   
  ╚═════╝ ╚═════╝     ╚═╝  ╚═╝╚═════╝    ╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝   ╚═╝   

  Database Security Assessment Tool  |  Target: $TargetServer
  ONLY USE ON SYSTEMS YOU OWN OR HAVE WRITTEN AUTHORIZATION TO TEST
"@ -ForegroundColor DarkCyan

Test-NetworkExposure
Test-OSHardening
Test-SQLServerConfig
Test-Authentication
Test-ServicesAndSoftware
Test-FileSystemAndData
Test-PatchStatus
Test-EndpointProtection
Test-TLSConfiguration
Test-EventLogMonitoring

Write-Section "SCAN COMPLETE"

$crit = ($Script:Findings | Where-Object Severity -eq "CRITICAL").Count
$high = ($Script:Findings | Where-Object Severity -eq "HIGH").Count

Write-Host "`n  Total Findings : $($Script:Findings.Count)" -ForegroundColor White
Write-Host "  Critical       : $crit" -ForegroundColor Magenta
Write-Host "  High           : $high" -ForegroundColor Red
Write-Host "  Medium         : $(($Script:Findings|Where-Object Severity -eq 'MEDIUM').Count)" -ForegroundColor Yellow
Write-Host "  Low / Info     : $(($Script:Findings|Where-Object {$_.Severity -in 'LOW','INFO'}).Count)" -ForegroundColor Cyan

Export-HTMLReport
Write-Host "`n  HTML Report saved to: $ReportFile`n" -ForegroundColor Green
