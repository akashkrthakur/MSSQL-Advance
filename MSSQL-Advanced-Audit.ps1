<#
.SYNOPSIS
    Advanced Microsoft SQL Server Security Audit Script

.DESCRIPTION
    Performs safe MSSQL security checks for authorized VAPT/internal audit.
    Does NOT brute-force, exploit, enable xp_cmdshell, dump sensitive data, or modify SQL Server.

.USAGE
    powershell -ExecutionPolicy Bypass -File .\MSSQL-Advanced-Audit.ps1
    powershell -ExecutionPolicy Bypass -File .\MSSQL-Advanced-Audit.ps1 -Server "192.168.1.10"
    powershell -ExecutionPolicy Bypass -File .\MSSQL-Advanced-Audit.ps1 -Server "SERVER01\SQLEXPRESS"
#>

param(
    [string]$Server = "localhost",
    [string]$OutputDir = ".\MSSQL_Audit_Output"
)

$TimeStamp = Get-Date -Format "yyyyMMdd_HHmmss"
$ReportFile = Join-Path $OutputDir "MSSQL_Audit_Report_$TimeStamp.txt"
$JsonFile   = Join-Path $OutputDir "MSSQL_Audit_Result_$TimeStamp.json"

$Global:Results = [ordered]@{
    TargetServer              = $Server
    ScanTime                  = Get-Date
    HostInformation           = @{}
    SQLServices               = @()
    ListeningPorts            = @()
    Connectivity              = @{}
    ServerInformation         = @{}
    SecurityConfiguration     = @()
    Databases                 = @()
    Logins                    = @()
    SysadminAccounts          = @()
    LinkedServers             = @()
    SQLAgentJobs              = @()
    DatabaseOwners            = @()
    TrustworthyDatabases      = @()
    GuestAccess               = @()
    SensitiveColumns          = @()
    BackupHistory             = @()
    PublicRolePermissions     = @()
    EncryptionStatus          = @()
    Findings                  = @()
}

function Write-Section {
    param([string]$Title)
    Write-Host "`n============================================================" -ForegroundColor Cyan
    Write-Host " $Title" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
    Add-Content -Path $ReportFile -Value "`n============================================================"
    Add-Content -Path $ReportFile -Value " $Title"
    Add-Content -Path $ReportFile -Value "============================================================"
}

function Write-Info {
    param([string]$Message)
    Write-Host "[INFO] $Message" -ForegroundColor Gray
    Add-Content -Path $ReportFile -Value "[INFO] $Message"
}

function Write-Good {
    param([string]$Message)
    Write-Host "[OK] $Message" -ForegroundColor Green
    Add-Content -Path $ReportFile -Value "[OK] $Message"
}

function Write-Warn {
    param([string]$Message)
    Write-Host "[WARNING] $Message" -ForegroundColor Yellow
    Add-Content -Path $ReportFile -Value "[WARNING] $Message"
    $Global:Results.Findings += [ordered]@{
        Severity = "Medium"
        Finding  = $Message
    }
}

function Write-Critical {
    param([string]$Message)
    Write-Host "[CRITICAL] $Message" -ForegroundColor Red
    Add-Content -Path $ReportFile -Value "[CRITICAL] $Message"
    $Global:Results.Findings += [ordered]@{
        Severity = "Critical"
        Finding  = $Message
    }
}

function Add-Finding {
    param(
        [string]$Severity,
        [string]$Finding
    )
    $Global:Results.Findings += [ordered]@{
        Severity = $Severity
        Finding  = $Finding
    }
}

function Invoke-SqlQuery {
    param(
        [string]$Query,
        [string]$Database = "master"
    )

    try {
        $ConnectionString = "Server=$Server;Database=$Database;Integrated Security=True;Connection Timeout=5;"
        $Connection = New-Object System.Data.SqlClient.SqlConnection
        $Connection.ConnectionString = $ConnectionString
        $Connection.Open()

        $Command = $Connection.CreateCommand()
        $Command.CommandText = $Query
        $Command.CommandTimeout = 15

        $Adapter = New-Object System.Data.SqlClient.SqlDataAdapter $Command
        $DataSet = New-Object System.Data.DataSet
        [void]$Adapter.Fill($DataSet)

        $Connection.Close()

        if ($DataSet.Tables.Count -gt 0) {
            return $DataSet.Tables[0]
        }
        else {
            return $null
        }
    }
    catch {
        Write-Info "SQL query failed on database [$Database]: $($_.Exception.Message)"
        return $null
    }
}

if (!(Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir | Out-Null
}

New-Item -ItemType File -Path $ReportFile -Force | Out-Null

Write-Host "`nAdvanced MSSQL Security Audit Started" -ForegroundColor Cyan
Write-Host "Target: $Server" -ForegroundColor Cyan
Write-Host "Output: $OutputDir" -ForegroundColor Cyan

Add-Content -Path $ReportFile -Value "Advanced MSSQL Security Audit Report"
Add-Content -Path $ReportFile -Value "Target Server: $Server"
Add-Content -Path $ReportFile -Value "Scan Time: $(Get-Date)"

Write-Section "1. Host Information"

try {
    $ComputerInfo = Get-CimInstance Win32_OperatingSystem

    $HostInfo = [ordered]@{
        ComputerName = $env:COMPUTERNAME
        OSName       = $ComputerInfo.Caption
        OSVersion    = $ComputerInfo.Version
        Architecture = $ComputerInfo.OSArchitecture
        LastBootTime = $ComputerInfo.LastBootUpTime
        CurrentUser  = "$env:USERDOMAIN\$env:USERNAME"
    }

    $Global:Results.HostInformation = $HostInfo

    $HostInfo.GetEnumerator() | ForEach-Object {
        Write-Info "$($_.Key): $($_.Value)"
    }
}
catch {
    Write-Warn "Could not collect host information."
}

Write-Section "2. SQL Server Services"

try {
    $Services = Get-Service | Where-Object {
        $_.Name -match "SQL|MSSQL|SQLSERVERAGENT"
    }

    if ($Services) {
        foreach ($Svc in $Services) {
            $Obj = [ordered]@{
                Name        = $Svc.Name
                DisplayName = $Svc.DisplayName
                Status      = $Svc.Status.ToString()
            }

            $Global:Results.SQLServices += $Obj

            Write-Info "Service: $($Svc.Name) | Display: $($Svc.DisplayName) | Status: $($Svc.Status)"

            if ($Svc.Status -eq "Running") {
                Write-Good "SQL-related service running: $($Svc.Name)"
            }
        }
    }
    else {
        Write-Warn "No SQL-related services found locally."
    }
}
catch {
    Write-Warn "Failed to enumerate SQL services."
}

Write-Section "3. Listening Ports"

try {
    $Ports = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object {
            $_.LocalPort -in @(1433,1434,2382,2383,4022) -or $_.OwningProcess -ne 0
        }

    foreach ($Port in $Ports) {
        $ProcessName = "Unknown"

        try {
            $ProcessName = (Get-Process -Id $Port.OwningProcess -ErrorAction SilentlyContinue).ProcessName
        }
        catch {}

        if ($ProcessName -match "sql|sqlservr") {
            $Obj = [ordered]@{
                LocalAddress = $Port.LocalAddress
                LocalPort    = $Port.LocalPort
                ProcessId    = $Port.OwningProcess
                ProcessName  = $ProcessName
            }

            $Global:Results.ListeningPorts += $Obj

            Write-Info "SQL Port: $($Port.LocalAddress):$($Port.LocalPort) | PID: $($Port.OwningProcess) | Process: $ProcessName"
        }
    }

    $SqlPort1433 = $Global:Results.ListeningPorts | Where-Object { $_.LocalPort -eq 1433 }

    if ($SqlPort1433) {
        Write-Warn "MSSQL default port 1433 is listening. Confirm firewall exposure and access control."
    }
    else {
        Write-Good "Default MSSQL port 1433 not detected locally as listening."
    }
}
catch {
    Write-Warn "Could not enumerate listening ports. Try running PowerShell as Administrator."
}

Write-Section "4. SQL Connectivity Test"

try {
    $TestQuery = "SELECT @@VERSION AS SQLVersion;"
    $VersionResult = Invoke-SqlQuery -Query $TestQuery

    if ($VersionResult -and $VersionResult.Rows.Count -gt 0) {
        $SQLVersion = $VersionResult.Rows[0]["SQLVersion"]

        $Global:Results.Connectivity = [ordered]@{
            Connected            = $true
            AuthenticationMethod = "Windows Integrated Authentication"
            SQLVersion           = $SQLVersion
        }

        Write-Good "Connected to SQL Server using Windows Authentication."
        Write-Info "SQL Version: $SQLVersion"
    }
    else {
        $Global:Results.Connectivity = [ordered]@{
            Connected = $false
        }

        Write-Critical "Could not connect to MSSQL using Windows Authentication."
    }
}
catch {
    Write-Critical "SQL connectivity failed: $($_.Exception.Message)"
}

if ($Global:Results.Connectivity.Connected -ne $true) {
    Write-Section "Scan Stopped"
    Write-Critical "Cannot continue SQL-level checks without database connectivity."
    $Global:Results | ConvertTo-Json -Depth 10 | Out-File $JsonFile -Encoding UTF8
    exit
}

Write-Section "5. SQL Server Information"

$ServerInfoQuery = @"
SELECT
    SERVERPROPERTY('MachineName') AS MachineName,
    SERVERPROPERTY('ServerName') AS ServerName,
    SERVERPROPERTY('InstanceName') AS InstanceName,
    SERVERPROPERTY('Edition') AS Edition,
    SERVERPROPERTY('ProductVersion') AS ProductVersion,
    SERVERPROPERTY('ProductLevel') AS ProductLevel,
    SERVERPROPERTY('EngineEdition') AS EngineEdition,
    SERVERPROPERTY('IsClustered') AS IsClustered,
    SERVERPROPERTY('IsIntegratedSecurityOnly') AS IsWindowsAuthOnly;
"@

$ServerInfo = Invoke-SqlQuery -Query $ServerInfoQuery

if ($ServerInfo) {
    foreach ($Col in $ServerInfo.Columns) {
        $Value = $ServerInfo.Rows[0][$Col.ColumnName]
        $Global:Results.ServerInformation[$Col.ColumnName] = $Value
        Write-Info "$($Col.ColumnName): $Value"
    }

    if ($ServerInfo.Rows[0]["IsWindowsAuthOnly"] -eq 0) {
        Write-Warn "SQL Server is using Mixed Mode Authentication. Review SQL logins and password policy enforcement."
    }
    else {
        Write-Good "SQL Server is using Windows-only Authentication."
    }
}

Write-Section "6. SQL Security Configuration"

$ConfigQuery = @"
SELECT
    name,
    value_in_use,
    description
FROM sys.configurations
WHERE name IN (
    'xp_cmdshell',
    'Ole Automation Procedures',
    'clr enabled',
    'Ad Hoc Distributed Queries',
    'remote access',
    'remote admin connections',
    'cross db ownership chaining',
    'Database Mail XPs',
    'Agent XPs'
)
ORDER BY name;
"@

$Configs = Invoke-SqlQuery -Query $ConfigQuery

if ($Configs) {
    foreach ($Row in $Configs.Rows) {
        $Obj = [ordered]@{
            Name        = $Row["name"]
            ValueInUse  = $Row["value_in_use"]
            Description = $Row["description"]
        }

        $Global:Results.SecurityConfiguration += $Obj

        Write-Info "$($Row["name"]) = $($Row["value_in_use"])"

        switch ($Row["name"]) {
            "xp_cmdshell" {
                if ($Row["value_in_use"] -eq 1) {
                    Write-Critical "xp_cmdshell is enabled. This can allow OS command execution from SQL Server."
                }
            }
            "Ole Automation Procedures" {
                if ($Row["value_in_use"] -eq 1) {
                    Write-Critical "OLE Automation Procedures are enabled. This increases attack surface."
                }
            }
            "Ad Hoc Distributed Queries" {
                if ($Row["value_in_use"] -eq 1) {
                    Write-Warn "Ad Hoc Distributed Queries are enabled. Review necessity."
                }
            }
            "clr enabled" {
                if ($Row["value_in_use"] -eq 1) {
                    Write-Warn "CLR integration is enabled. Review assemblies and permissions."
                }
            }
            "cross db ownership chaining" {
                if ($Row["value_in_use"] -eq 1) {
                    Write-Warn "Cross-database ownership chaining is enabled."
                }
            }
            "remote admin connections" {
                if ($Row["value_in_use"] -eq 1) {
                    Write-Warn "Remote admin connections are enabled."
                }
            }
        }
    }
}

Write-Section "7. Database Enumeration"

$DatabaseQuery = @"
SELECT
    name,
    database_id,
    create_date,
    compatibility_level,
    state_desc,
    recovery_model_desc,
    user_access_desc,
    is_read_only,
    is_trustworthy_on,
    is_db_chaining_on,
    is_encrypted
FROM sys.databases
ORDER BY name;
"@

$Databases = Invoke-SqlQuery -Query $DatabaseQuery

if ($Databases) {
    foreach ($Row in $Databases.Rows) {
        $Obj = [ordered]@{
            Name               = $Row["name"]
            DatabaseId         = $Row["database_id"]
            CreateDate         = $Row["create_date"]
            CompatibilityLevel = $Row["compatibility_level"]
            State              = $Row["state_desc"]
            RecoveryModel      = $Row["recovery_model_desc"]
            UserAccess         = $Row["user_access_desc"]
            IsReadOnly         = $Row["is_read_only"]
            IsTrustworthy      = $Row["is_trustworthy_on"]
            IsDBChainingOn     = $Row["is_db_chaining_on"]
            IsEncrypted        = $Row["is_encrypted"]
        }

        $Global:Results.Databases += $Obj

        Write-Info "DB: $($Row["name"]) | State: $($Row["state_desc"]) | Recovery: $($Row["recovery_model_desc"]) | Encrypted: $($Row["is_encrypted"])"

        if ($Row["is_trustworthy_on"] -eq 1 -and $Row["name"] -notin @("msdb")) {
            Write-Critical "Database [$($Row["name"])] has TRUSTWORTHY enabled."
        }

        if ($Row["is_db_chaining_on"] -eq 1) {
            Write-Warn "Database [$($Row["name"])] has DB chaining enabled."
        }

        if ($Row["is_encrypted"] -eq 0 -and $Row["name"] -notin @("master","model","msdb","tempdb")) {
            Write-Warn "Database [$($Row["name"])] is not encrypted with TDE."
        }
    }
}

Write-Section "8. SQL Logins and Password Policy"

$LoginQuery = @"
SELECT
    name,
    type_desc,
    is_disabled,
    create_date,
    modify_date,
    default_database_name,
    is_policy_checked,
    is_expiration_checked
FROM sys.sql_logins
ORDER BY name;
"@

$Logins = Invoke-SqlQuery -Query $LoginQuery

if ($Logins) {
    foreach ($Row in $Logins.Rows) {
        $Obj = [ordered]@{
            Name                = $Row["name"]
            Type                = $Row["type_desc"]
            IsDisabled          = $Row["is_disabled"]
            DefaultDatabase     = $Row["default_database_name"]
            IsPolicyChecked     = $Row["is_policy_checked"]
            IsExpirationChecked = $Row["is_expiration_checked"]
            CreateDate          = $Row["create_date"]
            ModifyDate          = $Row["modify_date"]
        }

        $Global:Results.Logins += $Obj

        Write-Info "Login: $($Row["name"]) | Disabled: $($Row["is_disabled"]) | Policy: $($Row["is_policy_checked"]) | Expiry: $($Row["is_expiration_checked"])"

        if ($Row["name"] -eq "sa" -and $Row["is_disabled"] -eq 0) {
            Write-Critical "The built-in sa account is enabled."
        }

        if ($Row["is_policy_checked"] -eq 0 -and $Row["is_disabled"] -eq 0) {
            Write-Warn "Login [$($Row["name"])] does not enforce password policy."
        }

        if ($Row["is_expiration_checked"] -eq 0 -and $Row["is_disabled"] -eq 0) {
            Write-Warn "Login [$($Row["name"])] does not enforce password expiration."
        }
    }
}
else {
    Write-Info "Could not enumerate SQL logins or no SQL logins found."
}

Write-Section "9. Sysadmin Accounts"

$SysadminQuery = @"
SELECT
    sp.name AS LoginName,
    sp.type_desc AS LoginType,
    sp.is_disabled,
    sp.create_date,
    sp.modify_date
FROM sys.server_role_members srm
JOIN sys.server_principals rp
    ON srm.role_principal_id = rp.principal_id
JOIN sys.server_principals sp
    ON srm.member_principal_id = sp.principal_id
WHERE rp.name = 'sysadmin'
ORDER BY sp.name;
"@

$Sysadmins = Invoke-SqlQuery -Query $SysadminQuery

if ($Sysadmins) {
    foreach ($Row in $Sysadmins.Rows) {
        $Obj = [ordered]@{
            LoginName  = $Row["LoginName"]
            LoginType  = $Row["LoginType"]
            IsDisabled = $Row["is_disabled"]
            CreateDate = $Row["create_date"]
            ModifyDate = $Row["modify_date"]
        }

        $Global:Results.SysadminAccounts += $Obj

        Write-Info "Sysadmin: $($Row["LoginName"]) | Type: $($Row["LoginType"]) | Disabled: $($Row["is_disabled"])"
    }

    if ($Sysadmins.Rows.Count -gt 5) {
        Write-Warn "More than 5 sysadmin accounts found. Review excessive privileged access."
    }
}
else {
    Write-Info "Could not enumerate sysadmin accounts."
}

Write-Section "10. Linked Servers"

$LinkedServerQuery = @"
SELECT
    name,
    product,
    provider,
    data_source,
    is_linked,
    is_remote_login_enabled,
    is_rpc_out_enabled,
    is_data_access_enabled
FROM sys.servers
WHERE is_linked = 1;
"@

$LinkedServers = Invoke-SqlQuery -Query $LinkedServerQuery

if ($LinkedServers -and $LinkedServers.Rows.Count -gt 0) {
    foreach ($Row in $LinkedServers.Rows) {
        $Obj = [ordered]@{
            Name                 = $Row["name"]
            Product              = $Row["product"]
            Provider             = $Row["provider"]
            DataSource           = $Row["data_source"]
            RemoteLoginEnabled   = $Row["is_remote_login_enabled"]
            RPCOutEnabled        = $Row["is_rpc_out_enabled"]
            DataAccessEnabled    = $Row["is_data_access_enabled"]
        }

        $Global:Results.LinkedServers += $Obj

        Write-Info "Linked Server: $($Row["name"]) | Data Source: $($Row["data_source"]) | RPC Out: $($Row["is_rpc_out_enabled"])"

        if ($Row["is_rpc_out_enabled"] -eq 1) {
            Write-Warn "Linked server [$($Row["name"])] has RPC Out enabled. Review lateral movement risk."
        }
    }
}
else {
    Write-Good "No linked servers found."
}

Write-Section "11. SQL Agent Jobs"

$JobQuery = @"
SELECT
    j.name AS JobName,
    j.enabled,
    j.description,
    SUSER_SNAME(j.owner_sid) AS OwnerName,
    j.date_created,
    j.date_modified
FROM msdb.dbo.sysjobs j
ORDER BY j.name;
"@

$Jobs = Invoke-SqlQuery -Query $JobQuery -Database "msdb"

if ($Jobs -and $Jobs.Rows.Count -gt 0) {
    foreach ($Row in $Jobs.Rows) {
        $Obj = [ordered]@{
            JobName      = $Row["JobName"]
            Enabled      = $Row["enabled"]
            OwnerName    = $Row["OwnerName"]
            Description  = $Row["description"]
            DateCreated  = $Row["date_created"]
            DateModified = $Row["date_modified"]
        }

        $Global:Results.SQLAgentJobs += $Obj

        Write-Info "Job: $($Row["JobName"]) | Enabled: $($Row["enabled"]) | Owner: $($Row["OwnerName"])"

        if ($Row["OwnerName"] -match "sa") {
            Write-Warn "SQL Agent Job [$($Row["JobName"])] is owned by sa. Review ownership."
        }
    }
}
else {
    Write-Info "No SQL Agent jobs found or insufficient permission."
}

Write-Section "12. Database Owners"

$OwnerQuery = @"
SELECT
    d.name AS DatabaseName,
    SUSER_SNAME(d.owner_sid) AS OwnerName,
    d.is_trustworthy_on,
    d.is_db_chaining_on
FROM sys.databases d
ORDER BY d.name;
"@

$Owners = Invoke-SqlQuery -Query $OwnerQuery

if ($Owners) {
    foreach ($Row in $Owners.Rows) {
        $Obj = [ordered]@{
            DatabaseName   = $Row["DatabaseName"]
            OwnerName      = $Row["OwnerName"]
            IsTrustworthy  = $Row["is_trustworthy_on"]
            IsDBChainingOn = $Row["is_db_chaining_on"]
        }

        $Global:Results.DatabaseOwners += $Obj

        Write-Info "DB: $($Row["DatabaseName"]) | Owner: $($Row["OwnerName"])"

        if ($Row["OwnerName"] -eq "sa" -and $Row["DatabaseName"] -notin @("master","model","msdb","tempdb")) {
            Write-Warn "Database [$($Row["DatabaseName"])] is owned by sa. Review ownership model."
        }
    }
}

Write-Section "13. TRUSTWORTHY Database Check"

$TrustworthyQuery = @"
SELECT
    name,
    is_trustworthy_on,
    SUSER_SNAME(owner_sid) AS OwnerName
FROM sys.databases
WHERE is_trustworthy_on = 1;
"@

$Trustworthy = Invoke-SqlQuery -Query $TrustworthyQuery

if ($Trustworthy -and $Trustworthy.Rows.Count -gt 0) {
    foreach ($Row in $Trustworthy.Rows) {
        $Obj = [ordered]@{
            DatabaseName  = $Row["name"]
            Trustworthy   = $Row["is_trustworthy_on"]
            OwnerName     = $Row["OwnerName"]
        }

        $Global:Results.TrustworthyDatabases += $Obj
        Write-Critical "Database [$($Row["name"])] has TRUSTWORTHY enabled. Owner: $($Row["OwnerName"])"
    }
}
else {
    Write-Good "No TRUSTWORTHY databases found."
}

Write-Section "14. Guest User Access Check"

if ($Databases) {
    foreach ($Db in $Databases.Rows) {
        $DbName = $Db["name"]

        if ($DbName -in @("master","tempdb")) {
            continue
        }

        $GuestQuery = @"
SELECT
    DB_NAME() AS DatabaseName,
    name,
    type_desc,
    authentication_type_desc
FROM sys.database_principals
WHERE name = 'guest'
AND hasdbaccess = 1;
"@

        $GuestResult = Invoke-SqlQuery -Query $GuestQuery -Database $DbName

        if ($GuestResult -and $GuestResult.Rows.Count -gt 0) {
            foreach ($Row in $GuestResult.Rows) {
                $Obj = [ordered]@{
                    DatabaseName = $DbName
                    UserName     = $Row["name"]
                    Type         = $Row["type_desc"]
                }

                $Global:Results.GuestAccess += $Obj
                Write-Warn "Guest user has access in database [$DbName]."
            }
        }
    }
}

Write-Section "15. Sensitive Column Name Discovery"

$SensitivePatterns = @(
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "accesskey",
    "privatekey",
    "credit",
    "card",
    "cvv",
    "ssn",
    "aadhaar",
    "pan",
    "mobile",
    "email"
)

if ($Databases) {
    foreach ($Db in $Databases.Rows) {
        $DbName = $Db["name"]

        if ($DbName -in @("master","model","msdb","tempdb")) {
            continue
        }

        $PatternCondition = ($SensitivePatterns | ForEach-Object {
            "LOWER(c.name) LIKE '%$_%'"
        }) -join " OR "

        $SensitiveQuery = @"
SELECT
    DB_NAME() AS DatabaseName,
    s.name AS SchemaName,
    t.name AS TableName,
    c.name AS ColumnName,
    ty.name AS DataType
FROM sys.columns c
JOIN sys.tables t
    ON c.object_id = t.object_id
JOIN sys.schemas s
    ON t.schema_id = s.schema_id
JOIN sys.types ty
    ON c.user_type_id = ty.user_type_id
WHERE $PatternCondition
ORDER BY s.name, t.name, c.name;
"@

        $SensitiveResult = Invoke-SqlQuery -Query $SensitiveQuery -Database $DbName

        if ($SensitiveResult -and $SensitiveResult.Rows.Count -gt 0) {
            foreach ($Row in $SensitiveResult.Rows) {
                $Obj = [ordered]@{
                    DatabaseName = $DbName
                    SchemaName   = $Row["SchemaName"]
                    TableName    = $Row["TableName"]
                    ColumnName   = $Row["ColumnName"]
                    DataType     = $Row["DataType"]
                }

                $Global:Results.SensitiveColumns += $Obj
                Write-Warn "Sensitive-looking column found: [$DbName].[$($Row["SchemaName"])].[$($Row["TableName"])].[$($Row["ColumnName"])]"
            }
        }
    }
}

Write-Section "16. Backup History"

$BackupQuery = @"
SELECT TOP 50
    database_name,
    backup_start_date,
    backup_finish_date,
    type,
    physical_device_name
FROM msdb.dbo.backupset bs
JOIN msdb.dbo.backupmediafamily bmf
    ON bs.media_set_id = bmf.media_set_id
ORDER BY backup_finish_date DESC;
"@

$Backups = Invoke-SqlQuery -Query $BackupQuery -Database "msdb"

if ($Backups -and $Backups.Rows.Count -gt 0) {
    foreach ($Row in $Backups.Rows) {
        $Obj = [ordered]@{
            DatabaseName     = $Row["database_name"]
            BackupStartDate  = $Row["backup_start_date"]
            BackupFinishDate = $Row["backup_finish_date"]
            BackupType       = $Row["type"]
            PhysicalDevice   = $Row["physical_device_name"]
        }

        $Global:Results.BackupHistory += $Obj
        Write-Info "Backup: $($Row["database_name"]) | Finish: $($Row["backup_finish_date"]) | Path: $($Row["physical_device_name"])"
    }
}
else {
    Write-Warn "No backup history found or insufficient permission. Confirm backup strategy."
}

Write-Section "17. Public Role Permissions"

$PublicPermQuery = @"
SELECT
    pr.name AS PrincipalName,
    pe.permission_name,
    pe.state_desc,
    OBJECT_NAME(pe.major_id) AS ObjectName
FROM sys.server_permissions pe
JOIN sys.server_principals pr
    ON pe.grantee_principal_id = pr.principal_id
WHERE pr.name = 'public'
ORDER BY pe.permission_name;
"@

$PublicPerms = Invoke-SqlQuery -Query $PublicPermQuery

if ($PublicPerms -and $PublicPerms.Rows.Count -gt 0) {
    foreach ($Row in $PublicPerms.Rows) {
        $Obj = [ordered]@{
            PrincipalName  = $Row["PrincipalName"]
            PermissionName = $Row["permission_name"]
            State          = $Row["state_desc"]
            ObjectName     = $Row["ObjectName"]
        }

        $Global:Results.PublicRolePermissions += $Obj
        Write-Info "Public permission: $($Row["permission_name"]) | State: $($Row["state_desc"]) | Object: $($Row["ObjectName"])"
    }
}
else {
    Write-Good "No unusual server-level public permissions found or insufficient permission."
}

Write-Section "18. Encryption and TDE Status"

$EncryptionQuery = @"
SELECT
    d.name AS DatabaseName,
    d.is_encrypted,
    dek.encryption_state,
    dek.key_algorithm,
    dek.key_length
FROM sys.databases d
LEFT JOIN sys.dm_database_encryption_keys dek
    ON d.database_id = dek.database_id
ORDER BY d.name;
"@

$Encryption = Invoke-SqlQuery -Query $EncryptionQuery

if ($Encryption) {
    foreach ($Row in $Encryption.Rows) {
        $Obj = [ordered]@{
            DatabaseName    = $Row["DatabaseName"]
            IsEncrypted     = $Row["is_encrypted"]
            EncryptionState = $Row["encryption_state"]
            KeyAlgorithm    = $Row["key_algorithm"]
            KeyLength       = $Row["key_length"]
        }

        $Global:Results.EncryptionStatus += $Obj

        Write-Info "DB: $($Row["DatabaseName"]) | Encrypted: $($Row["is_encrypted"]) | Algorithm: $($Row["key_algorithm"])"

        if ($Row["is_encrypted"] -eq 0 -and $Row["DatabaseName"] -notin @("master","model","msdb","tempdb")) {
            Add-Finding -Severity "Low" -Finding "Database [$($Row["DatabaseName"])] does not appear to use TDE."
        }
    }
}

Write-Section "19. Final Risk Summary"

if ($Global:Results.Findings.Count -eq 0) {
    Write-Good "No major security findings detected by this script."
}
else {
    foreach ($Finding in $Global:Results.Findings) {
        $Line = "$($Finding.Severity): $($Finding.Finding)"

        if ($Finding.Severity -eq "Critical") {
            Write-Host $Line -ForegroundColor Red
        }
        elseif ($Finding.Severity -eq "Medium") {
            Write-Host $Line -ForegroundColor Yellow
        }
        else {
            Write-Host $Line -ForegroundColor Gray
        }

        Add-Content -Path $ReportFile -Value $Line
    }
}

$Global:Results | ConvertTo-Json -Depth 20 | Out-File $JsonFile -Encoding UTF8

Write-Host "`nAudit Completed Successfully" -ForegroundColor Green
Write-Host "TXT Report: $ReportFile" -ForegroundColor Green
Write-Host "JSON File : $JsonFile" -ForegroundColor Green
