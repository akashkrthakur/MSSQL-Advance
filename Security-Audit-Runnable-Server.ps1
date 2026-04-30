#Requires -Version 5.1
<#
.SYNOPSIS
    Runnable MSSQL Security Audit Script - Safe DB Server Security Check

.DESCRIPTION
    Audits Microsoft SQL Server security posture using safe read-only checks.
    This script does NOT brute-force, exploit, enable xp_cmdshell, dump password hashes,
    modify configuration, or alter any database/server object.

.USAGE
    .\MSSQL-DB-Security-Audit-Runnable.ps1
    .\MSSQL-DB-Security-Audit-Runnable.ps1 -Server "SERVER01\SQLEXPRESS"
    .\MSSQL-DB-Security-Audit-Runnable.ps1 -Server "192.168.1.10" -SqlUser "audit_user" -SqlPassword "Password123!"
#>

[CmdletBinding()]
param(
    [string]$Server = "localhost",
    [string]$SqlUser = "",
    [string]$SqlPassword = "",
    [string]$OutputDir = ".\MSSQL_Audit_Output"
)

Set-StrictMode -Off
$ErrorActionPreference = "Continue"

$TimeStamp = Get-Date -Format "yyyyMMdd_HHmmss"

if (!(Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$TxtReport  = Join-Path $OutputDir "MSSQL_Security_Audit_$TimeStamp.txt"
$JsonReport = Join-Path $OutputDir "MSSQL_Security_Audit_$TimeStamp.json"
$CsvReport  = Join-Path $OutputDir "MSSQL_Findings_$TimeStamp.csv"

New-Item -ItemType File -Path $TxtReport -Force | Out-Null

$script:Findings = New-Object System.Collections.ArrayList
$script:Evidence = New-Object System.Collections.ArrayList

function Write-Line {
    param(
        [string]$Text = "",
        [string]$Color = "Gray"
    )

    Write-Host $Text -ForegroundColor $Color
    Add-Content -Path $TxtReport -Value $Text
}

function Write-Section {
    param([string]$Title)

    Write-Line ""
    Write-Line "============================================================" "Cyan"
    Write-Line " $Title" "Cyan"
    Write-Line "============================================================" "Cyan"
}

function Add-Finding {
    param(
        [string]$Severity,
        [string]$Title,
        [string]$Evidence,
        [string]$Impact,
        [string]$Remediation
    )

    $obj = [PSCustomObject]@{
        Time        = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
        Severity    = $Severity
        Title       = $Title
        Evidence    = $Evidence
        Impact      = $Impact
        Remediation = $Remediation
    }

    [void]$script:Findings.Add($obj)

    $color = "Gray"
    if ($Severity -eq "Critical") { $color = "Red" }
    elseif ($Severity -eq "High") { $color = "DarkYellow" }
    elseif ($Severity -eq "Medium") { $color = "Yellow" }
    elseif ($Severity -eq "Low") { $color = "White" }

    Write-Line "[$Severity] $Title" $color
    Write-Line " Evidence   : $Evidence" "Gray"
    Write-Line " Impact     : $Impact" "Gray"
    Write-Line " Remediation: $Remediation" "Gray"
}

function Add-Evidence {
    param(
        [string]$Section,
        [object]$Data
    )

    $obj = [PSCustomObject]@{
        Section = $Section
        Data    = $Data
    }

    [void]$script:Evidence.Add($obj)
}

function Get-ConnectionString {
    param([string]$Database = "master")

    if ([string]::IsNullOrWhiteSpace($SqlUser)) {
        return "Server=$Server;Database=$Database;Integrated Security=True;Connection Timeout=8;TrustServerCertificate=True;"
    }
    else {
        return "Server=$Server;Database=$Database;User ID=$SqlUser;Password=$SqlPassword;Connection Timeout=8;TrustServerCertificate=True;"
    }
}

function Invoke-MSSQLQuery {
    param(
        [string]$Query,
        [string]$Database = "master"
    )

    $conn = $null

    try {
        $conn = New-Object System.Data.SqlClient.SqlConnection
        $conn.ConnectionString = Get-ConnectionString -Database $Database
        $conn.Open()

        $cmd = $conn.CreateCommand()
        $cmd.CommandText = $Query
        $cmd.CommandTimeout = 20

        $adapter = New-Object System.Data.SqlClient.SqlDataAdapter $cmd
        $dataset = New-Object System.Data.DataSet
        [void]$adapter.Fill($dataset)

        if ($dataset.Tables.Count -gt 0) {
            return $dataset.Tables[0]
        }

        return $null
    }
    catch {
        Write-Line "[QUERY ERROR] Database [$Database]: $($_.Exception.Message)" "DarkYellow"
        return $null
    }
    finally {
        if ($conn -and $conn.State -eq "Open") {
            $conn.Close()
        }
    }
}

function Convert-DataTableToObjects {
    param([System.Data.DataTable]$Table)

    $rows = @()

    if ($null -eq $Table) {
        return $rows
    }

    foreach ($r in $Table.Rows) {
        $obj = [ordered]@{}

        foreach ($c in $Table.Columns) {
            $obj[$c.ColumnName] = $r[$c.ColumnName]
        }

        $rows += [PSCustomObject]$obj
    }

    return $rows
}

function Test-LocalTarget {
    $s = $Server.ToLower()

    if ($s -eq "localhost" -or $s -eq "." -or $s -eq $env:COMPUTERNAME.ToLower()) {
        return $true
    }

    return $false
}

Clear-Host

Write-Line "MSSQL DB SERVER SECURITY AUDIT - RUNNABLE SAFE VERSION" "Cyan"
Write-Line "Target     : $Server" "Cyan"
Write-Line "Auth Mode  : $(if ([string]::IsNullOrWhiteSpace($SqlUser)) { 'Windows Authentication' } else { 'SQL Authentication' })" "Cyan"
Write-Line "Started    : $(Get-Date)" "Cyan"
Write-Line "Output Dir : $OutputDir" "Cyan"

Write-Section "1. Local Windows SQL Service and Port Checks"

if (Test-LocalTarget) {
    try {
        $services = Get-Service -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -match "MSSQL|SQLSERVERAGENT|SQLBrowser|SQLWriter" -or $_.DisplayName -match "SQL Server"
        }

        if ($services) {
            $serviceObjects = $services | Select-Object Name, DisplayName, Status, StartType
            Add-Evidence -Section "SQL Services" -Data $serviceObjects

            foreach ($svc in $serviceObjects) {
                Write-Line "Service: $($svc.Name) | $($svc.DisplayName) | Status: $($svc.Status) | StartType: $($svc.StartType)" "Gray"
            }
        }
        else {
            Add-Finding -Severity "Info" -Title "No local SQL services detected" -Evidence "No SQL-related Windows services found locally." -Impact "The SQL Server may be remote, not installed locally, or service names are customized." -Remediation "If testing a remote SQL Server, use -Server <host\instance>."
        }
    }
    catch {
        Add-Finding -Severity "Low" -Title "Could not enumerate local SQL services" -Evidence $_.Exception.Message -Impact "Local service visibility incomplete." -Remediation "Run PowerShell as Administrator."
    }

    try {
        if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
            $tcp = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
                Where-Object { $_.LocalPort -in @(1433,1434,2382,2383,4022) }

            if ($tcp) {
                Add-Evidence -Section "Local SQL Listening Ports" -Data ($tcp | Select-Object LocalAddress,LocalPort,State,OwningProcess)

                foreach ($p in $tcp) {
                    Write-Line "Listening: $($p.LocalAddress):$($p.LocalPort) PID=$($p.OwningProcess)" "Gray"

                    if ($p.LocalPort -eq 1433) {
                        Add-Finding -Severity "Medium" -Title "Default MSSQL port 1433 is listening" -Evidence "Port 1433 is listening locally." -Impact "Attackers commonly scan default MSSQL ports." -Remediation "Restrict access using Windows Firewall and network ACLs."
                    }
                }
            }
            else {
                Write-Line "No common local MSSQL listening ports detected." "Green"
            }
        }
        else {
            Write-Line "Get-NetTCPConnection not available on this OS/PowerShell version." "DarkYellow"
        }
    }
    catch {
        Add-Finding -Severity "Low" -Title "Could not enumerate listening ports" -Evidence $_.Exception.Message -Impact "Port visibility incomplete." -Remediation "Run PowerShell as Administrator."
    }
}
else {
    Write-Line "Remote SQL target detected. Skipping local service enumeration." "Gray"

    if (Get-Command Test-NetConnection -ErrorAction SilentlyContinue) {
        try {
            $hostOnly = $Server.Split('\')[0]
            $portTest = Test-NetConnection -ComputerName $hostOnly -Port 1433 -WarningAction SilentlyContinue
            Add-Evidence -Section "Remote Port 1433 Test" -Data $portTest

            if ($portTest.TcpTestSucceeded) {
                Add-Finding -Severity "Medium" -Title "Remote MSSQL port 1433 reachable" -Evidence "TCP 1433 reachable on $hostOnly." -Impact "MSSQL service may be exposed to this network segment." -Remediation "Restrict MSSQL access to approved systems only."
            }
            else {
                Write-Line "TCP 1433 not reachable or named instance uses dynamic port." "Gray"
            }
        }
        catch {
            Write-Line "Remote port test failed: $($_.Exception.Message)" "DarkYellow"
        }
    }
}

Write-Section "2. SQL Connectivity Test"

$versionQuery = "SELECT @@VERSION AS SQLVersion, SYSTEM_USER AS SystemUser, ORIGINAL_LOGIN() AS OriginalLogin, DB_NAME() AS CurrentDatabase;"
$version = Invoke-MSSQLQuery -Query $versionQuery

if ($null -eq $version -or $version.Rows.Count -eq 0) {
    Add-Finding -Severity "Critical" -Title "Could not connect to SQL Server" -Evidence "Connection failed to $Server." -Impact "SQL-level audit cannot continue." -Remediation "Verify server/instance name, port, firewall, SQL Browser service, and authentication. For SQL auth use -SqlUser and -SqlPassword."

    $script:Findings | Export-Csv -Path $CsvReport -NoTypeInformation -Encoding UTF8

    $finalObj = [PSCustomObject]@{
        Target   = $Server
        Started  = $TimeStamp
        Findings = $script:Findings
        Evidence = $script:Evidence
    }

    $finalObj | ConvertTo-Json -Depth 20 | Out-File $JsonReport -Encoding UTF8

    Write-Line "TXT : $TxtReport" "Green"
    Write-Line "CSV : $CsvReport" "Green"
    Write-Line "JSON: $JsonReport" "Green"
    exit 1
}

$versionObj = Convert-DataTableToObjects $version
Add-Evidence -Section "Connectivity" -Data $versionObj

Write-Line "Connected successfully." "Green"
Write-Line "Login: $($version.Rows[0]['OriginalLogin']) | System User: $($version.Rows[0]['SystemUser'])" "Green"
Write-Line "SQL Version: $($version.Rows[0]['SQLVersion'])" "Gray"

Write-Section "3. SQL Server Information"

$serverInfoQuery = @"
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

$serverInfo = Invoke-MSSQLQuery -Query $serverInfoQuery
Add-Evidence -Section "Server Information" -Data (Convert-DataTableToObjects $serverInfo)

if ($serverInfo) {
    foreach ($col in $serverInfo.Columns) {
        Write-Line "$($col.ColumnName): $($serverInfo.Rows[0][$col.ColumnName])" "Gray"
    }

    if ($serverInfo.Rows[0]["IsWindowsAuthOnly"] -eq 0) {
        Add-Finding -Severity "Medium" -Title "SQL Server Mixed Mode Authentication enabled" -Evidence "IsIntegratedSecurityOnly = 0." -Impact "SQL logins may be targeted by password attacks." -Remediation "Use Windows Authentication where possible. Enforce SQL login password policy."
    }
}

Write-Section "4. Dangerous SQL Feature Configuration"

$configQuery = @"
SELECT
    name,
    CAST(value_in_use AS int) AS value_in_use,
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

$configs = Invoke-MSSQLQuery -Query $configQuery
Add-Evidence -Section "SQL Configuration" -Data (Convert-DataTableToObjects $configs)

if ($configs) {
    foreach ($row in $configs.Rows) {
        $name = [string]$row["name"]
        $val = [int]$row["value_in_use"]

        Write-Line "$name = $val" "Gray"

        if ($name -eq "xp_cmdshell" -and $val -eq 1) {
            Add-Finding -Severity "Critical" -Title "xp_cmdshell is enabled" -Evidence "sys.configurations shows xp_cmdshell = 1." -Impact "May allow operating system command execution from SQL Server by privileged users." -Remediation "Disable unless strictly required: EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE;"
        }
        elseif ($name -eq "Ole Automation Procedures" -and $val -eq 1) {
            Add-Finding -Severity "Critical" -Title "OLE Automation Procedures enabled" -Evidence "OLE Automation Procedures = 1." -Impact "Increases attack surface and may allow dangerous COM object usage." -Remediation "Disable unless required."
        }
        elseif ($name -eq "Ad Hoc Distributed Queries" -and $val -eq 1) {
            Add-Finding -Severity "Medium" -Title "Ad Hoc Distributed Queries enabled" -Evidence "Ad Hoc Distributed Queries = 1." -Impact "Can allow unplanned external data source access." -Remediation "Disable unless business-required."
        }
        elseif ($name -eq "cross db ownership chaining" -and $val -eq 1) {
            Add-Finding -Severity "High" -Title "Cross DB ownership chaining enabled" -Evidence "cross db ownership chaining = 1." -Impact "May allow privilege boundary bypass across databases." -Remediation "Disable globally and configure only per database if required."
        }
        elseif ($name -eq "clr enabled" -and $val -eq 1) {
            Add-Finding -Severity "Medium" -Title "CLR integration enabled" -Evidence "clr enabled = 1." -Impact "Unsafe assemblies can increase code execution risk." -Remediation "Review assemblies and disable CLR if not required."
        }
    }
}

Write-Section "5. Database Security Status"

$dbQuery = @"
SELECT
    name,
    database_id,
    create_date,
    state_desc,
    recovery_model_desc,
    user_access_desc,
    is_read_only,
    is_trustworthy_on,
    is_db_chaining_on,
    is_encrypted,
    SUSER_SNAME(owner_sid) AS owner_name
FROM sys.databases
ORDER BY name;
"@

$dbs = Invoke-MSSQLQuery -Query $dbQuery
Add-Evidence -Section "Databases" -Data (Convert-DataTableToObjects $dbs)

$userDatabases = @()

if ($dbs) {
    foreach ($row in $dbs.Rows) {
        $dbName = [string]$row["name"]

        Write-Line "DB: $dbName | State: $($row['state_desc']) | Owner: $($row['owner_name']) | TDE: $($row['is_encrypted']) | Trustworthy: $($row['is_trustworthy_on'])" "Gray"

        if ($dbName -notin @("master","model","msdb","tempdb")) {
            $userDatabases += $dbName
        }

        if ([int]$row["is_trustworthy_on"] -eq 1 -and $dbName -ne "msdb") {
            Add-Finding -Severity "Critical" -Title "Database TRUSTWORTHY enabled: $dbName" -Evidence "$dbName has is_trustworthy_on = 1." -Impact "Can be abused for privilege escalation when combined with unsafe ownership or assemblies." -Remediation "ALTER DATABASE [$dbName] SET TRUSTWORTHY OFF;"
        }

        if ([int]$row["is_db_chaining_on"] -eq 1) {
            Add-Finding -Severity "High" -Title "Database chaining enabled: $dbName" -Evidence "$dbName has is_db_chaining_on = 1." -Impact "May allow cross-database access abuse." -Remediation "Disable DB chaining unless required."
        }

        if ([int]$row["is_encrypted"] -eq 0 -and $dbName -notin @("master","model","msdb","tempdb")) {
            Add-Finding -Severity "Low" -Title "Database not encrypted with TDE: $dbName" -Evidence "$dbName is_encrypted = 0." -Impact "Database files or backups may be readable if stolen." -Remediation "Consider Transparent Data Encryption for sensitive databases."
        }

        if ([string]$row["owner_name"] -eq "sa" -and $dbName -notin @("master","model","msdb","tempdb")) {
            Add-Finding -Severity "Medium" -Title "Database owned by sa: $dbName" -Evidence "$dbName owner is sa." -Impact "Ownership model may increase privilege risk." -Remediation "Use a dedicated database owner where appropriate."
        }
    }
}

Write-Section "6. SQL Logins and Privileged Accounts"

$loginQuery = @"
SELECT
    name,
    type_desc,
    is_disabled,
    default_database_name,
    create_date,
    modify_date,
    is_policy_checked,
    is_expiration_checked
FROM sys.sql_logins
ORDER BY name;
"@

$logins = Invoke-MSSQLQuery -Query $loginQuery
Add-Evidence -Section "SQL Logins" -Data (Convert-DataTableToObjects $logins)

if ($logins) {
    foreach ($row in $logins.Rows) {
        Write-Line "Login: $($row['name']) | Disabled: $($row['is_disabled']) | Policy: $($row['is_policy_checked']) | Expiry: $($row['is_expiration_checked'])" "Gray"

        if ([string]$row["name"] -eq "sa" -and [int]$row["is_disabled"] -eq 0) {
            Add-Finding -Severity "Critical" -Title "Built-in sa account is enabled" -Evidence "sa login is enabled." -Impact "High-value default SQL admin account can be targeted." -Remediation "Disable sa if not required and use named admin accounts."
        }

        if ([int]$row["is_disabled"] -eq 0 -and [int]$row["is_policy_checked"] -eq 0) {
            Add-Finding -Severity "Medium" -Title "SQL login without password policy: $($row['name'])" -Evidence "$($row['name']) has is_policy_checked = 0." -Impact "Weak passwords may be accepted." -Remediation "Enable CHECK_POLICY for SQL logins."
        }

        if ([int]$row["is_disabled"] -eq 0 -and [int]$row["is_expiration_checked"] -eq 0) {
            Add-Finding -Severity "Low" -Title "SQL login without password expiration: $($row['name'])" -Evidence "$($row['name']) has is_expiration_checked = 0." -Impact "Long-lived credentials may remain valid indefinitely." -Remediation "Enable CHECK_EXPIRATION where business-appropriate."
        }
    }
}

$sysadminQuery = @"
SELECT
    sp.name AS LoginName,
    sp.type_desc AS LoginType,
    sp.is_disabled
FROM sys.server_role_members srm
JOIN sys.server_principals rp ON srm.role_principal_id = rp.principal_id
JOIN sys.server_principals sp ON srm.member_principal_id = sp.principal_id
WHERE rp.name = 'sysadmin'
ORDER BY sp.name;
"@

$sysadmins = Invoke-MSSQLQuery -Query $sysadminQuery
Add-Evidence -Section "Sysadmin Accounts" -Data (Convert-DataTableToObjects $sysadmins)

if ($sysadmins) {
    foreach ($row in $sysadmins.Rows) {
        Write-Line "Sysadmin: $($row['LoginName']) | Type: $($row['LoginType']) | Disabled: $($row['is_disabled'])" "Gray"
    }

    if ($sysadmins.Rows.Count -gt 5) {
        Add-Finding -Severity "High" -Title "Excessive sysadmin accounts" -Evidence "$($sysadmins.Rows.Count) members in sysadmin role." -Impact "Large admin group increases compromise risk." -Remediation "Apply least privilege and remove unnecessary sysadmin memberships."
    }
}

Write-Section "7. Linked Server Security"

$linkedQuery = @"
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
WHERE is_linked = 1
ORDER BY name;
"@

$linked = Invoke-MSSQLQuery -Query $linkedQuery
Add-Evidence -Section "Linked Servers" -Data (Convert-DataTableToObjects $linked)

if ($linked -and $linked.Rows.Count -gt 0) {
    foreach ($row in $linked.Rows) {
        Write-Line "Linked: $($row['name']) | Source: $($row['data_source']) | RPC Out: $($row['is_rpc_out_enabled']) | Data Access: $($row['is_data_access_enabled'])" "Gray"

        if ([int]$row["is_rpc_out_enabled"] -eq 1) {
            Add-Finding -Severity "High" -Title "Linked server RPC Out enabled: $($row['name'])" -Evidence "RPC Out enabled on $($row['name'])." -Impact "Can support lateral movement or cross-server command execution by privileged users." -Remediation "Disable RPC Out unless required."
        }
    }
}
else {
    Write-Line "No linked servers found or insufficient permission." "Green"
}

Write-Section "8. SQL Agent Jobs"

$jobQuery = @"
SELECT
    j.name AS JobName,
    j.enabled,
    SUSER_SNAME(j.owner_sid) AS OwnerName,
    j.date_created,
    j.date_modified
FROM msdb.dbo.sysjobs j
ORDER BY j.name;
"@

$jobs = Invoke-MSSQLQuery -Query $jobQuery -Database "msdb"
Add-Evidence -Section "SQL Agent Jobs" -Data (Convert-DataTableToObjects $jobs)

if ($jobs -and $jobs.Rows.Count -gt 0) {
    foreach ($row in $jobs.Rows) {
        Write-Line "Job: $($row['JobName']) | Enabled: $($row['enabled']) | Owner: $($row['OwnerName'])" "Gray"

        if ([string]$row["OwnerName"] -eq "sa") {
            Add-Finding -Severity "Medium" -Title "SQL Agent job owned by sa: $($row['JobName'])" -Evidence "Job owner is sa." -Impact "Privileged job ownership can increase impact of job abuse." -Remediation "Use dedicated least-privilege job owner accounts."
        }
    }
}
else {
    Write-Line "No SQL Agent jobs found or insufficient permission." "Gray"
}

Write-Section "9. Database-Level Access Checks"

foreach ($dbName in $userDatabases) {
    Write-Line "Checking database: $dbName" "Gray"

    $guestQuery = @"
SELECT
    DB_NAME() AS DatabaseName,
    dp.name AS PrincipalName,
    dp.type_desc AS PrincipalType,
    perm.permission_name,
    perm.state_desc
FROM sys.database_principals dp
LEFT JOIN sys.database_permissions perm
    ON dp.principal_id = perm.grantee_principal_id
WHERE dp.name = 'guest'
AND perm.permission_name = 'CONNECT'
AND perm.state_desc IN ('GRANT','GRANT_WITH_GRANT_OPTION');
"@

    $guest = Invoke-MSSQLQuery -Query $guestQuery -Database $dbName
    $guestObjects = Convert-DataTableToObjects $guest

    if ($guestObjects.Count -gt 0) {
        Add-Evidence -Section "Guest Access - $dbName" -Data $guestObjects
        Add-Finding -Severity "Medium" -Title "Guest CONNECT permission enabled: $dbName" -Evidence "guest has CONNECT permission in $dbName." -Impact "Unexpected users may access the database." -Remediation "REVOKE CONNECT FROM guest; after validating application impact."
    }

    $permQuery = @"
SELECT TOP 100
    USER_NAME(dp.grantee_principal_id) AS PrincipalName,
    dp.permission_name,
    dp.state_desc,
    OBJECT_SCHEMA_NAME(dp.major_id) AS SchemaName,
    OBJECT_NAME(dp.major_id) AS ObjectName
FROM sys.database_permissions dp
WHERE USER_NAME(dp.grantee_principal_id) IN ('public','guest')
ORDER BY PrincipalName, permission_name;
"@

    $perms = Invoke-MSSQLQuery -Query $permQuery -Database $dbName
    $permObjects = Convert-DataTableToObjects $perms

    if ($permObjects.Count -gt 0) {
        Add-Evidence -Section "Public/Guest Permissions - $dbName" -Data $permObjects
        Add-Finding -Severity "Low" -Title "Public/guest permissions exist: $dbName" -Evidence "$($permObjects.Count) public/guest permission rows found." -Impact "May expose objects to broad access." -Remediation "Review and remove unnecessary public/guest permissions."
    }

    $sensitiveQuery = @"
SELECT TOP 200
    DB_NAME() AS DatabaseName,
    s.name AS SchemaName,
    t.name AS TableName,
    c.name AS ColumnName,
    ty.name AS DataType
FROM sys.columns c
JOIN sys.tables t ON c.object_id = t.object_id
JOIN sys.schemas s ON t.schema_id = s.schema_id
JOIN sys.types ty ON c.user_type_id = ty.user_type_id
WHERE
    LOWER(c.name) LIKE '%password%' OR
    LOWER(c.name) LIKE '%passwd%' OR
    LOWER(c.name) LIKE '%pwd%' OR
    LOWER(c.name) LIKE '%secret%' OR
    LOWER(c.name) LIKE '%token%' OR
    LOWER(c.name) LIKE '%apikey%' OR
    LOWER(c.name) LIKE '%api_key%' OR
    LOWER(c.name) LIKE '%private%' OR
    LOWER(c.name) LIKE '%aadhaar%' OR
    LOWER(c.name) LIKE '%pan%' OR
    LOWER(c.name) LIKE '%card%' OR
    LOWER(c.name) LIKE '%cvv%' OR
    LOWER(c.name) LIKE '%email%' OR
    LOWER(c.name) LIKE '%mobile%'
ORDER BY s.name, t.name, c.name;
"@

    $sensitive = Invoke-MSSQLQuery -Query $sensitiveQuery -Database $dbName
    $sensitiveObjects = Convert-DataTableToObjects $sensitive

    if ($sensitiveObjects.Count -gt 0) {
        Add-Evidence -Section "Sensitive Column Names - $dbName" -Data $sensitiveObjects
        Add-Finding -Severity "Medium" -Title "Sensitive-looking columns found: $dbName" -Evidence "$($sensitiveObjects.Count) sensitive-looking columns found by name." -Impact "Database may contain credentials, PII, or sensitive business data." -Remediation "Validate encryption, masking, access control, and retention."
    }
}

Write-Section "10. Backup and Encryption Checks"

$backupQuery = @"
SELECT TOP 100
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

$backups = Invoke-MSSQLQuery -Query $backupQuery -Database "msdb"
$backupObjects = Convert-DataTableToObjects $backups
Add-Evidence -Section "Backup History" -Data $backupObjects

if ($backups -and $backups.Rows.Count -gt 0) {
    Write-Line "Backup records found: $($backups.Rows.Count)" "Green"

    foreach ($db in $userDatabases) {
        $dbBackup = $backupObjects | Where-Object { $_.database_name -eq $db } | Select-Object -First 1

        if ($null -eq $dbBackup) {
            Add-Finding -Severity "High" -Title "No recent backup record found for database: $db" -Evidence "No backup history found in msdb top 100 backup records." -Impact "Data loss risk during incident or failure." -Remediation "Confirm backup jobs and restore testing."
        }
    }
}
else {
    Add-Finding -Severity "High" -Title "No backup history visible" -Evidence "No records returned from msdb backup history or insufficient permissions." -Impact "Cannot confirm backup posture." -Remediation "Verify full/differential/log backup jobs and restore testing."
}

$encryptionQuery = @"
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

$enc = Invoke-MSSQLQuery -Query $encryptionQuery
Add-Evidence -Section "Encryption Status" -Data (Convert-DataTableToObjects $enc)

if ($enc) {
    foreach ($row in $enc.Rows) {
        Write-Line "DB: $($row['DatabaseName']) | Encrypted: $($row['is_encrypted']) | Algorithm: $($row['key_algorithm'])" "Gray"
    }
}

Write-Section "11. Failed Login Evidence"

$errorLogQuery = @"
IF OBJECT_ID('tempdb..#ErrorLog') IS NOT NULL DROP TABLE #ErrorLog;
CREATE TABLE #ErrorLog (
    LogDate datetime,
    ProcessInfo nvarchar(100),
    Text nvarchar(max)
);
INSERT INTO #ErrorLog
EXEC xp_readerrorlog 0, 1, N'Login failed';
SELECT TOP 50 LogDate, ProcessInfo, Text
FROM #ErrorLog
ORDER BY LogDate DESC;
"@

$errorLogs = Invoke-MSSQLQuery -Query $errorLogQuery
$errorLogObjects = Convert-DataTableToObjects $errorLogs
Add-Evidence -Section "Failed Login Error Log" -Data $errorLogObjects

if ($errorLogObjects.Count -gt 20) {
    Add-Finding -Severity "Medium" -Title "Many recent failed SQL login events" -Evidence "$($errorLogObjects.Count) failed login entries found in current SQL error log." -Impact "May indicate password spraying or misconfigured applications." -Remediation "Review source IPs/accounts, enforce lockout controls, restrict SQL exposure."
}
elseif ($errorLogObjects.Count -gt 0) {
    Add-Finding -Severity "Info" -Title "Failed SQL login events found" -Evidence "$($errorLogObjects.Count) failed login entries found." -Impact "Could be normal misconfiguration or suspicious activity." -Remediation "Review logs and source systems."
}
else {
    Write-Line "No failed login entries visible or insufficient permission." "Gray"
}

Write-Section "12. Final Summary"

$critical = ($script:Findings | Where-Object Severity -eq "Critical").Count
$high     = ($script:Findings | Where-Object Severity -eq "High").Count
$medium   = ($script:Findings | Where-Object Severity -eq "Medium").Count
$low      = ($script:Findings | Where-Object Severity -eq "Low").Count
$info     = ($script:Findings | Where-Object Severity -eq "Info").Count

Write-Line "Critical: $critical" "Red"
Write-Line "High    : $high" "DarkYellow"
Write-Line "Medium  : $medium" "Yellow"
Write-Line "Low     : $low" "White"
Write-Line "Info    : $info" "Gray"

$script:Findings | Export-Csv -Path $CsvReport -NoTypeInformation -Encoding UTF8

$final = [PSCustomObject]@{
    TargetServer = $Server
    AuthMode     = $(if ([string]::IsNullOrWhiteSpace($SqlUser)) { "Windows Authentication" } else { "SQL Authentication" })
    Started      = $TimeStamp
    Completed    = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    Summary      = [PSCustomObject]@{
        Critical = $critical
        High     = $high
        Medium   = $medium
        Low      = $low
        Info     = $info
        Total    = $script:Findings.Count
    }
    Findings     = $script:Findings
    Evidence     = $script:Evidence
}

$final | ConvertTo-Json -Depth 30 | Out-File $JsonReport -Encoding UTF8

Write-Line ""
Write-Line "Audit completed." "Green"
Write-Line "TXT Report : $TxtReport" "Green"
Write-Line "CSV Report : $CsvReport" "Green"
Write-Line "JSON Report: $JsonReport" "Green"
Write-Line ""
Write-Line "Safe note: This script is read-only. It does not exploit, brute-force, dump hashes, enable xp_cmdshell, or modify SQL Server." "Cyan"
