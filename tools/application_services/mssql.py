from lib import *
import sys
# Queries go through -Q on both systems: no double quotes in them (Windows PowerShell 5.1 drops these).
DEF, STATE = ("COALESCE(HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW ANY DEFINITION'), 0) + COALESCE(HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW ANY SECURITY DEFINITION'), 0) = 0",
 "COALESCE(HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW SERVER STATE'), 0) + COALESCE(HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW SERVER SECURITY STATE'), 0) = 0")
def win(query):
    q = 'SET NOCOUNT ON; SET XACT_ABORT ON;\n' + query.strip() + "\nSELECT 'LEA_RULE_query_ok';"
    return r'''$svc = Get-Service -Name 'MSSQL*' | Where-Object { $_.Name -match '^MSSQL(SERVER$|\$)' -and $_.Status -eq 'Running' }
if (-not $svc) { 'LEA_RULE_no_service'; exit 0 }
$bin = if ($env:APP_MSSQL_BIN) { $env:APP_MSSQL_BIN } else { 'sqlcmd' }
if (-not (Get-Command $bin -ErrorAction SilentlyContinue)) { [Console]::Error.WriteLine("LEA_RULE_no_access: SQL Server client $bin not found"); exit 0 }
$server = if ($env:APP_MSSQL_SERVER) { $env:APP_MSSQL_SERVER } else { 'localhost' }
if ($env:APP_MSSQL_PORT) { $server = $server + ',' + $env:APP_MSSQL_PORT }
$a = @('-S', $server, '-d', 'master', '-h', '-1', '-W', '-w', '4000', '-b', '-r1', '-x', '-l', '10', '-t', '30')
if ($env:APP_MSSQL_USER) { $a += @('-U', $env:APP_MSSQL_USER); $env:SQLCMDPASSWORD = $env:APP_MSSQL_PASSWORD } else { $a += '-E' }
if ($env:APP_MSSQL_TRUST_CERT -eq 'yes') { $a += '-C' }
if ($env:APP_MSSQL_SERVER_CERT) { $a += @('-J', $env:APP_MSSQL_SERVER_CERT) }
$q = @'
''' + q + r'''
'@
$out = & $bin @a -Q $q
$out
if ($out -notcontains 'LEA_RULE_query_ok') { [Console]::Error.WriteLine('LEA_RULE_no_access: SQL Server login or query failed') }'''
E = Engine('SQL Server', '^sqlservr$', need_client('APP_MSSQL_BIN', 'sqlcmd', 'SQL Server') + r'''
server="${APP_MSSQL_SERVER:-localhost}"; if [ -n "$APP_MSSQL_PORT" ]; then server="$server,$APP_MSSQL_PORT"; fi
set -- -S "$server" -d master -h -1 -W -w 4000 -b -r1 -x -l 10 -t 30
if [ -n "$APP_MSSQL_USER" ]; then export SQLCMDPASSWORD="$APP_MSSQL_PASSWORD"; set -- "$@" -U "$APP_MSSQL_USER"; else set -- "$@" -E; fi
if [ "$APP_MSSQL_TRUST_CERT" = yes ]; then set -- "$@" -C; fi
if [ -n "$APP_MSSQL_SERVER_CERT" ]; then set -- "$@" -J "$APP_MSSQL_SERVER_CERT"; fi
query=$(cat <<'LEA_QUERY'
SET NOCOUNT ON; SET XACT_ABORT ON;
@QUERY@
LEA_QUERY
)
'''.replace('@QUERY@', '\x00'), '"$bin" "$@" -Q "$query"', [
 ('APP_MSSQL_BIN','sqlcmd',0,'client program, name or full path'),('APP_MSSQL_SERVER','localhost',0,'host name, with \\instance for a named instance'),('APP_MSSQL_PORT','',0,'TCP port; empty = default port or instance name lookup'),
 ('APP_MSSQL_USER','',0,'SQL login; empty = integrated login as the agent account'),('APP_MSSQL_TRUST_CERT','no',0,'yes accepts a server certificate that cannot be verified; use it only for a connection inside the host'),
 ('APP_MSSQL_SERVER_CERT','',0,'server certificate file to compare with (sqlcmd option -J)'),('APP_MSSQL_PASSWORD','',1,'password of the SQL login')],
 end="SELECT 'LEA_RULE_query_ok';", win=win, limits='Azure SQL Database is not covered.')
_sh = E.sh
def sh(query):  # the query sits in a variable, outside the client command
    return _sh('').replace('\x00', query.strip() + '\n' + E.end).replace('\n' + E.end + '\n)\nprintf', '\n)\nprintf')
E.sh = sh
def need(*conds): return 'IF ' + ' OR '.join(conds) + " BEGIN RAISERROR('LEA_RULE_no_access: the check login lacks a right from the setup script', 16, 1); RETURN; END;\n"
def c(e): return f"REPLACE(REPLACE({e}, CHAR(10), ' '), CHAR(13), ' ')"
def A(name, sev, tags, what, query, bad, label, rights=(DEF,), **k): E.add(name, sev, tags, what, (need(*rights) if rights else '') + query, bad, label, **k)
A("SQL Server Check Login Has Least Privilege", 'medium', 'priv',
 "Logs in to SQL Server with the LEA check login and verifies that it can do no more than look: server rights other than CONNECT SQL, CONNECT ANY DATABASE (needed by the scan for sensitive column names) and VIEW rights, or membership in a server role, fail. A monitoring login with more rights turns a stolen agent credential into control over the data. Activate this rule first: while it reports Could not check, the other SQL Server rules cannot check either.",
 f"""SELECT CONCAT('account=', {c('SUSER_SNAME()')}, ' server_version=', CAST(SERVERPROPERTY('ProductVersion') AS varchar(40)));
SELECT CONCAT('excess=', permission_name) FROM sys.fn_my_permissions(NULL, 'SERVER') WHERE permission_name NOT LIKE 'VIEW %' AND permission_name NOT IN ('CONNECT SQL', 'CONNECT ANY DATABASE') ORDER BY 1;
SELECT CONCAT('excess=role ', name) FROM sys.server_principals WHERE type = 'R' AND name <> 'public' AND name NOT LIKE '##MS[_]%Reader##' AND IS_SRVROLEMEMBER(name) = 1 ORDER BY 1;
{need(DEF, STATE)}""",
 r"(?m)^excess=", "Check login has excess rights", need='account=', rights=())
A("SQL Server sa Login Disabled", 'high', 'auth',
 "Verifies that the built-in SQL Server administrator login (sa, found by its fixed SID even after a rename) is disabled. Every attacker knows this login, it cannot be locked down with fewer rights, and it is the first target of password guessing. Create named administrator logins, then run ALTER LOGIN sa DISABLE.",
 f"SELECT CONCAT('builtin_admin=', {c('name')}, ' disabled=', is_disabled) FROM sys.server_principals WHERE sid = 0x01;", r"(?m)^builtin_admin=.* disabled=0$", "SQL Server sa login enabled", need='builtin_admin=')
A("SQL Server Logins Enforce Password Policy", 'medium', 'pw',
 "Verifies that every enabled SQL Server login with a password has CHECK_POLICY on, so that weak passwords are refused and, on Windows, failed logins lock the account. The line also shows whether passwords expire, which is not judged. On Linux SQL Server applies its own policy (mssql-conf, or the built-in minimum). Fix: ALTER LOGIN ... WITH CHECK_POLICY = ON.",
 f"SELECT CONCAT('sql_logins=', COUNT(*)) FROM sys.sql_logins;\nSELECT CONCAT('no_policy=', {c('name')}, ' expiration=', is_expiration_checked) FROM sys.sql_logins WHERE is_disabled = 0 AND is_policy_checked = 0 ORDER BY 1;", r"(?m)^no_policy=", "SQL Server login without password policy", need='sql_logins=')
A("SQL Server Administrators Limited to Approved Logins", 'high', 'priv',
 "Verifies that only approved logins control the SQL Server instance: enabled members of the server roles sysadmin and securityadmin, also through other server roles, and logins that hold CONTROL SERVER. securityadmin counts because it can grant itself every right. Members of a Windows group are not listed, only the group.",
 f"""WITH m AS (SELECT member_principal_id AS id, role_principal_id AS top_role FROM sys.server_role_members
  UNION ALL SELECT x.member_principal_id, m.top_role FROM sys.server_role_members x JOIN m ON x.role_principal_id = m.id)
SELECT DISTINCT CONCAT('administrator=', {c('p.name')}, ' via=', SUSER_NAME(m.top_role)) FROM m JOIN sys.server_principals p ON p.principal_id = m.id WHERE p.type <> 'R' AND p.is_disabled = 0 AND SUSER_NAME(m.top_role) IN ('sysadmin', 'securityadmin')
UNION SELECT CONCAT('administrator=', {c('p.name')}, ' via=CONTROL SERVER') FROM sys.server_permissions s JOIN sys.server_principals p ON p.principal_id = s.grantee_principal_id WHERE s.type = 'CL' AND s.state IN ('G', 'W') AND p.is_disabled = 0 AND p.name NOT LIKE '##MS[_]%';""",
 r"(?m)^administrator=(?!(?:%MSSQL_ALLOWED_ADMINS%) via=)", "Unapproved SQL Server administrator",
 internal=[('MSSQL_ALLOWED_ADMINS',r'sa|NT SERVICE\\[^ ]+',r'approved login names as a regular expression alternation; write a backslash twice, for example sa|EXAMPLE\\dba-team. The default accepts the service accounts Windows setup creates. On Linux, setup adds BUILTIN\Administrators and NT AUTHORITY\NETWORK SERVICE as sysadmin: disable the second, drop the first, or approve them')])
A("SQL Server Risky Features Disabled", 'high', 'hard',
 "Verifies that SQL Server features that lead from SQL to the operating system or to other servers are off: xp_cmdshell, Ole Automation Procedures, Ad Hoc Distributed Queries, external scripts enabled, cross db ownership chaining, and that clr strict security (SQL Server 2017 and later) is on. xp_cmdshell in particular turns a SQL injection into commands on the host. Fix with sp_configure. A new SQL Server 2017 shows clr strict security as 0 until the first RECONFIGURE or restart.",
 "SELECT CONCAT('option ', name, '=', CAST(value_in_use AS int)) FROM sys.configurations WHERE name IN ('xp_cmdshell', 'Ole Automation Procedures', 'Ad Hoc Distributed Queries', 'external scripts enabled', 'cross db ownership chaining', 'clr strict security') ORDER BY 1;",
 r"(?m)^option (?!clr strict security=).*=[1-9]\d*$|^option clr strict security=0$", "Risky SQL Server feature enabled", need='(?:option .*\\r?\\n)*option xp_cmdshell=', rights=())
A("SQL Server Uses Windows Authentication Only", 'medium', 'auth',
 "Verifies that SQL Server on Windows accepts only Windows logins, not mixed mode. Windows logins follow the domain's password, lockout and multi-factor rules, and no password sits in connection strings. When this passes, the LEA check itself must use an integrated login (leave APP_MSSQL_USER empty). Leave the rule inactive where an application needs SQL logins.",
 "SELECT CONCAT('windows_authentication_only=', CAST(SERVERPROPERTY('IsIntegratedSecurityOnly') AS int));", r"(?m)^windows_authentication_only=0$", "SQL Server in mixed authentication mode", need='windows_authentication_only=[01]', rights=(), only='Windows')
A("SQL Server Remote Sessions Encrypted", 'high', 'tls',
 "Verifies that no SQL Server session from another host is unencrypted at the time of the check. Without TLS, queries, results and data can be read or changed on the network. Turn on Force Encryption (SQL Server Configuration Manager, or mssql-conf set network.forceencryption 1) so clients cannot choose. The rule sees only the sessions open at that moment.",
 f"""SELECT CONCAT('remote_sessions=', COUNT(*)) FROM sys.dm_exec_connections WHERE net_transport = 'TCP' AND client_net_address NOT IN ('<local machine>', '127.0.0.1', '::1') AND client_net_address <> COALESCE(local_net_address, '');
SELECT CONCAT('unencrypted from=', x.client_net_address, ' login=', {c('s.login_name')}, ' sessions=', COUNT(*)) FROM sys.dm_exec_connections x JOIN sys.dm_exec_sessions s ON s.session_id = x.session_id
WHERE x.encrypt_option = 'FALSE' AND x.net_transport = 'TCP' AND x.client_net_address NOT IN ('<local machine>', '127.0.0.1', '::1') AND x.client_net_address <> COALESCE(x.local_net_address, '') GROUP BY x.client_net_address, s.login_name ORDER BY 1;""",
 r"(?m)^unencrypted ", "Unencrypted remote SQL Server session", need='remote_sessions=', rights=(STATE,))
A("SQL Server TRUSTWORTHY Off for User Databases", 'high', 'hard',
 "Verifies that no SQL Server database other than msdb has TRUSTWORTHY on. In such a database a db_owner can run code with the rights of the database owner, often sysadmin, and take over the instance. Sign modules with a certificate instead. Fix: ALTER DATABASE ... SET TRUSTWORTHY OFF.",
 f"SELECT CONCAT('databases=', COUNT(*)) FROM sys.databases;\nSELECT CONCAT('trustworthy=', {c('name')}) FROM sys.databases WHERE is_trustworthy_on = 1 AND name <> 'msdb' ORDER BY 1;", r"(?m)^trustworthy=", "TRUSTWORTHY SQL Server database", need='databases=', rights=("COALESCE(HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW ANY DATABASE'), 0) = 0",))
A("SQL Server Databases Encrypted at Rest", 'medium', 'rest',
 "Verifies that every SQL Server user database uses transparent data encryption (TDE), which protects data files, log files and backups that leave the host. Hosts that rely on disk encryption alone fail: leave the rule inactive there. Back up the certificate: without it an encrypted database cannot be restored.",
 f"SELECT CONCAT('database=', {c('name')}, ' encrypted=', is_encrypted) FROM sys.databases WHERE database_id > 4 AND source_database_id IS NULL ORDER BY 1;", r"(?m)^database=(?!(?:%MSSQL_UNENCRYPTED_DATABASES%) encrypted=).* encrypted=0$", "SQL Server database not encrypted",
 rights=("COALESCE(HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW ANY DATABASE'), 0) = 0",), internal=[('MSSQL_UNENCRYPTED_DATABASES','none','databases that may stay unencrypted, as a regular expression alternation')])
A("SQL Server Databases Backed Up Recently", 'high', 'backup',
 "Verifies that every online SQL Server database except tempdb and model has a full or differential backup within the allowed time, according to the backup history in msdb. Databases created within that time are skipped. The rule does not see backups made by copying files or disks without SQL Server, backups taken on another replica of an availability group, or whether a backup can be restored.",
 f"""DECLARE @h int = COALESCE(NULLIF(TRY_CONVERT(int, '%MSSQL_MAX_BACKUP_HOURS%'), 0), 48);
SELECT CONCAT('database=', {c('d.name')}, ' last_backup=', COALESCE(CONVERT(varchar(19), b.last, 120), 'never'), CASE WHEN COALESCE(b.last, d.create_date) < DATEADD(hour, -ABS(@h), GETDATE()) THEN ' too_old' ELSE ' ok' END)
FROM sys.databases d LEFT JOIN (SELECT database_name, MAX(backup_finish_date) AS last FROM msdb.dbo.backupset WHERE type IN ('D', 'I') GROUP BY database_name) b ON b.database_name = d.name
WHERE d.name NOT IN ('tempdb', 'model') AND d.state = 0 AND d.source_database_id IS NULL ORDER BY 1;""",
 r"(?m)^database=.* too_old$", "SQL Server database without recent backup", need='database=', rights=("COALESCE(HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW ANY DATABASE'), 0) = 0",),
 internal=[('MSSQL_MAX_BACKUP_HOURS','48','oldest accepted backup in hours; any other text counts as the default')])
A("SQL Server Audit Records Failed Logins", 'medium', 'audit',
 "Verifies that a SQL Server audit is running and that an enabled server audit specification sends failed logins (FAILED_LOGIN_GROUP) to it. The error log also shows failed logins by default, but it rolls over and any administrator can cycle it. Without an audit, password guessing and later access cannot be reconstructed.",
 """SELECT CONCAT('running_audits=', COUNT(*)) FROM sys.dm_server_audit_status WHERE status = 1;
SELECT DISTINCT CONCAT('audited=', d.audit_action_name) FROM sys.server_audit_specifications s JOIN sys.server_audit_specification_details d ON d.server_specification_id = s.server_specification_id JOIN sys.server_audits a ON a.audit_guid = s.audit_guid
JOIN sys.dm_server_audit_status t ON t.audit_id = a.audit_id WHERE s.is_state_enabled = 1 AND t.status = 1 ORDER BY 1;""",
 r"\A(?![\s\S]*^audited=FAILED_LOGIN_GROUP\r?$)[\s\S]*^running_audits=".replace(r'\A', r'(?m)\A'), "SQL Server does not audit failed logins", need='running_audits=', rights=(DEF, STATE))
A("SQL Server public Role Without Extra Rights", 'medium', 'priv',
 "Verifies that the SQL Server role public holds no server rights beyond the defaults (VIEW ANY DATABASE and CONNECT on the built-in endpoints). Every login is a member of public, so a right granted to it is granted to everyone.",
 """SELECT CONCAT('public_rights=', COUNT(*)) FROM sys.server_permissions WHERE grantee_principal_id = 2;
SELECT CONCAT('extra=', permission_name, ' class=', class_desc) FROM sys.server_permissions WHERE grantee_principal_id = 2 AND state IN ('G', 'W') AND NOT (class = 100 AND permission_name = 'VIEW ANY DATABASE') AND NOT (class = 105 AND permission_name = 'CONNECT' AND major_id BETWEEN 1 AND 5) ORDER BY 1;""",
 r"(?m)^extra=", "Extra rights for the SQL Server role public", need='public_rights=')
A("SQL Server Release Supported", 'high', 'patch',
 "Verifies that the SQL Server release still gets free security fixes. Extended support for 2016 ended on 14 July 2026; 2017 has it until 12 October 2027, 2019 until 8 January 2030, 2022 until 11 January 2033 and 2025 until 6 January 2036. A 2016 server with paid Extended Security Updates fails although Microsoft still patches it.",
 "SELECT CONCAT('server_version=', CAST(SERVERPROPERTY('ProductVersion') AS varchar(40)));", r"(?m)^server_version=(?:\d|1[0-3])\.", "SQL Server release without support", need='server_version=\\d', rights=())
if __name__ == '__main__': E.write(sys.argv[1])
