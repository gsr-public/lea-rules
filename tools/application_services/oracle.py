from lib import *
import sys
# The login and the queries go to sqlplus over stdin; printf is a shell builtin, so the password is in no process list.
E = Engine('Oracle Database', '^(ora|db)_pmon_', r'''
if [ -n "$APP_ORACLE_HOME" ]; then export ORACLE_HOME="$APP_ORACLE_HOME" LD_LIBRARY_PATH="$APP_ORACLE_HOME/lib" PATH="$PATH:$APP_ORACLE_HOME/bin"; fi
''' + need_client('APP_ORACLE_BIN', 'sqlplus', 'Oracle Database') + r'''
if [ -n "$APP_ORACLE_SID" ]; then export ORACLE_SID="$APP_ORACLE_SID"; fi
if [ -n "$APP_ORACLE_TNS_ADMIN" ]; then export TNS_ADMIN="$APP_ORACLE_TNS_ADMIN"; fi
unset SQLPATH ORACLE_PATH; export NLS_LANG=.AL32UTF8
limit=; if command -v timeout >/dev/null; then limit='timeout 90'; fi
login() {
if [ -n "$APP_ORACLE_CONNECT" ]; then to="@$APP_ORACLE_CONNECT"; elif [ -n "$APP_ORACLE_SERVICE" ]; then to="@//${APP_ORACLE_HOST:-localhost}:${APP_ORACLE_PORT:-1521}/$APP_ORACLE_SERVICE"; else to=; fi
if [ -n "$APP_ORACLE_PASSWORD" ]; then printf 'connect %s/"%s"%s\n' "${APP_ORACLE_USER:-c##lea}" "$APP_ORACLE_PASSWORD" "$to"; else printf 'connect /%s\n' "$to"; fi
}
''', r'''{ printf 'set echo off define off\nwhenever sqlerror exit 1\nwhenever oserror exit 1\n'; login; cat <<'LEA_QUERY'
set heading off feedback off pagesize 0 linesize 4000 trimout on tab off verify off sqlblanklines on
@QUERY@
exit
LEA_QUERY
} | $limit "$bin" -S /nolog''', [
 ('APP_ORACLE_BIN','sqlplus',0,'client program, name or full path'),('APP_ORACLE_HOME','',0,'Oracle home; when set, its bin and lib directories are used'),('APP_ORACLE_HOST','localhost',0,'host name'),('APP_ORACLE_PORT','1521',0,'listener port'),
 ('APP_ORACLE_SERVICE','',0,'service name of the root container or the database; empty = local connection to APP_ORACLE_SID'),('APP_ORACLE_SID','',0,'instance name for a local connection'),
 ('APP_ORACLE_CONNECT','',0,'connect identifier from tnsnames.ora, for TCPS or a wallet; used instead of host, port and service'),('APP_ORACLE_TNS_ADMIN','',0,'directory with tnsnames.ora and sqlnet.ora'),
 ('APP_ORACLE_USER','c##lea',0,'database user'),('APP_ORACLE_PASSWORD','',1,'password without double quotes; empty = external login or wallet')],
 end="SELECT 'LEA_RULE_query_ok' FROM dual;", limits='Covers Oracle Database 12.2 and later; pluggable databases that are not open are not seen.')
# In the root container without CONTAINER_DATA, CDB views show only the root: the seed container is then missing.
SCOPE = """DECLARE n NUMBER; BEGIN SELECT COUNT(*) INTO n FROM v$containers;
IF SYS_CONTEXT('USERENV', 'CON_ID') = 1 AND n < 2 THEN RAISE_APPLICATION_ERROR(-20001, 'the check user sees only the root container, see CONTAINER_DATA in the setup script'); END IF; END;
/
"""
def c(e): return f"TRANSLATE({e}, CHR(10) || CHR(13), '  ')"
def num(p, d): return f"NVL(TO_NUMBER(REGEXP_SUBSTR('%{p}%', '^[0-9]{{1,6}}$')), {d})"
CON = "' container=' || con_id"
def A(name, sev, tags, what, query, bad, label, **k): E.add(name, sev, tags, what, SCOPE + query, bad, label, **k)
OPEN = "account_status NOT LIKE '%LOCKED%'"
A("Oracle Database Check User Has Least Privilege", 'medium', 'priv',
 "Logs in to Oracle Database with the LEA check user and verifies that it holds no system privilege except CREATE SESSION and no role. The setup script grants read access to single dictionary views instead of SELECT_CATALOG_ROLE or SELECT ANY DICTIONARY. A monitoring user with wide rights turns a stolen agent credential into access to the data. Activate this rule first: while it reports Could not check, the other Oracle rules cannot check either.",
 f"""SELECT 'account=' || {c('USER')} || ' version=' || version || ' containers=' || (SELECT COUNT(*) FROM v$containers) FROM v$instance;
SELECT 'excess=' || privilege FROM session_privs WHERE privilege NOT IN ('CREATE SESSION', 'SET CONTAINER') ORDER BY 1;
SELECT 'excess=role ' || role FROM session_roles ORDER BY 1;""", r"(?m)^excess=", "Check user has excess rights", need='account=')
A("Oracle Database Accounts Without Default Passwords", 'critical', 'auth',
 "Verifies that no unlocked Oracle Database account still has the password it was delivered with (view CDB_USERS_WITH_DEFPWD). These passwords are published, so such an account is open to anyone who reaches the listener. The view compares hashes inside the database; no password or hash is read.",
 f"SELECT 'default_password=' || {c('username')} || {CON} FROM cdb_users_with_defpwd JOIN cdb_users USING (con_id, username) WHERE {OPEN} ORDER BY 1;", r"(?m)^default_password=", "Oracle account with default password")
A("Oracle Database Administrators Limited to Approved Accounts", 'high', 'priv',
 "Verifies that only approved Oracle Database accounts are administrators: unlocked users with the role DBA, also through other roles, and unlocked users in the password file with SYSDBA, SYSOPER, SYSBACKUP, SYSDG or SYSKM. Members of the operating system group dba also log in as SYSDBA and are not seen here.",
 f"""WITH g AS (SELECT /*+ MATERIALIZE */ con_id, grantee, granted_role FROM cdb_role_privs),
d AS (SELECT DISTINCT con_id, grantee FROM g START WITH granted_role = 'DBA' CONNECT BY NOCYCLE PRIOR grantee = granted_role AND PRIOR con_id = con_id)
SELECT 'administrator=' || {c('u.username')} || ' via=DBA container=' || u.con_id FROM d JOIN cdb_users u ON u.con_id = d.con_id AND u.username = d.grantee WHERE u.{OPEN} ORDER BY 1;
SELECT 'administrator=' || {c('username')} || ' via=password file' || DECODE(sysdba, 'TRUE', ' SYSDBA') || DECODE(sysoper, 'TRUE', ' SYSOPER') || DECODE(sysbackup, 'TRUE', ' SYSBACKUP') || DECODE(sysdg, 'TRUE', ' SYSDG') || DECODE(syskm, 'TRUE', ' SYSKM') FROM v$pwfile_users WHERE NVL(account_status, 'OPEN') NOT LIKE '%LOCKED%' ORDER BY 1;""",
 r"(?m)^administrator=(?!(?:%ORACLE_ALLOWED_ADMINS%) via=)", "Unapproved Oracle administrator", need='administrator=',
 internal=[('ORACLE_ALLOWED_ADMINS','SYS|SYSTEM|SYSBACKUP|SYSDG|SYSKM','approved user names as a regular expression alternation; the default lists the accounts Oracle delivers, some releases have the last three in the password file from the start')])
A("Oracle Database Password Profiles Lock and Verify", 'medium', 'pw',
 "Verifies the profile of every unlocked Oracle Database account that logs in with a password: failed logins lock the account after a limited number of attempts (FAILED_LOGIN_ATTEMPTS) and a function checks new passwords (PASSWORD_VERIFY_FUNCTION). The password lifetime is shown but not judged. Oracle delivers ORA_CIS_PROFILE and ORA_STIG_PROFILE as templates. The check user itself counts too.",
 f"""WITH p AS (SELECT /*+ MATERIALIZE */ con_id, profile, resource_name, limit FROM cdb_profiles WHERE resource_name IN ('FAILED_LOGIN_ATTEMPTS', 'PASSWORD_VERIFY_FUNCTION', 'PASSWORD_LIFE_TIME')),
e AS (SELECT p.con_id, p.profile, p.resource_name, CASE p.limit WHEN 'DEFAULT' THEN d.limit ELSE p.limit END AS limit FROM p LEFT JOIN p d ON d.con_id = p.con_id AND d.resource_name = p.resource_name AND d.profile = 'DEFAULT'),
v AS (SELECT * FROM e PIVOT (MAX(limit) FOR resource_name IN ('FAILED_LOGIN_ATTEMPTS' AS att, 'PASSWORD_VERIFY_FUNCTION' AS fn, 'PASSWORD_LIFE_TIME' AS life)))
SELECT 'profile=' || {c('v.profile')} || ' container=' || v.con_id || ' accounts=' || COUNT(*) || ' failed_login_attempts=' || att || ' verify_function=' || NVL(fn, 'NULL') || ' life_time=' || life
|| CASE WHEN att = 'UNLIMITED' OR TO_NUMBER(REGEXP_SUBSTR(att, '^[0-9]+$')) > {num('ORACLE_MAX_FAILED_LOGINS', 10)} OR NVL(fn, 'NULL') = 'NULL' THEN ' weak' ELSE ' ok' END
FROM v JOIN cdb_users u ON u.con_id = v.con_id AND u.profile = v.profile WHERE u.{OPEN} AND u.authentication_type = 'PASSWORD' GROUP BY v.profile, v.con_id, att, fn, life ORDER BY 1;""",
 r"(?m)^profile=.* weak$", "Weak Oracle password profile", need='profile=',
 internal=[('ORACLE_MAX_FAILED_LOGINS','10','most failed logins a profile may allow; any other text counts as the default')])
A("Oracle Database Accounts Without 10G Password Hashes", 'high', 'hash',
 "Verifies that no unlocked Oracle Database account still has a password hash of the version 10G. It is based on DES, ignores upper and lower case, uses the user name as salt and is cracked within hours. Set SQLNET.ALLOWED_LOGON_VERSION_SERVER to 12 or higher in sqlnet.ora, then let each account listed set its password again. Only the version names are read, never a hash.",
 f"SELECT 'accounts=' || COUNT(*) FROM cdb_users;\nSELECT 'old_hash=' || {c('username')} || {CON} || ' versions=' || TRIM(password_versions) FROM cdb_users WHERE {OPEN} AND password_versions LIKE '%10G%' ORDER BY 1;", r"(?m)^old_hash=", "Oracle account with 10G password hash", need='accounts=')
PKG = "'UTL_FILE', 'UTL_TCP', 'UTL_HTTP', 'UTL_SMTP', 'DBMS_ADVISOR', 'DBMS_SYS_SQL', 'DBMS_BACKUP_RESTORE', 'DBMS_JAVA', 'DBMS_JAVA_TEST'"
A("Oracle Database Risky Packages Not Executable by PUBLIC", 'medium', 'priv',
 "Verifies that PUBLIC cannot execute Oracle Database packages that reach files, the network or the operating system: UTL_FILE, UTL_TCP, UTL_HTTP, UTL_SMTP, DBMS_ADVISOR, DBMS_SYS_SQL, DBMS_BACKUP_RESTORE, DBMS_JAVA and DBMS_JAVA_TEST. Oracle grants several of them to PUBLIC at installation, so a new database fails. Grant EXECUTE to the users that need a package before you revoke it from PUBLIC, and test: Oracle's own components may need a grant too.",
 f"SELECT 'public_grants=' || COUNT(*) FROM cdb_tab_privs WHERE grantee = 'PUBLIC';\nSELECT 'public_execute=' || table_name || {CON} FROM cdb_tab_privs WHERE grantee = 'PUBLIC' AND privilege = 'EXECUTE' AND table_name IN ({PKG}) ORDER BY 1;", r"(?m)^public_execute=", "Risky Oracle package executable by PUBLIC", need='public_grants=[1-9]')
A("Oracle Database Powerful Privileges Limited to Approved Accounts", 'high', 'priv',
 "Verifies that no Oracle Database user or role created by the site holds a system privilege that reaches beyond its own schema: privileges with ANY (for example SELECT ANY TABLE), EXEMPT ACCESS POLICY, ALTER SYSTEM, ALTER USER, BECOME USER and CREATE LIBRARY. Many of them are enough to become administrator. Accounts and roles that Oracle maintains are skipped; use the rule Oracle Database Administrators Limited to Approved Accounts for the role DBA. Schema privileges (23ai and later) are not listed.",
 f"""WITH own AS (SELECT con_id, username AS name FROM cdb_users WHERE oracle_maintained = 'N' UNION SELECT con_id, role FROM cdb_roles WHERE oracle_maintained = 'N')
SELECT 'privileged=' || {c('p.grantee')} || ' privilege=' || p.privilege || ' container=' || p.con_id FROM cdb_sys_privs p JOIN own ON own.con_id = p.con_id AND own.name = p.grantee
WHERE p.privilege LIKE '% ANY %' OR p.privilege IN ('EXEMPT ACCESS POLICY', 'ALTER SYSTEM', 'ALTER USER', 'BECOME USER', 'CREATE LIBRARY') OR p.grantee = 'PUBLIC' ORDER BY 1;""",
 r"(?m)^privileged=(?!(?:%ORACLE_ALLOWED_PRIVILEGED%) privilege=)", "Unapproved powerful Oracle privilege",
 internal=[('ORACLE_ALLOWED_PRIVILEGED','none','approved user and role names as a regular expression alternation')])
A("Oracle Database Audits Failed Logins", 'medium', 'audit',
 "Verifies that an enabled unified audit policy records failed logins for all users, for example ORA_LOGON_FAILURES or ORA_LOGIN_LOGOUT. Without it, password guessing leaves no trace in the audit trail. Fix: AUDIT POLICY ora_logon_failures WHENEVER NOT SUCCESSFUL. Databases that use only traditional auditing (removed in 23ai) fail. Looks at the connected container.",
 """SELECT 'enabled_policies=' || COUNT(DISTINCT policy_name) FROM audit_unified_enabled_policies;
SELECT DISTINCT 'login_policy=' || e.policy_name || ' entity=' || e.entity_name || ' failure=' || e.failure FROM audit_unified_enabled_policies e JOIN audit_unified_policies p ON p.policy_name = e.policy_name WHERE p.audit_option = 'LOGON' ORDER BY 1;""",
 r"(?m)\A(?![\s\S]*^login_policy=.* entity=ALL USERS failure=YES$)[\s\S]*^enabled_policies=", "Oracle Database does not audit failed logins", need='enabled_policies=')
A("Oracle Database Security Parameters Hardened", 'high', 'hard',
 "Verifies Oracle Database parameters that weaken authentication or access control: remote_os_authent, remote_os_roles, os_roles and o7_dictionary_accessibility must be FALSE (releases that removed one do not show it), sql92_security must be TRUE, remote_login_passwordfile must not be SHARED, and sec_max_failed_login_attempts must be 10 or lower.",
 "SELECT 'parameter ' || name || '=' || UPPER(value) FROM v$parameter WHERE name IN ('remote_os_authent', 'remote_os_roles', 'os_roles', 'O7_DICTIONARY_ACCESSIBILITY', 'o7_dictionary_accessibility', 'sql92_security', 'remote_login_passwordfile', 'sec_max_failed_login_attempts') ORDER BY 1;",
 r"(?mi)^parameter (?:(?:remote_os_authent|remote_os_roles|os_roles|o7_dictionary_accessibility)=TRUE|sql92_security=FALSE|remote_login_passwordfile=SHARED|sec_max_failed_login_attempts=(?:1[1-9]|[2-9]\d|\d{3,}))$", "Weak Oracle security parameter", need='parameter ')
A("Oracle Database Remote Sessions Encrypted", 'high', 'tls',
 "Verifies that no Oracle Database session from another host is unencrypted at the time of the check, neither with native network encryption nor with TLS (TCPS). Oracle does not encrypt by default: queries, results and data can then be read on the network. Set SQLNET.ENCRYPTION_SERVER = REQUIRED in sqlnet.ora or use only a TCPS listener. The rule sees only the sessions open at that moment and trusts the client host name they report. Detection of TCPS sessions was not tested against a live server.",
 f"""WITH s AS (SELECT s.sid, s.serial#, s.username, s.machine, MAX(CASE WHEN i.network_service_banner LIKE '%ncryption service adapter%' OR i.network_service_banner LIKE '%SSL%' OR UPPER(i.network_service_banner) LIKE '%TCPS%' THEN 1 ELSE 0 END) AS enc
  FROM v$session s JOIN v$session_connect_info i ON i.sid = s.sid AND i.serial# = s.serial# CROSS JOIN v$instance h
  WHERE s.type = 'USER' AND s.username IS NOT NULL AND LOWER(REGEXP_SUBSTR(s.machine, '[^.]+')) <> LOWER(REGEXP_SUBSTR(h.host_name, '[^.]+')) GROUP BY s.sid, s.serial#, s.username, s.machine)
SELECT 'remote_sessions=' || COUNT(*) FROM s
UNION ALL SELECT 'unencrypted from=' || {c('machine')} || ' user=' || {c('username')} || ' sessions=' || COUNT(*) FROM s WHERE enc = 0 GROUP BY machine, username;""",
 r"(?m)^unencrypted ", "Unencrypted remote Oracle session", need='(?:unencrypted .*\\n)*remote_sessions=')
A("Oracle Database Tablespaces Encrypted at Rest", 'medium', 'rest',
 "Verifies that every permanent Oracle Database tablespace except SYSTEM and SYSAUX uses transparent data encryption (TDE), which protects data files and backups that leave the host. TDE needs the Advanced Security option in Enterprise Edition; on hosts that rely on disk encryption alone the rule fails: leave it inactive there.",
 f"SELECT 'tablespace=' || {c('tablespace_name')} || {CON} || ' encrypted=' || encrypted FROM cdb_tablespaces WHERE contents = 'PERMANENT' AND tablespace_name NOT IN ('SYSTEM', 'SYSAUX') ORDER BY 1;",
 r"(?m)^tablespace=(?!(?:%ORACLE_UNENCRYPTED_TABLESPACES%) container=).* encrypted=NO$", "Oracle tablespace not encrypted",
 internal=[('ORACLE_UNENCRYPTED_TABLESPACES','none','tablespaces that may stay unencrypted, as a regular expression alternation')])
A("Oracle Database Backed Up Recently", 'high', 'backup',
 "Verifies that RMAN completed a full or incremental backup of the Oracle Database within the allowed time, and shows whether the database runs in ARCHIVELOG mode, which recovery to a point in time needs. The rule does not see backups made without RMAN or in a standby database, or whether a backup can be restored.",
 f"""SELECT 'log_mode=' || log_mode FROM v$database;
SELECT 'last_backup=' || NVL(TO_CHAR(MAX(end_time), 'YYYY-MM-DD HH24:MI'), 'never') || CASE WHEN NVL(MAX(end_time), DATE '1970-01-01') < SYSDATE - {num('ORACLE_MAX_BACKUP_HOURS', 48)} / 24 THEN ' too_old' ELSE ' ok' END FROM v$rman_backup_job_details WHERE status LIKE 'COMPLETED%' AND input_type IN ('DB FULL', 'DB INCR');""",
 r"(?m)^last_backup=.* too_old$", "Oracle Database without recent backup", need='log_mode=',
 internal=[('ORACLE_MAX_BACKUP_HOURS','48','oldest accepted backup in hours; any other text counts as the default')])
A("Oracle Database Unused Accounts Locked", 'medium', 'acct',
 "Verifies that every unlocked Oracle Database account created by the site has logged in recently. Forgotten accounts keep their rights and nobody notices when they are misused. Accounts younger than the limit are skipped. Oracle records the last login since 12c; proxy and some application logins may not update it, so check before locking.",
 f"SELECT 'accounts=' || COUNT(*) FROM cdb_users WHERE oracle_maintained = 'N' AND {OPEN};\nSELECT 'unused=' || {c('username')} || {CON} || ' last_login=' || NVL(TO_CHAR(last_login, 'YYYY-MM-DD'), 'never') FROM cdb_users WHERE oracle_maintained = 'N' AND {OPEN} AND authentication_type <> 'NONE' AND created < SYSDATE - {num('ORACLE_MAX_UNUSED_DAYS', 90)} AND NVL(CAST(last_login AS DATE), DATE '1970-01-01') < SYSDATE - {num('ORACLE_MAX_UNUSED_DAYS', 90)} ORDER BY 1;",
 r"(?m)^unused=(?!(?:%ORACLE_ALLOWED_UNUSED%) container=)", "Unused Oracle account not locked", need='accounts=',
 internal=[('ORACLE_MAX_UNUSED_DAYS','90','days without login after which an account counts as unused; any other text counts as the default'),('ORACLE_ALLOWED_UNUSED','none','accounts that may stay unused, as a regular expression alternation')])
A("Oracle Database Release Supported", 'high', 'patch',
 "Verifies that the Oracle Database release still gets security updates: 19c, 21c, and 23ai with its successor 26ai pass, 18c and older fail. Oracle publishes the dates in its Lifetime Support Policy; 19c has Premier Support until December 2029. The rule does not check whether the latest release update is installed.",
 "SELECT 'server_version=' || version FROM v$instance;", r"(?m)^server_version=(?:[1-9]|1[0-8])\.", "Oracle Database release without support", need='server_version=\\d')
if __name__ == '__main__': E.write(sys.argv[1])
