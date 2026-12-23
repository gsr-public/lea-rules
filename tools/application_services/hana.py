from lib import *
import sys
# NOT TESTED AGAINST A LIVE SERVER. View and column names come from the SAP HANA SQL Reference Guide 2.0 SPS07 and the Security Checklists 2.0 SPS07.
# One hdbsql call per statement. hdbsql prints errors as "* <code>: ..."; without CATALOG READ the views hide rows without an error, so the marker depends on it.
E = Engine('SAP HANA', '^hdb(indexserver|nameserver)$', r'''
if [ -n "$APP_HANA_HOME" ]; then export HOME="$APP_HANA_HOME"; fi
''' + need_client('APP_HANA_BIN', 'hdbsql', 'SAP HANA') + r'''
set -- -U "${APP_HANA_KEY:-LEA}" -a -x -j -C
case "$APP_HANA_TLS" in yes) set -- "$@" -e; if [ -n "$APP_HANA_CACERT" ]; then set -- "$@" -sslprovider openssl -ssltruststore "$APP_HANA_CACERT"; fi;; esac
limit=; if command -v timeout >/dev/null; then limit='timeout 30'; fi
q() {
s=$1; shift
v=$($limit "$bin" "$@" "$s" 2>&1 </dev/null) || { printf '%s\n' "$v" >&2; exit 1; }
if printf '%s\n' "$v" | grep -qE '^[*] *-?[0-9]+:'; then printf '%s\n' "$v" >&2; exit 1; fi
if [ -n "$v" ]; then printf '%s\n' "$v" | sed -E 's/^"(.*)"$/\1/'; fi
}
''', '@QUERY@', [
 ('APP_HANA_BIN','hdbsql',0,'client program, name or full path, for example /usr/sap/SID/HDB00/exe/hdbsql'),('APP_HANA_KEY','LEA',0,'key in the secure user store (hdbuserstore) that holds host, port, user and password'),
 ('APP_HANA_HOME','',0,'home directory that contains the user store (.hdb); empty = home of the agent user'),('APP_HANA_TLS','no',0,'yes connects with TLS'),('APP_HANA_CACERT','',0,'CA file for TLS')],
 end='''q "SELECT 'LEA_RULE_query_ok' FROM DUMMY WHERE EXISTS (SELECT 1 FROM EFFECTIVE_PRIVILEGES WHERE USER_NAME = CURRENT_USER AND PRIVILEGE = 'CATALOG READ')" "$@"''',
 limits='Not tested against a live server: check the output of each rule before you rely on it. Looks at the one database (tenant or system database) named by the key.')
def Q(s): return 'q "' + ' '.join(s.split()) + '" "$@"\n'
def c(e): return f"REPLACE(REPLACE({e}, CHAR(10), ' '), CHAR(13), ' ')"
def num(p, d): return f"n='%{p}%'; case \"$n\" in ''|*[!0-9]*) n={d};; esac\n"
def INI(section, key, out): return Q(f"SELECT '{out}=' || LOWER(IFNULL(MAX(VALUE), 'unset')) FROM (SELECT TOP 1 VALUE FROM M_INIFILE_CONTENTS WHERE FILE_NAME = 'global.ini' AND SECTION = '{section}' AND KEY = '{key}' ORDER BY CASE LAYER_NAME WHEN 'HOST' THEN 1 WHEN 'DATABASE' THEN 2 WHEN 'SYSTEM' THEN 3 ELSE 4 END)")
A = E.add
A("SAP HANA Check User Has Least Privilege", 'medium', 'priv',
 "Logs in to SAP HANA with the LEA check user and verifies that it holds no system privilege except CATALOG READ and no role except PUBLIC. CATALOG READ shows the system views unfiltered, not table data. A monitoring user with more rights turns a stolen agent credential into control over the data. Activate this rule first: while it reports Could not check, the other SAP HANA rules cannot check either.",
 Q(f"SELECT 'account=' || {c('CURRENT_USER')} || ' version=' || VERSION FROM M_DATABASE") + Q("SELECT DISTINCT 'excess=' || PRIVILEGE FROM EFFECTIVE_PRIVILEGES WHERE USER_NAME = CURRENT_USER AND OBJECT_TYPE = 'SYSTEMPRIVILEGE' AND PRIVILEGE <> 'CATALOG READ'")
 + Q(f"SELECT 'excess=role ' || {c('ROLE_NAME')} FROM GRANTED_ROLES WHERE GRANTEE = CURRENT_USER AND ROLE_NAME <> 'PUBLIC'"), r"(?m)^excess=", "Check user has excess rights", need='account=')
A("SAP HANA SYSTEM User Deactivated", 'high', 'auth',
 "Verifies that the SAP HANA user SYSTEM is deactivated. It holds irrevocable rights over the whole database and every attacker knows its name. SAP recommends using it only to create administrators with fewer rights, then ALTER USER SYSTEM DEACTIVATE USER NOW. Some SAP upgrade and installation tools need it again for a short time.",
 Q("SELECT 'system_user deactivated=' || USER_DEACTIVATED || ' last_login=' || IFNULL(TO_VARCHAR(LAST_SUCCESSFUL_CONNECT, 'YYYY-MM-DD'), 'never') FROM USERS WHERE USER_NAME = 'SYSTEM'"), r"(?m)^system_user deactivated=FALSE ", "SAP HANA user SYSTEM active", need='system_user ')
A("SAP HANA Password Policy Enforced", 'medium', 'pw',
 "Verifies the SAP HANA password policy: minimum password length, a limited number of failed logins before a user is locked, and the lock also for the user SYSTEM. Policies set for single user groups are not seen.",
 num('HANA_MIN_PASSWORD_LENGTH', 12) + num('HANA_MAX_FAILED_LOGINS', 10).replace('n=', 'm=').replace('"$n"', '"$m"') + Q("""SELECT 'policy ' || PROPERTY || '=' || VALUE || CASE WHEN PROPERTY = 'minimal_password_length' AND TO_INTEGER(VALUE) < $n THEN ' weak' WHEN PROPERTY = 'maximum_invalid_connect_attempts' AND TO_INTEGER(VALUE) > $m THEN ' weak'
 WHEN PROPERTY = 'password_lock_for_system_user' AND LOWER(VALUE) <> 'true' THEN ' weak' ELSE ' ok' END FROM M_PASSWORD_POLICY WHERE PROPERTY IN ('minimal_password_length', 'maximum_invalid_connect_attempts', 'password_lock_for_system_user') ORDER BY 1"""),
 r"(?m)^policy .* weak$", "Weak SAP HANA password policy", need='(?:policy .*\\n)*policy minimal_password_length=',
 internal=[('HANA_MIN_PASSWORD_LENGTH','12','lowest accepted minimum password length; any other text counts as the default'),('HANA_MAX_FAILED_LOGINS','10','most failed logins the policy may allow; any other text counts as the default')])
A("SAP HANA Audits Failed Logins", 'medium', 'audit',
 "Verifies that auditing is on in SAP HANA (global_auditing_state, off by default) and that an active audit policy records unsuccessful CONNECT events. Without it, password guessing leaves no trace in the audit trail.",
 INI('auditing configuration', 'global_auditing_state', 'global_auditing_state') + Q(f"SELECT DISTINCT 'connect_policy=' || {c('AUDIT_POLICY_NAME')} || ' status=' || EVENT_STATUS || ' active=' || IS_AUDIT_POLICY_ACTIVE FROM AUDIT_POLICIES WHERE EVENT_ACTION = 'CONNECT'"),
 r"(?m)\A(?!(?=[\s\S]*^global_auditing_state=true$)(?=[\s\S]*^connect_policy=.* status=(?:UNSUCCESSFUL|ALL) EVENTS active=TRUE$))[\s\S]*^global_auditing_state=", "SAP HANA does not audit failed logins", need='global_auditing_state=')
A("SAP HANA Data, Log and Backup Encrypted", 'medium', 'rest',
 "Verifies that SAP HANA encrypts data volumes, redo log volumes and backups. SAP recommends turning this on directly after installation. Back up the root keys: without them an encrypted backup cannot be restored. Hosts that rely on disk encryption alone fail: leave the rule inactive there.",
 Q("SELECT 'encryption ' || SCOPE || '=' || IS_ENCRYPTION_ACTIVE FROM M_ENCRYPTION_OVERVIEW WHERE SCOPE IN ('PERSISTENCE', 'LOG', 'BACKUP') ORDER BY 1"), r"(?m)^encryption \w+=FALSE$", "SAP HANA data not encrypted at rest", need='encryption ')
A("SAP HANA Client Connections Require TLS", 'high', 'tls',
 "Verifies that SAP HANA refuses SQL clients without TLS (sslEnforce in the section communication of global.ini). Without it, a client that does not ask for TLS sends queries, results and data in clear text. Set up certificates and test all clients before you turn it on.",
 INI('communication', 'sslEnforce', 'ssl_enforce'), r"(?m)^ssl_enforce=(?!true$)", "SAP HANA accepts connections without TLS", need='ssl_enforce=')
A("SAP HANA Internal Services Not on All Interfaces", 'high', 'hard',
 "Verifies that SAP HANA's internal services do not listen on all network interfaces (listeninterface in the section communication of global.ini is .local or .internal, not .global). These ports are meant only for other SAP HANA hosts and have been abused to take over systems. SAP accepts .global on multiple-host systems without a separate network, but then only behind a firewall: leave the rule inactive there.",
 INI('communication', 'listeninterface', 'listeninterface'), r"(?m)^listeninterface=\.global$", "SAP HANA internal services on all interfaces", need='listeninterface=')
A("SAP HANA Critical Privileges Limited to Approved Grantees", 'high', 'priv',
 "Verifies that only approved SAP HANA users and roles were granted critical system privileges (DATA ADMIN, USER ADMIN, ROLE ADMIN, INIFILE ADMIN, AUDIT ADMIN, CREDENTIAL ADMIN, ENCRYPTION ROOT KEY ADMIN, TRUST ADMIN) or the roles SAP_INTERNAL_HANA_SUPPORT and CONTENT_ADMIN. SAP states that no user or role in a production database should have DATA ADMIN. SYSTEM and internal users (_SYS_...) are skipped. Lists direct grants: a user with an approved role is not shown.",
 Q(f"""SELECT 'critical=' || {c('GRANTEE')} || ' type=' || GRANTEE_TYPE || ' privilege=' || PRIVILEGE FROM GRANTED_PRIVILEGES WHERE OBJECT_TYPE = 'SYSTEMPRIVILEGE' AND GRANTEE <> 'SYSTEM' AND LEFT(GRANTEE, 5) <> '_SYS_'
 AND PRIVILEGE IN ('DATA ADMIN', 'USER ADMIN', 'ROLE ADMIN', 'INIFILE ADMIN', 'AUDIT ADMIN', 'CREDENTIAL ADMIN', 'ENCRYPTION ROOT KEY ADMIN', 'TRUST ADMIN') ORDER BY 1""")
 + Q(f"SELECT 'critical=' || {c('GRANTEE')} || ' type=' || GRANTEE_TYPE || ' role=' || ROLE_NAME FROM GRANTED_ROLES WHERE ROLE_NAME IN ('SAP_INTERNAL_HANA_SUPPORT', 'CONTENT_ADMIN') AND GRANTEE <> 'SYSTEM' AND LEFT(GRANTEE, 5) <> '_SYS_' ORDER BY 1"),
 r"(?m)^critical=(?!(?:%HANA_ALLOWED_ADMINS%) type=)", "Unapproved critical SAP HANA privilege",
 internal=[('HANA_ALLOWED_ADMINS','none','approved user and role names as a regular expression alternation')])
A("SAP HANA Backed Up Recently", 'high', 'backup',
 "Verifies that a SAP HANA data backup (complete, differential, incremental or data snapshot) succeeded within the allowed time, according to the backup catalog. Log backups do not count. The rule does not see whether a backup can be restored.",
 num('HANA_MAX_BACKUP_HOURS', 48) + Q("SELECT 'last_backup=' || IFNULL(TO_VARCHAR(MAX(UTC_END_TIME), 'YYYY-MM-DD HH24:MI'), 'never') || CASE WHEN IFNULL(MAX(UTC_END_TIME), TO_TIMESTAMP('1970-01-01', 'YYYY-MM-DD')) < ADD_SECONDS(CURRENT_UTCTIMESTAMP, -3600 * $n) THEN ' too_old' ELSE ' ok' END FROM M_BACKUP_CATALOG WHERE STATE_NAME = 'successful' AND ENTRY_TYPE_NAME LIKE '%data%'"),
 r"(?m)^last_backup=.* too_old$", "SAP HANA without recent backup", need='last_backup=', internal=[('HANA_MAX_BACKUP_HOURS','48','oldest accepted backup in hours; any other text counts as the default')])
A("SAP HANA Release Supported", 'high', 'patch',
 "Verifies that the SAP HANA support package stack still gets fixes: 2.0 SPS07 (revision 2.00.070) and later pass. According to SAP's maintenance strategy, SPS05 ended in December 2025, SPS07 is maintained until April 2028, and SPS08 and later get four years each. SPS06 is not listed there any more and fails. The rule does not check for the latest revision.",
 Q("SELECT 'server_version=' || VERSION FROM M_DATABASE"), r"(?m)^server_version=(?:1\.|2\.00\.0[0-6]\d\b)", "SAP HANA release without maintenance", need='server_version=\\d')
if __name__ == '__main__': E.write(sys.argv[1])
