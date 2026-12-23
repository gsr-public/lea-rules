from lib import *
import sys
E = Engine('MariaDB', '^(mariadbd|mysqld)$', need_client('APP_MARIADB_BIN', 'mariadb', 'MariaDB') + r'''
if [ -n "$APP_MARIADB_PASSWORD" ]; then export MYSQL_PWD="$APP_MARIADB_PASSWORD"; fi
if [ -n "$APP_MARIADB_HOST" ]; then set -- -h "$APP_MARIADB_HOST" -P "${APP_MARIADB_PORT:-3306}" --protocol=TCP; else set -- -S "${APP_MARIADB_SOCKET:-/run/mysqld/mysqld.sock}"; fi
if [ -n "$APP_MARIADB_SSL_CA" ]; then set -- "$@" --ssl --ssl-ca="$APP_MARIADB_SSL_CA" --ssl-verify-server-cert; fi
''', '''"$bin" --no-defaults -N -B --connect-timeout=10 -u "${APP_MARIADB_USER:-lea}" "$@" <<'LEA_QUERY'
SET SESSION TRANSACTION READ ONLY; SET SESSION max_statement_time = 20;
@QUERY@
LEA_QUERY''', [
 ('APP_MARIADB_BIN','mariadb',0,'client program, name or full path (mysql on old releases)'),('APP_MARIADB_SOCKET','/run/mysqld/mysqld.sock',0,'socket file, used while APP_MARIADB_HOST is empty'),
 ('APP_MARIADB_HOST','',0,'host name for a TCP connection'),('APP_MARIADB_PORT','3306',0,'port for TCP'),('APP_MARIADB_USER','lea',0,'database user'),
 ('APP_MARIADB_SSL_CA','',0,'CA file; when set, TLS and a valid certificate are required'),('APP_MARIADB_PASSWORD','',1,'password; empty = unix_socket login')], end="SELECT 'LEA_RULE_query_ok';",
 limits='MySQL is not supported: its account tables differ.')
A = E.add
def V(*n): return '\n'.join(f"SELECT CONCAT('{x}=', COALESCE(@@GLOBAL.{x}, ''));" for x in n)
ACC = "SELECT CONCAT('%s=', user, '@', host) FROM lea_check.accounts WHERE %s ORDER BY 1;"
LOCALH = "host NOT IN ('localhost', '127.0.0.1', '::1')"
A("MariaDB Check Account Logs In With Least Privilege", 'medium', 'priv',
 "Logs in to MariaDB with the LEA check account and verifies that it holds nothing beyond USAGE and read access to the schema lea_check from the setup script. A monitoring account with wider rights turns a stolen agent credential into access to the data. Activate this rule first: while it reports Could not check, the other MariaDB rules cannot check either.",
 "SELECT CONCAT('account=', CURRENT_USER(), ' server_version=', VERSION());\nSELECT CONCAT('excess=', privilege_type) FROM information_schema.user_privileges WHERE grantee = CONCAT(\"'\", REPLACE(CURRENT_USER(), '@', \"'@'\"), \"'\") AND privilege_type <> 'USAGE';\nSELECT CONCAT('excess=', privilege_type, ' on ', table_schema) FROM information_schema.schema_privileges WHERE NOT (table_schema = 'lea_check' AND privilege_type = 'SELECT');\nSELECT CONCAT('readable=', COUNT(*)) FROM lea_check.accounts;",
 r"(?m)^excess=", "Check account has excess rights", need='account=')
A("MariaDB Accounts Require Authentication", 'critical', 'auth',
 "Verifies that MariaDB has no anonymous account and no unlocked account that can log in with an empty password. Such an account gives anyone who reaches the socket or port a session. The view lea_check.accounts from the setup script reports only whether a password is set, never the hash.",
 ACC % ('open_account', "locked = 0 AND (user = '' OR no_password = 1)"), r"(?m)^open_account=", "MariaDB account without authentication")
A("MariaDB Accounts Use Strong Password Plugins", 'medium', 'hash',
 "Verifies that no unlocked MariaDB account can log in with mysql_native_password or mysql_old_password. Both store hashes based on SHA-1 or weaker without a salt, so a leaked hash is cheap to crack and equal passwords show. Use ed25519 or parsec, or unix_socket for local accounts. Older client libraries may not support these plugins: test applications before changing accounts.",
 "SELECT CONCAT('weak_account=', user, '@', host, ' plugin=', plugins) FROM lea_check.accounts WHERE locked = 0 AND no_password = 0 AND plugins REGEXP 'mysql_native_password|mysql_old_password' ORDER BY 1;", r"(?m)^weak_account=", "Weak MariaDB password plugin")
A("MariaDB Administrators Log In Locally Only", 'high', 'priv',
 "Verifies that no unlocked MariaDB account with administrative rights (SUPER, CREATE USER, GRANT OPTION, FILE or SHUTDOWN) accepts logins from other hosts. Remote administrator logins expose the server to password guessing. Limit these accounts to localhost and administer over SSH.",
 ACC % ('remote_admin', f"locked = 0 AND admin = 1 AND {LOCALH}"), r"(?m)^remote_admin=(?!(?:%MARIADB_ALLOWED_REMOTE_ADMINS%)$)", "MariaDB administrator can log in remotely",
 internal=[('MARIADB_ALLOWED_REMOTE_ADMINS','none','approved accounts as a regular expression alternation of user@host, for example dba@10\\.0\\.0\\.5')])
A("MariaDB Administrators Limited to Approved Accounts", 'high', 'priv',
 "Verifies that only approved MariaDB accounts hold administrative rights (SUPER, CREATE USER, GRANT OPTION, FILE or SHUTDOWN at global level). FILE reads and writes files on the server, the others allow taking over any account.",
 "SELECT CONCAT('admin=', user) FROM lea_check.accounts WHERE locked = 0 AND admin = 1 GROUP BY user ORDER BY 1;", r"(?m)^admin=(?!(?:%MARIADB_ALLOWED_ADMINS%)$)", "Unapproved MariaDB administrator",
 internal=[('MARIADB_ALLOWED_ADMINS','root|mariadb\\.sys|mysql','approved user names as a regular expression alternation')])
A("MariaDB Remote Logins Require TLS", 'high', 'tls',
 "Verifies that remote MariaDB clients must use TLS. Passes when require_secure_transport is on, when the server does not listen on the network (skip_networking or a loopback bind_address), or when every unlocked account that accepts other hosts has REQUIRE SSL, X509 or a certificate condition. Without TLS, queries, results and logins can be read or changed on the network.",
 V('require_secure_transport', 'skip_networking', 'bind_address') + '\n' + ACC % ('remote_without_tls', f"locked = 0 AND tls_required = 0 AND {LOCALH}"),
 r"(?m)\A(?![\s\S]*^(?:require_secure_transport=(?:1|ON)|skip_networking=(?:1|ON)|bind_address=(?:127\.[0-9.]+|::1|localhost))$)[\s\S]*^remote_without_tls=", "MariaDB accepts remote logins without TLS", need='require_secure_transport=')
A("MariaDB TLS Protocol 1.2 or Higher", 'high', 'tls',
 "Verifies that MariaDB has TLS configured and does not accept TLS 1.0 or 1.1 (tls_version). Fails when TLS is not available at all, unless the server does not listen on the network.",
 V('skip_networking', 'bind_address', 'have_ssl', 'tls_version'), r"(?m)\A(?![\s\S]*^(?:skip_networking=(?:1|ON)|bind_address=(?:127\.[0-9.]+|::1|localhost))$)[\s\S]*(?:^have_ssl=(?!YES$)|^tls_version=(?:.*\bTLSv1\.[01]\b|$))", "MariaDB TLS missing or outdated", need='have_ssl=')
A("MariaDB Audit Logging Active", 'medium', 'audit',
 "Verifies that the MariaDB audit plugin (server_audit) is loaded, logging is on and connections are recorded. An empty server_audit_events logs everything. Without it, logins and failed logins leave no complete trace.",
 "SELECT CONCAT('server_audit=', COALESCE((SELECT plugin_status FROM information_schema.plugins WHERE plugin_name = 'SERVER_AUDIT'), 'ABSENT'));\nSELECT CONCAT(LOWER(variable_name), '=', variable_value) FROM information_schema.global_variables WHERE variable_name IN ('SERVER_AUDIT_LOGGING', 'SERVER_AUDIT_EVENTS') ORDER BY 1;",
 r"(?mi)^server_audit=(?!ACTIVE$)|^server_audit_logging=OFF$|^server_audit_events=(?!.*CONNECT)\S+$", "MariaDB audit logging off", need='server_audit=')
A("MariaDB File Import and Export Restricted", 'medium', 'hard',
 "Verifies that local_infile is off and that secure_file_priv names a directory or is NULL. With local_infile a client can be tricked into sending its own files; an empty secure_file_priv lets accounts with the FILE right read and write files anywhere the server can.",
 "SELECT CONCAT('local_infile=', @@GLOBAL.local_infile);\nSELECT CONCAT('secure_file_priv=', COALESCE(NULLIF(@@GLOBAL.secure_file_priv, ''), IF(@@GLOBAL.secure_file_priv IS NULL, 'NULL', 'EMPTY')));", r"(?m)^local_infile=(?:1|ON)$|^secure_file_priv=EMPTY$", "MariaDB file import or export open", need='local_infile=')
A("MariaDB Password Policy Enforced", 'medium', 'pw',
 "Verifies that a MariaDB password validation plugin (simple_password_check or cracklib_password_check) is active and that strict_password_validation is on, so weak passwords are refused and ready-made hashes cannot bypass the check.",
 "SELECT CONCAT('validation_plugins=', COUNT(*)) FROM information_schema.plugins WHERE plugin_type = 'PASSWORD VALIDATION' AND plugin_status = 'ACTIVE' AND plugin_name IN ('simple_password_check', 'cracklib_password_check');\n" + V('strict_password_validation'),
 r"(?m)^validation_plugins=0$|^strict_password_validation=(?:0|OFF)$", "MariaDB password policy missing", need='validation_plugins=')
A("MariaDB Tables Encrypted at Rest", 'medium', 'rest',
 "Verifies that MariaDB encrypts new InnoDB tables, the redo log, temporary files and binary logs. Encryption protects copied data files and backups of the data directory; it needs a key management plugin. Hosts that rely on disk encryption alone fail: leave the rule inactive there.",
 V('innodb_encrypt_tables', 'innodb_encrypt_log', 'encrypt_tmp_files', 'encrypt_binlog'), r"(?mi)^(?:innodb_encrypt_tables|innodb_encrypt_log|encrypt_tmp_files|encrypt_binlog)=(?:OFF|0)$", "MariaDB data not encrypted at rest", need='innodb_encrypt_tables=')
A("MariaDB Release Supported", 'high', 'patch',
 "Verifies that the MariaDB release series still gets security fixes. Long-term series 10.11, 11.4, 11.8 and 12.3 and later pass; 10.6 ended in July 2026 and short-term series end when the next one appears. Distribution builds with longer vendor support fail although the vendor still patches them.",
 "SELECT CONCAT('server_version=', VERSION());", r"(?m)^server_version=(?:5\.|10\.(?:\d|10)\.|11\.(?:[0-3]|[5-7])\.|12\.[0-2]\.)", "MariaDB release without support", need='server_version=')
A("MariaDB Test Database Removed", 'low', 'hard',
 "Verifies that the MariaDB database test does not exist. Older installations create it with access for every account, including anonymous ones. Remove it with mariadb-secure-installation. The view lea_check.databases from the setup script lists the name.",
 "SELECT CONCAT('test_databases=', COUNT(*)) FROM lea_check.databases WHERE name = 'test';", r"(?m)^test_databases=[1-9]", "MariaDB test database present", need='test_databases=')
A("MariaDB Binary Log Enabled", 'low', 'backup',
 "Verifies that MariaDB writes a binary log, which recovery to a point in time after the last backup needs. The rule does not see whether backups run.",
 V('log_bin'), r"(?m)^log_bin=(?:0|OFF)$", "MariaDB binary log disabled", need='log_bin=')
if __name__ == '__main__': E.write(sys.argv[1])
