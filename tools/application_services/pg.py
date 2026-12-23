from lib import *
import sys
def c(e): return f"translate({e}, E'\\n\\r', '  ')"
E = Engine('PostgreSQL', '^(postgres|postmaster)$', need_client('APP_PG_BIN', 'psql', 'PostgreSQL') + r'''
if [ -n "$APP_PG_PASSWORD" ]; then export PGPASSWORD="$APP_PG_PASSWORD"; fi
if [ -n "$APP_PG_SSLROOTCERT" ]; then export PGSSLROOTCERT="$APP_PG_SSLROOTCERT"; fi
export PGSSLMODE="${APP_PG_SSLMODE:-prefer}" PGCONNECT_TIMEOUT=10 PGAPPNAME=lea-check PGOPTIONS='-c default_transaction_read_only=on -c statement_timeout=20000 -c search_path=pg_catalog'
''', '''"$bin" -X -w -q -A -t -v ON_ERROR_STOP=1 -h "${APP_PG_HOST:-/var/run/postgresql}" -p "${APP_PG_PORT:-5432}" -U "${APP_PG_USER:-lea}" -d "${APP_PG_DATABASE:-postgres}" <<'LEA_QUERY'
@QUERY@
LEA_QUERY''', [
 ('APP_PG_BIN','psql',0,'psql program, name or full path'),('APP_PG_HOST','/var/run/postgresql',0,'socket directory or host name'),('APP_PG_PORT','5432',0,'port'),
 ('APP_PG_USER','lea',0,'database role'),('APP_PG_DATABASE','postgres',0,'database to connect to'),('APP_PG_SSLMODE','prefer',0,'libpq sslmode for TCP connections'),
 ('APP_PG_SSLROOTCERT','',0,'CA file for verify-ca and verify-full'),('APP_PG_PASSWORD','',1,'password; empty = peer login or .pgpass')], end="SELECT 'LEA_RULE_query_ok';")
A = E.add
def S(*names): return '\n'.join(f"SELECT '{n}=' || {c('current_setting(%r)' % n)};" for n in names)
A("PostgreSQL Check Account Logs In With Least Privilege", 'medium', 'priv',
 "Logs in to PostgreSQL with the LEA check account and verifies that the account holds no more rights than the PostgreSQL rules need. Fails when it is a superuser, can create roles or databases, can replicate or bypass row-level security, or is a member of pg_read_server_files, pg_write_server_files, pg_execute_server_program, pg_read_all_data or pg_write_all_data. A monitoring account with these rights turns a stolen agent credential into full access to the data. Activate this rule first: while it reports Could not check, the other PostgreSQL rules cannot check either.",
 f"""SELECT 'account=' || {c('current_user::text')} || ' server_version=' || current_setting('server_version_num');
SELECT 'excess=' || a FROM pg_roles r, LATERAL (VALUES ('superuser', r.rolsuper), ('createrole', r.rolcreaterole), ('createdb', r.rolcreatedb), ('replication', r.rolreplication), ('bypassrls', r.rolbypassrls)) v(a, held) WHERE r.rolname = current_user AND held;
SELECT 'excess=' || rolname FROM pg_roles WHERE rolname IN ('pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program', 'pg_read_all_data', 'pg_write_all_data') AND pg_has_role(current_user, oid, 'member') ORDER BY rolname;""",
 r"(?m)^excess=\S+", "Check account has excess rights", need='account=')
A("PostgreSQL Passwords Use SCRAM-SHA-256", 'high', 'hash',
 "Verifies that password_encryption is scram-sha-256 and that no PostgreSQL role still has an MD5 password hash. MD5 hashes are fast to crack and can be replayed: whoever obtains one can log in without knowing the password. Changing password_encryption does not convert stored hashes, so each role listed must set its password again. The hashes never leave the server: the function lea_check.password_methods() from the setup script returns only role names and the hash type.",
 S('password_encryption') + f"\nSELECT 'role=' || {c('rolname')} || ' method=' || method FROM lea_check.password_methods() ORDER BY 1;",
 r"(?m)^password_encryption=(?!scram-sha-256$)|^role=.* method=(?:md5|other)$", "Weak PostgreSQL password hashing", need='password_encryption=')
HBA = """SELECT 'hba line=' || line_number || ' type=' || type || ' address=' || %s || ' netmask=' || coalesce(netmask, '-') || ' auth=' || auth_method FROM pg_hba_file_rules WHERE error IS NULL ORDER BY line_number;
SELECT 'hba_error line=' || line_number FROM pg_hba_file_rules WHERE error IS NOT NULL AND error NOT LIKE 'hostssl record cannot match%%' ORDER BY line_number;""" % c("coalesce(address, '-')")
HBAN = r"[\s\S]*^hba_error "
A("PostgreSQL Remote Logins Require TLS", 'high', 'tls',
 "Verifies that pg_hba.conf accepts remote PostgreSQL clients only over TLS. When the server listens beyond loopback, every host or hostnossl line for a non-loopback address fails unless its method is reject: a host line also accepts unencrypted connections, even with ssl = on. Without TLS, queries, results and login exchanges can be read or changed on the network. To fix, change these lines to hostssl, set ssl = on and reload. The rule reads the parsed file (view pg_hba_file_rules): changes not yet reloaded already count, a file with errors (which PostgreSQL refuses to load) reports Could not check, line order is not evaluated, and TLS added outside PostgreSQL (a proxy or VPN) is not seen.",
 S('listen_addresses', 'ssl') + '\n' + HBA,
 r"(?m)\A(?![\s\S]*^listen_addresses=(?:localhost|127\.[0-9.]+|::1|[, ])*$)[\s\S]*?^hba line=\d+ type=(?:host|hostnossl|hostgssenc|hostnogssenc) (?!address=(?:127\.\S+ netmask=255\.|::1 netmask=ffff:|(?:localhost|samehost) ))address=.* auth=(?!reject$)\S+$",
 "PostgreSQL accepts remote logins without TLS", need=f'listen_addresses=(?!{HBAN})', unknown='(?m)^hba_error ')
A("PostgreSQL Logins Require Strong Authentication", 'critical', 'auth',
 "Verifies that no line in pg_hba.conf uses the method trust (no password at all), password (password sent in clear text) or ident over the network (the client names itself). A trust line lets anyone who can reach the socket or port log in as any role it covers, including postgres. The method md5 is accepted here because PostgreSQL uses SCRAM on such lines when the stored hash is SCRAM; the rule PostgreSQL Passwords Use SCRAM-SHA-256 covers the hashes. A file with errors reports Could not check. To fix, use peer for local lines and scram-sha-256, cert or an external method for the others, then reload.",
 HBA, r"(?m)^hba line=\d+ type=\S+ .* auth=(?:trust|password)$|^hba line=\d+ type=host\S* .* auth=ident$", "PostgreSQL login without strong authentication", need=f'hba (?!{HBAN})', unknown='(?m)^hba_error ')
A("PostgreSQL Superusers Limited to Approved Roles", 'high', 'priv',
 "Verifies that only approved PostgreSQL roles are superusers that can log in. A superuser bypasses every permission check and can run operating system commands as the database user. Applications should own their schema and nothing more.",
 f"SELECT 'superuser=' || {c('rolname::text')} FROM pg_roles WHERE rolsuper AND rolcanlogin ORDER BY 1;", r"(?m)^superuser=(?!(?:%PG_ALLOWED_SUPERUSERS%)$)", "Unapproved PostgreSQL superuser", need='superuser=',
 internal=[('PG_ALLOWED_SUPERUSERS','postgres','approved role names as a regular expression alternation, for example postgres|dba')])
A("PostgreSQL Roles Without Server File or Program Access", 'high', 'priv',
 "Verifies that no PostgreSQL login role other than a superuser is a member of pg_execute_server_program, pg_read_server_files or pg_write_server_files. These built-in roles run programs or read and write files as the database operating system user, which is enough to become superuser.",
 f"SELECT 'privileged_role=' || {c('m.rolname::text')} || ' via=' || g.rolname FROM pg_roles m CROSS JOIN pg_roles g WHERE g.rolname IN ('pg_execute_server_program', 'pg_read_server_files', 'pg_write_server_files') AND m.rolcanlogin AND NOT m.rolsuper AND pg_has_role(m.oid, g.oid, 'member') ORDER BY 1;",
 r"(?m)^privileged_role=", "PostgreSQL role with server file or program access")
A("PostgreSQL Public Schema Not Writable by Everyone", 'medium', 'priv',
 "Verifies that PUBLIC cannot create objects in the schema public of the connected database. With that right any role can plant functions or operators that other users run by accident (CVE-2018-1058). PostgreSQL 15 removed it for new databases, but upgraded databases keep it. Fix: REVOKE CREATE ON SCHEMA public FROM PUBLIC. Checks only the database in APP_PG_DATABASE.",
 "SELECT 'public_schema_create=' || coalesce((SELECT has_schema_privilege('public', oid, 'CREATE')::text FROM pg_namespace WHERE nspname = 'public'), 'no_schema');", r"(?m)^public_schema_create=true$", "PUBLIC can create objects in schema public", need='public_schema_create=')
A("PostgreSQL Logs Connections and Schema Changes", 'medium', 'audit',
 "Verifies that PostgreSQL records who connects and what they change: log_connections and log_disconnections are on, and log_statement is ddl, mod or all, or the pgaudit extension is loaded with pgaudit.log set. Without these logs an intrusion cannot be reconstructed.",
 S('log_connections', 'log_disconnections') + "\nSELECT 'statement_logging=' || CASE WHEN current_setting('log_statement') <> 'none' THEN current_setting('log_statement') WHEN EXISTS (SELECT 1 FROM lea_check.settings() WHERE name = 'shared_preload_libraries' AND value ~ 'pgaudit') AND coalesce(current_setting('pgaudit.log', true), 'none') NOT IN ('', 'none') THEN 'pgaudit' ELSE 'none' END;",
 r"(?m)^log_connections=(?:off)?$|^log_disconnections=off$|^statement_logging=none$", "PostgreSQL logging incomplete", need='log_connections=')
A("PostgreSQL Data Checksums Enabled", 'low', 'hard',
 "Verifies that the PostgreSQL cluster has data checksums, which detect storage corruption before it spreads into backups and replicas. Enable them on a stopped cluster with pg_checksums --enable.",
 S('data_checksums'), r"(?m)^data_checksums=off$", "PostgreSQL data checksums disabled", need='data_checksums=')
A("PostgreSQL WAL Archiving Working", 'medium', 'backup',
 "Verifies that WAL archiving is on and that the last archive attempt did not fail. Archived WAL is what allows recovery to a point in time; a failing archive command also fills the disk. Servers backed up only with pg_dump or with streaming tools such as pg_receivewal fail this rule: leave it inactive there.",
 S('archive_mode') + "\nSELECT 'archiver=' || CASE WHEN last_failed_time > coalesce(last_archived_time, '-infinity') THEN 'failing' ELSE 'ok' END || ' last_archived=' || coalesce(last_archived_time::text, 'never') FROM pg_stat_archiver;",
 r"(?m)^archive_mode=off$|^archiver=failing", "PostgreSQL WAL archiving off or failing", need='archive_mode=')
A("PostgreSQL Major Version Supported", 'high', 'patch',
 "Verifies that the PostgreSQL major version still gets security fixes. The community supports each major version for five years; version 14 ended in November 2026, so 15 and later pass. Vendor builds with longer support (for example in RHEL) fail although the vendor still patches them.",
 "SELECT 'server_version=' || current_setting('server_version_num');", r"(?m)^server_version=(?:9\d{4}|1[0-4]\d{4})$", "PostgreSQL version without support", need='server_version=')
A("PostgreSQL TLS Protocol 1.2 or Higher", 'high', 'tls',
 "Verifies that PostgreSQL does not accept TLS 1.0 or 1.1 (ssl_min_protocol_version, PostgreSQL 12 and later) when TLS is on. An empty value leaves the choice to OpenSSL and fails. Passes when ssl is off; the rule PostgreSQL Remote Logins Require TLS covers that case.",
 S('ssl') + "\nSELECT 'ssl_min_protocol_version=' || coalesce((SELECT value FROM lea_check.settings() WHERE name = 'ssl_min_protocol_version'), '');", r"(?m)^ssl=on\n(?:.*\n)*?ssl_min_protocol_version=(?!TLSv1\.[23]$)", "PostgreSQL accepts old TLS versions", need='ssl=')
A("PostgreSQL TLS Offers Post-Quantum Key Exchange", 'informative', 'pqc',
 "Reads which key exchange groups PostgreSQL offers and fails when TLS is on and none is a hybrid ML-KEM group such as X25519MLKEM768. Recorded traffic with classical key exchange can be decrypted once large quantum computers exist. PostgreSQL 18 with OpenSSL 3.5 can offer it: ssl_groups = 'X25519MLKEM768:X25519:prime256v1'. Older versions accept a single curve and always fail. A readiness indicator, not a vulnerability. The rule Local TLS Services Negotiate Hybrid Post-Quantum Key Exchange tests the real handshake.",
 S('ssl') + "\nSELECT 'tls_groups=' || coalesce((SELECT max(value) FROM lea_check.settings() WHERE name IN ('ssl_groups', 'ssl_ecdh_curve')), '');", r"(?mi)^ssl=on\ntls_groups=(?!.*MLKEM)", "PostgreSQL without post-quantum key exchange", need='ssl=')
A("PostgreSQL Without Untrusted Languages or File Access Extensions", 'medium', 'hard',
 "Verifies that the connected database has no untrusted procedural language (such as plpython3u or plperlu) and none of the extensions file_fdw, dblink and adminpack. They reach files, programs or other servers from SQL. Checks only the database in APP_PG_DATABASE.",
 f"SELECT 'risky=' || {c('lanname::text')} FROM pg_language WHERE NOT lanpltrusted AND lanname NOT IN ('internal', 'c');\nSELECT 'risky=' || extname FROM pg_extension WHERE extname IN ('file_fdw', 'dblink', 'adminpack');", r"(?m)^risky=", "Risky PostgreSQL language or extension")
A("PostgreSQL Security Definer Functions Set a Search Path", 'medium', 'hard',
 "Verifies that every SECURITY DEFINER function owned by a superuser in the connected database fixes its search_path. Without it a caller can put own objects first in the path and run code as the superuser. Fix: ALTER FUNCTION ... SET search_path = pg_catalog, pg_temp. Checks only the database in APP_PG_DATABASE; functions that belong to extensions are skipped.",
 f"""SELECT 'unsafe_function=' || {c("n.nspname || '.' || p.proname")} FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace JOIN pg_roles r ON r.oid = p.proowner WHERE p.prosecdef AND r.rolsuper AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND NOT EXISTS (SELECT 1 FROM unnest(p.proconfig) s WHERE s LIKE 'search_path=%') AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e') ORDER BY 1 LIMIT 200;""",
 r"(?m)^unsafe_function=", "Security definer function without search_path")
if __name__ == '__main__': E.write(sys.argv[1])
