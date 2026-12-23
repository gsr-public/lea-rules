"""Rules that try anonymous and well-known default logins. Each stops at the first accepted login and prints which one it was, never the password."""
from lib import *
import sys
INTRO = (" Ships inactive, because every run causes failed logins in the server's log and may lock an account or trigger alarms. Tell the people who watch these logs, then activate the rule. It needs no check account. ")
def eng(title, guard, setup, params, win=None, limits=''): return Engine(title, guard, setup, '@QUERY@', params, end="echo 'LEA_RULE_query_ok'", win=win, limits=limits)
# try <label> <user> <password>: sets r to accepted, refused or fails the check
LOOP = r'''
while IFS='|' read -r label user pw; do
if [ -z "$label" ]; then continue; fi
attempt "$user" "$pw" "$@"
echo "login=$label user=${user:-none} result=$r"
if [ "$r" = accepted ]; then break; fi
done <<'LEA_LOGINS'
%s
LEA_LOGINS'''
def bash(cases_ok, cases_no): return f'''case "$v" in {cases_ok}) r=accepted;; {cases_no}) r=refused;; *) printf '%s\\n' "$v" >&2; exit 1;; esac'''
def add(E, name, what, logins, label='Default login accepted', **k):
    E.add(name, 'critical', 'auth', what, LOOP.strip() % '\n'.join('|'.join(l) for l in logins), r"(?m)^login=.* result=accepted$", label, need='login=', intro=INTRO, **k)
PG = eng('PostgreSQL', '^(postgres|postmaster)$', need_client('APP_PG_BIN', 'psql', 'PostgreSQL') + r'''
export PGCONNECT_TIMEOUT=10 PGAPPNAME=lea-check PGPASSFILE=/dev/null LC_ALL=C; unset PGPASSWORD
attempt() {
if [ -n "$2" ]; then export PGPASSWORD="$2"; else unset PGPASSWORD; fi
v=$("$bin" -X -w -q -A -t -h "${APP_PG_LOGIN_HOST:-127.0.0.1}" -p "${APP_PG_PORT:-5432}" -U "$1" -d "${APP_PG_DATABASE:-postgres}" -c "SELECT 'login_ok'" 2>&1 </dev/null)
''' + bash('*login_ok*', "*'authentication failed'*|*'no password supplied'*|*'no pg_hba.conf entry'*|*'pg_hba.conf rejects'*") + '\n}', [
 ('APP_PG_BIN','psql',0,'psql program, name or full path'),('APP_PG_LOGIN_HOST','127.0.0.1',0,'host name for the login attempts; a socket directory would let the agent in as itself'),('APP_PG_PORT','5432',0,'port'),('APP_PG_DATABASE','postgres',0,'database to connect to')])
add(PG, "Default Logins Refused by PostgreSQL", "Tries to log in to PostgreSQL over TCP as postgres without a password and with three common passwords. An accepted login means that everyone who reaches the port controls the database. Servers that answer in another language than English report Could not check.",
 [('no password','postgres',''),('default 1','postgres','postgres'),('default 2','postgres','password'),('default 3','postgres','admin')])
MA = eng('MariaDB', '^(mariadbd|mysqld)$', need_client('APP_MARIADB_BIN', 'mariadb', 'MariaDB') + r'''
attempt() {
export MYSQL_PWD="$2"
v=$("$bin" --no-defaults --loose-skip-ssl-verify-server-cert -N -B --connect-timeout=10 --protocol=TCP -h "${APP_MARIADB_LOGIN_HOST:-127.0.0.1}" -P "${APP_MARIADB_PORT:-3306}" -u "$1" -e "SELECT 'login_ok'" 2>&1 </dev/null)
''' + bash('*login_ok*', "*'ERROR 1045 '*|*'ERROR 1698 '*|*'ERROR 1130 '*|*'ERROR 1820 '*|*'ERROR 4151 '*|*'ERROR 1862 '*") + '\n}', [
 ('APP_MARIADB_BIN','mariadb',0,'client program, name or full path (mysql on old releases)'),('APP_MARIADB_LOGIN_HOST','127.0.0.1',0,'host name for the login attempts'),('APP_MARIADB_PORT','3306',0,'port')])
add(MA, "Default Logins Refused by MariaDB", "Tries to log in to MariaDB over TCP with a user name that does not exist (an anonymous account would accept it) and as root without a password and with two common passwords. An accepted login means that everyone who reaches the port gets a session.",
 [('anonymous','lea_nobody',''),('no password','root',''),('default 1','root','root'),('default 2','root','password')])
RE = eng('Redis', '^(redis-server|valkey-server)$', need_client('APP_REDIS_BIN', 'redis-cli', 'Redis') + r'''
set -- -h "${APP_REDIS_HOST:-127.0.0.1}" -p "${APP_REDIS_PORT:-6379}"
case "$APP_REDIS_TLS" in yes) set -- "$@" --tls; if [ -n "$APP_REDIS_CACERT" ]; then set -- "$@" --cacert "$APP_REDIS_CACERT"; fi;; esac
limit=; if command -v timeout >/dev/null; then limit='timeout 15'; fi
attempt() {
if [ -n "$2" ]; then export REDISCLI_AUTH="$2"; else unset REDISCLI_AUTH; fi
shift 2; v=$($limit "$bin" "$@" PING 2>&1 </dev/null)
case "$v" in PONG) r=accepted;; *NOAUTH*|*WRONGPASS*|*DENIED*|*NOPERM*) r=refused;; *) printf '%s\n' "$v" >&2; exit 1;; esac
}''', [
 ('APP_REDIS_BIN','redis-cli',0,'client program, name or full path (valkey-cli works)'),('APP_REDIS_HOST','127.0.0.1',0,'host name'),('APP_REDIS_PORT','6379',0,'port'),('APP_REDIS_TLS','no',0,'yes connects with TLS'),('APP_REDIS_CACERT','',0,'CA file for TLS')])
add(RE, "Default Logins Refused by Redis", "Connects to Redis without a password and with three common passwords. An open Redis gives everyone who reaches the port all data and often a way to run commands on the host. A server on a loopback address without a password fails too, because every local user and every web application with a request forgery bug reaches it.",
 [('no password','',''),('default 1','','foobared'),('default 2','','redis'),('default 3','','password')])
BAO = eng('OpenBao', '^bao$', need_client('APP_BAO_BIN', 'bao', 'OpenBao') + r'''
export BAO_ADDR="${APP_BAO_ADDR:-https://127.0.0.1:8200}" BAO_CLIENT_TIMEOUT=20 BAO_MAX_RETRIES=1
if [ -n "$APP_BAO_CACERT" ]; then export BAO_CACERT="$APP_BAO_CACERT"; fi
if [ -n "$APP_BAO_TLS_SERVER_NAME" ]; then export BAO_TLS_SERVER_NAME="$APP_BAO_TLS_SERVER_NAME"; fi
attempt() {
export BAO_TOKEN="$2"
v=$("$bin" read -field=path auth/token/lookup-self 2>&1 </dev/null)
''' + bash('auth/*', "*'Code: 403'*") + '\n}', [
 ('APP_BAO_BIN','bao',0,'client program, name or full path'),('APP_BAO_ADDR','https://127.0.0.1:8200',0,'server URL'),('APP_BAO_CACERT','',0,'CA file for the server certificate'),('APP_BAO_TLS_SERVER_NAME','',0,'host name expected in the certificate when it differs from the URL')],
 limits='HashiCorp Vault is not covered.')
add(BAO, "Default Tokens Refused by OpenBao", "Tries four root tokens that examples and development setups use for OpenBao. An accepted token means that a development server, or one started from an example, holds real secrets: everyone who reaches the port can read them.",
 [('default 1','token','root'),('default 2','token','dev-only-token'),('default 3','token','myroot'),('default 4','token','vault-plaintext-root-token')])
MSL = [('default 1','sa','sa'),('default 2','sa','Password1'),('default 3','sa','P@ssw0rd'),('default 4','sa','yourStrong(!)Password')]
def win(query):
    return r'''$svc = Get-Service -Name 'MSSQL*' | Where-Object { $_.Name -match '^MSSQL(SERVER$|\$)' -and $_.Status -eq 'Running' }
if (-not $svc) { 'LEA_RULE_no_service'; exit 0 }
$bin = if ($env:APP_MSSQL_BIN) { $env:APP_MSSQL_BIN } else { 'sqlcmd' }
if (-not (Get-Command $bin -ErrorAction SilentlyContinue)) { [Console]::Error.WriteLine("LEA_RULE_no_access: SQL Server client $bin not found"); exit 0 }
$server = if ($env:APP_MSSQL_SERVER) { $env:APP_MSSQL_SERVER } else { 'localhost' }
if ($env:APP_MSSQL_PORT) { $server = $server + ',' + $env:APP_MSSQL_PORT }
$ErrorActionPreference = 'Continue'; $n = 0
foreach ($pw in @(''' + ', '.join(f"'{p}'" for _, _, p in MSL) + r''')) {
$n++; $env:SQLCMDPASSWORD = $pw
$v = (& $bin -S $server -d master -h -1 -W -b -C -l 10 -U sa -Q "SELECT 'login_ok'" 2>&1) -join ' '
if ($v -match 'login_ok') { $r = 'accepted' } elseif ($v -match 'Login failed|locked out') { $r = 'refused' } else { [Console]::Error.WriteLine('LEA_RULE_no_access: SQL Server login attempt failed: ' + $v); exit 0 }
"login=default $n user=sa result=$r"
if ($r -eq 'accepted') { break }
}
'LEA_RULE_query_ok' '''.rstrip()
MS = eng('SQL Server', '^sqlservr$', need_client('APP_MSSQL_BIN', 'sqlcmd', 'SQL Server') + r'''
server="${APP_MSSQL_SERVER:-localhost}"; if [ -n "$APP_MSSQL_PORT" ]; then server="$server,$APP_MSSQL_PORT"; fi
attempt() {
export SQLCMDPASSWORD="$2"
v=$("$bin" -S "$server" -d master -h -1 -W -b -C -l 10 -U "$1" -Q "SELECT 'login_ok'" 2>&1 </dev/null)
''' + bash('*login_ok*', "*'Login failed'*|*'locked out'*") + '\n}', [
 ('APP_MSSQL_BIN','sqlcmd',0,'client program, name or full path'),('APP_MSSQL_SERVER','localhost',0,'host name, with \\instance for a named instance'),('APP_MSSQL_PORT','',0,'TCP port; empty = default port or instance name lookup')],
 win=win, limits='Servers that answer in another language than English report Could not check.')
add(MS, "Default Logins Refused by SQL Server", "Tries to log in to SQL Server as sa with four passwords from examples and manuals. An accepted login gives everyone who reaches the port full control of the instance and often of the host. Four failed logins can lock sa on Windows when the account policy allows fewer. Accepts any server certificate, because no secret is sent.", MSL)
if __name__ == '__main__':
    for e in (PG, MA, RE, BAO, MS): e.write(sys.argv[1])
