from lib import *
import sys
E = Engine('Redis', '^(redis-server|valkey-server)$', need_client('APP_REDIS_BIN', 'redis-cli', 'Redis') + r'''
if [ -n "$APP_REDIS_PASSWORD" ]; then export REDISCLI_AUTH="$APP_REDIS_PASSWORD"; fi
if [ -n "$APP_REDIS_SOCKET" ]; then set -- -s "$APP_REDIS_SOCKET"; else set -- -h "${APP_REDIS_HOST:-127.0.0.1}" -p "${APP_REDIS_PORT:-6379}"; fi
if [ -n "$APP_REDIS_PASSWORD" ] && [ -n "$APP_REDIS_USER" ]; then set -- "$@" --user "$APP_REDIS_USER"; fi
case "$APP_REDIS_TLS" in yes) set -- "$@" --tls; if [ -n "$APP_REDIS_CACERT" ]; then set -- "$@" --cacert "$APP_REDIS_CACERT"; fi;; esac
limit=; if command -v timeout >/dev/null; then limit='timeout 30'; fi
''', '''{ err=$($limit "$bin" "$@" ACL WHOAMI 2>&1); case "$err" in *'AUTH failed'*|*NOAUTH*|*NOPERM*|*ERR*|*'Could not connect'*|*rror:*|'') echo "$err" | sed 's/^/client: /' >&2; exit 0;; esac
$limit "$bin" "$@" <<'LEA_QUERY'
@QUERY@
LEA_QUERY
} | awk '/^(NOPERM|NOAUTH|ERR|LOADING|MASTERDOWN|UNKNOWN)/ { print "client: " $0 | "cat >&2"; bad = 1 } { print } END { if (!bad && NR) print "LEA_RULE_query_ok" }' ''', [
 ('APP_REDIS_BIN','redis-cli',0,'client program, name or full path (valkey-cli works)'),('APP_REDIS_HOST','127.0.0.1',0,'host name'),('APP_REDIS_PORT','6379',0,'port'),
 ('APP_REDIS_SOCKET','',0,'socket file; when set, host and port are not used'),('APP_REDIS_TLS','no',0,'yes connects with TLS'),('APP_REDIS_CACERT','',0,'CA file for TLS'),
 ('APP_REDIS_USER','lea',0,'ACL user, used together with a password'),('APP_REDIS_PASSWORD','',1,'password; empty = connect as the default user')],
 filt="sed -E '/^user /s/ [#<>!][^ ]*/ REDACTED/g'", limits='Needs Redis 7 or Valkey (Redis 6 works for most rules).')
A = E.add
def K(*n): return '\n'.join(f"CONFIG GET {x}" for x in n)
def kv(k, v): return rf"^{re.escape(k)}\n{v}"
LOOP = r"^bind\n(?:-?(?:127\.[0-9.]+|::1|localhost)[ ]?)+$"
A("Redis Check Account Logs In With Least Privilege", 'medium', 'priv',
 "Logs in to Redis with the LEA check account and verifies that the login is not the default user and has no access to keys or all commands. The account needs only CONFIG GET, ACL LIST, ACL WHOAMI and INFO. CONFIG GET can also read requirepass, so treat its password as sensitive. Activate this rule first: while it reports Could not check, the other Redis rules cannot check either.",
 "ACL WHOAMI\nACL LIST", r"\Adefault\n|\A([^\n]+)\n(?:[^\n]*\n)*?user \1 on [^\n]*(?:\+@all|allcommands|[ (]~\*|allkeys|\+@admin|\+@dangerous)", "Redis check account has excess rights")
A("Redis Default User Requires a Password", 'critical', 'auth',
 "Verifies that the Redis default user is off or needs a password. A passwordless default user gives every client that can connect full control of the data and, through configuration commands, often of the host. Password hashes in the ACL list are replaced with REDACTED on the host.",
 "ACL LIST", r"(?m)^user default on (?:.* )?nopass(?: |$)", "Redis default user without password", need='user ')
A("Redis Full Command Access Limited to Approved Users", 'high', 'priv',
 "Verifies that only approved Redis users may run all commands or the categories admin and dangerous. These include CONFIG SET, MODULE LOAD, DEBUG, FLUSHALL and REPLICAOF, which delete data or take over the host. Give applications the commands they use, for example +@all -@admin -@dangerous. Categories that a later rule on the same line removes again do not count.",
 "ACL LIST", r"(?m)^user (?!(?:%REDIS_ALLOWED_ADMINS%) )\S+ on (?:.* )?(?:(?:\+@all|allcommands)(?=(?: |$))(?!.* -@all(?: |$))(?!(?=.* -@admin(?: |$)).* -@dangerous(?: |$))|\+@admin(?=(?: |$))(?!.* -@(?:admin|all)(?: |$))|\+@dangerous(?=(?: |$))(?!.* -@(?:dangerous|all)(?: |$)))", "Unapproved Redis user with full command access", need='user ',
 internal=[('REDIS_ALLOWED_ADMINS','admin','approved user names as a regular expression alternation; add default when applications rely on it')])
A("Redis Protected Mode Enabled", 'medium', 'hard',
 "Verifies that Redis protected-mode is on. It refuses remote clients as long as the default user has no password, a safety net for the day someone changes the bind address.",
 K('protected-mode'), '(?m)' + kv('protected-mode', 'no$'), "Redis protected mode off", need='protected-mode$')
A("Redis Remote Connections Require TLS", 'high', 'tls',
 "Verifies that Redis offers no unencrypted port on the network: port is 0, or bind lists only loopback addresses. Redis sends passwords and data in clear text without TLS. Use tls-port and set port to 0. TLS added outside Redis (stunnel, a service mesh) is not seen.",
 K('port', 'bind'), rf"(?m)\A(?!port\n0$)(?![\s\S]*{LOOP})[\s\S]*^bind$", "Redis unencrypted port on the network", need='port$')
A("Redis TLS Protocol 1.2 or Higher", 'high', 'tls',
 "Verifies that Redis tls-protocols does not name TLS 1.0 or 1.1. An empty value means TLS 1.2 and 1.3. Passes when Redis has no TLS port; the rule Redis Remote Connections Require TLS covers that case.",
 K('tls-port', 'tls-protocols'), r"(?mi)\A(?!tls-port\n0$)[\s\S]*^tls-protocols\n.*TLSv1(?:\.[01])?(?![.\d])", "Redis accepts old TLS versions", need='tls-')
A("Redis Replication Uses TLS", 'medium', 'tls',
 "Verifies that a Redis replica connects to its primary with TLS (tls-replication yes). Replication carries the whole data set and the replication password. Primaries and standalone servers pass; check their replicas.",
 "INFO replication\n" + K('tls-replication'), r"(?m)^role:slave\r?$[\s\S]*^tls-replication\nno$", "Redis replication without TLS", need='# Replication')
A("Redis Debug and Module Commands Disabled", 'high', 'hard',
 "Verifies that enable-debug-command, enable-module-command and enable-protected-configs are no (or local). MODULE LOAD runs native code in the server, and protected settings such as dir and dbfilename let a client write files on the host. Redis 7 and later; older releases report Could not check.",
 K('enable-debug-command', 'enable-module-command', 'enable-protected-configs'), r"(?m)^enable-(?:debug-command|module-command|protected-configs)\nyes$", "Redis debug or module commands enabled", need='enable-', unknown=r"(?m)\A(?![\s\S]*^enable-)")
A("Redis Persistence Working", 'medium', 'backup',
 "Verifies that the last Redis background save, append-only rewrite and append-only write succeeded. After a failed save, a restart loses data, and by default Redis stops accepting writes. A server with persistence turned off passes.",
 "INFO persistence", r"(?m)^(?:rdb_last_bgsave_status|aof_last_bgrewrite_status|aof_last_write_status):err", "Redis persistence failing", need='# Persistence')
A("Redis Memory Limit Set", 'low', 'hard',
 "Verifies that Redis maxmemory is set. Without a limit one client can fill the host's memory and stop other services.",
 K('maxmemory'), '(?m)' + kv('maxmemory', '0$'), "Redis without memory limit", need='maxmemory$')
if __name__ == '__main__': E.write(sys.argv[1])
