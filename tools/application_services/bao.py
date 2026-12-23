from lib import *
import sys
# The bao client prints JSON with one key per line, so awk can pick the needed keys without jq. Nothing else of a response is printed.
E = Engine('OpenBao', '^bao$', need_client('APP_BAO_BIN', 'bao', 'OpenBao') + r'''
export BAO_ADDR="${APP_BAO_ADDR:-https://127.0.0.1:8200}" BAO_CLIENT_TIMEOUT=20 BAO_MAX_RETRIES=1
if [ -n "$APP_BAO_CACERT" ]; then export BAO_CACERT="$APP_BAO_CACERT"; fi
if [ -n "$APP_BAO_TLS_SERVER_NAME" ]; then export BAO_TLS_SERVER_NAME="$APP_BAO_TLS_SERVER_NAME"; fi
if [ -n "$APP_BAO_NAMESPACE" ]; then export BAO_NAMESPACE="$APP_BAO_NAMESPACE"; fi
if [ -n "$APP_BAO_TOKEN" ]; then export BAO_TOKEN="$APP_BAO_TOKEN"; elif [ -n "$APP_BAO_TOKEN_FILE" ]; then BAO_TOKEN=$(cat "$APP_BAO_TOKEN_FILE"); export BAO_TOKEN; fi
get() { v=$("$bin" read -format=json "$1") || exit 1; }
list() { v=$("$bin" list -format=json "$1") || [ "$v" = '{}' ] || exit 1; }
json() { printf '%s\n' "$v" | awk "$1"; }
''', '@QUERY@', [
 ('APP_BAO_BIN','bao',0,'client program, name or full path'),('APP_BAO_ADDR','https://127.0.0.1:8200',0,'server URL'),('APP_BAO_CACERT','',0,'CA file for the server certificate'),
 ('APP_BAO_TLS_SERVER_NAME','',0,'host name expected in the certificate when it differs from the URL'),('APP_BAO_NAMESPACE','',0,'namespace; empty = root'),
 ('APP_BAO_TOKEN_FILE','',0,'file that holds the token, for example a bao agent sink; used while APP_BAO_TOKEN is empty'),('APP_BAO_TOKEN','',1,'token; empty = token file, or the agent user\'s ~/.vault-token')],
 end="echo 'LEA_RULE_query_ok'", limits='HashiCorp Vault is not covered. A host that runs only bao agent or bao proxy reports Could not check.')
A = E.add
VAL = r'function val(s) { sub(/^[^:]*: */, "", s); sub(/,$/, "", s); gsub(/"/, "", s); return s } '
def KEYS(rx): return "json '" + VAL + r'/^ *"(' + rx + r''')": / { k = $0; sub(/^ *"/, "", k); sub(/".*/, "", k); print k "=" val($0) }' '''.strip()
STATE = 'get sys/config/state/sanitized\n'
# one line per listener: listener=<type> address=<a> tls_disable=<v> tls_min_version=<v>
LISTEN = STATE + "json '" + VAL + r'''/^    "listeners": \[/ { on = 1; next } on && /^    \]/ { on = 0 }
on && /"address":/ { a = val($0) } on && /"tls_disable":/ { d = val($0) } on && /"tls_min_version":/ { m = val($0) } on && /"type":/ { t = val($0) }
on && /^      }/ { print "listener=" t " address=" (a == "" ? "default" : a) " tls_disable=" (d == "" ? "false" : d) " tls_min_version=" (m == "" ? "default" : m); a = d = m = t = "" }' '''.rstrip()
A("OpenBao Check Token Has Least Privilege", 'medium', 'priv',
 "Logs in to OpenBao with the LEA check token and verifies that it can do no more than the OpenBao rules need. Fails when the token has the root policy, or can change policies, create tokens, seal the server, read raw storage or manage auth methods and secret engines. A monitoring token with these rights turns a stolen agent credential into access to the secrets. Prints policy names and capabilities, never the token or its accessor. Activate this rule first: while it reports Could not check, the other OpenBao rules cannot check either.",
 "get auth/token/lookup-self\njson '" + VAL + r'''/^    "(identity_)?policies": \[/ { on = 1; next } /^    \]/ { on = 0 } on { sub(/^ */, ""); print "policy=" val($0) } /^    "ttl":/ { print "ttl_seconds=" val($0) }'
for p in sys/policies/acl/lea-probe auth/token/create sys/seal sys/raw/lea-probe sys/auth/lea-probe sys/mounts/lea-probe; do
c=$("$bin" token capabilities "$p") || exit 1
echo "capabilities path=$p allowed=$(echo "$c" | tr -d ' ')"
done''',
 r"(?m)^policy=root$|^capabilities path=\S+ allowed=(?!deny$)", "Check token has excess rights", need='(?:policy|ttl_seconds)=')
A("OpenBao Audit Device Enabled", 'high', 'audit',
 "Verifies that OpenBao has at least one audit device that writes somewhere: a file device pointing to /dev/null does not count. The audit log is the only record of who read which secret. Since OpenBao 2.4 audit devices are declared in the server configuration (audit block) and loaded on reload.",
 "get sys/audit\njson '" + VAL + r'''/^    "[^"]*": \{/ { n = $1; gsub(/[":]/, "", n) } /^      "type":/ { t = val($0) } /"file_path":/ { f = val($0) }
/^    }/ && n != "" { print "audit_device=" n " type=" t " target=" (f == "" ? "-" : f); c++; if (f != "/dev/null") u++; n = t = f = "" } END { print "usable_audit_devices=" u + 0 }' ''',
 r"(?m)^usable_audit_devices=0$", "OpenBao without audit device", need='(?:audit_device=.*\\n)*usable_audit_devices=')
A("OpenBao Audit Log Hides Secret Values", 'high', 'audit',
 "Verifies that no OpenBao audit device has log_raw on. With log_raw, tokens and secrets are written to the audit log in clear text instead of as HMAC values, so everyone who can read the log or its copies in a log platform can read the secrets. Passes when no audit device exists; the rule OpenBao Audit Device Enabled covers that case.",
 "get sys/audit\njson '" + VAL + r'''/^    "[^"]*": \{/ { n = $1; gsub(/[":]/, "", n); r = "false" } /"log_raw":/ { r = val($0) } /^    }/ && n != "" { print "audit_device=" n " log_raw=" r; n = "" }' ''',
 r"(?mi)^audit_device=.* log_raw=(?:true|1|t)$", "OpenBao audit device logs raw values")
A("OpenBao Listeners Require TLS", 'high', 'tls',
 "Verifies that every OpenBao TCP listener that is reachable from other hosts uses TLS. A listener with tls_disable on sends tokens and secrets in clear text. Listeners on a loopback address and unix sockets are accepted, because a local TLS proxy may stand in front of them.",
 LISTEN, r"(?mi)^listener=tcp address=(?!127\.|\[?::1\]?:|localhost:|default ).* tls_disable=(?:true|1|t) ", "OpenBao listener without TLS", need='listener=')
A("OpenBao Listeners Use TLS 1.2 or Higher", 'high', 'tls',
 "Verifies that no OpenBao listener sets tls_min_version to TLS 1.0 or 1.1. Without the setting OpenBao requires TLS 1.2 (shown as default). Listeners without TLS are covered by the rule OpenBao Listeners Require TLS.",
 LISTEN, r"(?mi)^listener=\S+ .* tls_disable=(?:false|0|f) tls_min_version=tls1[01]$", "OpenBao accepts old TLS versions", need='listener=')
A("OpenBao Token Lifetime Limited", 'medium', 'auth',
 "Verifies that the longest lifetime a login token can reach stays within the limit, for the server (max_lease_ttl) and for every auth method with its own setting. A stolen token works until it expires. Periodic tokens and root tokens have no such maximum; the rule OpenBao Has No Active Root Tokens covers the latter.",
 "max='%BAO_MAX_TOKEN_TTL%'; case \"$max\" in ''|*[!0-9]*) max=2764800;; esac\n" + STATE + "sys=$(json '" + VAL + r'''/^    "max_lease_ttl":/ { print val($0) }')
case "$sys" in ''|0|*[!0-9]*) sys=2764800;; esac
get sys/auth
{ echo "server $sys"; json ' ''' + VAL + r'''/^    "[^"]*": \{/ { n = $1; gsub(/[":]/, "", n) } /"max_lease_ttl":/ && val($0) + 0 > 0 { print n " " val($0) }'; } | awk -v max="$max" '{ print "max_token_ttl=" $1 " seconds=" $2 " limit=" max " " ($2 + 0 > max + 0 ? "too_long" : "ok") }' ''',
 r"(?m)^max_token_ttl=.* too_long$", "OpenBao token lifetime too long", need='max_token_ttl=',
 internal=[('BAO_MAX_TOKEN_TTL','2764800','longest accepted lifetime in seconds; the default is the OpenBao default of 32 days, 86400 is one day; any other text counts as the default')])
A("OpenBao Unseal Key Shared or Auto-Unseal Configured", 'medium', 'priv',
 "Verifies that no small group can unseal OpenBao alone: with a Shamir seal, at least the required number of key shares must be needed to unseal. A threshold of 1 means one person, or one leaked file, holds the root of all secrets. Passes with auto-unseal (KMS, HSM or transit seal), where the key never leaves the external system.",
 "min='%BAO_MIN_UNSEAL_SHARES%'; case \"$min\" in ''|*[!0-9]*) min=3;; esac\nget sys/seal-status\n" + "json '" + VAL + r'''/^    "type":/ { t = val($0) } /^    "t":/ { k = val($0) } /^    "n":/ { n = val($0) } END { print "seal=" t " threshold=" k " shares=" n }' | awk -v min="$min" '{ split($2, a, "="); print $0 " required=" min " " ($1 == "seal=shamir" && a[2] + 0 < min + 0 ? "too_few" : "ok") }' ''',
 r"(?m)^seal=.* too_few$", "OpenBao unseal threshold too low", need='seal=\\S',
 internal=[('BAO_MIN_UNSEAL_SHARES','3','lowest accepted number of key shares needed to unseal; any other text counts as the default')])
A("OpenBao Has No Active Root Tokens", 'high', 'acct',
 "Verifies that no token with the root policy exists. A root token bypasses every policy and usually never expires. It is meant for the first setup or an emergency: revoke it afterwards, and create a new one with bao operator generate-root when needed. Looks up each token by its accessor and prints only how and when root tokens were created, never a token or accessor. Reports Could not check when the namespace holds more tokens than the limit, because each lookup is one request.",
 "max='%BAO_MAX_TOKENS%'; case \"$max\" in ''|*[!0-9]*) max=500;; esac\nlist auth/token/accessors\n" + r'''ids=$(printf '%s\n' "$v" | awk -F'"' 'NF > 2 { print $2 }')
n=$(printf '%s\n' "$ids" | awk 'NF' | wc -l | tr -d ' ')
echo "tokens=$n"
if [ "$n" -gt "$max" ]; then echo "more than $max tokens" >&2; exit 1; fi
for a in $ids; do
if v=$("$bin" write -format=json auth/token/lookup-accessor accessor="$a" 2>&1); then
json ' ''' + VAL + r'''/^    "(identity_)?policies": \[/ { on = 1; next } /^    \]/ { on = 0 } on && /^ *"root",?$/ { r = 1 } /^    "path":/ { p = val($0) } /^    "creation_time":/ { i = val($0) } /^    "ttl":/ { t = val($0) } END { if (r) print "root_token created_by=" p " created_epoch=" i " ttl_seconds=" t }'
else
case "$v" in (*'invalid accessor'*|*'Code: 404'*) ;; (*) echo 'token lookup refused' >&2; exit 1;; esac
fi
done''',
 r"(?m)^root_token ", "Active OpenBao root token", need='tokens=',
 internal=[('BAO_MAX_TOKENS','500','most tokens to look up; any other text counts as the default')])
A("OpenBao Password Logins Require MFA", 'high', 'mfa',
 "Verifies that every OpenBao auth method with passwords (userpass, ldap, radius) is covered by a login enforcement for multi-factor authentication, by method type or by the accessor of the mount. Enforcements limited to groups or entities do not count, because users outside them log in with a password only. Passes when no such method is enabled.",
 r'''enf=
list identity/mfa/login-enforcement
for e in $(printf '%s\n' "$v" | awk -F'"' 'NF > 2 { print $2 }'); do
get "identity/mfa/login-enforcement/$e"
enf="$enf $(json '/^    "auth_method_(types|accessors)": \[/ { on = 1; next } /^    \]/ { on = 0 } on { gsub(/[ ",]/, ""); print }' | tr '\n' ' ')"
done
get sys/auth
json ' ''' .rstrip() + VAL + r'''/^    "[^"]*": \{/ { n = $1; gsub(/[":]/, "", n) } /^      "accessor":/ { a = val($0) } /^      "type":/ { t = val($0) } /^    }/ && n != "" { print n, t, a; n = "" }' | while read -r n t a; do
case "$t" in userpass|ldap|radius) ;; *) continue;; esac
m=no; for e in $enf; do if [ "$e" = "$t" ] || [ "$e" = "$a" ]; then m=yes; fi; done
echo "password_login=$n type=$t mfa=$m"
done''',
 r"(?m)^password_login=.* mfa=no$", "OpenBao password login without MFA")
A("OpenBao Without Unsafe Server Options", 'medium', 'hard',
 "Verifies that the OpenBao server options for debugging and compatibility are off: raw_storage_endpoint (reads and writes storage below all policies), introspection_endpoint (exposes internal state), unsafe_allow_api_audit_creation (lets an administrator add an audit device that writes to any file through the API) and unsafe_cross_namespace_identity (lets identities cross namespaces).",
 STATE + KEYS('raw_storage_endpoint|introspection_endpoint|unsafe_allow_api_audit_creation|unsafe_cross_namespace_identity'),
 r"(?mi)^\w+=(?:true|1)$", "Unsafe OpenBao server option on", need='\\w+=')
A("OpenBao Release Supported", 'high', 'patch',
 "Verifies that the OpenBao release series still gets fixes. The project publishes no end-of-support dates; its releases show that the current series and the one before it get security fixes. In December 2026 these are 2.7 and 2.6, so 2.6 and later pass.",
 "get sys/seal-status\n" + KEYS('version'), r"(?m)^version=(?:[01]\.|2\.[0-5]\.)", "OpenBao release without fixes", need='version=')
if __name__ == '__main__': E.write(sys.argv[1])
