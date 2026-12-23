from lib import *
import sys
# The token goes to curl over stdin (-K -). GitLab's settings contain secrets, so a response stays in a variable and only named keys are printed.
# A quote inside a JSON string is escaped, so text typed into a setting cannot imitate a key.
E = Engine('GitLab', '^gitlab-workhors', need_client('APP_GITLAB_CURL', 'curl', 'GitLab') + r'''
tok="$APP_GITLAB_TOKEN"; if [ -z "$tok" ] && [ -n "$APP_GITLAB_TOKEN_FILE" ]; then tok=$(cat "$APP_GITLAB_TOKEN_FILE"); fi
if [ -z "$tok" ]; then echo 'LEA_RULE_no_access: no GitLab token set' >&2; exit 0; fi
url="${APP_GITLAB_URL:-https://localhost}"; set -- -q -sS --max-time 30
if [ -n "$APP_GITLAB_CACERT" ]; then set -- "$@" --cacert "$APP_GITLAB_CACERT"; fi
get() {
v=$(printf 'header = "PRIVATE-TOKEN: %s"\n' "$tok" | "$bin" "$@" -K - -w '\n%{http_code}' "$url/api/v4/$path") || exit 1
code=$(printf '%s\n' "$v" | tail -n 1); v=$(printf '%s\n' "$v" | sed '$d')
if [ "$code" != 200 ]; then echo "GitLab answered $code for $path" >&2; exit 1; fi
}
keys() { printf '%s' "$v" | grep -oE "\"($1)\":(\[[^]]*\]|\"[^\"]*\"|[^,}]*)" | tr -d '" ' | sed 's/:/=/'; }
''', '@QUERY@', [
 ('APP_GITLAB_CURL','curl',0,'curl program, name or full path'),('APP_GITLAB_URL','https://localhost',0,'base URL without a slash at the end; the name must match the certificate'),('APP_GITLAB_CACERT','',0,'CA file for the server certificate'),
 ('APP_GITLAB_TOKEN_FILE','',0,'file that holds the token; used while APP_GITLAB_TOKEN is empty'),('APP_GITLAB_TOKEN','',1,'personal access token of an administrator with the scope read_api')],
 end="echo 'LEA_RULE_query_ok'", limits='For self-managed GitLab.')
A = E.add
def P(path): return f'path=\'{path}\'; get "$@"\n'
SET = P('application/settings')
def KEYS(*k): return SET + f"keys '{'|'.join(k)}'"
def num(p, d): return f"n='%{p}%'; case \"$n\" in ''|*[!0-9]*) n={d};; esac\n"
A("GitLab Check Token Is Read-Only and Expires", 'medium', 'priv',
 "Logs in to the GitLab API with the LEA token and verifies that it cannot change anything and does not live forever: every scope must be read_api, read_user, admin_mode or self_rotate, and an expiry date must be set. GitLab shows its settings only to administrators, so the token belongs to one and can read every project: protect it like an administrator password. Prints scopes and expiry, never the token. Activate this rule first: while it reports Could not check, the other GitLab rules cannot check either.",
 P('personal_access_tokens/self') + "keys 'scopes|expires_at|active'\n" + SET.strip(), r"(?m)^scopes=\[(?:.*,)?(?!(?:read_api|read_user|admin_mode|self_rotate)[,\]])[^,\]]+|^expires_at=null$", "Check token can write or never expires", need='(?:\\w+=.*\\n)*scopes=')
A("GitLab Sign-Up Restricted", 'high', 'acct',
 "Verifies that strangers cannot create a working GitLab account: sign-up is off, or new accounts wait for approval by an administrator. Open sign-up gives anyone who reaches the server access to all internal projects, and a starting point for attacks that need an account.",
 KEYS('signup_enabled', 'require_admin_approval_after_user_signup'), r"(?m)\A(?=[\s\S]*^signup_enabled=true$)(?=[\s\S]*^require_admin_approval_after_user_signup=false$)", "GitLab sign-up open to everyone", need='(?:\\w+=.*\\n)*signup_enabled=')
A("GitLab Two-Factor Authentication Enforced", 'high', 'mfa',
 "Verifies that GitLab requires two-factor authentication from all users. The grace period in hours is shown but not judged. Without a second factor, one stolen password opens source code, pipelines and their secrets. Fails where users sign in only through an identity provider that asks for the second factor: leave the rule inactive there.",
 KEYS('require_two_factor_authentication', 'two_factor_grace_period'), r"(?m)^require_two_factor_authentication=false$", "GitLab does not enforce two-factor authentication", need='(?:\\w+=.*\\n)*require_two_factor_authentication=')
USERS = r'''p=1; while [ "$p" -le 50 ]; do
path="users?admins=true&active=true&without_project_bots=true&per_page=100&page=$p%s"; get "$@"
v=$(printf '%%s' "$v" | sed 's/"created_by":[{][^{}]*[}]//g')  # who created the account is not in the list
u=$(keys username | sed 's/^username=//'); if [ -z "$u" ]; then break; fi
printf '%%s\n' "$u" | sed 's/^/%s=/'; p=$((p+1))
done'''
A("GitLab Administrators Use Two-Factor Authentication", 'critical', 'mfa',
 "Verifies that every active GitLab administrator has two-factor authentication set up. An administrator can read all code, change pipelines and create tokens for any user. The LEA token's own user counts too: set up a second factor for it, tokens keep working. Accounts that sign in through an identity provider with its own second factor also show as without one.",
 SET + USERS % ('&two_factor=disabled', 'admin_without_2fa'), r"(?m)^admin_without_2fa=(?!(?:%GITLAB_2FA_EXCEPTIONS%)$)", "GitLab administrator without two-factor authentication",
 internal=[('GITLAB_2FA_EXCEPTIONS','none','user names that may do without, as a regular expression alternation')])
A("GitLab Administrators Limited to Approved Users", 'high', 'priv',
 "Verifies that only approved users are active GitLab administrators. The user of the LEA token is one of them and must be approved too.",
 SET + USERS % ('', 'administrator'), r"(?m)^administrator=(?!(?:%GITLAB_ALLOWED_ADMINS%)$)", "Unapproved GitLab administrator", need='administrator=',
 internal=[('GITLAB_ALLOWED_ADMINS','root|lea','approved user names as a regular expression alternation')])
A("GitLab Public Visibility Restricted", 'high', 'priv',
 "Verifies that GitLab users cannot make projects, groups or snippets public (restricted_visibility_levels contains public). A project set to public by mistake shows its code, issues and often secrets to everyone who reaches the server. Existing public projects stay public: check them separately. Leave the rule inactive on servers that publish projects on purpose.",
 KEYS('restricted_visibility_levels', 'default_project_visibility', 'default_group_visibility'), r"(?m)^restricted_visibility_levels=(?!\[(?:.*,)?public[,\]])", "GitLab projects can be made public", need='(?:\\w+=.*\\n)*restricted_visibility_levels=')
A("GitLab Minimum Password Length Set", 'medium', 'pw',
 "Verifies that GitLab requires passwords of a minimum length. GitLab's own default is 8 characters. The setting applies to new passwords only.",
 num('GITLAB_MIN_PASSWORD_LENGTH', 12) + SET + "keys minimum_password_length | awk -F= -v n=\"$n\" '{ print $0 \" required=\" n \" \" ($2 + 0 < n + 0 ? \"too_short\" : \"ok\") }'", r"(?m)^minimum_password_length=.* too_short$", "GitLab passwords may be too short", need='minimum_password_length=',
 internal=[('GITLAB_MIN_PASSWORD_LENGTH','12','lowest accepted setting; any other text counts as the default')])
A("GitLab Weak SSH Keys Refused", 'medium', 'auth',
 "Verifies that GitLab refuses DSA keys (dsa_key_restriction -1) and RSA keys that are shorter than the limit. The value 0 accepts keys of any size, -1 refuses the type. Restrictions also block existing keys that do not meet them, so tell users before you change it.",
 num('GITLAB_MIN_RSA_BITS', 3072) + SET + "keys 'dsa_key_restriction|rsa_key_restriction' | awk -F= -v n=\"$n\" '{ weak = $1 ~ /^dsa/ ? $2 != -1 : ($2 != -1 && $2 + 0 < n + 0); print $0 (weak ? \" weak\" : \" ok\") }'", r"(?m)^[dr]sa_key_restriction=.* weak$", "GitLab accepts weak SSH keys", need='(?:\\w+=.*\\n)*rsa_key_restriction=',
 internal=[('GITLAB_MIN_RSA_BITS','3072','lowest accepted RSA key size in bits; any other text counts as the default')])
A("GitLab Webhooks Cannot Reach the Local Network", 'high', 'hard',
 "Verifies that GitLab webhooks and integrations cannot send requests to the local network and that protection against DNS rebinding is on. Every project maintainer can create webhooks and could otherwise use the server to reach internal services and cloud metadata. Allow single targets with the outbound allowlist. System hooks are shown but not judged, because only administrators create them.",
 KEYS('allow_local_requests_from_web_hooks_and_services', 'allow_local_requests_from_system_hooks', 'dns_rebinding_protection_enabled'), r"(?m)^allow_local_requests_from_web_hooks_and_services=true$|^dns_rebinding_protection_enabled=false$", "GitLab webhooks can reach the local network", need='(?:\\w+=.*\\n)*allow_local_requests_from_web_hooks_and_services=')
A("GitLab Access Tokens Expire", 'high', 'auth',
 "Verifies that GitLab requires an expiry date for new access tokens and that no active personal, project or group access token lives forever. Leaked tokens are found in code and logs for years; an expiry date limits the damage. Lists token and user numbers only, no names or token values. Reports Could not check above 5000 active tokens.",
 KEYS('require_personal_access_token_expiry') + r'''
p=1; while :; do
if [ "$p" -gt 50 ]; then echo 'more than 5000 active tokens' >&2; exit 1; fi
path="personal_access_tokens?state=active&per_page=100&page=$p"; get "$@"
if [ "$v" = '[]' ]; then break; fi
printf '%s\n' "$v" | sed 's/},{"id":/}\n{"id":/g' | grep '"expires_at":null' | sed -nE 's/^[[]?[{]"id":([0-9]+),.*"user_id":([0-9]+),.*/token_without_expiry=\1 user=\2/p'
p=$((p+1))
done''', r"(?m)^require_personal_access_token_expiry=false$|^token_without_expiry=", "GitLab access token without expiry", need='(?:\\w+=.*\\n)*require_personal_access_token_expiry=')
A("GitLab Admin Mode Enabled", 'medium', 'priv',
 "Verifies that GitLab administrators must authenticate again before administrative tasks (Admin Mode). Without it, a stolen browser session or token of an administrator has full control at once. With Admin Mode on, the LEA token also needs the scope admin_mode.",
 KEYS('admin_mode'), r"(?m)^admin_mode=false$", "GitLab Admin Mode off", need='admin_mode=')
A("GitLab Release Supported", 'high', 'patch',
 "Verifies that the GitLab release still gets security fixes. GitLab patches the current monthly release and the two before it, so the oldest patched release moves up every month: raise the rule parameter regularly. In December 2026 the current release is 19.7 and the oldest patched one 19.5. The rule does not check whether the newest patch release of the month is installed.",
 "min='%GITLAB_MIN_RELEASE%'; case \"$min\" in [0-9]*.[0-9]*) ;; *) min=19.5;; esac\n" + P('metadata') + "printf '%s' \"$v\" | sed -nE 's/^[{]\"version\":\"([0-9]+[.][0-9]+[^\"]*)\".*/\\1/p' | awk -F. -v min=\"$min\" '{ split(min, m, \".\"); print \"server_version=\" $0 \" oldest_patched=\" min \" \" ($1 + 0 < m[1] + 0 || ($1 + 0 == m[1] + 0 && $2 + 0 < m[2] + 0) ? \"unsupported\" : \"ok\") }'",
 r"(?m)^server_version=.* unsupported$", "GitLab release without security fixes", need='server_version=',
 internal=[('GITLAB_MIN_RELEASE','19.5','oldest release that still gets security fixes, as major.minor')])
if __name__ == '__main__': E.write(sys.argv[1])
