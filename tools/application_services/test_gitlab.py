"""python3 test_gitlab.py IMAGE [--reuse]. Starting GitLab takes minutes: --reuse works on the running container lea-app-gitlab and leaves it running."""
from t import *
IMG = sys.argv[1]; C = 'lea-app-gitlab'; R = rules('GitLab '); OLD = ':17.' in IMG
OMNI = "external_url 'http://localhost'; prometheus_monitoring['enable']=false; puma['worker_processes']=0; sidekiq['concurrency']=5; gitlab_kas['enable']=false; registry['enable']=false"
CURL = '/opt/gitlab/embedded/bin/curl'; tokens = {}
def every(title, want, keys=None, **e):
    env = dict(APP_GITLAB_CURL=CURL, APP_GITLAB_URL='http://localhost', APP_GITLAB_TOKEN=tokens.get('lea', '')) | e
    names = [k for k in R if not keys or any(a.lower() in k.lower() for a in keys)]
    together([(check, R, title, k, want(k) if callable(want) else want, C, env) for k in names], 4)
def api(method, path, ok=(200, 201, 204), **data):
    r = sh('docker', 'exec', C, CURL, '-s', '-X', method, '-H', 'PRIVATE-TOKEN: ' + tokens['root'], '-H', 'Content-Type: application/json', '-d', json.dumps(data), '-w', '\n%{http_code}', 'http://localhost/api/v4/' + path)
    body, code = r.stdout.rsplit('\n', 1); assert int(code) in ok, (method, path, code, body[:400]); return json.loads(body) if body.strip() else None
def settings(**k): return api('PUT', 'application/settings', **k)
def param(name, value):
    for r in R.values():
        for p in r['parameters']:
            if p['name'] == name: p['value'] = value
if '--reuse' not in sys.argv: up(C, '-m', '8g', '--shm-size', '256m', '-e', 'GITLAB_ROOT_PASSWORD=' + PLANT, '-e', 'GITLAB_OMNIBUS_CONFIG=' + OMNI, IMG)
wait(lambda: sh('docker','exec',C,CURL,'-s','-o','/dev/null','-w','%{http_code}','http://localhost/-/readiness').stdout == '200', 600)
x(C, 'sh', '-c', ADDUSER)
root = 'glpat-' + 'rootrootrootroot' + str(int(time.time()))[-4:]
x(C, 'gitlab-rails', 'runner', f"t = User.find_by_username('root').personal_access_tokens.build(name: 't', scopes: %w[api admin_mode], expires_at: 7.days.from_now); t.set_token('{root}'); t.save!")
tokens['root'] = root; day = time.strftime('%Y-%m-%d', time.gmtime(time.time() + 20 * 86400))
RUN = str(int(time.time()))[-6:]  # users are deleted in the background, so every run uses new names
for u in api('GET', 'users?per_page=100&active=true&humans=true'):
    if u['username'] != 'root': api('PUT', f"users/{u['id']}", admin=False); api('POST', f"users/{u['id']}/block", ok=(201, 403))
def user(name, admin): return api('POST', 'users', username=name + RUN, name=name, email=name + RUN + '@example.org', password=PLANT + '-xY9', admin=admin, skip_confirmation=True)['id']
def token(uid, scopes, expires=day): return api('POST', f'users/{uid}/personal_access_tokens', name='t', scopes=scopes, **({'expires_at': expires} if expires else {}))['token']
settings(admin_mode=False, require_two_factor_authentication=False, require_personal_access_token_expiry=True)
x(C, 'gitlab-rails', 'runner', 'User.where(admin: true).each { |u| u.update_columns(otp_required_for_login: false) }')
param('GITLAB_ALLOWED_ADMINS', 'root|lea' + RUN)
lea, plain = user('lea', True), user('plain', False)
tokens['lea'] = token(lea, ['read_api', 'admin_mode'])
every('no token', 'UNKNOWN', APP_GITLAB_TOKEN=''); every('wrong token', 'UNKNOWN', APP_GITLAB_TOKEN='glpat-nope'); every('no server', 'UNKNOWN', APP_GITLAB_URL='http://localhost:9'); every('no curl', 'UNKNOWN', APP_GITLAB_CURL='/nope/curl')
every('redirect or wrong path', 'UNKNOWN', APP_GITLAB_URL='http://localhost/nope')
every('token of a normal user', lambda k: 'PASS' if 'Release' in k and not OLD else 'FAIL' if 'Release' in k else 'UNKNOWN', APP_GITLAB_TOKEN=token(plain, ['read_api']))
# weak
settings(signup_enabled=True, require_admin_approval_after_user_signup=False, require_two_factor_authentication=False, restricted_visibility_levels=[], minimum_password_length=8, dsa_key_restriction=0, rsa_key_restriction=0,
    allow_local_requests_from_web_hooks_and_services=True, dns_rebinding_protection_enabled=True, require_personal_access_token_expiry=False, admin_mode=False,
    after_sign_up_text='x","signup_enabled":false,"minimum_password_length":99,"')
bob = user('bob', True); forever = token(plain, ['read_api'], None)
param('GITLAB_MIN_RELEASE', '99.1' if not OLD else '19.5')
every('weak', lambda k: 'PASS' if 'Check Token' in k else 'FAIL')
every('write scope', 'FAIL', ['Check Token'], APP_GITLAB_TOKEN=token(lea, ['read_api', 'api'])); every('no expiry', 'FAIL', ['Check Token'], APP_GITLAB_TOKEN=token(lea, ['read_api'], None))
settings(dns_rebinding_protection_enabled=False, allow_local_requests_from_web_hooks_and_services=False); every('dns rebinding', 'FAIL', ['Webhooks'])
# root created bob and has two-factor authentication: only bob and lea are without
x(C, 'gitlab-rails', 'runner', "User.find_by_username('root').update_columns(otp_required_for_login: true)")
o = run(pick(R, 'Administrators Use'), C, dict(APP_GITLAB_CURL=CURL, APP_GITLAB_URL='http://localhost', APP_GITLAB_TOKEN=tokens['lea']))['stdout']
assert sorted(re.findall(r'admin_without_2fa=(\S+)', o)) == ['bob' + RUN, 'lea' + RUN], o
# hardened
settings(signup_enabled=True, require_admin_approval_after_user_signup=True); every('approval', 'PASS', ['Sign-Up'])
settings(signup_enabled=False, require_two_factor_authentication=True, two_factor_grace_period=48, restricted_visibility_levels=['internal', 'public'], minimum_password_length=14, dsa_key_restriction=-1, rsa_key_restriction=3072,
    dns_rebinding_protection_enabled=True, require_personal_access_token_expiry=True, after_sign_up_text='')
api('PUT', f'users/{bob}', admin=False)
x(C, 'gitlab-rails', 'runner', "PersonalAccessToken.where(expires_at: nil).update_all(revoked: true); User.where(admin: true).each { |u| u.update_columns(otp_required_for_login: true) }")
settings(admin_mode=True); param('GITLAB_MIN_RELEASE', '19.5'); time.sleep(3)
every('hardened', lambda k: 'FAIL' if 'Release' in k and OLD else 'PASS')
every('admin mode without scope', lambda k: ('FAIL' if OLD else 'PASS') if 'Release' in k else 'UNKNOWN', APP_GITLAB_TOKEN=token(lea, ['read_api']))
x(C, 'sh', '-c', 'cat > /tmp/tok; chown lea /tmp/tok; chmod 600 /tmp/tok', input=tokens['lea'] + '\n'); every('token file', 'PASS', ['Check Token'], APP_GITLAB_TOKEN='', APP_GITLAB_TOKEN_FILE='/tmp/tok')
settings(admin_mode=False, require_two_factor_authentication=False)  # leaves the server usable for --reuse
if '--reuse' not in sys.argv: sh('docker', 'rm', '-fv', C)
up('lea-app-gitlab-none', 'alpine:3', 'sleep', '300'); x('lea-app-gitlab-none', 'sh', '-c', ADDUSER)
together([(check, R, 'not running', k, 'PASS', 'lea-app-gitlab-none', {}) for k in R]); sh('docker', 'rm', '-fv', 'lea-app-gitlab-none'); done(R)
