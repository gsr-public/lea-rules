from t import *
IMG = sys.argv[1] if len(sys.argv) > 1 else 'openbao/openbao:latest'; C = 'lea-app-bao-' + re.sub(r'\W', '-', IMG)[-6:]; R = rules('OpenBao '); old = ':2.5' in IMG
NET = 'listener "tcp" {\n address = "0.0.0.0:8200"\n tls_cert_file = "/c.crt"\n tls_key_file = "/c.key"\n%s}\n'
LOCAL = 'listener "tcp" {\n address = "127.0.0.1:8210"\n tls_disable = true\n}\n'
AUDIT = 'audit "file" "main" {\n options = {\n  file_path = "%s"\n%s }\n}\n'
state = {}
def b(*a, input=None): return x(C, 'env', 'BAO_ADDR=http://127.0.0.1:8210', 'BAO_TOKEN=' + state.get('root', ''), 'bao', *a, input=input)
def start(conf, shares=1, threshold=1):
    sh('docker', 'rm', '-fv', C)
    r = sh('docker', 'create', '--pull', 'never', '--name', C, '--user', 'root', '--entrypoint', 'bao', IMG, 'server', '-config=/c.hcl'); assert r.returncode == 0, r.stderr
    (TMP / 'c.hcl').write_text('storage "inmem" {}\napi_addr = "http://127.0.0.1:8210"\n' + LOCAL + conf)
    for f in ('c.hcl', 'c.crt', 'c.key'): (TMP / f).chmod(0o644); sh('docker', 'cp', str(TMP / f), f'{C}:/{f}')
    sh('docker', 'start', C); wait(lambda: 'initialized' in sh('docker', 'exec', C, 'bao', 'status', '-address=http://127.0.0.1:8210', '-format=json').stdout)
    x(C, 'sh', '-c', ADDUSER)
    i = json.loads(b('operator', 'init', f'-key-shares={shares}', f'-key-threshold={threshold}', '-format=json')); state['root'] = i['root_token']
    for k in i['unseal_keys_b64'][:threshold]: b('operator', 'unseal', k)
    b('policy', 'write', 'lea-check', '-', input=(HERE / 'bao_setup.hcl').read_text())
    state['lea'] = b('token', 'create', '-policy=lea-check', '-orphan', '-period=48h', '-field=token').strip()
def T(t, k, w, token='lea', **e):
    global PLANT
    env = dict(APP_BAO_ADDR='http://127.0.0.1:8210', APP_BAO_TOKEN=state.get(token, token)) | e
    check(R, t, k, w, C, env)
    o = run(pick(R, k), C, env)
    acc = [a for a in state.get('accessors', []) if a in o['stdout'] + o['stderr']]
    if any(state[s] in o['stdout'] + o['stderr'] for s in ('root', 'lea') if s in state) or acc: import t as m; m.bad += 1; print('BAD token or accessor in output', k)
    if '-v' in sys.argv: print(o['stdout'])
sh('openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(TMP/'c.key'),'-out',str(TMP/'c.crt'),'-subj','/CN=bao.test','-addext','subjectAltName=DNS:bao.test,IP:127.0.0.1','-days','2')
start(NET % '' + AUDIT % ('/tmp/audit.log', ''), 5, 3)
state['accessors'] = json.loads(b('list', '-format=json', 'auth/token/accessors'))
for k in R: T('hardened, root token left', k, 'FAIL' if 'Root' in k or old and 'Release' in k else 'PASS')
for k in R: T('bad token', k, 'FAIL' if old and 'Release' in k else 'PASS' if any(w in k for w in ('Release', 'Unseal')) else 'UNKNOWN', token='s.nope')
for k in R: T('no server', k, 'UNKNOWN', APP_BAO_ADDR='http://127.0.0.1:9')
for k in R: T('no client', k, 'UNKNOWN', APP_BAO_BIN='/nope/bao')
T('tls with ca', 'Least', 'PASS', APP_BAO_ADDR='https://127.0.0.1:8200', APP_BAO_CACERT='/c.crt'); T('tls without ca', 'Least', 'UNKNOWN', APP_BAO_ADDR='https://127.0.0.1:8200')
T('tls name', 'Least', 'PASS', APP_BAO_ADDR='https://127.0.0.1:8200', APP_BAO_CACERT='/c.crt', APP_BAO_TLS_SERVER_NAME='bao.test')
x(C, 'sh', '-c', 'umask 077; cat > /tmp/tok; chown lea /tmp/tok', input=state['lea']); T('token file', 'Least', 'PASS', token='', APP_BAO_TOKEN_FILE='/tmp/tok')
T('root token used', 'Least', 'FAIL', token='root')
b('policy', 'write', 'wide', '-', input='path "sys/policies/acl/*" { capabilities = ["update"] }'); state['wide'] = b('token', 'create', '-policy=lea-check', '-policy=wide', '-field=token').strip(); T('policy editor', 'Least', 'FAIL', token='wide')
b('auth', 'enable', 'userpass'); T('no mfa', 'MFA', 'FAIL')
m = b('write', '-field=method_id', 'identity/mfa/method/totp', 'issuer=x').strip()
acc = json.loads(b('read', '-format=json', 'sys/auth'))['data']['userpass/']['accessor']; g = b('write', '-field=id', 'identity/group', 'name=g').strip()
b('write', 'identity/mfa/login-enforcement/g', 'mfa_method_ids=' + m, 'identity_group_ids=' + g); T('only a group', 'MFA', 'FAIL')
b('write', 'identity/mfa/login-enforcement/a', 'mfa_method_ids=' + m, 'auth_method_accessors=' + acc); T('by accessor', 'MFA', 'PASS')
b('delete', 'identity/mfa/login-enforcement/a'); b('write', 'identity/mfa/login-enforcement/t', 'mfa_method_ids=' + m, 'auth_method_types=userpass'); T('by type', 'MFA', 'PASS')
b('auth', 'tune', '-max-lease-ttl=9000h', 'userpass/'); T('long mount', 'Lifetime', 'FAIL')
b('token', 'revoke', state['root']); T('root revoked', 'Root', 'PASS'); state['root'] = 'gone'
b_wide = [p for p in R['Has No Active Root Tokens']['parameters'] if p['name'] == 'BAO_MAX_TOKENS'][0]; b_wide['value'] = '0'; T('over limit', 'Root', 'UNKNOWN'); b_wide['value'] = '500'
start('listener "tcp" {\n address = "0.0.0.0:8200"\n tls_disable = "true"\n}\nmax_lease_ttl = "9000h"\nraw_storage_endpoint = true\n')
for k in ('Audit Device', 'Require TLS', 'Lifetime', 'Unseal', 'Unsafe'): T('weak', k, 'FAIL')
start(NET % ' tls_min_version = "tls10"\n' + AUDIT % ('/dev/null', '  log_raw = "true"\n')); T('tls10', 'TLS 1.2', 'FAIL'); T('raw', 'Hides', 'FAIL'); T('dev null', 'Audit Device', 'FAIL')
x(C, 'env', 'BAO_ADDR=http://127.0.0.1:8210', 'BAO_TOKEN=' + state['root'], 'bao', 'operator', 'seal'); T('sealed', 'Least', 'UNKNOWN')
sh('docker', 'rm', '-fv', C)
up(C, '--entrypoint', 'sleep', IMG, '600'); x(C, 'sh', '-c', ADDUSER)
for k in R: T('not running', k, 'PASS')
sh('docker', 'rm', '-fv', C); done(R)
