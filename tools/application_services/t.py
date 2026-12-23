"""Shared test helpers: run rules in a container as user lea, judge like server/routes_client.py."""
import json, pathlib, re, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
HERE = pathlib.Path(__file__).parent
W = HERE.parents[1] / 'rules'
TMP = pathlib.Path(tempfile.mkdtemp())  # throwaway keys and certificates
PLANT = 'Pl4nted-Secret-77'
bad = n = 0; seen = {}; LOCK = threading.Lock(); VERBOSE = '-v' in sys.argv
def sh(*a, **k): return subprocess.run(a, capture_output=True, text=True, **k)
def rules(prefix):
    d = {}
    for p in W.glob('*/application_services/*.json'):
        r = json.loads(p.read_text())
        if r['name'].startswith(prefix): d[r['name'][len(prefix):].strip()] = r
    return d
def hits(p, o): return any(re.search(rx, o[s]) for s, rx in (p or {}).items())
def verdict(rule, o, osn='Linux'):
    e = next(x for x in rule['cmd']['expect'] if osn in x['system'])
    for q in rule['parameters']:
        if q['type'] == 'internal': e = json.loads(json.dumps(e).replace(f"%{q['name']}%", json.dumps(q['value'])[1:-1]))
    if hits(e.get('not_re'), o): return 'FAIL'
    if hits(e['re'], o): return 'PASS'
    return 'UNKNOWN' if hits(e['unknown_re'], o) else 'FAIL'
def pick(R, key):
    m = [k for k in R if key.lower() in k.lower()]
    assert len(m) == 1, (key, m)
    return R[m[0]]
def run(rule, c, env, osn='Linux'):
    merged = {p['name']: p['value'] for p in rule['parameters'] if p['type'] == 'environment'} | env
    cmd = next(v for v in rule['cmd']['validation'] if osn in v['system'])['command']
    for q in rule['parameters']:
        if q['type'] == 'internal': cmd = cmd.replace(f"%{q['name']}%", q['value'])
    if osn == 'Windows': cmd = WIN_SHIM + cmd
    args = [x for k, v in merged.items() for x in ('-e', f'{k}={v}')]
    r = sh('docker', 'exec', '-u', 'lea', *args, c, *(['sh', '-c'] if osn == 'Linux' else ['pwsh', '-NoProfile', '-Command']), cmd)
    crlf = (lambda t: t.replace('\n', '\r\n')) if osn == 'Windows' else str
    return {'stdout': crlf(r.stdout), 'stderr': crlf(r.stderr)}
def check(R, title, key, want, c, env=None, osn='Linux'):
    global bad, n
    rule = pick(R, key); o = run(rule, c, env or {}, osn); got = verdict(rule, o, osn)
    with LOCK: _judge(title, key, want, rule, o, got)
def _judge(title, key, want, rule, o, got):
    global bad, n
    leak = PLANT in o['stdout'] + o['stderr'] or re.search(r'SCRAM-SHA-256\$|md5[0-9a-f]{32}|\*[0-9A-F]{40}|#[0-9a-f]{64}', o['stdout'])
    ok = got == want and not leak; n += 1; bad += not ok; seen.setdefault(rule['name'], set()).add(got)
    print(f"{'ok ' if ok else 'BAD'} {title} / {key}: {got}" + ('' if ok else f" (want {want}){' LEAK' if leak else ''}\n   out: {o['stdout'][:1500]}\n   err: {o['stderr'][:700]}") + ('\n' + o['stdout'] if VERBOSE and ok else ''), flush=True)
def together(calls, workers=8):  # checks that do not change the server
    with ThreadPoolExecutor(workers) as p: [f.result() for f in [p.submit(*c) for c in calls]]
def done(R):
    for r in R.values():
        s = seen.get(r['name'], set())
        if not {'PASS', 'FAIL', 'UNKNOWN'} <= s: print('coverage gap:', r['name'], sorted({'PASS','FAIL','UNKNOWN'} - s))
    print(f'checks {n}, problems {bad}')
def up(name, *args):
    assert name.startswith('lea-app-'), name  # never replace a container of someone else
    sh('docker', 'rm', '-fv', name); r = sh('docker', 'run', '-d', '--pull', 'never', '--name', name, *args); assert r.returncode == 0, r.stderr
def wait(f, secs=60):
    for _ in range(secs * 2):
        if f(): return
        time.sleep(.5)
    raise SystemExit('service did not start')
def x(c, *cmd, user='root', input=None):
    r = sh('docker', 'exec', '-i', '-u', user, c, *cmd, input=input); assert r.returncode == 0, (cmd, r.stdout, r.stderr); return r.stdout
# Windows commands run in PowerShell on Linux; the shim answers for the Windows service list
WIN_SHIM = ''
ADDUSER = 'id lea 2>/dev/null || adduser -D lea 2>/dev/null || useradd -m lea'
