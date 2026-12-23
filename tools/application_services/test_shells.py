"""Runs every Linux command of the application service rules with stand-ins for the services and clients and looks for shell errors.
Old shells parse $( ... ) only when they run it, so a rule can be broken there and still pass where the service does not run.
python3 test_shells.py IMAGE ...   for example oraclelinux:7-slim (bash 4.2), alpine:3 (BusyBox), debian:12-slim (dash)"""
import json, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
parts = [r'''mkdir /tmp/p; cd /tmp/p
for n in postgres mariadbd redis-server bao sqlservr ora_pmon_FREE hdbindexserver gitlab-workhorse; do printf '#!/bin/sh\nsleep 300\n' > $n; chmod 755 $n; ./$n >/dev/null 2>&1 & done
for c in psql mariadb redis-cli bao sqlcmd sqlplus curl hdbsql; do printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/$c; chmod 755 /usr/local/bin/$c; done
export PATH=/usr/local/bin:$PATH; sleep 1; n=0; bad=0
check() {
n=$((n+1)); o=$(sh "$1" 2>&1 </dev/null)
case "$o" in *no_service*|*proc_hidden*|*'client '*' not found'*) bad=$((bad+1)); echo "BAD $1: rule body not reached";; *'syntax error'*|*unexpected*|*'bad substitution'*|*'command not found'*|*': not found'*) bad=$((bad+1)); echo "BAD $1"; printf '%s\n' "$o" | grep -E 'syntax|unexpected|substitution|not found' | head -3;; esac
}
''']
for f in sorted(ROOT.glob('rules/*/application_services/*.json')):
    r = json.loads(f.read_text())
    for v in r['cmd']['validation']:
        if 'Linux' not in (v.get('system') or ['Linux']): continue
        c = v['command']
        for p in r['parameters']:
            if p['type'] == 'internal': c = c.replace(f"%{p['name']}%", p['value'])
        parts.append(f"cat > {f.stem} <<'LEA_TEST_EOF'\n{c}\nLEA_TEST_EOF\ncheck {f.stem}\n")
parts.append('echo "$n commands, $bad problems"; [ $bad = 0 ]\n')
def go(image): return image, subprocess.run(['docker', 'run', '--rm', '-i', '--entrypoint', 'sh', image, '-s'], input=''.join(parts), text=True, capture_output=True)
rc = 0
with ThreadPoolExecutor(4) as ex:
    for image, r in ex.map(go, sys.argv[1:]): print(f'== {image}\n{r.stdout}{r.stderr[-600:]}'); rc |= r.returncode
sys.exit(rc)
