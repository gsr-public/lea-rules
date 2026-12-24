"""Writes the Linux command of every rule, with its default parameters, to DIR/cmd/<uid>.sh. Usage: commands.py DIR [NAME=VALUE ...]"""
import sys
from evaluate import RULES
out, given = sys.argv[1], dict(a.split('=', 1) for a in sys.argv[2:])
for uid, rule in RULES.items():
    block = next((b for b in rule['cmd']['validation'] if 'Linux' in b['system'] and 'command' in b), None)
    if block:
        text = block['command']
        for p in rule['parameters']:
            text = text.replace(f"%{p['name']}%", given.get(p['name'], str(p.get('value', ''))))
        open(f'{out}/cmd/{uid}.sh', 'w').write(text)
    if rule['name'] == 'Linux Mounted Volumes and Swap Encrypted':
        open(f'{out}/volumes.uid', 'w').write(uid)
    if rule['name'] == 'System Crypto Policy Not LEGACY':
        open(f'{out}/remedy.sh', 'w').write(rule['cmd']['_remedy'][0]['command'].replace('%REMEDY_SUDO%', 'no'))
