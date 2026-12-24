"""Evaluates one rule on one output the way the LEA server does (docs/RULES.md in the LEA repository)."""
import json, re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RULES = {}
for path in (ROOT / 'rules').rglob('*.json'):
    rule = json.loads(path.read_text(encoding='utf-8'))
    RULES[rule['uid']] = rule


def hit(patterns, output):
    return any(re.search(p, output.get(s, '')) for s, p in (patterns or {}).items())


def block(expect, output):
    good = all(re.search(p, output.get(s, '')) for s, p in expect.get('re', {}).items()) and not hit(expect.get('not_re'), output)
    if 'returncode' in expect:
        good = good and output.get('returncode', 0) == expect['returncode']
    if good:
        return 'pass'
    return 'unknown' if hit(expect.get('unknown_re'), output) and not hit(expect.get('not_re'), output) else 'fail'


def evaluate(uid, output, system='Linux'):
    results = [block(e, output) for e in RULES[uid]['cmd']['expect'] if system in e['system']]
    return next((r for r in ('fail', 'unknown', 'pass') if r in results), 'info')
