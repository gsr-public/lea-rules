#!/usr/bin/env python3
"""Checks cases.json: every rule in it needs a pass, a fail and a Could not check sample."""
import json, sys
from pathlib import Path
from evaluate import RULES, evaluate

cases = json.loads((Path(__file__).parent / 'cases.json').read_text(encoding='utf-8'))
errors = checked = 0
for uid, samples in cases.items():
    for case in samples:
        got = evaluate(uid, case, case.get('system', 'Linux'))
        checked += 1
        if got != case['result']:
            errors += 1
            print(f"{RULES[uid]['name']}: {case['name']}: expected {case['result']}, got {got}")
    missing = {'pass', 'fail', 'unknown'} - {c['result'] for c in samples}
    if missing:
        errors += 1
        print(f"{RULES[uid]['name']}: no sample for {', '.join(sorted(missing))}")
print(f'{len(cases)} rules, {checked} samples checked, {errors} problems')
sys.exit(1 if errors else 0)
