#!/usr/bin/env python3
"""Rewrite the tables in MAPPINGS.md from the tags of the rule files. Text outside the tables stays as it is.
Usage, from the repository root: python3 tools/build_mappings.py [--check]"""
import json, re, sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
rules = []
for f in (root / 'rules').rglob('*.json'):
    r = json.loads(f.read_text(encoding='utf-8'))
    rules.append((r['name'], f.relative_to(root).as_posix(), r['tags']))


def order(control):
    """numbers inside a control sort as numbers: A.8.9 before A.8.10"""
    return [(0, int(p), '') if p.isdigit() else (1, 0, p) for p in re.split(r'(\d+)', control) if p]


def rows(prefix):
    controls = {}
    for name, path, tags in rules:
        for tag in set(tags):
            if tag.startswith(prefix):
                controls.setdefault(tag[len(prefix):], []).append((name.lower(), name, path))
    for control in sorted(controls, key=order):
        found = sorted(controls[control])
        yield f"| {control} | {len(found)} | " + '<br>'.join(f'[{n}]({p})' for _, n, p in found) + ' |\n'


out, prefix, table = [], None, False
old = (root / 'MAPPINGS.md').read_text(encoding='utf-8')
for line in old.splitlines(keepends=True):
    head = re.match(r'## .*\(`(std:[^`]+:)`\)', line)
    if head:
        prefix = head.group(1)
    if table and line.startswith('| '):
        continue
    table = False
    out.append(line)
    if line.startswith('|---') and prefix:
        out.extend(rows(prefix))
        table = True
new = ''.join(out)
if '--check' in sys.argv:
    sys.exit(0 if new == old else 'MAPPINGS.md is out of date: run python3 tools/build_mappings.py')
(root / 'MAPPINGS.md').write_text(new, encoding='utf-8')
