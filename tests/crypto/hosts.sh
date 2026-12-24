#!/usr/bin/env bash
# Runs the real commands of the cryptography rules in UBI containers (see README.md). Usage: [OUT=DIR] [LEA_SERVER=DIR] tests/crypto/hosts.sh [8 9 10]
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT="${OUT:-$(mktemp -d)}"; rm -rf "$OUT/cmd" "$OUT/out"; mkdir -p "$OUT/cmd" "$OUT/out"
LEA_SERVER="$(cd "${LEA_SERVER:-../LEA/server}" && pwd)" || { echo "LEA_SERVER must name the server folder of a LEA checkout" >&2; exit 2; }
python3 -B tests/crypto/commands.py "$OUT"
cp tests/crypto/scenarios.sh tests/crypto/sha1.pem "$OUT/"
pids=()
for v in ${@:-8 9 10}; do
  docker run --rm -v "$OUT:/t" "registry.access.redhat.com/ubi$v/ubi:latest" timeout 280 bash /t/scenarios.sh "$v" & pids+=($!)
done
rc=0; for p in "${pids[@]}"; do wait "$p" || rc=1; done
docker run --rm -i --entrypoint python3 -v "$PWD:/r:ro" -v "$OUT/out:/o:ro" -v "$LEA_SERVER:/s:ro" "${LEA_IMAGE:-gsrrelease/lea_server}" -W ignore -B - /o "${@:-8 9 10}" <<'PY' || rc=1
import sys
from pathlib import Path
sys.path[:0] = ['/r/tests/crypto', '/s']
import crypto_inventory
from evaluate import evaluate, RULES
bad = total = 0
for v in ' '.join(sys.argv[2:]).split():
    folder = Path(sys.argv[1]) / v
    metas = sorted(folder.glob('*.meta'))
    if not metas:
        bad += 1; print(f'UBI {v}: no results')
    for meta in metas:
        uid, expected = meta.read_text().split()
        output = {s: meta.with_suffix('.' + s).read_text(errors='replace') for s in ('stdout', 'stderr')}
        parser = RULES[uid]['cmd']['validation'][0].get('format_function')
        if parser in crypto_inventory.PARSERS:
            output['stdout'] = crypto_inventory.annotate(parser, output['stdout'])
        got = 'parser error' if 'parser error' in output['stdout'] else evaluate(uid, output)
        total += 1
        if got != expected:
            bad += 1; print(f'UBI {v}: {meta.stem}: expected {expected}, got {got}')
    for row in (folder / 'checks').read_text().splitlines() if (folder / 'checks').exists() else ['BAD no remedy checks']:
        total += 1
        if not row.startswith('ok'):
            bad += 1; print(f'UBI {v}: {row}')
print(f'{total} checks, {bad} problems')
sys.exit(1 if bad else 0)
PY
exit $rc
