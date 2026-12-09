#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
out="$root/testdata/nist/downloaded"
manifest="$root/testdata/nist/manifest.json"
mkdir -p "$out"
python3 - "$manifest" "$out" <<'PY'
import hashlib, json, pathlib, sys, urllib.request
manifest, out = sys.argv[1:]
out = pathlib.Path(out)
for fixture in json.load(open(manifest))['fixtures']:
    target = out / fixture['path']
    print('fetch', fixture['algorithm'])
    with urllib.request.urlopen(fixture['url']) as r, open(target, 'wb') as f:
        while chunk := r.read(1024 * 1024): f.write(chunk)
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    if digest != fixture['sha256']:
        raise SystemExit(f'{target}: sha256 mismatch: {digest} != {fixture["sha256"]}')
    print('verified', digest, target)
PY
