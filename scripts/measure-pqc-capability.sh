#!/bin/sh
# Measure the live PQC capability probe on the target guest.
# The report contains command identity and /usr/bin/time -v output; it does not
# infer provider, KAT, PKCS#11, or CEX support from resource usage.
set -eu
out=${1:-docs/benchmarks/pqc-capability-resource.md}
tmp=${TMPDIR:-/tmp}/zcrypt-pqc-resource.$$
timefile="$tmp.time"
jsonfile="$tmp.json"
trap 'rm -f "$timefile" "$jsonfile"' EXIT HUP INT TERM
mkdir -p "$(dirname "$out")"
export PATH=/opt/go/bin:$PATH
: >"$timefile"
/usr/bin/time -v -o "$timefile" go run ./cmd/pqc-capability >"$jsonfile"
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
printf "%s\n" "# PQC capability probe resource measurement" >"$out"
printf "%s\n" "" "This is a live measurement from ci17; resource use does not prove that a provider, KAT, PKCS#11 token, or CEX/EP11 mechanism is available." >>"$out"
printf "%s\n" "- Captured: $now" "- Host: $(hostname)" "- Architecture: $(uname -m)" "- Kernel: $(uname -r)" "- Go: $(go version)" "- Command: \`go run ./cmd/pqc-capability\`" >>"$out"
printf "%s\n" "" "## /usr/bin/time -v" "" "\`\`\`text" >>"$out"
cat "$timefile" >>"$out"
printf "%s\n" "\`\`\`" "" "## Capability output" "" "\`\`\`json" >>"$out"
cat "$jsonfile" >>"$out"
printf "%s\n" "\`\`\`" >>"$out"
