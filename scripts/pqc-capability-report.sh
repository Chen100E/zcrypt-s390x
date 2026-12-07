#!/bin/sh
# pqc-capability-report.sh - auditable PQC migration capability probe.
# Reports what the target exposes; never labels unavailable support as present.
set -eu
out=${1:-/dev/stdout}
tmp=${TMPDIR:-/tmp}/zcrypt-pqc-report.$$
trap 'rm -f "$tmp" "$tmp.providers" "$tmp.kems" "$tmp.sigs"' EXIT HUP INT TERM
: >"$tmp"
arch=$(uname -m 2>/dev/null || printf unknown)
host=$(hostname 2>/dev/null || printf unknown)
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
printf '%s\n' '# PQC capability baseline' >"$out"
printf '%s\n' '' 'This is a live capability probe, not a claim that an unavailable provider or accelerator exists.' >>"$out"
printf '%s\n' "- Captured: $now" "- Host: $host" "- Architecture: $arch" >>"$out"
printf '%s\n' '' '## Status summary' >>"$out"
if command -v openssl >/dev/null 2>&1; then
    printf '%s\n' '- OpenSSL: available' >>"$out"
    openssl_version=$(openssl version 2>/dev/null || printf unknown)
    printf '%s\n' "- OpenSSL version: \`$openssl_version\`" >>"$out"
    openssl list -providers 2>&1 >"$tmp.providers" || true
    openssl list -kem-algorithms 2>&1 >"$tmp.kems" || true
    openssl list -signature-algorithms 2>&1 >"$tmp.sigs" || true
    if grep -Eiq 'ML-KEM|ML-DSA|SLH-DSA|KYBER|DILITHIUM|SPHINCS' "$tmp.kems" "$tmp.sigs"; then
        printf '%s\n' '- PQC algorithm names: detected in OpenSSL listings (inspect raw output below)' >>"$out"
    else
        printf '%s\n' '- PQC algorithm names: not present in OpenSSL listings' >>"$out"
    fi
else
    printf '%s\n' '- OpenSSL: unavailable' '- PQC algorithm names: not evaluated (OpenSSL unavailable)' >>"$out"
    : >"$tmp.providers"; : >"$tmp.kems"; : >"$tmp.sigs"
fi
if [ -e /dev/z90crypt ] || [ -d /sys/bus/ap ] || [ -d /sys/devices/ap ]; then
    printf '%s\n' '- CEX/AP interface: present; presence alone does not prove EP11/PQC support' >>"$out"
else
    printf '%s\n' '- CEX/AP interface: not visible on this guest' >>"$out"
fi
if command -v pkcs11-tool >/dev/null 2>&1 || command -v p11tool >/dev/null 2>&1 || find /usr/lib /usr/lib64 /lib -iname '*opencryptoki*' -o -iname '*pkcs11*' 2>/dev/null | grep -q .; then
    printf '%s\n' '- PKCS#11/openCryptoki: tooling or library path detected; token inventory requires configured slots' >>"$out"
else
    printf '%s\n' '- PKCS#11/openCryptoki: not detected' >>"$out"
fi
printf '%s\n' '' '## Raw observations' '### OpenSSL providers' >>"$out"
cat "$tmp.providers" >>"$out"
printf '%s\n' '' '### KEM algorithms' >>"$out"
cat "$tmp.kems" >>"$out"
printf '%s\n' '' '### Signature algorithms' >>"$out"
cat "$tmp.sigs" >>"$out"
printf '%s\n' '' '## Interpretation' >>"$out"
printf '%s\n' '- ML-KEM, ML-DSA and SLH-DSA are recorded only when the live provider lists them.' '- CEX/AP device presence is not proof of EP11 capabilities; a configured token and mechanism query are required.' '- The next migration step is an OpenSSL provider/KAT compatibility test once a PQC provider is installed through the approved packaging path.' >>"$out"
