#!/usr/bin/env bash
# compare-openssl-stats.sh - repeated-sample version of compare-openssl.sh.
#
# compare-openssl.sh takes one sample per cell. On a 2-vCPU z/VM guest whose
# CPACF engines are shared with the rest of the machine, a single sample can be
# off by 2-3x, so one sample is not a measurement. This script runs the *same*
# measurement primitives (the binary's -n / -no-aes tables and openssl speed
# -evp) N times each, interleaved (hw sample, sw sample, hw sample, ...) so that
# slow drift over the run cannot bias one column, and reports median, min, max,
# n and the max/min spread per cell.
#
# Usage: scripts/compare-openssl-stats.sh [samples] [output.md]
#   samples defaults to 7 (zcrypt); OpenSSL gets the same count.
#
# Knobs:
#   GO_BIN       go binary (default: go)
#   OPENSSL_SECS seconds per openssl speed block size (default: 1)
#   ZC_LARGE_N   iterations per zcrypt buffer size (default: 50)
#   OSSL_SAMPLES override sample count for OpenSSL (default: same as samples)

set -euo pipefail

SAMPLES="${1:-7}"
OUT="${2:-}"
GO_BIN="${GO_BIN:-go}"
OPENSSL_SECS="${OPENSSL_SECS:-1}"
ZC_LARGE_N="${ZC_LARGE_N:-50}"
OSSL_SAMPLES="${OSSL_SAMPLES:-$SAMPLES}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

log() { printf '%s\n' "$*" >&2; }

command -v openssl >/dev/null 2>&1 || { log "error: openssl not found"; exit 1; }
command -v "$GO_BIN" >/dev/null 2>&1 || { log "error: '$GO_BIN' not found"; exit 1; }

RAW="$TMP/raw.tsv"
: >"$RAW"

# --- primitives, identical parsing to compare-openssl.sh --------------------
openssl_throughput() {
    local evp="$1" cap="$2" raw
    if [ -n "$cap" ]; then
        raw=$(OPENSSL_s390xcap="$cap" openssl speed -seconds "$OPENSSL_SECS" -evp "$evp" 2>/dev/null)
    else
        raw=$(openssl speed -seconds "$OPENSSL_SECS" -evp "$evp" 2>/dev/null)
    fi
    awk -v evp="$evp" '
            toupper($1) == toupper(evp) && $NF ~ /k$/ {
                v = $NF; sub(/k$/, "", v);
                printf "%.2f\n", v / 1000
                found = 1; exit
            }
            END { if (!found) exit 1 }
        ' <<<"$raw"
}

zcrypt_aes() {
    local bin="$1" dir="$2" out
    out=$("$bin" -n "$ZC_LARGE_N" 2>/dev/null || true)
    awk -v dir="$dir" '
        $1 == "1" && $2 == "MB" && NF >= 4 {
            if (dir == "encrypt") printf "%.2f\n", $3
            else                  printf "%.2f\n", $4
            exit
        }
    ' <<<"$out"
}

zcrypt_digest() {
    local bin="$1" alg="$2" out
    out=$("$bin" -no-aes 2>/dev/null || true)
    awk -v alg="$alg" '
        $0 ~ ("^SHA-" alg " Throughput \\( 1MB buffer\\)") && NF >= 2 {
            printf "%.2f\n", $(NF - 1); exit
        }
    ' <<<"$out"
}

# record KEY VALUE
rec() { printf '%s\t%s\n' "$1" "$2" >>"$RAW"; }

# --- build both implementations once --------------------------------------
log "building zcrypt (CPACF) and zcrypt (purego)..."
"$GO_BIN" build -o "$TMP/zcrypt-hw" .
"$GO_BIN" build -tags purego -o "$TMP/zcrypt-purego" .
HW="$TMP/zcrypt-hw"
SW="$TMP/zcrypt-purego"

# --- interleaved zcrypt sampling ------------------------------------------
for i in $(seq 1 "$SAMPLES"); do
    log "zcrypt sample $i/$SAMPLES (hw, then sw)"
    rec zc_aes_seal_hw "$(zcrypt_aes "$HW" encrypt)"
    rec zc_aes_open_hw "$(zcrypt_aes "$HW" decrypt)"
    rec zc_sha256_hw   "$(zcrypt_digest "$HW" 256)"
    rec zc_sha512_hw   "$(zcrypt_digest "$HW" 512)"
    rec zc_aes_seal_sw "$(zcrypt_aes "$SW" encrypt)"
    rec zc_aes_open_sw "$(zcrypt_aes "$SW" decrypt)"
    rec zc_sha256_sw   "$(zcrypt_digest "$SW" 256)"
    rec zc_sha512_sw   "$(zcrypt_digest "$SW" 512)"
done

# --- interleaved OpenSSL sampling -----------------------------------------
for i in $(seq 1 "$OSSL_SAMPLES"); do
    log "openssl sample $i/$OSSL_SAMPLES (hw, then sw)"
    rec os_gcm_hw    "$(openssl_throughput aes-256-gcm "")"
    rec os_sha256_hw "$(openssl_throughput sha256 "")"
    rec os_sha512_hw "$(openssl_throughput sha512 "")"
    rec os_gcm_sw    "$(openssl_throughput aes-256-gcm "stfle:0:0:0:0")"
    rec os_sha256_sw "$(openssl_throughput sha256 "stfle:0:0:0:0")"
    rec os_sha512_sw "$(openssl_throughput sha512 "stfle:0:0:0:0")"
done

# --- statistics ------------------------------------------------------------
stats() { # KEY IMPL PATH -> TSV line (median, min, max, n, spread)
    local key="$1" impl="$2" path="$3"
    awk -F'\t' -v key="$key" -v impl="$impl" -v path="$path" '
        $1 == key && $2 != "" { v[++n] = $2 + 0 }
        END {
            if (n == 0) { printf "| %s | %s | n/a | n/a | n/a | 0 | n/a |\n", impl, path; exit }
            # insertion sort: n <= 20 here
            for (i = 2; i <= n; i++) { x = v[i]; j = i - 1
                while (j > 0 && v[j] > x) { v[j+1] = v[j]; j-- }
                v[j+1] = x }
            med = (n % 2) ? v[(n+1)/2] : (v[n/2] + v[n/2+1]) / 2
            spread = (v[1] > 0) ? v[n] / v[1] : 0
            printf "| %s | %s | %.2f | %.2f | %.2f | %d | %.2fx |\n", impl, path, med, v[1], v[n], n, spread
        }
    ' "$RAW"
}

ratio_of() { # NUM_KEY DEN_KEY -> medians ratio
    awk -F'\t' -v a="$1" -v b="$2" '
        $1 == a { x[++na] = $2 + 0 }
        $1 == b { y[++nb] = $2 + 0 }
        END {
            if (na == 0 || nb == 0) { print "n/a"; exit }
            ma = med(x, na); mb = med(y, nb)
            if (mb == 0) { print "n/a"; exit }
            printf "%.1fx", ma / mb
        }
        function med(arr, n,   i, j, t, m) {
            for (i = 2; i <= n; i++) { t = arr[i]; j = i - 1
                while (j > 0 && arr[j] > t) { arr[j+1] = arr[j]; j-- }
                arr[j+1] = t }
            return (n % 2) ? arr[(n+1)/2] : (arr[n/2] + arr[n/2+1]) / 2
        }
    ' "$RAW"
}

raw_list() { # KEY -> comma-separated in collection order
    awk -F'\t' -v key="$1" '$1 == key { printf "%s%s", sep, $2; sep = ", " }' "$RAW"
}

ARCH=$(uname -m)
MACHINE=$(awk '/^Type:/ {print $2; exit}' /proc/sysinfo 2>/dev/null || true); [ -n "$MACHINE" ] || MACHINE="n/a"
MODEL=$(awk '/^Model:/ {print $2; exit}' /proc/sysinfo 2>/dev/null || true); [ -n "$MODEL" ] || MODEL="n/a"
HV=$(lscpu 2>/dev/null | awk -F': *' '/^Hypervisor:/ {print $2; exit}' || true); [ -n "$HV" ] || HV="n/a"
CPUS=$(awk '/^CPUs Total:/ {print $3; exit}' /proc/sysinfo 2>/dev/null || true); [ -n "$CPUS" ] || CPUS="n/a"
VCPUS=$(awk '/^CPUs Configured:/ {print $3; exit}' /proc/sysinfo 2>/dev/null || true); [ -n "$VCPUS" ] || VCPUS="$CPUS"
KERNEL=$(uname -r)
DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
OSSL=$(openssl version | awk '{print $1" "$2}')
GOVER=$("$GO_BIN" version | awk '{print $3}')
MSA=$("$HW" -no-aes 2>/dev/null | awk -F'MSA-' '/Max MSA Level/ {print "MSA-" $2; exit}' || true)

report() {
cat <<EOF
# Hardware vs Software Crypto on IBM z17: repeated-sample medians

$ARCH, machine type \`$MACHINE\` model \`$MODEL\`, $HV, $VCPUS vCPUs (of $CPUS CPUs),
kernel \`$KERNEL\`, $OSSL, Go $GOVER, $MSA.
Measured $DATE with \`scripts/compare-openssl-stats.sh\`
(OPENSSL_SECS=$OPENSSL_SECS, ZC_LARGE_N=$ZC_LARGE_N).

## AES-256-GCM

| Implementation | Path | Median (MB/s) | Min | Max | n | Spread |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
$(stats zc_aes_seal_hw "ZCrypt (seal)" 'CPACF `KMA`')
$(stats zc_aes_open_hw "ZCrypt (open)" 'CPACF `KMA`')
$(stats zc_aes_seal_sw "ZCrypt (seal)" 'portable Go')
$(stats zc_aes_open_sw "ZCrypt (open)" 'portable Go')
$(stats os_gcm_hw "OpenSSL" 'CPACF `KMA`')
$(stats os_gcm_sw "OpenSSL" 'portable C')

Hardware gain (median/median): ZCrypt seal **$(ratio_of zc_aes_seal_hw zc_aes_seal_sw)**,
open **$(ratio_of zc_aes_open_hw zc_aes_open_sw)**, OpenSSL **$(ratio_of os_gcm_hw os_gcm_sw)**.

## SHA-256

| Implementation | Path | Median (MB/s) | Min | Max | n | Spread |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
$(stats zc_sha256_hw "ZCrypt" 'CPACF `KIMD`')
$(stats zc_sha256_sw "ZCrypt" 'portable Go')
$(stats os_sha256_hw "OpenSSL" 'CPACF `KIMD`')
$(stats os_sha256_sw "OpenSSL" 'portable C')

Hardware gain (median/median): ZCrypt **$(ratio_of zc_sha256_hw zc_sha256_sw)**,
OpenSSL **$(ratio_of os_sha256_hw os_sha256_sw)**.

## SHA-512

| Implementation | Path | Median (MB/s) | Min | Max | n | Spread |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
$(stats zc_sha512_hw "ZCrypt" 'CPACF `KIMD`')
$(stats zc_sha512_sw "ZCrypt" 'portable Go')
$(stats os_sha512_hw "OpenSSL" 'CPACF `KIMD`')
$(stats os_sha512_sw "OpenSSL" 'portable C')

Hardware gain (median/median): ZCrypt **$(ratio_of zc_sha512_hw zc_sha512_sw)**,
OpenSSL **$(ratio_of os_sha512_hw os_sha512_sw)**.

## Raw samples, in collection order

| Cell | Samples |
| --- | --- |
| zcrypt AES seal hw | $(raw_list zc_aes_seal_hw) |
| zcrypt AES open hw | $(raw_list zc_aes_open_hw) |
| zcrypt AES seal sw | $(raw_list zc_aes_seal_sw) |
| zcrypt AES open sw | $(raw_list zc_aes_open_sw) |
| zcrypt SHA-256 hw | $(raw_list zc_sha256_hw) |
| zcrypt SHA-256 sw | $(raw_list zc_sha256_sw) |
| zcrypt SHA-512 hw | $(raw_list zc_sha512_hw) |
| zcrypt SHA-512 sw | $(raw_list zc_sha512_sw) |
| openssl AES-GCM hw | $(raw_list os_gcm_hw) |
| openssl AES-GCM sw | $(raw_list os_gcm_sw) |
| openssl SHA-256 hw | $(raw_list os_sha256_hw) |
| openssl SHA-256 sw | $(raw_list os_sha256_sw) |
| openssl SHA-512 hw | $(raw_list os_sha512_hw) |
| openssl SHA-512 sw | $(raw_list os_sha512_sw) |

EOF
}

if [ -n "$OUT" ]; then
    report >"$OUT"
    log "wrote $OUT"
else
    report
fi
