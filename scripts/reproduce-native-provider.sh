#!/bin/sh
# Re-run pinned OpenSSL 3.5.10 LTS, 4.0.4 and latest 4.1.1 provider evidence on ci17.
set -eu
REPO=/root/zcrypt-s390x
W=/root/ci17-crypto-workloads/native-openssl
CAP=/root/ci17-crypto-workloads/pqc-capability-current
MATRIX=/root/ci17-crypto-workloads/crypto-matrix-current
P35=$W/prefix/openssl-3.5.10
P40=$W/prefix/openssl-4.0.4
P41=$W/prefix/openssl-4.1.1
TS=$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$W/tmp"
chmod 700 "$W/tmp"
if [ ! -x "$CAP" ]; then
  (cd "$REPO" && /opt/go/bin/go build -trimpath -o "$CAP" ./cmd/pqc-capability)
fi
make_plan() {
  python3 - "$1" "$2" "$3" <<'PY'
import json,sys
p=json.load(open(sys.argv[1]));p['run_id']=sys.argv[3]
with open(sys.argv[2],'w') as f:json.dump(p,f,indent=2);f.write(chr(10))
PY
}
PLAN35=$W/plan-reproduce-3.5.10-$TS.json
PLAN40=$W/plan-reproduce-4.0.4-$TS.json
PLAN41=$W/plan-reproduce-4.1.1-$TS.json
make_plan "$REPO/docs/evidence/native-provider/plans-provider/plan-w1.json" "$PLAN35" "openssl-3.5.10-repro-$TS"
make_plan "$REPO/docs/evidence/native-provider/plans-provider/plan-4.0.4-w1.json" "$PLAN40" "openssl-4.0.4-repro-$TS"
make_plan "$REPO/docs/evidence/native-provider/plans-provider/plan-4.1.1-w1.json" "$PLAN41" "openssl-4.1.1-repro-$TS"
echo '== system capability (explicit OpenSSL 3.0.2) =='
OPENSSL_BINARY=/usr/bin/openssl "$CAP" > "$W/evidence/system-openssl-3.0.2-rerun-$TS.json"
run_private() {
  version=$1; prefix=$2; plan=$3
  echo "== isolated OpenSSL $version usability + official KAT plan =="
  env OPENSSL_BINARY="$prefix/bin/openssl" LD_LIBRARY_PATH="$prefix/lib" OPENSSL_MODULES="$prefix/lib/ossl-modules" OPENSSL_CONF="$prefix/ssl/openssl.cnf" "$CAP" -kat-plan "$plan" > "$W/evidence/native-openssl-$version-rerun-$TS.json" 2> "$W/logs/reproduce-$version-$TS.log"
  "$MATRIX" verify -dir "$REPO/docs/evidence/crypto-matrix/openssl-$version-repro-$TS"
}
run_private 3.5.10 "$P35" "$PLAN35"
run_private 4.0.4 "$P40" "$PLAN40"
run_private 4.1.1 "$P41" "$PLAN41"
echo '== 4.1.1 negative-path functional checks (temporary key material is deleted) =='
TMPDIR="$W/tmp" python3 "$REPO/scripts/reproduce-native-pqc-negative.py" --openssl "$P41/bin/openssl" --modules "$P41/lib/ossl-modules" --config "$P41/ssl/openssl.cnf" --output "$W/evidence/openssl-4.1.1-native-negative-rerun-$TS.json"
rm -f "$PLAN35" "$PLAN40" "$PLAN41"
echo "run complete: $TS"
