#!/bin/sh
set -eu
REPO=/root/zcrypt-s390x
W=/root/ci17-crypto-workloads/native-openssl
P=$W/prefix/openssl-3.5.10
M=$W/prefix/make-4.4.1/bin/make
MATRIX=/root/ci17-crypto-workloads/crypto-matrix
CAP=/root/ci17-crypto-workloads/pqc-capability
printf '%s\n' '== system capability (OpenSSL 3.0.2) =='
set +e
$CAP > "$W/evidence/system-openssl-3.0.2-rerun.json"
set -e
printf '%s\n' '== private capability (OpenSSL 3.5.10 default provider) =='
env OPENSSL_BINARY="$P/bin/openssl" LD_LIBRARY_PATH="$P/lib" OPENSSL_MODULES="$P/lib/ossl-modules" OPENSSL_CONF="$P/ssl/openssl.cnf" $CAP > "$W/evidence/native-openssl-3.5.10-rerun.json"
# Copy the checked-in plan to a new run id without altering the source inputs.
python3 - "$W/plans-provider-w1.json" "$W/plans-provider-rerun.json" <<'PY'
import json,sys,datetime
p=json.load(open(sys.argv[1])); p['run_id']='provider-rerun-'+datetime.datetime.utcnow().strftime('%Y%m%dT%H%M%SZ'); json.dump(p,open(sys.argv[2],'w'),indent=2); open(sys.argv[2],'a').write('\n')
PY
$MATRIX run -plan "$W/plans-provider-rerun.json"
