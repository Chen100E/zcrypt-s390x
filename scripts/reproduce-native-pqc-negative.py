#!/usr/bin/env python3
"""Exercise native OpenSSL ML-KEM/ML-DSA negative paths; retain no secret material."""
import argparse
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument('--openssl', required=True)
ap.add_argument('--modules', required=True)
ap.add_argument('--config', required=True)
ap.add_argument('--output', required=True)
a = ap.parse_args()
exe = str(Path(a.openssl).resolve())
env = os.environ.copy()
env.update(OPENSSL_MODULES=a.modules, OPENSSL_CONF=a.config)
lib = str(Path(a.modules).resolve().parent)
env['LD_LIBRARY_PATH'] = lib + (':' + env['LD_LIBRARY_PATH'] if env.get('LD_LIBRARY_PATH') else '')
results = {}
raw_hashes = {}

def run(name, args, ok_rc=0):
    p = subprocess.run([exe, *args], env=env, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=30, check=False)
    raw_hashes[name] = hashlib.sha256(p.stdout + b'\0' + p.stderr).hexdigest()
    results[name] = {'exit_code': p.returncode, 'expected_exit_code': ok_rc,
                      'passed': p.returncode == ok_rc}
    return p.returncode

with tempfile.TemporaryDirectory(prefix='openssl-pqc-negative-', dir=os.environ.get('TMPDIR')) as td:
    d = Path(td)
    msg = d/'message.bin'; msg.write_bytes(b'ci17 isolated PQC negative-path test\n')
    mpriv=d/'mldsa-key.pem'; mpub=d/'mldsa-public.pem'; sig=d/'sig.bin'; badsig=d/'sig-bad.bin'
    if run('mldsa_keygen', ['genpkey','-algorithm','ML-DSA-44','-out',str(mpriv)]) != 0: raise SystemExit(2)
    if run('mldsa_public_export', ['pkey','-in',str(mpriv),'-pubout','-out',str(mpub)]) != 0: raise SystemExit(2)
    if run('mldsa_sign_control', ['pkeyutl','-sign','-rawin','-inkey',str(mpriv),'-in',str(msg),'-out',str(sig)]) != 0: raise SystemExit(2)
    if run('mldsa_verify_control', ['pkeyutl','-verify','-rawin','-pubin','-inkey',str(mpub),'-in',str(msg),'-sigfile',str(sig)]) != 0: raise SystemExit(2)
    b=bytearray(sig.read_bytes()); b[0] ^= 1; badsig.write_bytes(b)
    run('mldsa_mutated_signature_rejected', ['pkeyutl','-verify','-rawin','-pubin','-inkey',str(mpub),'-in',str(msg),'-sigfile',str(badsig)], ok_rc=1)
    kpriv=d/'mlkem-key.pem'; kpub=d/'mlkem-public.pem'; ct=d/'ct.bin'; badct=d/'ct-bad.bin'; shortct=d/'ct-short.bin'
    ss=d/'ss.bin'; ss2=d/'ss2.bin'; ssbad=d/'ss-bad.bin'
    if run('mlkem_keygen', ['genpkey','-algorithm','ML-KEM-512','-out',str(kpriv)]) != 0: raise SystemExit(2)
    if run('mlkem_public_export', ['pkey','-in',str(kpriv),'-pubout','-out',str(kpub)]) != 0: raise SystemExit(2)
    if run('mlkem_encapsulation_control', ['pkeyutl','-encap','-pubin','-inkey',str(kpub),'-out',str(ct),'-secret',str(ss)]) != 0: raise SystemExit(2)
    if run('mlkem_decapsulation_control', ['pkeyutl','-decap','-inkey',str(kpriv),'-in',str(ct),'-secret',str(ss2)]) != 0: raise SystemExit(2)
    results['mlkem_roundtrip_shared_secret_match']={'passed':ss.read_bytes()==ss2.read_bytes()}
    b=bytearray(ct.read_bytes()); b[0] ^= 1; badct.write_bytes(b)
    if run('mlkem_modified_ciphertext_implicit_rejection', ['pkeyutl','-decap','-inkey',str(kpriv),'-in',str(badct),'-secret',str(ssbad)]) != 0: raise SystemExit(2)
    results['mlkem_modified_ciphertext_implicit_rejection']['passed'] = ssbad.read_bytes()!=ss.read_bytes()
    results['mlkem_modified_ciphertext_implicit_rejection']['semantics']='FO implicit rejection: success with a different secret'
    shortct.write_bytes(ct.read_bytes()[:-1])
    run('mlkem_truncated_ciphertext_rejected', ['pkeyutl','-decap','-inkey',str(kpriv),'-in',str(shortct),'-secret',str(d/'ss-short.bin')], ok_rc=1)
    pubder=d/'mlkem-public.der'; badpub=d/'mlkem-public-short.der'
    if run('mlkem_public_der_export', ['pkey','-pubin','-in',str(kpub),'-outform','DER','-out',str(pubder)]) != 0: raise SystemExit(2)
    badpub.write_bytes(pubder.read_bytes()[:-1])
    run('mlkem_truncated_public_key_rejected', ['pkeyutl','-encap','-pubin','-inkey',str(badpub),'-out',str(d/'ct-invalid.bin'),'-secret',str(d/'ss-invalid.bin')], ok_rc=1)

passed=all(x.get('passed',False) for x in results.values())
versions=subprocess.run([exe,'version'],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
report={'schema_version':'openssl-native-pqc-negative/v1','openssl_binary':exe,
        'openssl_version':versions.stdout.decode('utf-8','replace').strip(),
        'checks':results,'captured_output_sha256':raw_hashes,
        'raw_output_retained':False,'temporary_private_keys_and_shared_secrets_retained':False,
        'temporary_material_removed':True,
        'scope':'OpenSSL software provider only; not CPACF-PQC or FIPS certification.',
        'passed':passed}
out=Path(a.output);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({'version':report['openssl_version'],'passed':passed,'checks':{k:v['passed'] for k,v in results.items()},'output':str(out)},indent=2))
raise SystemExit(0 if passed else 1)
