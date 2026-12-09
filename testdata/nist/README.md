# NIST ACVP fixtures

The manifest pins official NIST ACVP-Server `expectedResults.json` files at
commit `15c0f3deeefbfa8cb6cd32a99e1ca3b738c66bf0` and records immutable
SHA-256 values. It covers ML-KEM FIPS 203 key generation and
encapsulation/decapsulation, and ML-DSA FIPS 204 key generation, signature
generation, and signature verification.

Sources: https://github.com/usnistgov/ACVP-Server/tree/15c0f3deeefbfa8cb6cd32a99e1ca3b738c66bf0/gen-val/json-files,
https://csrc.nist.gov/pubs/fips/203/final, and
https://csrc.nist.gov/pubs/fips/204/final.

Run `scripts/fetch-nist-kat.sh` on ci17 to download and verify. The repository
stores the manifest and checksum procedure rather than large generated blobs.
Downloaded vectors are inputs, not passes: without an active approved OpenSSL
PQC provider the harness reports unavailable and never fabricates a pass.
