# Native OpenSSL provider and crypto-agility matrix

Evidence date: 2026-12-10 UTC. Host: ci17, native `linux/s390x`, 2 vCPU, 4 GiB RAM, 50 GB disk. This document records measured provider software evidence and does not claim CPACF-PQC acceleration, FIPS certification, or IBM resource approval.

## Version and isolation

Official OpenSSL source selection was checked against the OpenSSL Downloads page, 3.5 release notes, release strategy, and the 2026-12-01 security advisory. OpenSSL 3.5.10 is the current 3.5 LTS patch release, released 2026-12-01 and supported through 2030-04-08. The tarball SHA-256 is `809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`; the published `.sha256` file agrees. The release tag object is recorded in `native-provider-provenance.json`.

GNU Make 4.4.1 was downloaded from GNU FTP. Its archive SHA-256 is recorded in the provenance file and its detached signature verified against the GNU keyring. GnuPG reported the signing key as expired; this is retained as a provenance fact, not hidden. Make was bootstrapped with the release's `build.sh`, then installed privately.

All build products are under `/root/ci17-crypto-workloads/native-openssl`:

- OpenSSL prefix: `prefix/openssl-3.5.10`
- provider modules: `prefix/openssl-3.5.10/lib/ossl-modules`
- configuration: `prefix/openssl-3.5.10/ssl`
- private Make: `prefix/make-4.4.1/bin/make`
- system `/usr/bin/openssl`, system libcrypto, `/etc/ssl`, and `/opt/go` were not modified.

OpenSSL 3.5.10 built successfully with `-j1`. The build consumed 5:22.88 wall, 285.27 user seconds, 27.39 system seconds, and 130,236 KiB peak RSS. The source tree was 982,794,395 bytes after extraction/build; the installed prefix was 25,390,055 bytes. These are build-tree facts, not a claim that all bytes are retained in a production artifact.

## Capability versus execution

The system OpenSSL is 3.0.2 and lists no usable ML-KEM/ML-DSA capability. The private OpenSSL 3.5.10 default provider lists ML-KEM-512/768/1024 and ML-DSA-44/65/87. The parser records each algorithm's canonical name, aliases, and provider ID independently; it accepts `default` as a legitimate PQC provider and propagates failed or timed-out algorithm-list commands.

`listed` is only an advertisement. The official OpenSSL test data and `evp_test` executable provide the execution evidence below. The exact JSON capability snapshots are under `docs/evidence/native-provider/`.

## Usability evidence: advertisement versus a real round trip

A migration decision needs the operator's own OpenSSL to perform the operation, not only to list its name. `cmd/pqc-capability` therefore executes one bounded EVP round trip per registered parameter set with the binary it was pointed at (`-usability`, on by default; per-step timeout `-usability-timeout`, default 20s):

- ML-KEM-512/768/1024: `genpkey` -> `pkey -pubout` -> `pkeyutl -encap -secret` -> `pkeyutl -decap`; both shared secrets must be non-empty and byte-identical, otherwise the algorithm stays `unavailable` with the failing step named.
- ML-DSA-44/65/87: `genpkey` -> `pkey -pubout` -> `pkeyutl -sign -rawin` -> `pkeyutl -verify -rawin`; a non-empty signature must verify, otherwise `unavailable`.

Only a completed round trip promotes an active provider's algorithm from `advertised` to `usable`; a timeout, provider error, empty or mismatched shared secret, failed verification, or an inactive provider never promotes. Recorded output: `docs/evidence/native-provider/usability-openssl-3.5.10.json` - all six ML parameter sets reach `usable` on the isolated 3.5.10 build through the same `LD_LIBRARY_PATH`, `OPENSSL_MODULES`, and `OPENSSL_CONF` isolation used for the build.

Negative control and scope:

- System OpenSSL 3.0.2 advertises no ML-KEM/ML-DSA, so the probe emits no results and promotes nothing; that run reproduces the committed `system-openssl-3.0.2.json` byte for byte (identical SHA-256), i.e. the default inventory is unchanged on a host without PQC capability.
- `usable` is weaker than `kat_pass` and implies neither CPACF-PQC hardware, FIPS validation, nor openCryptoki token support. The SLH-DSA names OpenSSL 3.5 lists under `id-slh-dsa-*` stay `advertised`: the registry covers only the final ML-KEM/ML-DSA parameter sets, so they are deliberately not probed.
- openCryptoki's Soft-token ML-KEM/ML-DSA needs an OpenSSL 3.5+/OQS provider, and this host still has no PKCS#11 tool or EP11 card (`pkcs11.enumeration_state=not_enumerated`, `ep11.ep11_available=false`). Token-level usability remains `unavailable` and is not inferred from the provider result.
- CONTRIBUTING requires test vectors rather than round trips for byte-order claims. That rule is respected here: the round trip establishes only operator-path availability, while every correctness claim in this document still comes from the official `evp_test` vectors, and a `usable` state is never reported as a correctness result.

## Official vector execution

Each matrix job invokes the fixed OpenSSL 3.5.10 `test/evp_test` binary directly with the upstream `test/default.cnf` and one upstream ACVP-derived data file. No shell-generated pass output is used. The runner uses a strict TAP adapter:

- requires a positive plan and exactly matching top-level results;
- rejects `Bail out!`, `not ok`, malformed lines, missing/zero plan, all-skipped/zero executed tests, missing vector summary, exit-zero failures, and truncation;
- records terminal TAP test count separately from `Completed N tests` vector count;
- binds the input files by SHA-256 and rejects symlinked inputs.

| Job | Official input | Vector count | worker=1 wall | worker=2 wall | Result |
| --- | --- | ---: | ---: | ---: | --- |
| ML-KEM 512 keygen | `evppkey_ml_kem_512_keygen.txt` | 100 observed | 8 ms | 5 ms | pass |
| ML-KEM 768 keygen | `evppkey_ml_kem_768_keygen.txt` | 100 observed | 9 ms | 6 ms | pass |
| ML-KEM 1024 keygen | `evppkey_ml_kem_1024_keygen.txt` | 100 observed | 12 ms | 9 ms | pass |
| ML-KEM encap/decap | `evppkey_ml_kem_encap_decap.txt` | 105 observed | 29 ms | 32 ms | pass |
| ML-DSA keygen | `evppkey_ml_dsa_keygen.txt` | 75 observed | 24 ms | 20 ms | pass |
| ML-DSA siggen | `evppkey_ml_dsa_siggen.txt` | 180 observed | 650 ms | 698 ms | pass |
| ML-DSA sigver | `evppkey_ml_dsa_sigver.txt` | 90 observed | 30 ms | 60 ms | pass |

The terminal TAP test count is one per direct `evp_test` invocation; it is not confused with the vector count. The encap/decap and sigver corpora include negative/modified cases. The official `test_ml_kem_codecs` recipe additionally exercised exact key/ciphertext/shared-secret comparisons and invalid PCT/length rejection; `test_ml_dsa` exercised modified-signature rejection. Its raw output is retained only as SHA-256 `46722e906db3936262043ad9ab67183f8b019185ecb0791ac81fc60ff49b6b51` in `openssl-negative-tests.json`.

## Fair resource comparison

The two matrix runs used the same warmed OpenSSL build and input files. worker=1 and worker=2 were both bounded by the same 600-second plan deadline. The runner reports max concurrency 1 and 2 respectively; outer `/usr/bin/time -v` records are in the workload evidence logs. This is not a 4-worker result and does not justify pretending that a 2-vCPU host has 4-vCPU capacity. The separate OpenSSL cold build is recorded in the build timing file.

The provider source/build/prefix footprint is real and substantially larger than the CIRCL-only checkout, but it remains below the requested 150 GB. Current peak RSS also remains far below 12 GB. A defensible 4C/12GB/150GB application still needs measured concurrent multi-version builds, sanitizer/race variants, and a retention-growth experiment; no capacity shortfall is invented here.

## Reproduction

Run on ci17 only:

```bash
/root/zcrypt-s390x/scripts/reproduce-native-provider.sh
```

The script applies `LD_LIBRARY_PATH`, `OPENSSL_MODULES`, and `OPENSSL_CONF` only to the private commands. It never changes global PATH, system OpenSSL, system modules, or `/etc/ssl`. Plans and all evidence inputs are checksummed under `docs/evidence/native-provider/`.

## Evidence index

- `docs/evidence/native-provider/native-provider-provenance.json`
- `docs/evidence/native-provider/native-openssl-3.5.10.json`
- `docs/evidence/native-provider/system-openssl-3.0.2.json`
- `docs/evidence/native-provider/usability-openssl-3.5.10.json`
- `docs/evidence/native-provider/openssl-negative-tests.json`
- `docs/evidence/native-provider/plans-provider-w1.json`
- `docs/evidence/native-provider/plans-provider-w2.json`
- `docs/evidence/crypto-matrix/20261210T-provider-w1/`
- `docs/evidence/crypto-matrix/20261210T-provider-w2/`
