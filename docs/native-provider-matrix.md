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
- `usable` is weaker than `kat_pass` and implies neither CPACF-PQC hardware, FIPS validation, nor openCryptoki token support. The SLH-DSA names OpenSSL 3.5 lists under `id-slh-dsa-*` stay `advertised`: the probe registry covers only the final ML-KEM/ML-DSA parameter sets, so they are deliberately not probed. The migration preflight view nonetheless reports the twelve FIPS 205 sets as rows and shows each one only what its producers bound (see `docs/pqc-capability-schema.md`, "Migration preflight view"): on this host that is unavailable on the provider path and `CKM_SLH_DSA` unavailable on the token path, never a state borrowed from ML-DSA.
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

The terminal TAP test count is one per direct `evp_test` invocation; it is not confused with the vector count. The encap/decap and sigver corpora include negative/modified cases. The official `test_ml_kem_codecs` recipe exercised reference key/ciphertext/shared-secret comparisons and malformed/mixed private-key PCT rejection. The OpenSSL `test_ml_dsa` recipe exercises key conversions and its configured test binary; this recipe is not described as a mutated-signature rejection test. Explicit negative signature/ciphertext/length behavior is separately measured by `scripts/reproduce-native-pqc-negative.py` on OpenSSL 4.1.1. Its raw output is retained only as SHA-256 `46722e906db3936262043ad9ab67183f8b019185ecb0791ac81fc60ff49b6b51` in `openssl-negative-tests.json`.

## Vector-bound state: `kat_pass` requires the provider that ran the vectors

Executing the vectors was previously a separate artifact. An operator deciding
whether to migrate a host needs the answer in one place, per parameter set, so
`cmd/pqc-capability -kat-plan <plan>` now runs the official jobs and binds each
result into the inventory (`kat[]`, and the algorithm's `state`).

The binding is deliberately narrow:

- only `openssl-official-evp_test` jobs become attestations. A third-party
  software ACVP implementation is `kat_ignored` with the backend named — it is
  neither provider success nor provider failure. This is the rule that keeps
  CIRCL evidence from being read as provider or hardware capability;
- coverage is read from the checksum-pinned fixture text, so the shared
  `evppkey_ml_kem_encap_decap.txt` covers 512/768/1024 and
  `evppkey_ml_dsa_siggen.txt` covers 44/65/87, while labels or aliases cannot
  invent coverage;
- the parameter set must already be `usable`, the runner must have finished
  `passed` with a positive executed and vector count and zero failures, the
  inputs must be checksum-verified, and the runner's backend version must equal
  the active provider's version. Any failure of these conditions is
  `kat_ignored` (not eligible) or `kat_fail` (eligible and wrong).

Result on ci17 with the isolated OpenSSL 3.5.10 default provider:

| Parameter set | State | Fixtures bound | Official vectors |
| --- | --- | --- | ---: |
| ML-KEM-512 | `kat_pass` | keygen 512 + encap/decap | 100 + 105 |
| ML-KEM-768 | `kat_pass` | keygen 768 + encap/decap | 100 + 105 |
| ML-KEM-1024 | `kat_pass` | keygen 1024 + encap/decap | 100 + 105 |
| ML-DSA-44 | `kat_pass` | keygen + siggen + sigver | 75 + 180 + 90 |
| ML-DSA-65 | `kat_pass` | keygen + siggen + sigver | 75 + 180 + 90 |
| ML-DSA-87 | `kat_pass` | keygen + siggen + sigver | 75 + 180 + 90 |

Negative control, same plan, same executed vectors, system OpenSSL 3.0.2:
`kat_pass=0 kat_fail=0 kat_ignored=6`, and zero algorithms promoted. The vector
run passed, yet nothing was promoted, because the host's provider does not offer
the parameter sets — which is exactly the fail-closed property a migration
decision needs. The plain inventory (no `-kat-plan`) on 3.0.2 remains
byte-identical to `system-openssl-3.0.2.json` (same SHA-256), so the new field
does not perturb the existing baseline.

The whole vector workload is small: seven jobs, 771 ms total wall, single
worker, peak RSS 13 MiB. It is reported because it was measured, not as a
capacity argument — if anything it shows this path is far from the requested
12 GB.

## Hardware binding: a `kat_pass` here is software execution

A vector-bound state answers "does this host compute the standard answer". It
does not answer "does this host do it in silicon", and on this host the honest
answer is no: z/Architecture defines no ML-KEM or ML-DSA instruction, so CPACF
cannot accelerate these parameter sets. The inventory therefore carries a
separate `hardware` section with its own vocabulary (`hardware_bound`,
`software_only`, `unavailable`), and a PQC state can never be read as hardware
support. Measured on ci17 with the isolated OpenSSL 3.5.10 build
(`docs/evidence/native-provider/hardware-binding-openssl-3.5.10.json`):

- CPACF facilities: `max_msa_level=12`, `has_aes=true`, `has_aes_gcm=true`,
  `has_ghash=true`, `has_ecc=true`, `has_sha3=false`. The SHA-3 flag is false
  because MSA-6 owns no STFLE bit and this inventory run does not execute the
  CPACF Query refinement; the kernel dispatch table nevertheless reports
  `sha3-256-s390` at priority 300. Both facts are published rather than
  collapsed, which is the reason the section carries two independent sources.
- Kernel dispatch: 30 of 47 registered algorithms use a hardware driver.
  Classical layers: 14 `hardware_bound`, 0 `software_only`, 0 `unavailable`.
  Thirteen are CPACF (`aes-s390`, `ctr-aes-s390` 402, `gcm-aes-s390` 900,
  `sha256-s390`, `sha3-256-s390`, `ghash-s390`, `des3_ede-s390`, ...) and one is
  the vector facility (`crc32c-vx`). The verdict comes from the driver the
  kernel actually elected, with its priority and every registered alternative
  recorded, so an auditor can re-read `/proc/crypto` and reach the same result.
- PQC layers: 0 `hardware_bound`, 6 `software_only`, 0 `unavailable`. Every
  ML-KEM/ML-DSA entry states the reason: CPACF implements AES, SHA-2/SHA-3,
  GHASH, PRNO and ECC (KDSA) only. No combination of AES/SHA/ECC facility
  evidence promotes a PQC set.

Software-baseline control for the claim that the classical path is really in
hardware. Same binary, same isolated prefix, only the STFLE facility mask
differs (`openssl speed -evp aes-256-gcm -seconds 3`):

| Configuration | 16 KiB blocks | 16-byte blocks | Wall | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| CPACF enabled | 12,656,573 kB/s | 80,657 kB/s | 18.00 s | 7,304 KiB |
| `OPENSSL_s390xcap=stfle:0:0:0:0` | 138,537 kB/s | 33,335 kB/s | 18.00 s | 7,332 KiB |

That is a 91.4x difference at 16 KiB, so the "hardware engaged" claim is
falsifiable and was falsified in the negative direction as a control. The
short-block column shows only 2.4x, which is the expected per-call overhead
floor and not a hardware claim. The measurement was taken with the pre-existing
orphan `probe4` process still occupying about one of the two vCPUs (see
"Fair resource comparison"); contention of that kind can only inflate the
software baseline, so it does not weaken the direction of the ratio.

One correctness defect was found and fixed while building this section: the
interesting-algorithm list named the CRC driver (`crc32-vx`) instead of the
kernel algorithm (`crc32c`), which reported a phantom `unavailable` layer for a
primitive the host actually accelerates. The list now uses the algorithm name
and `crc32c` is correctly reported as `hardware_bound` on the vector facility.

## Fair resource comparison

The two matrix runs used the same warmed OpenSSL build and input files. worker=1 and worker=2 were both bounded by the same 600-second plan deadline. The runner reports max concurrency 1 and 2 respectively; outer `/usr/bin/time -v` records are in the workload evidence logs. This is not a 4-worker result and does not justify pretending that a 2-vCPU host has 4-vCPU capacity. The separate OpenSSL cold build is recorded in the build timing file.

The provider source/build/prefix footprint is real and substantially larger than the CIRCL-only checkout, but it remains below the requested 150 GB. Current peak RSS also remains far below 12 GB. A defensible 4C/12GB/150GB application still needs measured concurrent multi-version builds, sanitizer/race variants, and a retention-growth experiment; no capacity shortfall is invented here.

## Reproduction

Run on ci17 only:

```bash
/root/zcrypt-s390x/scripts/reproduce-native-provider.sh
```

The script applies `LD_LIBRARY_PATH`, `OPENSSL_MODULES`, and `OPENSSL_CONF` only to the private commands. It never changes global PATH, system OpenSSL, system modules, or `/etc/ssl`. Plans and evidence inputs are checksummed under `docs/evidence/native-provider/`. From the repository root, run `(cd docs/evidence/native-provider && sha256sum -c SHA256SUMS)`; manifest paths are relative to that directory.

## Evidence index

- `docs/evidence/native-provider/native-provider-provenance.json`
- `docs/evidence/native-provider/native-openssl-3.5.10.json`
- `docs/evidence/native-provider/system-openssl-3.0.2.json`
- `docs/evidence/native-provider/usability-openssl-3.5.10.json`
- `docs/evidence/native-provider/kat-binding-openssl-3.5.10.json`
- `docs/evidence/native-provider/kat-binding-system-openssl-3.0.2.json`
- `docs/evidence/native-provider/hardware-binding-openssl-3.5.10.json`
- `docs/evidence/native-provider/openssl-negative-tests.json`
- `docs/evidence/native-provider/plans-provider-w1.json`
- `docs/evidence/native-provider/plans-provider-w2.json`
- `docs/evidence/crypto-matrix/20261210T-provider-w1/`
- `docs/evidence/crypto-matrix/20261210T-provider-w2/`


## Second maintained series: OpenSSL 4.0.4

OpenSSL's official Downloads and release-lifecycle pages were checked again on 2026-12-12. The then-current supported 4.0 release was 4.0.4 (released 2026-12-01; support through 2027-05-14). The 2026-12-01 official security advisory lists 4.0.4 as the upgrade for 4.0 users. The immutable source tag resolves to commit `17b1bb350226597ba99c8670164dc63576f0d715` (tag object `62a68575038f2bbf1483b4f692ba88021a918b87`). The official tarball's published SHA-256 and local `sha256sum` both equal `88224ea8adb1e1802465e2c9095decc7ab8b44b55b9bcf734745bfc2acfa4cd2`.

This additional series was built privately with GNU Make 4.4.1 and `-j1`; system OpenSSL, libcrypto, modules, and `/etc/ssl` were unchanged. Build result: 5:32.21 wall, 292.03 user seconds, 27.80 system seconds, 128352 KiB peak RSS. The OpenSSL 4.0.4 source/build tree occupied 844562940 bytes, the installed prefix 25283301 bytes, and the combined native-openssl workload tree 1157489579 bytes at measurement. The compressed upstream tarball is about 53 MiB. This second release is a short-lived supported stable line, not the LTS recommendation.

The 4.0.4 default provider is active and reports 18 algorithms, including ML-KEM-512/768/1024 and ML-DSA-44/65/87. The current capability probe measures all six as `usable`; the checksum-bound `evp_test` plan then bound official vectors to all six as `kat_pass`. Exact per-test evidence comes from OpenSSL 4.0.4's own source tree, not copied 3.5.10 fixtures:

| Job | OpenSSL 4.0.4 official fixture | Vector count | Status |
| --- | --- | ---: | --- |
| ML-KEM 512 keygen | `evppkey_ml_kem_512_keygen.txt` | 100 | pass |
| ML-KEM 768 keygen | `evppkey_ml_kem_768_keygen.txt` | 100 | pass |
| ML-KEM 1024 keygen | `evppkey_ml_kem_1024_keygen.txt` | 100 | pass |
| ML-KEM encap/decap | `evppkey_ml_kem_encap_decap.txt` | 108 | pass |
| ML-DSA keygen | `evppkey_ml_dsa_keygen.txt` | 78 | pass |
| ML-DSA siggen | `evppkey_ml_dsa_siggen.txt` | 186 | pass |
| ML-DSA sigver | `evppkey_ml_dsa_sigver.txt` | 90 | pass |

The strict TAP adapter verified one terminal invocation per job and separately counted upstream vector summaries; output is redacted and reports contain per-job wall/user/system/RSS/output metrics. `kat-binding-openssl-4.0.4.json` is a separate execution of this plan specifically to generate capability inventory `kat[]`; its runner artifact is retained at `docs/evidence/crypto-matrix/20261212T-openssl-4.0.4-kat-binding/`. The primary matrix report is `docs/evidence/crypto-matrix/20261212T-openssl-4.0.4-provider-w1/report.json`.

Comparison boundary:
- System OpenSSL 3.0.2: default provider active, no ML-KEM/ML-DSA listed, no usable PQC capability; its native provider KAT bindings are `kat_ignored`.
- Isolated OpenSSL 3.5.10 LTS: six ML parameter sets have distinct `usable` and official-vector `kat_pass` evidence.
- Isolated OpenSSL 4.0.4: six ML parameter sets have distinct `usable` and official-vector `kat_pass` evidence.


The official OpenSSL 4.0.4 negative-test recipes `15-test_ml_kem_codecs.t` and `30-test_ml_dsa.t` were invoked by `make -j1 test TESTS="test_ml_kem_codecs test_ml_dsa"`; both targeted recipes reported `ok` and the runner returned `Result: PASS`. The codec recipe checks malformed/mixed private-key import and PCT failure, while `test_ml_dsa` covers key conversions; neither is claimed here as a bad-ciphertext or bad-signature negative test. The separate 4.1.1 native probe below exercises those negative behaviors. The harness also reported its unrelated FIPS-module-config test as skipped because this was not a FIPS build; this is not counted as a targeted PQC skip. Only a SHA-256, byte count, exit status, and selected redacted test summary lines are retained in `openssl-4.0.4-negative-tests.json`; raw output was removed.

These are OpenSSL software-provider measurements, not CPACF-PQC hardware or FIPS certification, and do not imply that 4 vCPU/12 GiB/150 GB is required. Reproduce the 4.0.4 vector run with `docs/evidence/native-provider/plans-provider/plan-4.0.4-w1.json`; source/prefix/executables remain isolated under `/root/ci17-crypto-workloads/native-openssl`.

## Current stable series: OpenSSL 4.1.1 (2026-12-12)

The official Downloads page lists 4.1.1 as the latest 4.1 release (released 2026-12-01; EOL 2027-11-23), alongside 4.0.4 and 3.5.10 LTS. The 2026-12-01 OpenSSL security advisory calls for 4.1 users to upgrade to 4.1.1. The exact source archive SHA-256 is `cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62` (verified against the official `.sha256` file); tag `openssl-4.1.1` resolves to commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39` (tag object `084cfcafe95b030d95397788996ddcd5a2130e80`). Links: [Downloads](https://openssl-library.org/source/), [release strategy](https://openssl-library.org/policies/releasestrat/), [2026-12-01 advisory](https://openssl-library.org/news/secadv/20261201.txt).

The build used a private prefix `/root/ci17-crypto-workloads/native-openssl/prefix/openssl-4.1.1`, private modules/config, GNU Make 4.4.1 and `-j1`; the system OpenSSL, libcrypto, modules and `/etc/ssl` were not changed. Build resources: `6:18.56` wall, 334.18 user, 32.59 system seconds, peak RSS 155600 KiB; install was measured separately. Source/build tree 1095722497 bytes; installed prefix 26447645 bytes; provider modules 214600 bytes; object/archive files in source tree 62959004 bytes; standalone `.debug` files 0 (0 bytes). The compressed source archive is 55,863,916 bytes. The full external native-openssl workload tree was 3208223465 bytes at measurement, and the filesystem had 20.88 GiB available (still above the required 8 GiB reserve). See `openssl-4.1.1-provenance.json` for the exact values and logs. The isolated report directory is 11,512 bytes. The full retained 4.1.1 evidence bundle (inventory, KAT binding, version, two pinned plans, official and functional negative evidence, and the primary + binding report directories; excludes the shared source/build provenance) is 137034 bytes. With current free disk and an 8 GiB reserve this yields a theoretical upper bound of 100919 identical bundles. This is storage arithmetic, not a retention recommendation or proof that 4 vCPU/12 GiB/150 GB is needed.

Comparable native build/storage measurements (source trees are post-build; the compressed-prefix archive is a streamed size measurement and was not retained):

| Version | `make -j1` wall / user / sys / peak RSS | Source/build tree bytes | Prefix bytes | Provider modules bytes | `.o`/`.a`/`.lo` bytes | Compressed prefix bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 3.5.10 LTS | 5:22.88 / 285.27 s / 27.39 s / 130,236 KiB | 982,127,207 | 25,390,055 | 197,560 | 56,396,538 | 8,453,826 |
| 4.0.4 | 5:32.21 / 292.03 s / 27.80 s / 128,352 KiB | 845,220,481 | 25,283,301 | 206,016 | 57,200,384 | 8,546,529 |
| 4.1.1 | 6:18.56 / 334.18 s / 32.59 s / 155,600 KiB | 1,095,722,497 | 26,447,645 | 214,600 | 62,959,004 | 8,743,179 |

All builds used private GNU Make 4.4.1 at `-j1`; installed `openssl`, `libcrypto`, and `libssl` ELFs contain 0 bytes of `.debug_*` sections, and no standalone `.debug` files were generated. Object/archive size is accounted separately from the whole source/build tree. The whole `native-openssl` workload directory measured 3,208,223,465 bytes; it remains below the 8 GiB added-data budget, with 20.88 GiB free on the 50 GB filesystem after the build. Build/install timing files are under `/root/ci17-crypto-workloads/native-openssl/logs/`; no dedicated OpenSSL build-cache directory was used.

The actual OpenSSL 4.1.1 `default` provider is active and advertises 18 algorithms; all six ML-KEM/ML-DSA parameter sets passed the bounded usability probes. The provider inventory is `native-openssl-4.1.1.json`. The checksum-bound official `test/evp_test` matrix runs seven jobs over OpenSSL's 4.1.1 source data, separately counting 762 vectors (test invocation count is not the vector count):

| Job | Vectors | Status |
| --- | ---: | --- |
| `mlkem-512-keygen` | 100 | passed |
| `mlkem-768-keygen` | 100 | passed |
| `mlkem-1024-keygen` | 100 | passed |
| `mlkem-encap-decap` | 108 | passed |
| `mldsa-keygen` | 78 | passed |
| `mldsa-siggen` | 186 | passed |
| `mldsa-sigver` | 90 | passed |

All seven jobs pass with one worker and maximum concurrency one. The report is `docs/evidence/crypto-matrix/20261212T-openssl-4.1.1-provider-w1/report.json`; the separate capability-binding execution is under `20261212T-openssl-4.1.1-kat-binding/`. The binding records six `kat_pass`, zero failed, and zero ignored parameter sets. KAT pass means the official input and expected output were actually compared by `evp_test`; it does not mean hardware acceleration.

OpenSSL's own `make -j1 test TESTS="test_ml_kem_codecs test_ml_dsa"` also returned exit 0 and both targeted recipes reported `ok`. Its non-FIPS build skipped only the unrelated FIPS module configuration preparation. The recipe output is stored as a hash plus redacted test lines in `openssl-4.1.1-negative-tests.json`; no raw output remains. This recipe result alone does not claim bad-signature verification coverage.

The three-version reproduction script was run at `20261212T211524Z`; the pinned 3.5.10, 4.0.4, and 4.1.1 runner reports all passed `crypto-matrix verify` (see their `openssl-*-repro-20261212T211524Z/` directories). The same run repeated the negative probe and removed its temporary material.

A separate reproducible native behavior probe (`scripts/reproduce-native-pqc-negative.py`) created ephemeral keys/material, checked valid controls, mutated ML-DSA signature rejection, ML-KEM valid encapsulation/decapsulation, FO implicit rejection of a same-length modified ciphertext (successful decapsulation with a different secret), and rejection of a truncated ciphertext and truncated public-key DER. All assertions passed; generated private keys/shared secrets and raw output were deleted, retaining only statuses and output hashes in `openssl-4.1.1-native-negative.json`. This is functional negative-path evidence, not a KAT. The shared-secret comparison is used only inside the temporary directory and no secret value or hash is recorded.

## PKCS#11 Soft token layer (2026-12-13; KAT 2026-12-14)

The token layer of the six-state vocabulary now has real producers on this
guest. openCryptoki v3.27.0 was built from its pinned tarball in a private
prefix against the isolated OpenSSL 3.5.10 build; `pkcsconf` enumerated the
live Soft token (`enumerated_list`, 175 mechanisms, 20 PQC mechanisms,
`slot_count: 1`), `p11sak` generated real ML-KEM-768 / ML-DSA-65 /
ML-DSA-44 key pairs through it, and the release's own `ml_kem_tests` /
`ml_dsa_tests` runners executed the shipped KAT vector tables against the
token (90/90 and 177/177 assertions passed, 0 failures; six vendor-runner
skips recorded as skips). Details and interpretation live in
`docs/pkcs11-ep11-evidence.md` ("Soft token real enumeration",
"KAT-tested layer"); raw evidence:

- `docs/evidence/native-provider/pkcs11-softtoken-enumeration-20261213.json`
- `docs/evidence/native-provider/pkcs11-usable-probe-p11sak-20261213.txt`
- `docs/evidence/native-provider/pkcs11-kat-testcases-mlkem-20261214.txt`
- `docs/evidence/native-provider/pkcs11-kat-testcases-mldsa-20261214.txt`
- `pkg/pqc/testdata/ci17-pkcs11-ep11-2026-12-13.json`
- `pkg/pqc/testdata/ci17-pkcs11-kat-2026-12-14.json`

Layer mapping: mechanisms are **advertised** by the token; the keygen runs are
**usable** evidence for the Soft path with OpenSSL 3.5.10; the testcase-runner
results are **kat_tested** for `CKM_ML_KEM`/`CKM_ML_DSA` (binding rules in
`pkg/pqc/pkcs11_kat.go`; the token-layer and provider-layer KAT backends never
borrow each other's evidence). The token is software, so these results are
**not** `hardware_bound`, and the CCA/EP11 paths stay **unavailable** on this
guest (no assigned CEX card).
