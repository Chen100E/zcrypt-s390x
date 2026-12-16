# PQC capability inventory schema

`cmd/pqc-capability` emits `pqc-capability/v1` JSON from the live ci17 guest.
The checked-in `docs/pqc-capability.json` is an auditable snapshot produced on
ci17, not a portable claim about other LinuxONE guests.

Algorithm state is deliberately conservative:

- `unavailable`: the interface or provider is not visible.
- `advertised`: an active provider lists a matching ML-KEM, ML-DSA or SLH-DSA
  name. This is not proof that the algorithm can be instantiated.
- `usable`: reserved for a successful provider operation.
- `kat_pass` / `kat_fail`: an executed official vector run that passed or failed.
  `kat_pass` additionally requires the parameter set to have been `usable`
  first: vectors can confirm a working operation, they cannot substitute for it.
- `kat_ignored` (bindings only): a vector claim that exists but is not
  provider-bound evidence. It says nothing about the provider's correctness, so
  it must never be read as a provider failure.

The command never promotes names to usable or KAT states. CEX/AP device
presence is also recorded as `advertised` only. The structured `pkcs11` and
`ep11` fields add slot/mechanism/card evidence without treating device
visibility as availability. PKCS#11 mechanism enumeration has its own three
states: `not_enumerated`, `enumerated_empty`, and `enumerated_list`; an empty
list cannot silently mean both "query unavailable" and "query returned none".

## Hardware binding (`hardware`)

Provider and vector states answer "does this host run the algorithm". They do
not answer "does this host run it in silicon". `hardware` answers that question
with a separate vocabulary, so a `kat_pass` on ML-KEM/ML-DSA cannot be read as
PQC hardware support:

- `hardware_bound`: a hardware-accelerator driver won kernel dispatch. The
  section records which driver won, its priority, and every registered
  alternative, from `/proc/crypto` — the same data an auditor can re-read.
  "A hardware driver exists somewhere" is not enough; only the elected winner
  counts.
- `software_only`: the winning implementation is portable C. The reason names
  the winning driver.
- `unavailable`: the hardware evidence could not be read (no `/proc/crypto`, no
  matching registration). This is never a claim that the host lacks hardware;
  the read error is preserved verbatim.

`cpacf` carries the MSA ladder parsed from the `/proc/cpuinfo` **facilities**
line — the `features` line only ever contains the single `msa` token, so it is
not a level source. `classical[]` covers the primitives this tool measures.
`pqc[]` covers the six registered parameter sets and is always `software_only`:
CPACF implements AES, SHA-2/SHA-3, GHASH, PRNO and ECC (KDSA) only, and
z/Architecture defines no ML-KEM or ML-DSA instruction. No combination of AES,
SHA or ECC facility evidence may promote a PQC set to `hardware_bound`.

## Migration preflight view (`pkg/pqc/preflight.go`)

The migration preflight view correlates the provider inventory, the PKCS#11
token capability and the official-testcase KAT bindings into a per-parameter
set x per-path decision table for the final NIST parameter-set families:

- FIPS 203 (ML-KEM-512/768/1024) and FIPS 204 (ML-DSA-44/65/87) - the same
  registry the hardware and usability/KAT layers accept.
- FIPS 205 (SLH-DSA-SHA2/SHAKE-128/192/256 f/s, twelve sets) - reported by the
  view only, deliberately not probed and not KAT-bound: the evidence producers
  stay ML-only, so an SLH row shows whatever the producers actually bound (on
  the recorded ci17 evidence: unavailable on the provider path and
  `CKM_SLH_DSA` unavailable on the token path, never borrowed from ML-DSA).

Each row carries the provider-path and token-path state under the same
fail-closed ladder as the inventory: unavailable -> advertised -> usable ->
kat_pass on the provider path, and unavailable -> advertised -> kat_pass on
the token path. Provider matching is case-insensitive; token states are bound
per mechanism, with `CKM_SLH_DSA` (OASIS PKCS#11 v3.2 0x2e) kept strictly
separate from `CKM_ML_DSA`. PQC `hardware_bound` is impossible on z/Architecture
and is overridden to software-only semantics in every row. The view is pure
correlation: zero new collection, zero probing, zero resource use.

## KAT binding (`-kat-plan`)

`-kat-plan <crypto-regression plan>` executes the plan's official OpenSSL
`evp_test` jobs and binds each result to the parameter sets its checksum-pinned
fixture actually exercises. A parameter set reaches `kat_pass` only when all of
the following hold:

- the backend is `openssl-official-evp_test` — the vectors are executed by the
  provider under test. A third-party software ACVP implementation (for example
  CIRCL) is `kat_ignored`, never `kat_pass` and never `kat_fail`;
- the parameter set is a registered standard name (`ML-KEM-512/768/1024`,
  `ML-DSA-44/65/87`) and matches the attestation kind;
- exactly one active provider offers it, and the runner's backend version equals
  that provider's version;
- the parameter set is already `usable`;
- the runner finished `passed`, executed at least one TAP test, reported a
  positive official vector count, recorded no failures, and the plan's input
  checksums were verified.

Coverage comes from the fixture text, not from a job label: a file that does not
mention `ML-KEM-1024` cannot produce 1024 evidence, and aliases such as
`MLKEM768` or `Kyber768` never count. Bindings are emitted as `kat[]` with the
fixture basename, its SHA-256 prefix, the executed and vector counts, and a
reason for every ignored or failed claim.

Fields:

- `schema_version`, `host`, `arch`, `openssl`: execution identity.
- `providers[]`: provider name, version, active status, and normalized algorithm
  observations.
- `interfaces[]`: CEX/AP and openCryptoki/PKCS#11 visibility with the same
  evidence-state vocabulary.
- `pkcs11`: module/token paths, nullable slot count, three-state enumeration,
  exact listed mechanisms, tool, and unavailable reason.
- `ep11`: z90crypt device numbers, CEX card type/online/request fields, and a
  fail-closed EP11 availability decision.
- `kat[]`: per-parameter-set vector decision, fixture identity and hash, counts,
  and the reason when a claim was ignored or failed.
- `hardware`: CPACF facility ladder, kernel crypto dispatch election, and the
  per-layer `hardware_bound` / `software_only` / `unavailable` verdicts for the
  measured classical primitives and the six PQC parameter sets.

Run it on the target with:

    export PATH=/opt/go/bin:$PATH
    go run ./cmd/pqc-capability > docs/pqc-capability.json

and, for vector-bound evidence, with the isolated OpenSSL environment of
`docs/native-provider-matrix.md`:

    go run ./cmd/pqc-capability \
      -kat-plan docs/evidence/native-provider/plans-provider/plan-w1.json \
      > docs/evidence/native-provider/kat-binding-openssl-3.5.10.json
