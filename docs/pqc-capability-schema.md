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

Run it on the target with:

    export PATH=/opt/go/bin:$PATH
    go run ./cmd/pqc-capability > docs/pqc-capability.json

and, for vector-bound evidence, with the isolated OpenSSL environment of
`docs/native-provider-matrix.md`:

    go run ./cmd/pqc-capability \
      -kat-plan docs/evidence/native-provider/plans-provider/plan-w1.json \
      > docs/evidence/native-provider/kat-binding-openssl-3.5.10.json
