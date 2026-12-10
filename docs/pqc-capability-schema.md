# PQC capability inventory schema

`cmd/pqc-capability` emits `pqc-capability/v1` JSON from the live ci17 guest.
The checked-in `docs/pqc-capability.json` is an auditable snapshot produced on
ci17, not a portable claim about other LinuxONE guests.

Algorithm state is deliberately conservative:

- `unavailable`: the interface or provider is not visible.
- `advertised`: an active provider lists a matching ML-KEM, ML-DSA or SLH-DSA
  name. This is not proof that the algorithm can be instantiated.
- `usable`: reserved for a successful provider operation.
- `kat_pass` / `kat_fail`: reserved for an executed known-answer test.

The command never promotes names to usable or KAT states. CEX/AP device
presence is also recorded as `advertised` only. The structured `pkcs11` and
`ep11` fields add slot/mechanism/card evidence without treating device
visibility as availability. PKCS#11 mechanism enumeration has its own three
states: `not_enumerated`, `enumerated_empty`, and `enumerated_list`; an empty
list cannot silently mean both "query unavailable" and "query returned none".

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

Run it on the target with:

    export PATH=/opt/go/bin:$PATH
    go run ./cmd/pqc-capability > docs/pqc-capability.json
