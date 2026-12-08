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

The current command stops at `advertised`; it does not promote names to usable
or KAT states. CEX/AP device presence is also recorded as `advertised` only,
and missing openCryptoki/PKCS#11 tools are recorded as `unavailable`. The next
roadmap item adds provider-backed KATs only after a provider is actually
available on the guest.

Fields:

- `schema_version`, `host`, `arch`, `openssl`: execution identity.
- `providers[]`: provider name, version, active status, and normalized algorithm
  observations.
- `interfaces[]`: CEX/AP and openCryptoki/PKCS#11 visibility with the same
  evidence-state vocabulary.

Run it on the target with:

    export PATH=/opt/go/bin:$PATH
    go run ./cmd/pqc-capability > docs/pqc-capability.json
