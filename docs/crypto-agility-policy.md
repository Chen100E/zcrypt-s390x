# Crypto-agility policy baseline

The selector in `pkg/pqc/policy.go` is deliberately conservative for migration
control planes:

- `KATPassed` is the only state that satisfies a policy requiring KAT evidence.
- PQC candidates are preferred over classical candidates when both are verified.
- An advertised or merely usable ML-KEM/ML-DSA/SLH-DSA candidate never silently
  authorizes a classical downgrade.
- Classical fallback is permitted only when explicitly enabled and the selected
  classical algorithm meets the evidence requirement.
- `RequirePQC` makes the absence of a verified PQC candidate a hard failure.

This is a policy-selection baseline, not a PQC implementation or a claim that
ci17 has a PQC provider. The live capability report remains authoritative for
whether an OpenSSL provider, KAT, openCryptoki/PKCS#11 token, or CEX/EP11
mechanism exists. The unit tests use synthetic evidence states to exercise the
fail-closed decisions without inventing hardware or PQC results.
