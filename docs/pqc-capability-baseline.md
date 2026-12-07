# PQC capability baseline

This is a live capability probe, not a claim that an unavailable provider or accelerator exists.
- Captured: 2026-12-07T05:46:02Z
- Host: linuxone
- Architecture: s390x

## Status summary
- OpenSSL: available
- OpenSSL version: `OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)`
- PQC algorithm names: not present in OpenSSL listings
- CEX/AP interface: present; presence alone does not prove EP11/PQC support
- PKCS#11/openCryptoki: tooling or library path detected; token inventory requires configured slots

## Raw observations
### OpenSSL providers
Providers:
  default
    name: OpenSSL Default Provider
    version: 3.0.2
    status: active

### KEM algorithms
  { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default

### Signature algorithms
  { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default
  { 1.2.840.10040.4.1, 1.2.840.10040.4.3, 1.3.14.3.2.12, 1.3.14.3.2.13, 1.3.14.3.2.27, DSA, DSA-old, DSA-SHA, DSA-SHA1, DSA-SHA1-old, dsaEncryption, dsaEncryption-old, dsaWithSHA, dsaWithSHA1, dsaWithSHA1-old } @ default
  { 1.3.101.112, ED25519 } @ default
  { 1.3.101.113, ED448 } @ default
  { 1.2.156.10197.1.301, SM2 } @ default
  ECDSA @ default
  HMAC @ default
  SIPHASH @ default
  POLY1305 @ default
  CMAC @ default

## Interpretation
- ML-KEM, ML-DSA and SLH-DSA are recorded only when the live provider lists them.
- CEX/AP device presence is not proof of EP11 capabilities; a configured token and mechanism query are required.
- The next migration step is an OpenSSL provider/KAT compatibility test once a PQC provider is installed through the approved packaging path.
