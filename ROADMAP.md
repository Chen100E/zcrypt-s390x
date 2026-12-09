# PQC and crypto-agility roadmap

This roadmap is a 7–14 day queue for the IBM Z/LinuxONE migration line. Items are
new work items; completed work is recorded in the daily report rather than
backfilled into an earlier day.

1. [x] Add a live OpenSSL/provider, ML-KEM/ML-DSA/SLH-DSA, CEX/AP and PKCS#11 capability probe; record unavailable interfaces explicitly.
2. [x] Add provider inventory normalization and a machine-readable capability schema without claiming algorithm support from names alone.
3. [ ] Add KAT fixtures and compatibility tests for ML-KEM and ML-DSA through an approved OpenSSL provider; include negative algorithm-selection tests.
4. [x] Add a crypto-agility policy test covering verified-PQC preference, explicit classical fallback, and downgrade rejection.
5. [ ] Investigate openCryptoki/PKCS#11 mechanism enumeration and EP11/CEX availability on this guest; document exact hardware evidence required.
6. [x] Measure native s390x resource use for the live capability probe with /usr/bin/time -v, retaining reproducible inputs, tool versions, and JSON output; provider/KAT measurements remain pending until a provider is available.
7. [ ] Evaluate a real upstream provider or PKCS#11 compatibility contribution only after reading its contribution policy, DCO, test matrix, architecture rules and packaging workflow.

No PQC provider, token, or CEX mechanism is assumed by this plan. Each item must
be closed with live output from ci17 or remain explicitly unavailable.
