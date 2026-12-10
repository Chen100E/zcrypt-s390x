# PQC and crypto-agility roadmap

This roadmap is the ci17 IBM Z/LinuxONE s390x migration and crypto-agility
line. It is intentionally separate from ci15 network work. Every completed
item needs live ci17 evidence, reproducible tests or measurements, and a clean
commit. The queue moves forward only; missed days are never backfilled.

## Completed evidence

1. [x] Add a live OpenSSL/provider, ML-KEM/ML-DSA/SLH-DSA, CEX/AP and PKCS#11
   capability probe; record unavailable interfaces explicitly.
2. [x] Normalize provider inventory into a machine-readable capability schema
   without claiming algorithm support from names alone.
4. [x] Add a crypto-agility policy test covering verified-PQC preference,
   explicit classical fallback, and downgrade rejection.
6. [x] Measure native s390x resource use for the live capability probe with
   `/usr/bin/time -v`, retaining reproducible inputs, tool versions, and JSON
   output; provider/KAT measurements remain pending until a provider is
   available.

## Ordered work queue

3. [x] Add NIST KAT fixtures and compatibility tests for ML-KEM and ML-DSA
   through an approved OpenSSL provider; when no provider exists, keep the
   harness explicit about unavailable status and add negative algorithm-
   selection tests without fabricating KAT passes. ci17 has no active approved
   PQC provider: the KAT harness is runnable and the PQC branch is explicitly
   unavailable; this provider absence is a recorded blocker, not a KAT pass.
5. [x] Investigate openCryptoki/PKCS#11 mechanism enumeration and EP11/CEX
   availability on this guest; document exact hardware evidence required.
   ci17 has only the p11-kit runtime: no openCryptoki module, slot daemon,
   token, or enumeration tool is present, so mechanisms are `not_enumerated`
   rather than an empty supported set. `/dev/z90crypt` and the AP bus are
   visible, but no AP cards are assigned and `lszcrypt` reports no crypto card;
   CEX generation/firmware are unable to determine and EP11 is unavailable.
7. [ ] Evaluate a real upstream provider or PKCS#11 compatibility contribution
   only after reading its contribution policy, DCO, test matrix, architecture
   rules, and packaging workflow.
8. [ ] Add auditable CPACF/MSA evidence tables from `facilities`, `/proc/crypto`,
   and verified hardware-driver selection; include software-baseline controls.
9. [ ] Add AF_ALG/provider compatibility and negative downgrade integration tests
   for the classical fallback boundary.
10. [ ] Produce a native s390x build/test/resource matrix covering KAT harness,
    capability probe, crypto-agility tests, cache growth, and disk artifacts.
11. [ ] Prepare one real upstream contribution or maintainer-ready issue/patch
    for a verified provider, PKCS#11, or s390x crypto compatibility gap. If no
    contribution target passes its policy and technical gates, record the exact
    blocker instead of opening a low-quality PR.
12. [ ] Assemble reproducible security artifacts: commands, tool versions,
    raw JSON, test logs, checksums, and a credential-free evidence index.
13. [ ] Freeze the 4 vCPU / 12 GB RAM / 150 GB disk application evidence pack,
    mapping each requested resource to measured build/test/cache/artifact use.

## 2026-12-25 application-readiness deadline

The development and evidence package must be frozen by 2026-12-24 23:59 CST;
2026-12-25 is reserved for final review and application preparation. The daily
worker must prioritize the ordered queue as follows:

- 2026-12-10: item 3, KAT harness, fixtures, unavailable-provider behavior, and
  negative selection tests.
- 2026-12-11: item 5, PKCS#11/openCryptoki and EP11/CEX enumeration evidence.
- 2026-12-12: item 8, CPACF/MSA and `/proc/crypto` hardware-path evidence.
- 2026-12-13: item 9, AF_ALG/provider compatibility and downgrade rejection.
- 2026-12-14: item 7, upstream target/policy review and contribution plan.
- 2026-12-15–2026-12-17: item 11, real upstream patch/issue only if all gates pass.
- 2026-12-18: item 10, native s390x resource matrix and cache/disk accounting.
- 2026-12-19: item 12, reproducible security artifacts and evidence index.
- 2026-12-20: item 13, map measured CPU/RAM/disk needs to the request.
- 2026-12-21–2026-12-23: fix only observed failures, review gaps, or missing
  evidence; rerun native gates after every fix.
- 2026-12-24: freeze the evidence pack, verify clean history and remote state.
- 2026-12-25: final review/application preparation; no risky new feature work.

Hard rules: use the current ci17 HEAD, launch exactly one durable gpt-5.6-sol
worker per daily run, do not modify ci15 or infrastructure, do not claim a
provider/token/mechanism is usable from names or device visibility, and do not
claim IBM approval. If a provider or upstream target is unavailable, report the
blocker and complete the strongest independent evidence item instead.
