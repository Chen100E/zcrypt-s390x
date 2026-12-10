# PKCS#11/EP11 capability collector resource measurement

Live ci17 s390x measurement captured 2026-12-10 UTC. Raw `/usr/bin/time -v`
and disk command output are retained in
`pkcs11-ep11-capability-time.txt` and
`pkcs11-ep11-capability-resources.txt`. The timed command was a native binary
built from `./cmd/pkcs11-ep11-capability`; its JSON output is the checked-in
recording under `pkg/pqc/testdata`.

Measured values:

- elapsed: 0.24 s
- user: 0.08 s
- system: 0.10 s
- maximum resident set: 5,276 KiB
- exit status: 0
- repository: 16 MiB (`du -sh`, includes `.git`)
- Go build cache: 227 MiB at `/root/.cache/go-build`
- PKCS#11 testdata: 32 KiB; recording: 25,596 bytes
- current root filesystem: 50 GiB total, 22 GiB used, 26 GiB available

This single serial collector does not by itself justify 4 vCPU, 12 GiB RAM, or
150 GiB disk: its measured CPU, memory, and artifact use are small. It provides
one reproducible component for the future concurrent build/test/KAT matrix.
The requested capacity must be mapped to aggregate measured workloads in
ROADMAP item 13; no approval or sufficiency is claimed here. The current 50 GiB
filesystem observation is a baseline, not evidence that 150 GiB is consumed.
