# Native s390x cryptographic validation matrix

Evidence date: 2026-12-10 UTC. Host: ci17 IBM LinuxONE (`linux/s390x`, 2 vCPU, 4 GiB RAM, 50 GB disk). This report separates measured results from unverified capacity planning.

## What ran

The `crypto-matrix` command executes a versioned JSON plan without a shell. Each job has an ID, absolute executable and working directory, explicit argv, source revision, timeout, output cap, and structured evidence policy. A fixed worker pool preserves plan-order results. Linux process groups are killed on cancellation or timeout. A zero exit code is insufficient: the runner parses `go test -json`, requires a declared minimum number of non-skipped test events, and reports all-skipped jobs as `unavailable`.

The runner records exit status, wall/user/system CPU time, peak RSS in KiB, complete-output SHA-256, stored/truncated bytes, backend/version/revision, and executed/skipped test-event counts. `wait4` accounting is reported as the process and waited-for descendants. JSON is atomically renamed into a managed run directory and protected by `SHA256SUMS`; `verify` rejects modified reports. Retention only removes verified directories carrying the runner's management marker.

Reproduce from the repository root:

    export PATH=/opt/go/bin:$PATH
    go build -o /root/ci17-crypto-workloads/crypto-matrix ./cmd/crypto-matrix
    /root/ci17-crypto-workloads/crypto-matrix run -plan docs/evidence/crypto-matrix/plan-w1-cold.json
    /root/ci17-crypto-workloads/crypto-matrix run -plan docs/evidence/crypto-matrix/plan-w2-warm.json
    /root/ci17-crypto-workloads/crypto-matrix verify -dir docs/evidence/crypto-matrix/20261210T095845Z-w2-warm

The checked-in plans retain the actual absolute ci17 paths. They use `GOMAXPROCS=1` per job and `-p=1`; worker=2 therefore admits at most two jobs on this 2-vCPU host.

## External PQC workload provenance

Cloudflare CIRCL is isolated outside the main module at `/root/ci17-crypto-workloads/circl-v1.6.3`; the main `go.mod` remains standard-library-only.

- Upstream: `https://github.com/cloudflare/circl`
- Release/tag: `v1.6.3`
- Commit: `24ae53c5d6f7fe18203adc125ba3ed76a38703e1`
- Upstream module requirement: Go 1.22; executed with `/opt/go/bin/go1.23.2`
- License retained at the external checkout; LICENSE SHA-256: `b0da1764fe4d13d610b695536fc3f2ebc362482d053a1cd258e36975bc6b97a7`
- Pinned input hashes: `docs/evidence/crypto-matrix/circl-v1.6.3-sources.sha256`
- OSV query for Go package `github.com/cloudflare/circl` version `v1.6.3` returned no advisories on 2026-12-10. v1.6.3 contains the upstream fix for CVE-2026-1229 affecting versions through v1.6.2. This is a version-selection record, not a claim that the library is vulnerability-free.

The official CIRCL tests read compressed prompt and expected-result corpora and compare exact generated keys, encapsulation/decapsulation outputs, signatures, and verification decisions. They are not round-trip-only tests.

- ML-KEM FIPS 203: official `kem/mlkem/TestACVP`, parameter sets 512/768/1024, keyGen and encapDecap, 180 ACVP cases. CIRCL's testdata README identifies NIST ACVP-Server commit `f38183487eebff2952da0e5a3441371218acfe3f`.
- ML-DSA FIPS 204: official `sign/mldsa/{mldsa44,mldsa65,mldsa87}/TestACVP`, parameter sets 44/65/87, keyGen/sigGen/sigVer, 180 ACVP cases. The corpus and implementation are pinned by the CIRCL release commit and per-file SHA-256 manifest.

These results prove the pinned CIRCL software implementation passed the pinned ACVP comparisons natively on s390x. They do not establish OpenSSL provider support, PKCS#11 usability, CPACF acceleration for PQC, or FIPS module certification.

## Measured results

Both finite plans passed. The `executed` field counts terminal non-skipped `go test -json` test events; vector-case counts above come from the pinned ACVP corpora.

| Run | Matrix wall | Aggregate user/sys | Runner peak RSS | Max jobs | Result |
| --- | ---: | ---: | ---: | ---: | --- |
| worker=1, cold controlled cache | 32.56 s | 20.75 / 2.61 s | 249,172 KiB | 1 | pass |
| worker=2, warm controlled cache | 2.56 s | 1.98 / 0.38 s | 83,688 KiB | 2 | pass |

Cold-run per-job evidence:

| Job | Exact scope | Wall | User/sys | Peak RSS | Test events | Status |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `circl-mlkem-acvp` | ML-KEM 512/768/1024 keyGen + encapDecap | 25.714 s | 16.209 / 1.964 s | 249,172 KiB | 3 | passed |
| `circl-mldsa-acvp` | ML-DSA 44/65/87 keyGen + sigGen + sigVer | 3.029 s | 1.850 / 0.326 s | 73,836 KiB | 12 | passed |
| `native-classic-kat` | AES-256-GCM, SHA-256/512, SHA-3 exact vectors | 3.306 s | 2.384 / 0.257 s | 128,028 KiB | 3 | passed |
| `kernel-afalg-kat` | AF_ALG SHA-256(`abc`) exact digest and reset | 0.499 s | 0.307 / 0.066 s | 81,400 KiB | 1 | passed |

Disk use after the runs:

- CIRCL pinned checkout and embedded corpora: 101,125,056 bytes.
- Controlled module cache: 17,730,483 bytes.
- Controlled build cache: 70,351,195 bytes.
- Two reports, plans, checksums, and provenance manifest: 72,279 bytes before this document.

Raw reports and complete-output hashes are under `docs/evidence/crypto-matrix/20261210T095845Z-{w1-cold,w2-warm}/`. Output content is capped per job while SHA-256 covers the complete stream.

## Resource request: measured facts versus capacity plan

Measured facts do not by themselves justify 4 vCPU, 12 GB RAM, or 150 GB disk. This sprint used 2 vCPU, peaked at about 246 MiB RSS, and added roughly 189 MiB of source/cache data. Claiming otherwise would be unsupported.

The requested larger machine is a capacity plan, not an observed requirement:

- 4 vCPU would permit four isolated provider/compiler jobs or two builds plus two ACVP suites without oversubscribing each job. The present host only proves scaling from one to two concurrent bounded jobs; four-worker scaling remains unmeasured.
- 12 GB RAM is intended for future concurrent OpenSSL/provider builds, sanitizer/race variants, and multiple compiler versions. No current job approached this limit, so memory fit is not yet evidenced.
- 150 GB disk is intended for versioned provider/compiler matrices, retained ACVP corpora, build caches, signed release artifacts, and 30/90-day regression retention. Current retained data is far below this size, and growth/retention measurements remain pending.

Before evidence freeze, additional real provider builds and retained multi-version runs must quantify those projections. The current evidence supports the matrix architecture and native correctness workload, not the full requested capacity.
