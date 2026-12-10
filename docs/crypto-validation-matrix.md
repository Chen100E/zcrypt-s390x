# Native s390x cryptographic validation matrix

Evidence date: 2026-12-10 UTC. Host: ci17 IBM LinuxONE (`linux/s390x`, 2 vCPU, 4 GiB RAM, 50 GB disk). This report separates measured results from unverified capacity planning.

## What ran

`crypto-matrix` executes a versioned JSON plan without shell interpolation. Each job has an ID, absolute executable and working directory, explicit argv, backend/version, source revision, timeout, output cap, and structured evidence policy. A fixed worker pool preserves plan-order results. Linux process groups are killed on cancellation or timeout.

A zero exit code is insufficient. The runner parses `go test -json`, requires a declared minimum number of non-skipped test events, rejects test-level and package-level failure events, and reports all-skipped jobs as `unavailable`. A cancelled context is checked before process start. The current plans use `source_verification: git-head`; the runner reads each checkout's actual `HEAD` and fails before execution if it differs from the full pinned commit. Legacy v1 plans without this field are explicitly recorded as `declared`, not verified.

The result records exit/status, wall/user/system CPU time, peak RSS in KiB, resource scope, complete raw-output SHA-256, stored/truncated bytes, redaction state, backend/version/revision, source-verification state, and executed/skipped/failed event counts. `go test -json` `Output` payloads are replaced with `[REDACTED]` before storage so failure messages cannot persist private keys, seeds, or shared secrets; the SHA-256 still covers the complete raw stream. `wait4` accounting covers the process and waited-for descendants. The runner limits plan and output size, atomically renames JSON into a managed run directory, protects reports with `SHA256SUMS`, rejects symlinked/non-regular audit files, and only removes verified managed runs. `keep_runs` includes the current run.

Reproduce on ci17 from the repository root:

    export PATH=/opt/go/bin:$PATH
    go build -trimpath -o /root/ci17-crypto-workloads/crypto-matrix-v165 ./cmd/crypto-matrix
    /root/ci17-crypto-workloads/crypto-matrix-v165 run -plan docs/evidence/crypto-matrix/provenance-v1.6.5/plan-w1-cold.json
    /root/ci17-crypto-workloads/crypto-matrix-v165 run -plan docs/evidence/crypto-matrix/provenance-v1.6.5/plan-w2-warm.json
    /root/ci17-crypto-workloads/crypto-matrix-v165 verify -dir docs/evidence/crypto-matrix/20261210T104744Z-w2-warm-v165

The checked-in plans are the immutable inputs for the recorded run; the runner
will not overwrite their existing `run_id` directories. For a rerun, copy a
plan and set a new safe `run_id`, then execute the copied plan. The plans retain
the actual absolute ci17 paths, use `GOMAXPROCS=1` and `go test -p=1` per job,
and worker=2 therefore admits at most two jobs on the current 2-vCPU host.

## External PQC workload provenance

Cloudflare CIRCL is isolated outside the main module at `/root/ci17-crypto-workloads/circl-v1.6.5`; the main `go.mod` remains standard-library-only.

- Upstream: `https://github.com/cloudflare/circl`
- Release/tag: `v1.6.5`
- Commit, verified against checkout `HEAD`: `cfa7c70defd831ffb0792ab2af560bfef43d60ca`
- Upstream module requirement: Go 1.25.0
- Toolchain: official `go1.25.14 linux/s390x`, installed only under `/root/ci17-crypto-workloads/toolchains/go1.25.14`; `/opt` was not modified
- Official archive SHA-256: `2ddd75feb93aea99bbb1fed08b0eddf2a54601571e4c198e9ba170e26a0d075d`
- License and source/vector hashes: `docs/evidence/crypto-matrix/provenance-v1.6.5/`

Version selection was not based only on Go compatibility. An exact-version OSV query for `github.com/cloudflare/circl@v1.6.5` returned no vulnerability IDs on 2026-12-10. The five reviewed GitHub advisories returned for the module had patched boundaries at 1.6.3 or earlier, so none of their listed ranges includes v1.6.5. The query record is in `provenance.json`; it is a dated selection record, not a claim that the release is vulnerability-free.

The official CIRCL tests read pinned compressed prompt and expected-result corpora and compare exact generated keys, encapsulation/decapsulation outputs, signatures, and verification decisions. They are not round-trip-only tests.

- ML-KEM FIPS 203: `kem/mlkem/acvp_test.go:TestACVP`; ML-KEM-512/768/1024; 75 keyGen plus 105 encapDecap cases = 180 exact ACVP comparisons.
- ML-DSA FIPS 204: `sign/mldsa/mldsa{44,65,87}/acvp_test.go:TestACVP`; ML-DSA-44/65/87; 75 keyGen + 60 sigGen + 45 sigVer cases = 180 exact ACVP comparisons.

The ML-DSA ACVP tests intentionally call CIRCL's package-internal `unsafeSignInternal` and `unsafeVerifyInternal` to match the FIPS 204 ACVP primitive interface and deterministic `rnd` inputs. This is valid upstream ACVP evidence for the pinned implementation, but it is not evidence that a public OpenSSL provider, PKCS#11 mechanism, context/prehash wrapper, or certified FIPS module was exercised.

## Measured results

Both finite v1.6.5 plans passed with `-count=1`; all four job source revisions were verified against git `HEAD`. The `executed` field counts terminal non-skipped `go test -json` events. The 180+180 vector-case totals come from parsing the pinned prompt corpora, whose hashes are recorded separately.

| Run | Matrix wall | Aggregate user/sys | Runner peak RSS | Max jobs | Result |
| --- | ---: | ---: | ---: | ---: | --- |
| worker=1, empty controlled cache | 51.38 s | 35.09 / 3.67 s | 259,792 KiB | 1 | pass |
| worker=2, warm controlled cache | 2.54 s | 2.00 / 0.33 s | 91,540 KiB | 2 | pass |

Cold-run per-job evidence:

| Job | Exact scope | Wall | User/sys | Peak RSS | Events | Status |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `circl-mlkem-acvp` | ML-KEM 512/768/1024 keyGen + encapDecap | 25.526 s | 16.936 / 1.683 s | 232,836 KiB | 3 | passed |
| `circl-mldsa-acvp` | ML-DSA 44/65/87 keyGen + sigGen + sigVer | 2.798 s | 1.844 / 0.251 s | 85,004 KiB | 12 | passed |
| `native-classic-kat` | AES-256-GCM, SHA-256/512, SHA-3 exact vectors | 22.437 s | 15.984 / 1.679 s | 259,792 KiB | 3 | passed |
| `kernel-afalg-kat` | AF_ALG SHA-256(`abc`) exact digest and reset | 0.607 s | 0.319 / 0.059 s | 82,604 KiB | 1 | passed |

Measured disk use after the runs:

- CIRCL v1.6.5 checkout with embedded corpora: 101,316,764 bytes.
- Controlled module cache: 19,548,630 bytes.
- Controlled build cache: 124,410,359 bytes.
- Entire controlled cache: 143,963,085 bytes.
- Extracted Go 1.25.14 toolchain: 218,748,210 bytes; retained archive: 59,167,419 bytes.
- Managed reports: 28,226 bytes (cold) and 28,125 bytes (warm), before checked-in provenance files.

Raw reports and complete-output hashes are under `docs/evidence/crypto-matrix/20261210T104744Z-{w1-cold,w2-warm}-v165/`. Outer `/usr/bin/time -v` records, plans, source hashes, license, case counts, and toolchain provenance are under `docs/evidence/crypto-matrix/provenance-v1.6.5/`.

## Negative gates and policy repair

The sprint also repaired three fail-open policy paths confirmed on native ci17: explicit classical selection could bypass `RequirePQC`, explicit classical selection could bypass `RejectDowngrade`, and an unknown `ML-KEM-*` parameter could be accepted solely because the caller labeled it `KATPassed`. Selection now uses an exact standard registry for ML-KEM-512/768/1024 and ML-DSA-44/65/87, checks KEM/signature kind, treats malformed/legacy PQC-looking names as downgrade signals but never verified candidates, and requires explicit classical fallback.

Runner negative tests cover worker limits, pre-start cancellation, timeout/process-group cleanup, invalid and oversized plans, duplicate IDs, output caps, zero-exit test/package failures, no/all-skip evidence, git revision mismatch, checksum tampering, symlinked audit files, traversal, and retention boundaries. Race testing is run for `pkg/regression`.

## Resource request: measured facts versus capacity plan

The measurements do not by themselves justify 4 vCPU, 12 GB RAM, or 150 GB disk. This sprint used 2 vCPU, peaked at about 246 MiB RSS, and the isolated checkout, controlled caches, extracted toolchain, and retained archive total only about 523 MB. Claiming otherwise would be unsupported.

The requested larger machine remains a capacity plan:

- 4 vCPU would permit four isolated provider/compiler jobs or two builds plus two ACVP suites without oversubscribing each job. This host proves bounded scaling from one to two workers only; four-worker scaling is unmeasured.
- 12 GB RAM is intended for future concurrent OpenSSL/provider builds, sanitizer/race variants, and multiple toolchains. No current job approached this limit, so current evidence does not establish that requirement.
- 150 GB disk is intended for a real multi-version provider/compiler matrix, retained corpora, build caches, signed release artifacts, and measured 30/90-day retention. Current measured data is far below that size; retention growth remains unproven.

Before the evidence freeze, real provider/compiler builds and retained multi-version runs must quantify those projections. The present evidence supports a native, reproducible correctness workload and auditable matrix architecture, not the full requested capacity and not IBM approval.
