# ZCrypt-s390x 🔐

[![Multi-Arch Crypto CI](https://github.com/Chen100E/zcrypt-s390x/actions/workflows/ci.yml/badge.svg)](https://github.com/Chen100E/zcrypt-s390x/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

**ZCrypt-s390x** is an open-source hardware-accelerated cryptographic benchmark and zero-copy packet serialization verification suite designed specifically for **IBM Z and LinuxONE (`s390x`)** mainframes.

---

## 🌟 Background & Motivation

IBM z/Architecture (`s390x`) provides dedicated on-chip cryptographic hardware acceleration known as **CPACF (CP Assist for Cryptographic Function)** alongside Message-Security-Assist (MSA) instructions (KIMD, KLMD, KMAC, KMCTR) and vector extensions.

Many open-source cryptographic libraries and distributed data systems written for Little-Endian architectures (x86_64, arm64) suffer from two common pitfalls when compiled on s390x:
1. **Silent Fallback to Slow Emulation**: Failing to engage CPACF hardware instructions, resulting in significant cryptographic throughput penalties.
2. **Endianness Bit Inversion**: Inverting binary digest states or network serialization packets during buffer packing and unpacking.

**ZCrypt-s390x** provides automated validation, hardware instruction discovery, and high-precision throughput profiling.

---

## 🎯 Why s390x specifically

Three properties of this architecture matter for a crypto test bed, and no other
architecture that Go supports has all three:

1. **Cryptography is an instruction, not a library call.** `KM`, `KMC`, `KMCTR`,
   `KMA`, `KIMD`, `KLMD`, `KDSA` and `PCKMO` run on the core's crypto
   co-processor. There is no separate card to configure, no DMA ring, no queue:
   the same C or Go statement is either one instruction or a few thousand ALU
   rounds, and the difference is measurable from a single process.
2. **It is big-endian, and it is the only big-endian Linux architecture Go
   still supports.** On a little-endian host a missing byte swap is often
   cancelled by a second swap somewhere else in the stack. On s390x there is
   nothing to cancel it, so an endianness bug becomes a wrong digest or a
   rejected tag immediately — which is exactly the bug class this repo exists to
   catch, in `binary.BigEndian` framing, in the digest state that `KIMD`/`KLMD`
   read back out of the parameter block, and in the 32-bit counter that turns a
   non-96-bit GCM IV into `J0`.
3. **The kernel's s390x crypto drivers are a separate code path from the generic
   ones.** `aes-s390`, `gcm-aes-s390`, `sha256-s390`, `ghash-s390` and their
   siblings are what dm-crypt, kTLS, IPsec and `AF_ALG` users actually get. A
   change that silently drops their priority regresses every encrypted write on
   the box, and it is invisible on any other architecture.

The practical consequence: s390x is the cheapest place to prove that a crypto
stack really uses the hardware it claims, and the most expensive place to leave
unverified.

---

## 📋 Architecture Overview

```
+------------------------------------------------------------------------+
|                          ZCrypt-s390x Engine                           |
+-----------------------------------+------------------------------------+
                                    |
            +-----------------------+-----------------------+
            |                                               |
     [CPACF Detector]                                [Crypto Engine]
  - Discovers IBM Z facilities               - Hardware SHA-256 / SHA-512
  - Reads STFLE bits + CPACF Query                 - NIST Vector Bit-Exactness
            |                                               |
            +-----------------------+-----------------------+
                                    |
                    +---------------+---------------+
                    |                               |
          [Zero-Copy Codec]               [Benchmarking Suite]
       Big-Endian Packet Stream          Measures MB/sec Throughput
```

---

## 🛠️ Quick Start

### 1. Build and Run
```bash
go build -o zcrypt .   # the main package is several files
./zcrypt
```

### 2. Verify NIST Vector Conformance
```bash
./zcrypt -verify
```

Nine suites, **58/58 counted vectors bit-exact** on this host, including the
`KIMD`-fed SHA-3/SHAKE digests and the GCM non-96-bit-IV path that has to build
`J0` through GHASH. The full transcript and the per-suite table are in
[`docs/benchmarks/nist-vectors-2026-12-17.md`](docs/benchmarks/nist-vectors-2026-12-17.md).

### 3. Structured JSON Export
```bash
./zcrypt -json
```

### 4. Run the bounded cryptographic validation matrix

`crypto-matrix` executes native classical KATs and isolated external PQC ACVP
workloads from a versioned JSON plan. It requires structured non-skipped test
evidence; a zero exit code alone cannot produce a pass.

```bash
go build -trimpath -o crypto-matrix ./cmd/crypto-matrix
./crypto-matrix run -plan docs/evidence/crypto-matrix/provenance-v1.6.5/plan-w2-warm.json
./crypto-matrix verify -dir docs/evidence/crypto-matrix/20261210T104744Z-w2-warm-v165
```

The recorded external workload is Cloudflare CIRCL v1.6.5 at commit
`cfa7c70defd831ffb0792ab2af560bfef43d60ca`, run natively with an isolated,
checksum-verified Go 1.25.14 s390x toolchain. Plans use `git-head` source
verification, so a checkout mismatch fails before the workload starts.

See [the native s390x validation report](docs/crypto-validation-matrix.md) for
exact FIPS 203/204 ACVP scopes, raw report checksums, vector and license hashes,
and measured worker=1/worker=2 resources. CIRCL and its dependencies remain
outside this module; the main module has no third-party dependencies.

---

## 🚀 AES-256-GCM Hardware Acceleration

AES on s390x is not a table lookup — it is a single instruction. CPACF exposes
four cipher instructions, and Go's `crypto/aes` picks the right one at runtime
based on the facility bits reported by the kernel:

| Instruction | Meaning | Used for |
| --- | --- | --- |
| `KM` | Cipher Message | Single-block ECB/CBC |
| `KMC` | Cipher Message with Chaining | CBC with chaining value |
| `KMCTR` | Cipher Message with Counter | CTR |
| `KMA` | Cipher Message with Authentication | GCM (encrypt + GHASH in one call) |

For AES-256-GCM the hot path is `KMA`, which performs the block encryption and
the GHASH authentication over the same pass. The alternative is `KM`/`KMC` for
the blocks plus a separate `KIMD` GHASH sweep — two memory passes instead of
one. On this build the assembly path is what runs; `zcrypt` reports which one
it selected:

```
AES Implementation
==================================================================
Build path      : CPACF KM/KMC/KMCTR/KMA assembly path selected by crypto/aes
```

The build tag `purego` forces the portable bitsliced implementation instead, so
the two paths can be compared on the same machine:

```bash
go build -o zcrypt-hw .                # CPACF assembly
go build -tags purego -o zcrypt-sw .   # portable Go
```

### Measured throughput

Machine: IBM z17, type `9175` model `ME1` (z/VM 7.3.0 guest), 2 vCPUs,
kernel `5.15.0-56-generic`, MSA-13. AES-256-GCM, median of 7 runs of
`./zcrypt -n 50`, range in parentheses:

| Buffer | Encrypt (MB/s) | Decrypt (MB/s) |
| ---: | ---: | ---: |
| 1 KB | 6,962 (6,726–7,236) | 6,534 (6,279–6,858) |
| 64 KB | 13,768 (4,350–14,599) | 13,755 (6,545–14,875) |
| 1 MB | 10,952 (6,336–13,221) | 13,193 (4,786–13,881) |

Every row is a median with its observed min/max, because this host cannot do
better: it is a 2-vCPU z/VM guest whose CPACF engines are shared with the rest
of the machine. The 1 MB rows are the noisiest — 2.09x between min and max for
encrypt, 2.90x for decrypt — and the 64 KB encrypt row had one sample land at
4,350 against a 13,768 median. A single sample from this table is not a
measurement; the range is.

The dip at 1 MB relative to 64 KB is cache, not the instruction: 64 KB stays
inside L1/L2, while 1 MB streams from L2/L3 and the per-iteration allocation
becomes visible. Small buffers are dominated by call overhead — 1 KB is roughly
half the peak — which is why the sweep reports three sizes rather than one.

Correctness is checked before any timing runs. Four NIST AES-256-GCM vectors
cover seal, open, and a tampered tag that must be rejected:

```
NIST AES-256-GCM     : [PASS] 4/4 vectors bit-exact (seal + open + tag tamper)
```

Big-endian is the point of the exercise. On a little-endian host a missing byte
swap is often cancelled out by a compensating swap somewhere else in the stack.
On s390x there is nothing to cancel it, so a portability bug shows up
immediately as a wrong digest or a failing tag.

---

## 🔍 Kernel Crypto Backend Verification

Throughput inside a Go process only proves the Go path is fast. It does not
prove the *kernel* is using the hardware — and for anything going through
`AF_ALG`, dm-crypt, IPsec, or kTLS, the kernel's choice is what matters.

`zcrypt` parses `/proc/crypto` and reports which registered algorithms are
dispatched to a CPACF/vector driver. The `-s390` driver suffix is the evidence:
those modules are the ones that emit CPACF instructions.

```
ALGORITHM      DRIVER             PRIORITY       TYPE  BACKEND
aes            aes-s390                300     cipher  HARDWARE (CPACF)
cbc(aes)       cbc-aes-s390            402   skcipher  HARDWARE (CPACF)
ctr(aes)       ctr-aes-s390            402   skcipher  HARDWARE (CPACF)
des3_ede       des3_ede-s390           300     cipher  HARDWARE (CPACF)
ecb(aes)       ecb-aes-s390            401   skcipher  HARDWARE (CPACF)
gcm(aes)       gcm-aes-s390            900       aead  HARDWARE (CPACF)
xts(aes)       xts-aes-s390            402   skcipher  HARDWARE (CPACF)
ghash          ghash-s390              300      shash  HARDWARE (CPACF)
sha1           sha1-s390               300      shash  HARDWARE (CPACF)
sha256         sha256-s390             300      shash  HARDWARE (CPACF)
sha512         sha512-s390             300      shash  HARDWARE (CPACF)
sha3-256       sha3-256-s390           300      shash  HARDWARE (CPACF)
sha3-512       sha3-512-s390           300      shash  HARDWARE (CPACF)
```

`gcm(aes)` is the one to look at. Its priority of **900** is far above the
generic implementations, so every `AEAD` request through the kernel crypto API
lands on `gcm-aes-s390` without any explicit configuration.

The raw `/proc/crypto` entry confirms the module and that its self-test passed:

```
name         : gcm(aes)
driver       : gcm-aes-s390
module       : aes_s390
priority     : 900
selftest     : passed
type         : aead
ivsize       : 12
maxauthsize  : 16
```

Summary line on this host:

```
30/47 registered algorithms dispatched to hardware.
```

The count matters more than the list. 47 distinct algorithms are registered; 30
have a hardware driver selected. The remaining 17 split into two groups worth
telling apart. Some are genuinely software-only because no CPACF instruction
exists for them: `blake2b-*`, `md5`, `rsa`, `dh`, `lzo`, and the `*_null`
placeholders. Others have a generic implementation registered alongside a vector
one and the vector driver wins on priority, so they are accelerated but through
the vector facility rather than CPACF — `crc32`, `crc32be` and `crc32c` all
resolve to `*-vx`, and `chacha20` resolves to `chacha20-s390`.

Two of the hardware entries are `hmac(sha256-s390)` and `hmac(sha512-s390)`,
the KMAC drivers covered in the HMAC/CMAC section below.

If the hardware count drops after a kernel upgrade, the `-s390` modules failed
to load or the facility bits are being masked.

Verify it yourself:

```bash
grep -B1 -A6 'gcm(aes)' /proc/crypto
grep -c 's390' /proc/crypto
```

---

## 📊 Prometheus Metrics Exporter

`zcrypt` doubles as a Prometheus exporter, so the same measurements that print
to a terminal can be scraped and graphed over time.

```bash
./zcrypt --serve :9110
```

`export --serve` is the equivalent long form. Endpoints:

| Path | Purpose |
| --- | --- |
| `/metrics` | Prometheus exposition |
| `/healthz` | Liveness, returns `200 ok` |

```bash
curl -s localhost:9110/metrics | head -40
curl -s -o /dev/null -w '%{http_code}\n' localhost:9110/healthz   # 200
```

### Metric reference

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `zcrypt_up` | gauge | — | 1 if the last collection completed without error |
| `zcrypt_info` | gauge | `arch`, `endianness`, `aes_path`, `version` | Static build and platform info, always 1 |
| `zcrypt_cpacf_available` | gauge | `arch`, `machine_type` | 1 if CPACF instructions exist |
| `zcrypt_max_msa_level` | gauge | — | Highest MSA level confirmed by STFLE or CPACF Query |
| `zcrypt_crypto_features` | gauge | `features` | 1 per confirmed MSA extension level |
| `zcrypt_capability` | gauge | `feature` | 1 when a CPACF-backed primitive is usable (`aes`, `aes_gcm`, `ghash`, `sha3`, `shake`, `ecc`, `prno`, `wrapped_key`, `vector`, `nnpa`) |
| `zcrypt_cpacf_query_function` | gauge | `instruction`, `function`, `code` | 1 per function code the hardware Query reports present |
| `zcrypt_kernel_crypto_hw` | gauge | `algorithm`, `driver`, `priority` | 1 if the kernel dispatches this algorithm to hardware |
| `zcrypt_kernel_crypto_algorithms` | gauge | `kind` (`total`/`hardware`) | Registered algorithm counts |
| `zcrypt_aes256gcm_encrypt_mbps` | gauge | `block_size` | AES-256-GCM seal throughput |
| `zcrypt_aes256gcm_decrypt_mbps` | gauge | `block_size` | AES-256-GCM open throughput |
| `zcrypt_aes256gcm_throughput_mbps` | gauge | `direction` | Throughput at the largest buffer, by direction |
| `zcrypt_sha256_throughput_mbps` | gauge | — | SHA-256 on 1 MiB buffers |
| `zcrypt_sha512_throughput_mbps` | gauge | — | SHA-512 on 1 MiB buffers |
| `zcrypt_nist_vectors_passed` | gauge | — | 1 if every NIST vector matched bit-for-bit |
| `zcrypt_scrape_timestamp_seconds` | gauge | — | Unix time of the measurement behind this exposition |

Actual output, trimmed:

```
# HELP zcrypt_cpacf_available 1 if CPACF hardware crypto instructions are available on this host.
# TYPE zcrypt_cpacf_available gauge
zcrypt_cpacf_available{arch="s390x",machine_type="9175"} 1
# HELP zcrypt_max_msa_level Highest Message-Security-Assist extension level confirmed by STFLE or CPACF Query.
# TYPE zcrypt_max_msa_level gauge
zcrypt_max_msa_level 13
# HELP zcrypt_kernel_crypto_algorithms Number of algorithms registered with the kernel crypto API, and how many are hardware-backed.
# TYPE zcrypt_kernel_crypto_algorithms gauge
zcrypt_kernel_crypto_algorithms{kind="total"} 47
zcrypt_kernel_crypto_algorithms{kind="hardware"} 30
# HELP zcrypt_aes256gcm_encrypt_mbps AES-256-GCM seal throughput in MB/s, labelled by buffer size.
# TYPE zcrypt_aes256gcm_encrypt_mbps gauge
zcrypt_aes256gcm_encrypt_mbps{block_size="1024"} 6110.33
zcrypt_aes256gcm_encrypt_mbps{block_size="65536"} 13503.23
zcrypt_aes256gcm_encrypt_mbps{block_size="1048576"} 12519.22
# HELP zcrypt_nist_vectors_passed 1 if every NIST known-answer vector (AES-256-GCM and SHA-2) matched bit-for-bit.
# TYPE zcrypt_nist_vectors_passed gauge
zcrypt_nist_vectors_passed 1
# HELP zcrypt_up 1 if the last collection completed without an internal error.
# TYPE zcrypt_up gauge
zcrypt_up 1
```

Those throughput values are one scrape, not a measurement: each is a single
benchmark run inside the collector, so it carries the same run-to-run spread the
tables above document. Use them for trend detection between scrapes on the same
host, not as absolute figures.

A full scrape is 124 lines. Benchmarks are cached for five minutes by default —
they are expensive and do not change second to second — so scraping every 15 s
costs one benchmark per cache window, not one per scrape. Both are adjustable:

```bash
./zcrypt --serve :9110 --benchmark-interval 60s --scale 1
```

`--scale` multiplies the iteration count for a less noisy number at the cost of
a slower first scrape.

### Alerting on the two things that actually break

```yaml
- alert: ZCryptHardwareCryptoLost
  expr: zcrypt_cpacf_available == 0
  for: 10m
  annotations:
    summary: CPACF is no longer available on this host

- alert: ZCryptKernelBackendDegraded
  expr: zcrypt_kernel_crypto_algorithms{kind="hardware"} < 30
  for: 30m
  annotations:
    summary: Fewer algorithms dispatched to hardware than expected
```

The second one catches the realistic failure: a kernel update that drops the
`-s390` modules, so everything still *works* but silently runs in software.

---

## ⚡ Hardware vs Software Comparison

The interesting comparison is not this project against OpenSSL — on s390x both
end up in the same `KMA` and `KIMD` instructions. It is hardware against
software on the *same* machine, which is what the numbers below show.

Full report: [`docs/benchmarks/hw-vs-sw-comparison-2026-12-17.md`](docs/benchmarks/hw-vs-sw-comparison-2026-12-17.md)

| Algorithm | Implementation | Path | Median (MB/s) | Range | n | Gain |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| AES-256-GCM | OpenSSL | CPACF `KMA` | 13,826 | 13,703–13,989 | 12 | — |
| AES-256-GCM | OpenSSL | portable C | 139 | 138–140 | 12 | 99.4× |
| AES-256-GCM | ZCrypt (seal) | CPACF `KMA` | 13,599 | 8,577–14,328 | 14 | — |
| AES-256-GCM | ZCrypt (seal) | portable Go | 64.6 | 61.0–67.1 | 14 | 210.4× |
| AES-256-GCM | ZCrypt (open) | CPACF `KMA` | 13,728 | 13,280–14,601 | 14 | — |
| AES-256-GCM | ZCrypt (open) | portable Go | 65.4 | 63.6–67.6 | 14 | 210.0× |
| SHA-256 | OpenSSL | CPACF `KIMD` | 4,380 | 4,356–4,420 | 12 | — |
| SHA-256 | OpenSSL | portable C | 275 | 273–277 | 12 | 15.9× |
| SHA-256 | ZCrypt | CPACF `KIMD` | 4,125 | 2,278–4,268 | 14 | — |
| SHA-256 | ZCrypt | portable Go | 140 | 138–144 | 14 | 29.4× |
| SHA-512 | OpenSSL | CPACF `KIMD` | 6,733 | 6,671–6,783 | 12 | — |
| SHA-512 | OpenSSL | portable C | 438 | 434–441 | 12 | 15.4× |
| SHA-512 | ZCrypt | CPACF `KIMD` | 6,604 | 6,211–6,881 | 14 | — |
| SHA-512 | ZCrypt | portable Go | 209 | 206–215 | 14 | 31.6× |

Medians over two interleaved sampling sessions on 2026-12-17; gain is
median ÷ median within each column pair. `scripts/compare-openssl-stats.sh`
produces this table and prints every raw sample beside it.

The gains are the durable result and the absolute MB/s is not. This is a
2-vCPU z/VM guest sharing CPACF engines with the rest of the machine: within
this matrix the widest spread was 1.87× (ZCrypt SHA-256 1 MB: 2,278 to 4,268
around a 4,125 median), and across everything measured today the worst cell was
22.9×. The ratios survived that because both columns move together; a single
sample of 2,300 MB/s for SHA-256 is the documented range, not a regression.

An earlier revision of this table quoted one sample per cell. Twelve of its
fourteen figures sit inside the ranges measured now; one — ZCrypt SHA-512 on
1 MB at 5,067.97 — was 18% below the lowest of the 14 samples collected since,
so it undersold the hardware rather than inflating it. The defect was never
inflation, it was that a single draw has no range and cannot be reproduced. The
figures here are medians over two interleaved sessions.

The two hardware columns are the sanity check: both runtimes reached the same
instructions, so what is left is per-call overhead rather than throughput. The
gap is 1.6% for AES-256-GCM seal, 6% for SHA-256 and 2% for SHA-512. OpenSSL
reuses one long-lived context across a `speed` run; ZCrypt allocates per
iteration and measures from the Go side, including AEAD construction and the
`cipher.AEAD` interface boundary.

The software columns are where the hardware shows its value — roughly two
orders of magnitude for AES-GCM, one for the digests. AES gains most because
`KMA` fuses encryption and authentication into one pass, so software has to do
both jobs serially.

Reproduce with the script; it measures all four combinations itself rather than
hardcoding anything:

```bash
scripts/compare-openssl-stats.sh 7 /tmp/hw-vs-sw.md
```

It masks CPACF for OpenSSL via `OPENSSL_s390xcap="stfle:0:0:0:0"` and builds
ZCrypt twice, with and without `-tags purego`. `scripts/compare-openssl.sh` is
the one-sample version kept for a quick smoke check; its report says so itself.

---

## 🧭 MSA Level Detection

The Message-Security-Assist level determines which instructions exist. Getting
it right from a runtime check rather than a model-number lookup matters,
because an LPAR can run on a machine whose full facility set is masked, and
because new levels keep appearing.

The authoritative source is `STFLE` (Store Facility List Extended), which the
kernel exposes as facility bits. `zcrypt` reads the bits directly and maps them
to MSA levels:

| Facility bit | MSA level | What it adds |
| ---: | --- | --- |
| 17 | MSA (base) | `KM`/`KMC`, `KIMD`/`KLMD` — DES/3DES and SHA-1 |
| 57 | MSA-5 | `PRNO` pseudo-random number generator |
| 76 | MSA-3 | `PCKMO` — wrap/unwrap keys without exposing them to software |
| 77 | MSA-4 | `KMCTR`, `KMF`, `KMO`, `KIMD-GHASH` — CTR mode and raw GHASH |
| 86 | MSA-12 | Vector-packed cryptographic operations |
| 146 | MSA-8 | `KMA` — AES-GCM encryption and authentication in one instruction |
| 155 | MSA-9 | `KDSA` — ECC and digital signatures |

Only a subset of the extensions has its own facility bit. MSA-1, MSA-2, MSA-6,
MSA-7, MSA-10, MSA-11 and MSA-13 are announced implicitly: their presence has to
be confirmed by running the CPACF Query function of the relevant instruction.
The bit numbers above follow z/Architecture Principles of Operation (SA22-7832)
numbering, where bit 0 is the leftmost bit of the 192-bit facility list, and are
cross-checked against IBM s390-tools `cpacfinfo`, `OPENSSL_s390xcap(7)` and the
Go runtime's `internal/cpu/cpu_s390x.go`.

On this host the `STFLE` bits plus the `CPACF` Query bitmaps resolve to
MSA-13 — bit 86 gives MSA-12, and the `KMA` Query reports function code 127
(Query Authentication Information), which is MSA-13:

```
Hardware CPACF  : true | Max MSA Level: MSA-13
Crypto Features : msa msa1 msa2 msa3 msa4 msa5 msa6 msa7 msa8 msa9 msa10 msa11 msa12 msa13
Primitives      : AES=true GCM=true GHASH=true SHA3=true SHAKE=true ECC=true PRNO=true
```

`STFLE` gives the ceiling. What is actually usable is confirmed by running the
CPACF Query instruction, whose answer is a bitmap of function codes the
hardware will accept. `zcrypt` does both and reports the intersection — a
facility bit can be set while the specific function code is not, for example on
a machine with the base feature but no GCM:

```
KM    (Cipher Message)          : f0 70 38 38 00 00 28 28 00 00 28 28 00 00 00 01
KMC   (Cipher Message w/ Chain) : f0 70 38 38 00 00 00 00 10 00 00 00 00 00 00 01
KMCTR (Cipher Message w/ Ctr)   : f0 70 38 38 00 00 00 00 00 00 00 00 00 00 00 01
KMA   (Cipher Msg w/ Auth)      : 80 00 38 38 00 00 00 00 00 00 00 00 00 00 00 01
KIMD  (Compute Interm Digest)   : f0 00 00 00 fc 00 00 00 40 00 00 00 00 00 00 01
KLMD  (Compute Last Digest)     : f0 00 00 00 fc 00 00 00 00 00 00 00 00 00 00 01
KDSA  (Digital Signature Auth)  : f0 70 70 00 88 88 88 00 00 00 00 00 00 00 00 01
```

Decoding the `KM` line byte by byte. A function code `n` lives in byte `n/8` at
mask `0x80>>(n%8)`, so the 16 bytes read left to right as codes 0-127:

| Byte | Hex | Codes | Meaning |
| ---: | --- | --- | --- |
| 0 | `f0` | 0,1,2,3 | Query, DES, 3DES-192, 3DES-168 |
| 1 | `70` | 9,10,11 | SHA-1, SHA-256, SHA-512 (via `KIMD`/`KLMD`) |
| 2 | `38` | **18,19,20** | **AES-128, AES-192, AES-256** |
| 3 | `38` | 26,27,28 | 3DES-192, 3DES-168, 3DES-128 |
| 4 | `fc` | **32-37** | **SHA3-224/256/384/512 and SHAKE128/256** |
| 6 | `28` | 50,52 | XTS-AES-128, XTS-AES-256 |
| 7 | `28` | 58,60 | AES-CFB-128, AES-OFB-128 |
| 10-11 | `28 28` | 82,84,90,92 | CFB/OFB at the larger block sizes |
| 15 | `01` | 127 | Query Authentication Information (MSA-13) |

`0x38` is `0b00111000` — three adjacent bits, which is exactly AES-128/192/256
in function codes 18/19/20. That is why the AES benchmark can run at all, and
the same pattern in byte 3 is the three 3DES key sizes.

Byte 4 of `KIMD` is `0xfc` = `0b11111100`: six adjacent bits covering codes 32-37,
which is the entire FIPS 202 sponge family in one byte — SHA3-224/256/384/512
(codes 32-35) followed immediately by SHAKE128/SHAKE256 (36-37). Six bits, six
algorithms, and no gap between the hash variants and the XOFs.

The `KMA` line is the GCM story in one word: byte 0 is `80`, a single bit at
code 0, and bytes 2-3 are the same `38 38` AES pattern. `KMA` is the only
instruction that performs encryption and authentication in a single call, which
is what the AES-256-GCM numbers in this README are measuring.

Reading the bitmap rather than trusting the facility bit matters because a zero
bit means the specific operation is unavailable even when the facility is
announced. In that case `zcrypt` reports the primitive as absent instead of
timing a software fallback and labelling it hardware.

Query is guarded by build tags — `query_s390x.s` holds the assembly for the
instruction itself, `query_other.go` is the stub that returns an empty bitmap on
other architectures — so the same source builds and runs on amd64 and arm64 for
CI, where it correctly reports no CPACF.

```bash
./zcrypt -json | jq '.capabilities.max_msa_level'
```

---

## 🔀 AES Mode Comparison: CBC / CTR / GCM

GCM is not the only mode that matters on a mainframe, and the mode you pick
determines which CPACF instruction you get — which determines the throughput.
`zcrypt` measures all four and records the mapping:

| Mode | CPACF instruction | MSA | Go call path | Parallel | Auth |
|------|-------------------|-----|--------------|:--------:|:----:|
| ECB | `KM` | 1 | `(*aesCipherAsm).Encrypt` | no | no |
| CBC | `KMC` | 1 | `NewCBCEncrypter` → `kmc()` | no | no |
| CTR | `KM` | 1 | `(*aesctr).refill` → `cryptBlocks` + Go XOR | yes | no |
| GCM | `KMA` | 8 | `NewGCM` → `gcmKMA` | yes | yes |

### Measured throughput, AES-256

| Buffer | ECB enc/dec | CBC enc/dec | CTR enc/dec | GCM enc/dec |
|-------:|------------:|------------:|------------:|------------:|
| 1 KiB | 398 / 395 | 2,638 / 6,249 | 1,958 / 1,294 | **6,965 / 6,588** |
| 64 KiB | 402 / 403 | 3,544 / 15,189 | 2,925 / 2,879 | **13,743 / 13,745** |
| 1 MiB | 399 / 398 | 3,519 / 14,978 | 2,864 / 2,867 | **13,167 / 13,569** |

MB/s, median of 7 runs of `./zcrypt -n 50`. `./zcrypt` reproduces these; every
row is verified by a round trip before its timing is counted.

Medians hide real spread in this table — up to 8.5x for CBC 1 MiB decrypt
(1,774 to 15,146) and 6.4x for CTR 1 KiB decrypt (253 to 1,620), because a
short measurement that loses the CPU once lands far from the median. The
ordering between modes is stable; the third digit is not. The mode comparison
runs after the digest sweep and the GCM buffer table in the same process, so
these medians sit lower than the isolated GCM numbers earlier in this README —
that is session context, not a different code path.

### CTR is slower than CBC, and that is not a typo

The textbook answer is that counter mode is the more parallel construction and
should beat CBC. On s390x with Go 1.23 it does not, and the reason is in the
source rather than in the measurement:

`crypto/aes/ctr_s390x.go` does **not** issue `KMCTR`. It keeps a 512-byte buffer
of ECB-encrypted counter blocks, refills it with `cryptBlocks()` — that is `KM` —
and XORs the keystream into the caller's buffer in Go. `KMCTR` is only reached
inside the AES-GCM implementation, and only on machines below MSA-8.

CBC, by contrast, calls `KMC` once for the whole buffer. The chaining happens
on-chip, the CPU never touches the data, and decrypt handles the entire buffer in
a single instruction — which is why CBC decrypt at 15,189 MB/s is the fastest
number in the table.

The practical consequence: if you are choosing a mode on this platform and you
control both ends, GCM wins outright (KMA fuses the AES rounds with GHASH), CBC
is the best non-authenticated option, and CTR is the slowest of the three despite
being the mode whose hardware instruction exists.

`./zcrypt --verify` checks 8 SP 800-38A Appendix F vectors (ECB F.1.x, CBC
F.2.x, CTR F.5.x across AES-128/192/256) bit-for-bit in both directions. Every
expected ciphertext was reproduced independently with `openssl enc -nopad` on the
target machine before being committed.

---

## 🧬 SHA-3 Hardware Acceleration

MSA-6 added SHA-3 to CPACF. This machine has it, and the kernel binds all four
variants to hardware drivers at priority 300:

```
name: sha3-256   driver: sha3-256-s390   module: sha3_256_s390   priority: 300
```

### Why there is a pure-Go implementation at all

Go 1.24 moved SHA-3 into the standard library as `crypto/sha3`. The target
toolchain here is **go1.23.2**, where that package does not exist. The
alternative, `golang.org/x/crypto/sha3`, would add the project's first
third-party require to a `go.mod` that has none.

So ZCrypt carries both: a dependency-free Keccak-f[1600] sponge as the reference
implementation and fallback, and an AF_ALG path that reaches the real KIMD
hardware through the kernel crypto API. The two are checked against each other
before either is timed.

### Measured throughput, 1 MiB buffer

| Variant | Pure Go | CPACF (AF_ALG) | Speedup |
|---------|--------:|---------------:|--------:|
| SHA3-224 | 68.0 | 8,771 | **129×** |
| SHA3-256 | 63.7 | 8,409 | **132×** |
| SHA3-384 | 48.5 | 8,044 | **166×** |
| SHA3-512 | 33.6 | 7,223 | **215×** |

MB/s, medians of 7 runs of `./zcrypt -n 50`. Observed ranges, because this host
cannot do better: pure Go 55.9–68.6 for SHA3-256, and the AF_ALG column
5,989–8,874 — the hardware column swings up to 1.7x (SHA3-512: 4,382 to 7,298)
because it is a socket round trip per call on a shared guest. The speedup grows
with digest size because a bigger digest means a smaller sponge rate, so the
software permutation runs more rounds per byte while the hardware instruction's
cost is nearly flat; that ordering is stable even though the individual numbers
are not.

### Two details that are the whole difficulty of SHA-3 on a big-endian machine

1. **The sponge absorbs and squeezes little-endian lanes**, by definition of
   FIPS 202, even though s390x is big-endian. This is the single most common way
   a SHA-3 implementation produces plausible-looking garbage on a mainframe. The
   FIPS 202 vectors exist to catch anyone who "fixes" it to match the host.

2. **The padding suffix is `0x06`**, not `0x01`. `0x01` is raw Keccak; SHA-3 uses
   the two-bit domain suffix `01` followed by the first padding bit. A raw Keccak
   implementation silently produces wrong digests that are stable and
   self-consistent.

`./zcrypt --verify` checks 11 FIPS 202 vectors across all four variants,
including the three 1,000,000-byte cases.

---

## 🌊 SHAKE128 / SHAKE256 Extendable-Output Functions

SHAKE is the other half of the FIPS 202 sponge family, and it is a different
kind of primitive from a hash. A SHA-3 digest produces N bytes and stops; a SHAKE
output is an **unbounded stream**, and every prefix of that stream is the answer
for the corresponding output length. Reading 200 bytes and reading 32 then 168
must produce the same bytes, and that is the property the test suite pins down
rather than assuming.

The sponge, the permutation, the little-endian lane order and the rate
arithmetic are all shared with SHA-3 — the difference is one byte of domain
separation:

| Family | Padding | Rate |
| --- | --- | --- |
| SHA-3 | `0x06` … `0x80` | 144/136/104/72 bytes |
| SHAKE | `0x1F` … `0x80` | 168 (SHAKE128) / 136 (SHAKE256) bytes |

The `0x1F` is the four-bit suffix `1111` plus the first padding bit. Use the SHA-3
suffix and SHAKE128 returns the first 32 bytes of `SHA3-256`'s digest — stable,
self-consistent, and wrong. `TestSHAKEDomainSeparation` asserts that exact
mistake is not being made.

### Measured throughput, 1 MiB buffer (pure Go)

| Variant | Rate | Pure Go | Digest squeezed |
| --- | ---: | ---: | ---: |
| SHAKE128 | 168 B | 77.3 MB/s (68.5–78.6) | 32 B |
| SHAKE256 | 136 B | 63.9 MB/s (62.7–65.3) | 64 B |
| *SHA3-256, for comparison* | 136 B | *63.7 MB/s (55.9–65.7)* | *32 B* |

Medians of 7 runs. SHAKE256 lands within 0.4% of SHA3-256, which is the
structural check that the refactor did not change the sponge: same rate, same
permutation, same work per byte. SHAKE128 is faster for the same reason
SHA3-224 is faster than SHA3-256 — a wider rate means fewer permutations per
byte.

### The hardware has it; the kernel does not expose it

KIMD and KLMD carry SHAKE as function codes **36 (SHAKE128)** and **37
(SHAKE256)**, both MSA-6. The CPACF Query bitmap on this machine confirms them —
byte 4 of the KIMD line above is `fc`, which is `0b11111100`, i.e. codes 32-37:
all four SHA-3 variants *and* both SHAKE variants.

```
KIMD  (Compute Interm Digest)   : f0 00 00 00 fc 00 00 00 40 00 00 00 00 00 00 01
```

So `zcrypt` reports `HasSHAKE=true`, exports
`zcrypt_capability{feature="shake"} 1`, and lists `KIMD-SHAKE128`/`KIMD-SHAKE256`
as present query rows. There is still **no hardware throughput column**, because
the kernel registers no `shake128`/`shake256` algorithm with the crypto API
(`grep -c shake /proc/crypto` returns 0), so AF_ALG has nothing to open. Reaching
the instruction would mean an out-of-line CPACF caller in assembly, which is
separate work; a fabricated hardware number would be worse than an honest gap.

`SHAKEKernelDrivers()` re-reads `/proc/crypto` on every run rather than
hardcoding the negative result, so the report starts showing a driver the day a
kernel gains one.

### API

```go
x := cipher.NewSHAKE256()
x.Write(msg)              // absorb
out := x.Squeeze(64)      // advance the stream by 64 bytes
peek := x.Sum(32)         // next 32 bytes WITHOUT advancing
x.Read(buf)               // io.Reader; never returns io.EOF
x.Reset()                 // new message
```

`Sum` copies the state before squeezing, exactly as `hash.Hash.Sum` does, so
absorb → Sum → absorb → Sum works the way a caller expects. `Write` after
`squeezing` has begun returns `ErrSHAKESqueezing` rather than producing bytes
that belong to no message.

`./zcrypt --verify` checks 9 SHAKE vectors including a 200-byte squeeze of each
variant — longer than either rate, so a single permutation and a truncation
cannot satisfy them.

---

## 🔑 HMAC & CMAC: Keyed Message Authentication

KMAC is the keyed member of the CPACF digest family. Like SHA-3 and SHAKE it has
no STFLE facility bit of its own, so its presence is read from the Query
instruction's function-code bitmap. On this machine the `KMAC` line reports:

```
KMAC  (Cipher Message w/ Auth)  : f0 70 38 38 00 00 00 00 00 00 00 00 00 00 f0 f1
```

Byte 2 is `0x38`, the CMAC group at function codes 18/19/20 (AES-128/192/256).
Bytes 14-15 are `f0 f1`: codes 112-115 are HMAC-SHA-224/256/384/512, codes
120-123 are the PHMAC variants, and code 127 is Query Authentication
Information (MSA-13). HMAC-SHA-256 is code 113 and HMAC-SHA-512 is code 115.

### HMAC-SHA-256 / HMAC-SHA-512

The reference implementation wraps `crypto/hmac` over `crypto/sha256` and
`crypto/sha512` with a streaming API. Correctness is pinned to RFC 4231
(FIPS 198-1): Test Cases 1-6 for both variants plus Test Case 7 for SHA-512,
including the truncated Test Case 5 MAC. The AF_ALG path binds the kernel's
`hmac(sha256)` / `hmac(sha512)` algorithms, installs the key before `accept4`,
and runs every vector through the hardware path as well as the software one.
Both paths agree bit for bit on all of them.

The kernel dispatches the keyed hash to the KMAC driver:

```
name         : hmac(sha256)
driver       : hmac(sha256-s390)
priority     : 300
selftest     : passed
```

Measured with a 32-byte key, MB/s:

| Variant | Message | Pure Go | CPACF (AF_ALG) | HW/SW |
| --- | ---: | ---: | ---: | ---: |
| HMAC-SHA-256 | 1 KiB | 1,696 (1,642–1,766) | 382 (358–398) | 0.23× |
| HMAC-SHA-256 | 64 KiB | 4,123 (4,062–4,127) | 3,442 (2,920–3,458) | 0.83× |
| HMAC-SHA-512 | 1 KiB | 1,926 (1,720–1,973) | 390 (230–404) | 0.20× |
| HMAC-SHA-512 | 64 KiB | 6,280 (6,260–6,301) | 5,040 (4,063–5,084) | 0.80× |

MB/s, medians of 7 runs. The hardware column is real KMAC, not a software
fallback: the sums match the reference implementation on every RFC 4231 case.
The shape is the surprise. At 1 KiB the AF_ALG path runs at about 380 MB/s,
below the in-process software path, because each MAC pays a socket bind, a key
installation and a finalise round trip. At 64 KiB the per-call cost is amortised
and the gap narrows to 17–20%, but the hardware path still does not overtake the
software one at these sizes. Reaching KMAC without the syscall boundary would
need a direct in-process caller; the project does not have one, so it reports the
AF_ALG number rather than extrapolating a speedup.

### AES-CMAC: the kernel does not expose it

AES-CMAC is implemented in pure Go against NIST SP 800-38B, with the
publication's known-answer vectors and the subkey derivation checked before any
timing runs. Measured throughput at 64 KiB is 86 MB/s median over 7 runs, but
that figure is the least stable in this document: the samples ran 71 to 136 MB/s
(1.9×) because the tag is small relative to the per-call cost:

| Implementation | Path | Throughput (MB/s) |
| --- | --- | ---: |
| CMAC-AES-256 | pure Go (SP 800-38B) | 86 @ 64 KiB (71–136, n=7) |
| CMAC-AES-256 | AF_ALG `cmac(aes)` | unavailable (ENOENT) |

The AF_ALG path deliberately reports failure rather than a number. On this 5.15
kernel the `cmac` module loads and registers the *template*, but nothing
creates a `cmac(aes)` *instance*: `/proc/crypto` has no such entry, and a bind
for `shash/cmac(aes)` or `skcipher/cmac(aes)` fails with `ENOENT`:

```
cmac: AF_ALG hardware path unavailable:
  af_alg: bind(shash/cmac(aes)): no such file or directory
```

That is an `ErrCMACUnavailable`, not an error hidden behind a fabricated
hardware figure. The instruction support is there — the Query bitmap's CMAC
group 18/19/20 is set — but the kernel crypto API does not publish it, so
userspace cannot reach it through AF_ALG. This is the same honest gap as
SHAKE128/SHAKE256 above, and for the same reason: the silicon has the function,
the kernel interface does not.

---

## 🔏 ECC & Digital Signatures

MSA-9 added `KDSA` (Compute Digital Signature Authentication). This machine
reports MSA-13, so every curve below takes the hardware path.

| Curve | Algorithm | Sign | Verify | Sign µs | Verify µs | KDSA codes |
|-------|-----------|-----:|-------:|--------:|----------:|-----------:|
| P-256 | ECDSA | **36,268/s** | 20,474/s | 27.6 | 48.8 | 9 / 1 |
| P-384 | ECDSA | 20,809/s | 10,368/s | 48.1 | 96.5 | 10 / 2 |
| P-521 | ECDSA | 13,275/s | 6,225/s | 75.3 | 160.6 | 11 / 3 |
| Ed25519 | EdDSA | 17,582/s | 6,421/s | 56.9 | 155.7 | 32 / 33 |

Medians of 7 runs of `./zcrypt -n 50`. These are the least reproducible numbers
in this document: P-256 sign ranged 28,562–48,593/s (1.70×) and P-384 sign
16,575–26,992/s (1.63×), because a signature is a fixed small amount of work and
the measurement window is short. One P-256 verify sample landed at 897/s against
a 20,474 median — a single descheduling event, not a slow path. Treat the
ordering (P-256 > P-384 > P-521, Ed25519 between) as the finding and the rates
as approximate.

The P-256 sign rate is in the same range as `openssl speed ecdsap256` on the
same host (60,791–62,765 sign/s over five 1-second runs, median 62,172; verify
21,741–22,052). OpenSSL is consistently faster here because it reuses one key
and one digest across the whole `speed` run while `SignBenchmark` calls
`ecdsa.Sign` with a fresh random nonce through the full Go API per iteration —
but both are issuing KDSA, which is the point of the cross-check.

### The function codes are not symmetric

ECDSA verify codes run 1..3 and sign codes run 9..11. EdDSA puts sign and verify
adjacent at 32/33. That asymmetry is a property of the instruction, not a
transcription error, and it is why the CPACF Query bitmap has to be consulted
per operation rather than per curve — a machine can implement
`KDSA-Verify-P256` without `KDSA-Sign-P256`.

### The honest negative result

`/proc/crypto` on this kernel registers **no** ECDSA akcipher driver:

```
kernel P-256    name="ecdsa-nist-p256"  driver=""  present=false  kdsa=true
kernel Ed25519  name="ed25519"          driver=""  present=false  kdsa=false
```

That does not mean the numbers above are software. KDSA issues directly from
`crypto/ecdsa` and `crypto/ed25519` in userspace; it does not need a kernel
driver to exist. The report says both things rather than implying hardware
acceleration for every operation.

Ed25519 shows `kdsa=false` while still signing at about 17,600/s, and the reason is
visible in the raw bitmap:

```
KDSA  : f0 70 70 00 88 88 88 00 00 00 00 00 00 00 00 01
         ^^ bits 1,2,3 set  (verify P-256/384/521)
            ^^ byte 1 = 0x70 -> bits 9,10,11 (sign P-256/384/521)
                     ^^ byte 4 = 0x88 -> bits 32 and 36
```

Function code **32** (Ed25519 sign) is set, but code **33** (Ed25519 verify) is
not. Go's `internal/cpu` sets `HasEDDSA` only when both are present, so the
Ed25519 path falls back to `edwards25519` in userspace. The number is real and
the label is honest about which path produced it — and it is a good illustration
of why the Query bitmap has to be consulted per operation rather than per curve.

---

## 🎲 PRNG & Entropy Sources

MSA-5 added `PRNO`, the CPACF random number instruction. This machine has the
facility bit (STFLE bit 57) and the kernel's `s390-trng` driver is active.

### The finding worth leading with

**`crypto/rand.Read` on s390x does not issue PRNO.** Go's `crypto/rand` is a
userspace ChaCha20-based DRBG seeded once from `getrandom(2)`. The hardware TRNG
is reachable through `/dev/hwrng` (the `s390-trng` driver) and through
`getrandom(2)` once the kernel's CRNG is seeded from it.

ZCrypt measures both separately so the DRBG figure is never presented as PRNO
throughput:

| Source | Throughput | Note |
|--------|-----------:|------|
| `crypto/rand` | 385 MB/s (190–422, n=7) | Go ChaCha20 DRBG, not PRNO |
| `/dev/hwrng` | 0.5 MB/s median (0.47–2.29, n=7) | CPACF TRNG, root-only, 32-byte driver reads; rate varies with TRNG load |
| `entropy_avail` | 256/256 bits | pool full; `getrandom(2)` will not block |

### Randomness smoke tests

A 256 KiB `crypto/rand` sample, every statistic reported as a number rather than
a pass/fail opinion:

| Statistic | Measured | Bound |
|-----------|---------:|-------|
| byte-histogram χ² | 249.6 | < 344 (255 dof, 0.999 quantile) |
| bit balance | 0.500482 | 0.49 .. 0.51 |
| Shannon entropy | 7.9993 bits/byte | ≥ 7.9 |
| serial correlation | −0.00099 | −0.1 .. 0.1 |
| longest identical-byte run | 3 | ≤ 16 |
| duplicate 16-byte blocks | 0 / 16,384 | 0 |

These are smoke tests that catch gross faults — a stuck bit, a constant, a
counter that only increments, a source that returns the same block twice — and
nothing more. Passing them is not evidence of cryptographic quality; failing them
is solid evidence of a problem. The test suite includes a negative control: five
obviously broken sources, each of which must be flagged with the specific
statistic that catches it.

ZCrypt cannot issue `PRNO` directly: the Go assembler has no mnemonic for it, and
unlike KDSA or KIMD there is no kernel crypto API algorithm that maps onto it in a
way userspace can drive. The STFLE bit is therefore the authoritative statement
that the instruction exists, and that is what the report cites.

---

## 📐 Buffer Size Performance Sweep

Three sample points cannot show where throughput turns over. `./zcrypt --sweep`
measures a nine-point ladder from 64 B to 4 MiB and reports the knee — the
smallest buffer that reaches 90% of peak.

| Algorithm | 64 B | 1 KiB | 4 KiB | 64 KiB | 4 MiB | Peak | Knee |
|-----------|-----:|------:|------:|-------:|------:|-----:|-----:|
| AES-256-GCM | 664 | 6,886 | 13,485 | 13,657 | 9,427 | 14,164 @ 16 KiB | **4 KiB** |
| SHA-256 | 316 | 2,485 | 3,655 | 4,094 | 4,107 | 4,124 @ 256 KiB | **16 KiB** |
| SHA3-256 (pure Go) | 28 | 58.5 | 61.4 | 63.3 | 62.6 | 63.3 @ 64 KiB | **256 B** |

MB/s, medians of 5 runs of `./zcrypt --sweep --sweep-scale 3`. Full curves,
per-point iteration counts and method notes in
[`docs/benchmarks/buffer-size-sweep.md`](./docs/benchmarks/buffer-size-sweep.md).

The 4 MiB AES column is where the noise is worst: 2,676 to 14,108 MB/s across
five runs (5.3×), because 4 MiB is measured in 9–12 iterations and one
descheduling event costs a third of the sample. The knee positions are stable
across runs; the far-right column is not, which is why it is a median with a
range quoted here rather than a headline.

### Reading the knees

- **AES-GCM turns over at 4 KiB.** Below it, a single KMA instruction is issuing
  on a buffer shorter than the pipeline is tuned for, and the fixed per-call cost
  has not been amortised. Above it the curve is flat within noise to 4 MiB. An
  application sealing 16 KiB TLS records is already at peak; one sealing
  1 KiB messages is leaving 2× on the table purely to per-call overhead.
- **SHA-256 needs 16 KiB**, four times more than AES. A hash is inherently
  serial, so there is no parallelism to hide the setup behind.
- **Pure-Go SHA3-256 turns over at 256 B**, far earlier, because its cost is
  almost entirely arithmetic — there is no instruction dispatch to amortise. The
  whole curve sits between 27 and 64 MB/s, which is the correct shape for a
  software permutation and why the hardware path's 132× matters.

No crossovers appear within the ladder: the ordering of these three primitives is
fixed by which CPACF instruction backs each, not by buffer size.

---

## 📉 Performance Regression Detection

A benchmark that is only ever run by hand is a benchmark that silently rots.
`zcrypt` makes the comparison mechanical.

```bash
# Capture a baseline (15 metrics, machine fingerprint included)
./zcrypt --write-baseline docs/benchmarks/baseline.json

# Compare against it; exit 1 on any regression beyond the tolerance
./zcrypt --baseline-check docs/benchmarks/baseline.json --tolerance 20

# Or use the wrapper, which decides the exit status and formats a summary
./scripts/check-regression.sh --tolerance 20
```

The comparability rules are the interesting part. CI runners are amd64 shared VMs
and the baseline is s390x on bare metal, so comparing them directly would report
a 15× "regression" on every push. Architecture and MSA level are therefore hard
requirements for comparison; machine type and Go version are reported as context
but do not block. A non-comparable machine reports every row as `skipped` with
the reason, never as a regression:

```
baseline: 0 regressed, 0 improved, 0 skipped of 15 metrics (tolerance 20%, worst -5.2%)
```

Fifteen metrics: AES-GCM/CBC/CTR encrypt and AES-GCM decrypt at 1 MiB, SHA-256
and SHA-512, pure-Go SHA3-256, and sign/verify rates for all four curves.
Small-buffer figures are deliberately excluded because they are the noisiest rows
and would make the gate fire on scheduling jitter.

Baselines are written atomically (temp file + rename), so an interrupted run
cannot leave a half-written file that the next comparison reads as corrupt.

---

## ⏱️ Continuous Monitoring Mode

`--watch` re-benchmarks on a timer and republishes metrics, turning a one-shot
report into something that runs unattended.

```bash
# Exporter whose collector self-refreshes every 60 seconds
./zcrypt --serve :9110 --watch 60s

# Console monitor: one JSON line per tick
./zcrypt --watch 60s

# Watch with regression detection on every tick
./zcrypt --watch 60s --baseline docs/benchmarks/baseline.json
```

```
{"seq":0,"timestamp":"2026-11-19T06:58:53Z","elapsed_ms":18,
 "aes256gcm_encrypt_mbps":12618.65,"sha256_mbps":4361.14,
 "nist_vectors_ok":true,"max_msa_level":12}
```

The design point: the watch loop does not call the exporter's HTTP handler. It
drives the same `Collector` the exporter uses, and the exporter serves whatever
that collector last produced. So a slow benchmark cannot block a Prometheus
scrape, and a scrape cannot trigger an unscheduled benchmark.

Each tick checks NIST vectors *before* reporting throughput, because a monitor
that reports numbers for a broken primitive is worse than one that reports
nothing. A tick takes about 18 ms at scale 1.

---

## Native OpenSSL provider evidence

The ci17 provider sprint builds OpenSSL 3.5.10 (the current 3.5 LTS patch release), the latest supported OpenSSL 4.1.1 series and the 4.0 patch line 4.0.4, and GNU Make 4.4.1 entirely under `/root/ci17-crypto-workloads/native-openssl`; it does not replace system OpenSSL, libcrypto, modules, or trust configuration. The default provider advertises ML-KEM-512/768/1024 and ML-DSA-44/65/87, and the official OpenSSL `evp_test` ACVP-derived files execute exact keygen, encapsulation/decapsulation, signature-generation, and signature-verification vectors. Capability listing is kept separate from usable/KAT evidence. `cmd/pqc-capability` now measures `usable` directly by running a bounded ML-KEM encapsulation/decapsulation and ML-DSA sign/verify round trip against the binary it is pointed at (`-usability`, on by default) and promotes a state only when that round trip completes. With `-kat-plan <plan>`, the same command executes the official `evp_test` jobs and binds them into the inventory as `kat[]`: a parameter set reaches `kat_pass` only when the vectors ran on the provider under test, its checksum-pinned fixture actually covers that set, and the set was already `usable`. A third-party software ACVP implementation is reported as `kat_ignored`, never as provider or hardware evidence.

The inventory also carries a separate `hardware` section, because "runs the standard vectors" and "runs in silicon" are different claims. Each measured primitive gets a `hardware_bound` / `software_only` / `unavailable` verdict taken from the driver the kernel actually elected in `/proc/crypto`, together with the CPACF facility ladder from `/proc/cpuinfo` `facilities`. On ci17 the classical primitives are CPACF- or vector-bound (AES-GCM at priority 900, SHA-2/SHA-3, GHASH, CRC32C), while all six ML-KEM/ML-DSA parameter sets are `software_only`: z/Architecture defines no PQC instruction, so a `kat_pass` on this host is software execution and can never be read as PQC hardware support.

Reproduce the recorded native matrix on ci17:

```bash
/root/zcrypt-s390x/scripts/reproduce-native-provider.sh
```

Evidence, checksums, timing/resource records, strict TAP adapter, and the system OpenSSL 3.0.2 comparison are documented in [`docs/native-provider-matrix.md`](docs/native-provider-matrix.md). This is provider software evidence, not CPACF-PQC or FIPS certification.

---

## 🖥️ Validated host

Every number in this README comes from one machine. The machine is part of the
claim, so it is read from the host rather than from a datasheet:

| Property | Value | Source |
| --- | --- | --- |
| System | IBM z17, machine type `9175`, model `ME1`, capacity model `702` | `/proc/sysinfo` |
| Hypervisor | z/VM 7.3.0 (guest) | `lscpu` |
| CPUs | 2 configured of 208 total (206 reserved), 5508 MHz static | `/proc/sysinfo`, `/proc/cpuinfo` |
| Memory | 4,088,584 kB (3.9 GiB) | `/proc/meminfo` |
| Disk | 50 GB FBA DASD, `/dev/dasda` / `dasda1`, 21 GB free | `/proc/dasd/devices`, `df -h` |
| OS | Ubuntu 22.04.1 LTS (Jammy) | `/etc/os-release` |
| Kernel | `5.15.0-56-generic` | `uname -r` |
| Toolchain | `go1.23.2 linux/s390x` | `go version` |
| CPACF | **MSA-13**, see below | `/proc/cpuinfo`, CPACF Query |
| Userspace crypto interface | no `/dev/crypto`; `AF_ALG` sockets only | `ls /dev/crypto` |

The facility list as the kernel prints it:

```
facilities      : 0 1 2 3 4 6 7 8 9 12 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 30 31 32 33 34 35
                  36 37 38 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 57 58 59 60 61 69 70 71 72
                  73 74 75 76 77 80 81 82 84 85 86 87 129 130 131 133 134 135 146 147 148 150 151 152
                  155 156 165 168 170 192 193 194 196 197 198 199 200 201
```

Wrapped here for the page; on the host it is one line. The MSA-relevant entries
are 17 (base), 57 (MSA-5), 76 (MSA-3), 77 (MSA-4), 86 (**MSA-12**), 146 (MSA-8)
and 155 (MSA-9). MSA-13 has no facility bit of its own: it is confirmed by the
CPACF `KMA` Query, whose bitmap reports function code 127, Query Authentication
Information. `./zcrypt -json` therefore reports `"max_msa_level": 13` on this
host, and the classical primitives are dispatched to `*-s390` drivers while all
PQC parameter sets stay `software_only`.

`/dev/crypto` does not exist on current kernels and this project does not use
it: the kernel crypto API is reached through `AF_ALG` sockets, and CPACF is
reached directly through assembly and through the Go standard library.

---

## 🏛️ Why this needs a permanent s390x host

This project is developed and validated on an IBM Z and LinuxONE Community
Cloud instance: IBM z17, machine type 9175 model ME1, a z/VM 7.3.0 guest,
Ubuntu 22.04, **MSA-13**. That instance is a **60-day trial**, which cannot
support what this tool exists to do.

**What a trial window cannot support:**

1. **Hardware-drift baselines.** CPACF throughput is a property of the *host*
   (microcode level, MSA generation, core allocation). A baseline captured on a
   machine that disappears is worthless — regression detection needs the same
   physical host measured across weeks.
2. **Cross-generation comparison.** Establishing how MSA-13 compares to MSA-9 or
   MSA-12 requires a stable reference host that does not expire mid-series.
3. **Continuous CI for hardware paths.** The `/proc/crypto` backend assertions and
   CPACF Query dumps are only meaningful if they run on real mainframe hardware
   on every change. An expiring runner turns that into a one-off snapshot.
4. **Kernel-crypto API tracking.** Which driver the kernel selects
   (`aes-s390` vs `aes-generic`) changes with kernel and microcode updates. Only
   a long-lived host can show whether a new kernel silently regressed to the
   portable path.

**What the permanent VM would run:**

- A daily hardware-crypto baseline with a stored reference, so a microcode or
  kernel update that quietly disables CPACF is caught the day it lands.
- The Prometheus exporter as a long-lived service exposing
  `zcrypt_kernel_crypto_hw{algorithm="aes"}` continuously.
- Multi-toolchain builds verifying that NIST / SP 800-38A vectors stay bit-exact
  on big-endian across Go releases.
- Sustained PRNG entropy monitoring (`/proc/sys/kernel/random/entropy_avail`)
  under real load.

**Validated on:** the host in the table above, `s390x` big-endian, **MSA-13**,
Go 1.23.2. CPACF hardware path confirmed via `/proc/crypto` (`aes-s390` prio 300,
`gcm(aes)-s390` prio 900). Fresh numbers for that host are in
[`docs/benchmarks/hw-vs-sw-comparison-2026-12-17.md`](docs/benchmarks/hw-vs-sw-comparison-2026-12-17.md)
(hardware vs software) and
[`docs/benchmarks/nist-vectors-2026-12-17.md`](docs/benchmarks/nist-vectors-2026-12-17.md)
(known-answer vectors).

**Measured:** AES-256-GCM 13,599 MB/s encrypt / 13,728 MB/s decrypt at 1 MB
buffers (medians, n=14, ranges 8,577–14,328 and 13,280–14,601); ~210× faster
than the portable Go path and ~99× faster than the portable C path under
OpenSSL.

---

## 📄 License

Licensed under the [MIT License](./LICENSE). Contributions and PRs for IBM Z and LinuxONE optimizations are warmly welcomed!
