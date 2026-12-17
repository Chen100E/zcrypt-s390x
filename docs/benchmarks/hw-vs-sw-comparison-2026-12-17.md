# Hardware vs Software Crypto on IBM z17: repeated-sample medians

Measured on the host that runs this repository's benchmark timer.

| Property | Value |
| --- | --- |
| Architecture | `s390x` |
| Machine type | `9175` model `702` |
| Hypervisor | z/VM 7.3.0 |
| vCPUs configured | 2 (of 208 CPUs on the machine) |
| Memory | 3.9 GiB |
| OS | Ubuntu 22.04.1 LTS |
| Kernel | `5.15.0-56-generic` |
| Kernel crypto device | /dev/crypto absent; AF_ALG sockets only |
| Max MSA level (CPACF Query) | MSA-13 |
| OpenSSL | OpenSSL 3.0.2 |
| Go | go1.23.2 |
| Samples collected | 2026-12-17, two interleaved sessions |
| OpenSSL block size | 16384 bytes |
| ZCrypt AES buffer | 1 MB |
| ZCrypt digest buffer | 1 MB |

"Hardware" means the CPACF instructions are live. "Software" means they are
masked off, so the portable code paths run on the same CPU and the same kernel.

## Measurement variance, stated plainly

This is a 2-vCPU z/VM guest. Its CPACF crypto engines are shared with every
other guest on the machine, so a throughput sample is not a property of the
code — it is a property of the code *plus whatever else was running at that
instant*. Every figure below is therefore a median over repeated samples with
the full observed range next to it, not a single reading.

How bad it is, measured rather than asserted:

- **Within the cells of this matrix**, the widest spread was **1.87x**
  (ZCrypt SHA-256 on 1 MB buffers: 2,278 to 4,268 MB/s around a 4,125 median),
  then 1.67x (ZCrypt AES-256-GCM seal: 8,577 to 14,328 around 13,599). The
  OpenSSL columns were tight — 1.01x to 1.02x — because `openssl speed` holds
  one context for a whole second and averages internally.
- **Across everything measured today**, the worst cell was **22.9x**: in the
  seven full-suite runs of the same binary, ZCrypt SHA-512 on 64 KB buffers ran
  298 MB/s in one sample and 6,825 MB/s in another, median 6,507. A short
  measurement that gets descheduled once produces that. The same batch produced
  8.0x on AES-256-GCM 1 KB decrypt and 8.5x on CBC 1 MB decrypt.
- **The medians themselves move between sessions.** SHA-256 on 1 MB measured a
  4,125 median in the interleaved matrix runs and a 3,941 median in the
  full-suite runs (`./zcrypt -n 50`, which also runs the mode table and the
  buffer sweep) — about 4.5% apart on the same binary, same host, same hour.

Two consequences, and they are the reason this document is shaped the way it is:

1. **The ratio is the durable result; the absolute MB/s is not.** A 210x
   hardware gain is reproducible to within a few percent across sessions
   because both columns move together. "13,599 MB/s" is a number for this
   host, on this day, at this LPAR weight.
2. **A single sample is not a measurement.** If you re-run the reproducer and
   get 2,300 MB/s where this table says 4,125, that is the documented range,
   not a discrepancy.

### Correction to earlier revisions of this document

The 2026-12-17 revision of this file (and the README table generated from it)
published **one sample per cell** as if it were a measurement. That is the
defect, and it is worth being precise about what it did and did not do, because
the data is right here to check:

- **12 of its 14 cells fall inside the range measured now.** For example it
  published OpenSSL AES-GCM at 13,890.22 against a 13,826 median
  (13,703–13,989), and ZCrypt SHA-256 at 4,052.91 against a 4,125 median
  (2,278–4,268). Those were ordinary draws.
- **One cell was far below the range, not above it.** It published ZCrypt
  SHA-512 on 1 MB at **5,067.97**, which is 18% below the lowest of the 14
  samples collected now (6,211) and 23% below the median (6,604). Whatever
  produced that sample, it was not a lucky high draw — it undersold the
  hardware, and the 23.8x gain it implied should have been about 31.6x.
- **One cell was marginally above the range:** ZCrypt SHA-256 portable Go at
  143.85 against a 140.11 median whose maximum was 143.60 — 0.2% over, which is
  rounding-level and not worth calling an outlier.

So the problem was never that the numbers were inflated. It was that **a single
draw cannot be reproduced or bounded**, and a reader who re-ran the script had
no way to tell whether a difference meant the code had changed or the host had
been busy. One published figure (the SHA-512 one) would have been flagged as
unreproducible by exactly that reader, correctly. This revision replaces every
cell with a median, a min/max range, a sample count and the spread factor, and
prints the sample lists in full so the claim can be checked rather than trusted.

A note on scope: an earlier note elsewhere in this repository quoted a SHA-512
64 KB figure of 6,828.92 MB/s. This document never carried a 64 KB digest row —
it reports 1 MB buffers only — and 6,828.92 does not appear in the committed
version of this file. The 64 KB digest numbers that do exist in the repo are the
full-suite runs, where the same cell measured a 6,507 median over 7 samples with
a minimum of 298 (see the variance section above). That 6,828.92 was a single
high draw from a distribution that is 22.9x wide, which is the whole argument for
this rewrite.

## AES-256-GCM

| Implementation | Path | Median (MB/s) | Min | Max | n | Spread | Gain (median) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| OpenSSL | CPACF `KMA` | 13,826 | 13,703 | 13,989 | 12 | 1.02x | — |
| OpenSSL | portable C | 139 | 138 | 140 | 12 | 1.01x | **99.4x** |
| ZCrypt (seal) | CPACF `KMA` | 13,599 | 8,577 | 14,328 | 14 | 1.67x | — |
| ZCrypt (seal) | portable Go | 64.6 | 61.0 | 67.1 | 14 | 1.10x | **210.4x** |
| ZCrypt (open) | CPACF `KMA` | 13,728 | 13,280 | 14,601 | 14 | 1.10x | — |
| ZCrypt (open) | portable Go | 65.4 | 63.6 | 67.6 | 14 | 1.06x | **210.0x** |

Hardware gain is median hardware ÷ median software in the same column pair:
OpenSSL **99.4x**, ZCrypt seal **210.4x**, ZCrypt open **210.0x**. The ratio
between them (about 2.1x) is the per-call overhead OpenSSL avoids by reusing one
context across a whole `speed` run; it is not a difference in instruction
throughput.

## SHA-256

| Implementation | Path | Median (MB/s) | Min | Max | n | Spread | Gain (median) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| OpenSSL | CPACF `KIMD` | 4,380 | 4,356 | 4,420 | 12 | 1.01x | — |
| OpenSSL | portable C | 275 | 273 | 277 | 12 | 1.01x | **15.9x** |
| ZCrypt | CPACF `KIMD` | 4,125 | 2,278 | 4,268 | 14 | 1.87x | — |
| ZCrypt | portable Go | 140 | 138 | 144 | 14 | 1.04x | **29.4x** |

Hardware gain: ZCrypt **29.4x**, OpenSSL **15.9x**.

## SHA-512

| Implementation | Path | Median (MB/s) | Min | Max | n | Spread | Gain (median) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| OpenSSL | CPACF `KIMD` | 6,733 | 6,671 | 6,783 | 12 | 1.02x | — |
| OpenSSL | portable C | 438 | 434 | 441 | 12 | 1.02x | **15.4x** |
| ZCrypt | CPACF `KIMD` | 6,604 | 6,211 | 6,881 | 14 | 1.11x | — |
| ZCrypt | portable Go | 209 | 206 | 215 | 14 | 1.04x | **31.6x** |

Hardware gain: ZCrypt **31.6x**, OpenSSL **15.4x**.

## Raw samples, in collection order

Two interleaved sessions were run. Within each session every zcrypt cell was
sampled in the order hw → sw → hw → sw … so that slow drift over the run cannot
bias the hardware column relative to the software column. The two sessions are
listed separately; the table above pools them (n=14 zcrypt, n=12 OpenSSL).

| Cell | Session 1 | Session 2 |
| --- | --- | --- |
| ZCrypt AES-256-GCM seal, CPACF `KMA` | 8577.08, 14328.45, 13479.85, 14138.58, 13507.87, 14007.35, 13689.60 | 13182.73, 14144.75, 13789.70, 13137.93, 13338.91, 13814.84, 13372.54 |
| ZCrypt AES-256-GCM open, CPACF `KMA` | 14579.53, 13849.91, 13770.37, 13574.01, 14005.30, 13684.65, 13450.43 | 13280.48, 13780.89, 13583.06, 13610.48, 13630.95, 14213.49, 14601.00 |
| ZCrypt AES-256-GCM seal, portable Go | 64.01, 67.07, 64.39, 64.90, 66.34, 64.32, 63.44 | 66.04, 64.92, 64.28, 63.93, 65.69, 65.88, 61.01 |
| ZCrypt AES-256-GCM open, portable Go | 64.68, 67.63, 66.06, 64.77, 64.13, 65.65, 63.61 | 65.06, 63.62, 66.10, 64.74, 65.74, 66.34, 65.80 |
| ZCrypt SHA-256 1 MB, CPACF `KIMD` | 4231.82, 4128.97, 4130.03, 4017.33, 2278.19, 4103.44, 4117.69 | 4115.94, 4268.33, 4121.23, 4133.09, 4172.70, 4150.25, 3892.53 |
| ZCrypt SHA-256 1 MB, portable Go | 143.46, 143.60, 141.26, 139.34, 139.45, 142.64, 137.85 | 142.60, 137.97, 142.42, 139.51, 139.41, 137.97, 140.71 |
| ZCrypt SHA-512 1 MB, CPACF `KIMD` | 6577.99, 6497.67, 6280.67, 6723.07, 6510.45, 6605.99, 6622.91 | 6611.32, 6880.66, 6601.44, 6210.60, 6617.14, 6623.02, 6514.97 |
| ZCrypt SHA-512 1 MB, portable Go | 211.00, 215.20, 206.73, 206.19, 211.09, 208.36, 209.28 | 209.80, 207.81, 209.28, 209.88, 208.47, 206.86, 207.31 |
| OpenSSL AES-256-GCM, CPACF | 13918.23, 13911.69, 13913.60, 13703.25, 13845.85 | 13791.40, 13806.02, 13742.66, 13800.52, 13923.31, 13702.80, 13989.09 |
| OpenSSL AES-256-GCM, portable C | 138.36, 138.89, 139.64, 139.73, 139.64 | 138.58, 139.54, 139.03, 138.57, 138.45, 139.42, 139.10 |
| OpenSSL SHA-256, CPACF | 4395.53, 4381.23, 4379.81, 4390.90, 4381.15 | 4374.01, 4361.92, 4369.18, 4419.66, 4418.00, 4355.91, 4377.26 |
| OpenSSL SHA-256, portable C | 276.09, 273.14, 276.53, 274.88, 273.89 | 276.36, 273.41, 275.20, 274.61, 274.37, 274.74, 275.49 |
| OpenSSL SHA-512, CPACF | 6759.97, 6777.20, 6775.85, 6718.81, 6670.70 | 6782.62, 6739.19, 6696.98, 6756.39, 6693.76, 6710.10, 6727.71 |
| OpenSSL SHA-512, portable C | 440.64, 438.03, 435.94, 437.56, 440.26 | 437.37, 435.56, 440.32, 434.55, 434.07, 437.85, 439.76 |

Session 1 reported 2026-12-17T03:35Z, session 2 at 2026-12-17T04:08Z, both with
`OPENSSL_SECS=1 ZC_LARGE_N=50`.

## Reading the numbers

The two hardware columns agree because both runtimes end up in the same place.
On s390x `crypto/aes` calls `KM`/`KMC`/`KMCTR`/`KMA` and `crypto/sha256`
calls `KIMD`; OpenSSL's `aes-s390x.pl` and `sha512-s390x.pl` do the same.
What is left between 13,826 (OpenSSL) and 13,599 (ZCrypt seal) is per-call
overhead, not instruction throughput: OpenSSL reuses one long-lived context
across a `speed` run, while ZCrypt allocates per iteration and measures from the
Go side, including AEAD construction and the `cipher.AEAD` interface boundary.
The SHA-256 gap is the same story: 4,380 against 4,125, a 6% difference.

The software columns are what the same machine does without the instructions,
and they are where the value of the hardware shows up. The ratio is the point:
on this host a single CPACF call does the work of roughly a hundred to two
hundred portable iterations for AES-GCM, and 15 to 32 for the digests, without
burning a general-purpose core.

Caveats worth stating plainly:

- These are single-threaded throughput numbers on a 2-vCPU z/VM guest. CPACF
  throughput scales with cores, and the machine's crypto engines are shared
  with every other guest.
- **The medians themselves move between sessions, and sometimes by a lot.**
  ZCrypt AES-256-GCM seal on 1 MB measured a **13,599** median across the two
  interleaved sessions here, and a **10,952** median in a separate batch of
  seven runs of the same binary with the same `-n 50` flag started minutes
  later — 19% apart on the same host, same hour, same code path. Neither number
  is wrong. That batch's spread was 2.09x (6,336 to 13,221), so the two
  distributions overlap; the medians differ because the host was busier during
  one of them. (Those seven runs also print the AES mode table and the buffer
  sweep, so each one is a longer session than a bare `-n 50`; that is the most
  likely reason the whole batch landed lower.)
- `OPENSSL_s390xcap="stfle:0:0:0:0"` masks the facility bits OpenSSL reads at
  start-up. It does not change the hardware; it only stops OpenSSL from
  selecting the accelerated paths. It is the closest thing to a clean A/B on
  the same CPU, and its 1.01x spread confirms it is a stable measurement.
- The `purego` build tag changes which Go implementation runs, not what the CPU
  is capable of.

## Reproducing

```bash
scripts/compare-openssl-stats.sh 7 /tmp/hw-vs-sw.md
```

That takes about 25 minutes at the default knobs (`OPENSSL_SECS=1`,
`ZC_LARGE_N=50`) and prints every raw sample next to the median table. It writes
to the path you give it rather than over this file, because this file carries
narrative that the generator does not produce. Check the medians against the
tables above; the raw lists are the thing to compare, since two runs on this
host will not agree to the last digit.

`scripts/compare-openssl.sh` still exists and still works; it takes one sample
per cell and is useful for a quick smoke check, but its output is not a
measurement and it now says so in the report it writes.
