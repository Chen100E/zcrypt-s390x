# Hardware vs Software Crypto on IBM z17 (LinuxONE 5 generation)

Measured on the host that runs this repository's benchmark timer.

| Property | Value |
| --- | --- |
| Architecture | `s390x` |
| Machine type | `9175` |
| Model | `702` |
| Hypervisor | z/VM 7.3.0 |
| CPUs configured / total | 2 / 208 |
| Memory | 3.9 GiB |
| OS | Ubuntu 22.04.1 LTS |
| Kernel | `5.15.0-56-generic` |
| Kernel crypto device | /dev/crypto absent; AF_ALG sockets only |
| Max MSA level (CPACF Query) | MSA-13 |
| OpenSSL | OpenSSL 3.0.2 |
| Go | go1.23.2 |
| Measured at | 2026-12-17T02:24:58Z |
| OpenSSL block size | 16384 bytes |
| ZCrypt AES buffer | 1 MB |
| ZCrypt digest buffer | 1 MB |

"Hardware" means the CPACF instructions are live. "Software" means they are
masked off, so the portable code paths run on the same CPU and the same kernel.

## AES-256-GCM

| Implementation | Path | Throughput (MB/s) |
| --- | --- | ---: |
| OpenSSL | CPACF `KMA` | 13890.22 |
| OpenSSL | portable C | 138.78 |
| ZCrypt | CPACF `KMA` (seal) | 13278.67 |
| ZCrypt | CPACF `KMA` (open) | 13647.46 |
| ZCrypt | portable Go (seal) | 62.36 |
| ZCrypt | portable Go (open) | 66.17 |

Hardware gain, OpenSSL: **100.1x**
Hardware gain, ZCrypt seal: **212.9x**
Hardware gain, ZCrypt open: **206.2x**

## SHA-256

| Implementation | Path | Throughput (MB/s) |
| --- | --- | ---: |
| OpenSSL | CPACF `KIMD` | 4383.66 |
| OpenSSL | portable C | 273.91 |
| ZCrypt | CPACF `KIMD` | 4052.91 |
| ZCrypt | portable Go | 143.85 |

Hardware gain, OpenSSL: **16.0x**
Hardware gain, ZCrypt: **28.2x**

## SHA-512

| Implementation | Path | Throughput (MB/s) |
| --- | --- | ---: |
| OpenSSL | CPACF `KIMD` | 6752.29 |
| OpenSSL | portable C | 436.47 |
| ZCrypt | CPACF `KIMD` | 5067.97 |
| ZCrypt | portable Go | 212.65 |

Hardware gain, OpenSSL: **15.5x**
Hardware gain, ZCrypt: **23.8x**

## Reading the numbers

The two hardware columns agree because both runtimes end up in the same place.
On s390x `crypto/aes` calls `KM`/`KMC`/`KMCTR`/`KMA` and `crypto/sha256`
calls `KIMD`; OpenSSL's `aes-s390x.pl` and `sha512-s390x.pl` do the same.
The residual difference is per-call overhead, not instruction throughput:
OpenSSL reuses one long-lived context across a 3-second `speed` run, while
ZCrypt allocates per iteration and measures from the Go side, which includes
AEAD construction and the `cipher.AEAD` interface boundary.

The software columns are what the same machine does without the instructions,
and they are where the value of the hardware shows up. The ratio is the point:
on this host a single CPACF call does the work of dozens to hundreds of
portable iterations, and it does so without burning a general-purpose core.

Caveats worth stating plainly:

- These are single-threaded throughput numbers on a 2-core z/VM guest. CPACF
  throughput scales with cores, and the LPAR's crypto engines are shared with
  the rest of the machine.
- `OPENSSL_s390xcap="stfle:0:0:0:0"` masks the facility bits OpenSSL reads at
  start-up. It does not change the hardware; it only stops OpenSSL from
  selecting the accelerated paths. It is the closest thing to a clean A/B on
  the same CPU.
- The `purego` build tag changes which Go implementation runs, not what the CPU
  is capable of. Numbers move with kernel version, LPAR weight and cache state.

## Reproducing

```bash
scripts/compare-openssl.sh docs/benchmarks/hw-vs-sw-comparison.md
```

Override the knobs if the defaults are too slow or too noisy for your host:

```bash
OPENSSL_SECS=1 ZC_LARGE_N=50 scripts/compare-openssl.sh
```
