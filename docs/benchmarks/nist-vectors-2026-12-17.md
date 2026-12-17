# NIST known-answer vectors — 2026-12-17

Verbatim output of the repository's own vector path on the reference host. No
vector was added, removed or re-derived for this page; the command below is the
whole procedure.

```
$ ./zcrypt -verify
NIST SHA-256 and SHA-512 verification passed on Big-Endian (MSB).
NIST AES-256-GCM verification passed: 4/4 vectors bit-exact.
NIST SP 800-38A verification passed: 8/8 vectors bit-exact (ECB/CBC/CTR).
NIST SHA-3 verification passed: 11/11 vectors bit-exact (224/256/384/512).
NIST AES-XTS verification passed: 12/12 vectors bit-exact (IEEE 1619, CTS included).
NIST SHAKE verification passed: 9/9 vectors bit-exact (SHAKE128/256, incl. 200-byte squeeze).
SP 800-38D GHASH verification passed: 8/8 standalone vectors bit-exact.
SP 800-38D GCM non-96-bit-IV verification passed: 2/2 vectors bit-exact (J0 via GHASH).
SP 800-38D GCM 96-bit-IV regression passed: 4/4 vectors bit-exact through GCMSealWithIV.
```

**Result: 58/58 counted vectors pass, 9/9 suites pass.** The SHA-2 line is a
boolean pass/fail over the SHA-256 and SHA-512 digests rather than a numbered
suite, so it contributes to the "9/9 suites" and not to the vector count:

| Suite | Vectors | Result |
| --- | ---: | --- |
| AES-256-GCM (seal, open, tag tamper) | 4 | 4/4 |
| SP 800-38A (ECB/CBC/CTR) | 8 | 8/8 |
| SHA-3 (224/256/384/512) | 11 | 11/11 |
| AES-XTS (IEEE 1619, CTS included) | 12 | 12/12 |
| SHAKE128 / SHAKE256 | 9 | 9/9 |
| SP 800-38D GHASH | 8 | 8/8 |
| SP 800-38D GCM, non-96-bit IV | 2 | 2/2 |
| SP 800-38D GCM, 96-bit IV regression | 4 | 4/4 |
| **Total** | **58** | **58/58** |

## Host

| Property | Value |
| --- | --- |
| System | IBM z17, machine type `9175`, model `ME1` (z/VM 7.3.0 guest) |
| CPUs | 2 configured of 208 |
| OS / kernel | Ubuntu 22.04.1 LTS, `5.15.0-56-generic` |
| Toolchain | `go1.23.2 linux/s390x` |
| CPACF | MSA-13 (STFLE bit 86 = MSA-12; `KMA` Query function code 127 = MSA-13) |
| Binary | built from this tree at commit `HEAD`, `CGO_ENABLED=0`, static |

## Reproduce

```bash
go build -o zcrypt .
./zcrypt -verify
```

The vectors are Go tables compiled into the binary (`pkg/cipher/aes.go`,
`gcm.go`, `ghash.go`, `sha3.go`, `shake.go`, `xts.go`, `aes_modes.go`) rather
than files read at run time, so the run has no external input and no network
dependency. Exit status is non-zero on any mismatch, which is why CI can gate on
it.