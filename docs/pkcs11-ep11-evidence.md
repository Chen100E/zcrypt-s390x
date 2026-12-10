# ci17 openCryptoki, PKCS#11, EP11 and CEX evidence

Captured on `linuxone` (`s390x`) at `2026-12-10T04:09:22Z`. The unedited,
machine-readable command recording is
`pkg/pqc/testdata/ci17-pkcs11-ep11-2026-12-10.json`; regenerate it with:

    export PATH=/opt/go/bin:$PATH
    go run ./cmd/pkcs11-ep11-capability \
      > pkg/pqc/testdata/ci17-pkcs11-ep11-$(date -u +%F).json

The recording stores every command, combined output and exit code. Derived
fields are fail-closed and use three distinct mechanism states:

- `not_enumerated`: no tool was available, or the query failed. An empty
  `mechanisms` array is not a statement that the token supports no mechanisms.
- `enumerated_empty`: the query succeeded and returned no `CKM_*` identifiers.
- `enumerated_list`: the query succeeded and the listed identifiers are in
  `mechanisms`.

## Result on this guest

Only the `libp11-kit0` runtime package is installed. No openCryptoki/EP11 module
was found by `ldconfig` or under `/usr`, `/lib`, `/opt`, or `/etc`;
`/etc/opencryptoki`, `/var/lib/opencryptoki`, and `pkcsslotd.service` do not
exist. `pkcs11-tool`, `p11tool`, and `pkcsconf` are absent, so both slot and
mechanism counts are unavailable. The commands fail with exit 127 when invoked
from the shell. The structured result is therefore `not_enumerated`, slot count
`null`, empty mechanisms with an explicit unavailable reason, not
`enumerated_empty`.

`/dev/z90crypt` is visible as character device major 10, minor 120, and the AP
bus exists. However, `/sys/bus/ap/devices` contains no cards,
`/sys/bus/ap/ap_functions` is absent, and `lszcrypt` reports `No crypto card
devices found.` The `zcrypt` kernel module and `*-s390` entries in
`/proc/crypto` prove only kernel/CPACF paths; they do not prove an EP11 token or
PQC mechanism. CEX generation and firmware are unable to determine on this
guest because no AP card is assigned. `zkey`, `icainfo`, `ap_scan`, and
`lscex` are also absent.

Conclusion: EP11 availability is false. Device-node visibility is not promoted
to token, slot, mechanism, operation, or KAT evidence.

## Exact hardware evidence required

A future positive claim requires all of the following, captured together:

1. An assigned online CEX adapter visible in `lszcrypt` and
   `/sys/bus/ap/devices/card*/{type,online,request_count}`. The type must identify
   an EP11-mode adapter (for example `CEX7P` or `CEX8P`, or a later supported
   generation), not merely a CCA accelerator/coprocessor. Generation alone is
   insufficient.
2. Adapter, EP11 firmware and host-library versions that IBM documents as
   supporting the requested algorithms. Preserve `lszcrypt`/`lszcrypt -V` and
   the platform-provided EP11 diagnostics. If firmware cannot be read with the
   installed tools or guest permissions, record `unable to determine`; do not
   infer it from `/dev/z90crypt`.
3. A loaded openCryptoki EP11 token/module and a running slot daemon. Preserve
   package versions, module path, token path, `systemctl status pkcsslotd`, and
   successful slot output from `pkcs11-tool -L`, `p11tool --list-tokens`, or
   `pkcsconf -t`.
4. A successful mechanism query from that exact slot. It must expose the
   algorithm requested by policy, such as the applicable standardized
   `CKM_ML_KEM`/`CKM_ML_DSA` identifier or IBM EP11 identifiers such as
   `CKM_IBM_KYBER`/`CKM_IBM_DILITHIUM`. Names depend on the approved stack and
   firmware; a similarly named library file is not evidence.
5. A real operation and KAT through that slot before the mechanism can be
   promoted from enumerated to usable or `kat_pass`. Enumeration alone does not
   prove operation support.

After hardware and the approved packages are assigned, rerun the same
`go run ./cmd/pkcs11-ep11-capability` command without changing the parser. Keep
the resulting raw JSON and run `go test ./pkg/pqc -count=1`. A PQC request is
rejected unless enumeration succeeded and the exact requested mechanism appears
in the list.
