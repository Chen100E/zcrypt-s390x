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

## Soft token real enumeration (2026-12-13)

An openCryptoki **v3.27.0** Soft token was built on this guest in a private
prefix (`/opt/opencryptoki-dist`, source tarball `v3.27.0`, SHA-256
`425611e6b031c7a81fc72f82187498de827af708bbc0c8e2d31e52ca566871c6`) against
the isolated OpenSSL **3.5.10** build (`--with-openssl`, headers and
libcrypto from `/root/ci17-crypto-workloads/native-openssl/src/openssl-3.5.10`).
The token, slot daemon (`pkcsslotd`) and tools run entirely inside the private
prefix; the system OpenSSL 3.0.2 and system crypto setup were not changed.
The ICA and EP11 tokens were auto-disabled by configure because `ica_api.h` is
absent; the CCA token builds but requires CCA host services that this guest
does not have. These facts are the host's build capabilities, not claims about
hardware.

The `pkcsconf -t` / `pkcsconf -m` recordings in
`pkg/pqc/testdata/ci17-pkcs11-ep11-2026-12-13.json` show:

- `enumeration_state: enumerated_list`, tool `pkcsconf`, **175 mechanisms**.
- **20 PQC mechanisms**: the PKCS#11 v3.2 set `CKM_ML_KEM_KEY_PAIR_GEN`,
  `CKM_ML_KEM`, `CKM_ML_DSA_KEY_PAIR_GEN`, `CKM_ML_DSA` plus the
  PKCS#11 v3.2 hash-ML-DSA set (`CKM_HASH_ML_DSA*`, 10 entries) and the IBM
  vendor set `CKM_IBM_ML_KEM*` / `CKM_IBM_ML_DSA*`.
- `slot_count: 1` (Soft token, label `preflight-ci17`, model Soft, firmware
  3.5, flags include `USER_PIN_INITIALIZED | TOKEN_INITIALIZED`).
- EP11 remains `unavailable`: the AP bus and `/dev/z90crypt` are visible, but
  no online CEX card is assigned, so the Soft-token result is **not** EP11 or
  CCA hardware evidence.

The six-state vocabulary keeps the layers distinct: the mechanism list is
**advertised** by the token; the usable-layer probe below is **usable**
evidence. The token is software (Soft model); it is not `hardware_bound`, and
CIRCL software ACVP KATs are neither provider nor hardware evidence.

### Usable-layer probe

`p11sak` (shipped with openCryptoki v3.27.0) generated real key pairs through
the token on slot 3; raw output is stored in
`docs/evidence/native-provider/pkcs11-usable-probe-p11sak-20261213.txt`:

- `ml-kem 768`: key pair generated successfully.
- `ml-dsa 65`: key pair generated successfully.
- `ml-dsa 44`: key pair generated successfully.

These runs prove the token can execute ML-KEM/ML-DSA key generation with
OpenSSL 3.5.10, which is exactly the migration decision the release notes
describe (Soft token ML-KEM/ML-DSA requires OpenSSL 3.5+ or the OQS provider).
They are software-token evidence; they do not certify CCA v8.4+ or EP11
host-library v4.2+ / CEX8P firmware paths, which remain `unavailable` here.
