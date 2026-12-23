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
4. [x] Add and execute fail-closed crypto-agility policy tests. Explicit
   classical selection can no longer bypass `RequirePQC` or
   `RejectDowngrade`; unknown/legacy parameter names and KEM/signature kind
   mismatches cannot become verified merely from caller-supplied `KATPassed`.
6. [x] Measure native s390x resource use for the live capability probe with
   `/usr/bin/time -v`, retaining reproducible inputs, tool versions, and JSON
   output; provider/KAT measurements remain pending until a provider is
   available.

## Migration preflight view FIPS 205 checkpoint (2026-12-16)

- [x] Demand-first gate reviewed first: worktree clean, HEAD == origin/main,
  the last three commits serve the same migration-decision chain
  (provider evidence -> PKCS#11 token evidence -> preflight view). No provider
  sprint residue, no resource-matrix continuation, no uncommitted changes.
- [x] Work item: the preflight view was blind to the FIPS 205 SLH-DSA family
  even though the committed provider evidence lists all twelve sets and the
  matrix doc records them as deliberately-not-probed. An operator reading the
  view could not distinguish "SLH-DSA not applicable on this host" from
  "SLH-DSA listed by an active provider but not probed". Deliverable: twelve
  SLH-DSA rows in the same fail-closed per-path ladder as the ML sets.
- [x] Scope separation (deliberate): the hardware projection,
  `ProbeUsability` and the evp_test KAT plan stay on the FIPS 203/204 ML-only
  registry; only the preflight view gains the SLH family. An SLH row therefore
  shows exactly what the producers bound and never a borrowed state.
- [x] `pkg/pqc/preflight.go`: `preflightParameterSets()` (6 ML + 12 SLH in
  committed-evidence spelling); provider matching is case-insensitive;
  `tokenMechanismFor` maps SLH-DSA to `CKM_SLH_DSA` (OASIS PKCS#11 v3.2
  0x2e), strictly separate from `CKM_ML_DSA`, so ML-DSA token evidence can
  never lend a state to an SLH row. Pure correlation: zero new collection,
  zero probing, zero resource use.
- [x] Strict TDD: RED `undefined: preflightParameterSets` (13 preflight tests,
  6 new SLH tests) -> GREEN. Gates re-run independently: `gofmt -l` empty,
  `go vet ./...` clean, `go build ./...` clean, `git diff --check` clean,
  `go test ./pkg/pqc -count=1` and `-race` pass; full `go test ./... -count=1`
  green this run (the known `TestCompareAgainstOwnBaselineIsStable` flake
  under the orphan `probe4` load did not trigger; threshold unchanged and
  the observation remains open).
- [ ] EP11/CCA token paths remain `unavailable` (no assigned CEX card): the
  twelve SLH token rows report `CKM_SLH_DSA` unavailable honestly, matching
  the recorded Soft-token enumeration.
- [ ] 4 vCPU / 12 GB / 150 GB remains unproven; this change adds zero resource
  consumption.

## Migration preflight OID-name matching checkpoint (2026-12-17)

- [x] Demand-first gate reviewed first: the post-2026-12-16 commits
  (release CI workflow, CHECKSUMS, README, bench docs, .mailmap) audit as
  release-engineering and measurement-documentation work, not the
  migration-decision path; no resource matrix was continued and no blind
  commits were made on that line. The only open worktree item is the
  untracked zcrypt-daily-bin build artifact (not committed).
- [x] Work item: the preflight provider cell matched a single name field
  (a.Name) case-insensitively. The committed OpenSSL 4.1.1 evidence
  records the twelve SLH-DSA sets under their OID short names
  (id-slh-dsa-sha2-128s) with the standard FIPS 205 spelling only in the
  alias list, so against the real recorded evidence all twelve SLH rows
  reported unavailable - an operator would conclude the host lists no
  SLH-DSA while the provider advertises all twelve sets. The 2026-12-16
  report's "SLH advertised on this host" claim was based on a hand-built
  fixture and did not hold against the actual evidence file.
- [x] Minimal behavior: providerCell now matches the listing name, the
  canonical name and the alias list, case-insensitively
  (algorithmNamesMatch). The fail-closed ladder
  (unavailable -> advertised -> usable -> kat_pass), the token mechanism
  separation (CKM_SLH_DSA vs CKM_ML_DSA) and the software-only PQC
  hardware semantics are unchanged; a set with no recorded evidence stays
  unavailable (negative control retained).
- [x] Strict TDD: RED first - TestPreflightViewSLHAdvertisedFromOIDCcanonicalEvidence
  and TestPreflightViewSLHAdvertisedFromCommittedEvidenceFile (the latter
  loads docs/evidence/native-provider/native-openssl-4.1.1.json directly)
  failed with provider path "unavailable", want advertised; GREEN after the
  matching fix. Gates re-run independently: gofmt -l empty, go vet ./...
  clean, go build ./... clean, git diff --check clean,
  go test ./pkg/pqc -count=1 and -race pass, full go test ./... -count=1
  green this run (the known TestCompareAgainstOwnBaselineIsStable flake
  under shared-CPACF load did not trigger; the threshold is untouched and
  the observation remains open).
- [x] Commit 7cdb4ab, pushed clean-main -> main; GitHub API,
  git ls-remote and local HEAD all agree. CI: 6/6 check runs success.
- [ ] This change is pure in-memory name matching: zero new collection,
  zero probing, zero resource use. 4 vCPU / 12 GB / 150 GB remains
  unproven.

## Migration preflight CLI checkpoint (2026-12-19)

- [x] Demand-first gate reviewed first: worktree clean at 378162e, HEAD ==
  origin/main == GitHub API commit, no uncommitted changes, no provider-sprint
  residue, no resource-matrix continuation. A credential incident found during
  the preflight audit (the classic PAT captured into /root/.git-credentials by
  a repo-local credential.helper=store during the 2026-12-18 push) was handled
  separately: the helper config was removed, the store file shredded, targeted
  scans found no other copy, and the token (hash-identical to the Vault
  original) awaits rotation by the operator.
- [x] Work item: BuildPreflightView and SelectionCandidates had no CLI caller
  anywhere in the repository (grep-verified), so an operator with a collected
  capability inventory had no way to produce the per-parameter-set migration
  decision table; the two prior fixture-vs-evidence rework cycles both traced
  back to that missing entry point. Deliverable: the `preflight` subcommand
  turns a recorded inventory (or, on explicit opt-in, a fresh probe through the
  same collectInventory entry point) into the fail-closed decision table.
- [x] Minimal behavior: `pqc-capability preflight -inventory <file> [-json]
  [-token-kat <file>]` with mutually exclusive -inventory/-probe; exit 0 with
  the conclusion carried in the table (all-unavailable stays exit 0), exit 2
  for usage errors, unreadable files, undecodable JSON and positional
  arguments; token cells stay unavailable when the inventory records
  not_enumerated; hardware_bound stays false per the z/Architecture rule.
- [x] Strict TDD: RED first - six preflight command tests failed with
  `undefined: runPreflightCommand`; GREEN after the minimal subcommand. The
  acceptance tests load the committed real evidence directly:
  kat-binding-openssl-4.1.1.json yields 18 rows (6 ML kat_pass, 12 SLH
  advertised, token unavailable, hw false) and system-openssl-3.0.2.json is
  all-unavailable, and the CLI view must agree with the library view
  row-for-row. Gates re-run independently: gofmt -l empty, go vet ./... clean,
  go build ./... clean, git diff --check clean, go test ./pkg/pqc -count=1 and
  -race pass, full go test ./... -count=1 green this run (the known
  TestCompareAgainstOwnBaselineIsStable flake did not trigger; the threshold is
  untouched and the observation remains open).
- [x] End-to-end on ci17: built binary renders the operator table for both
  committed evidence files; the SLH rows read advertised/unavailable and the
  ML rows kat_pass/unavailable exactly as the evidence records.
- [ ] The default mode is read-file + in-memory projection: zero collection,
  zero probing, zero new processes. 4 vCPU / 12 GB / 150 GB remains unproven.

## Migration preflight token-KAT envelope checkpoint (2026-12-20)

- [x] Demand-first gate reviewed first: worktree clean at 22b060b, HEAD ==
  origin/main == GitHub API commit, no provider-sprint residue, no
  uncommitted changes, no resource-matrix continuation, credential files
  absent and the remote anonymous.
- [x] Defect found by audit, not by invention: executing the committed
  `preflight` entry point against the repository's own recorded evidence
  failed — `-token-kat pkg/pqc/testdata/ci17-pkcs11-kat-2026-12-14.json`
  exits 2 with `cannot unmarshal object into []PKCS11KATBinding`. The flag
  only decoded a bare binding array while the real recorded evidence is the
  2026-12-14 attestations/bindings envelope, so the token-layer KAT path
  delivered on 2026-12-19 never worked against any real evidence file.
- [x] Minimal fix (strict TDD, RED first against the committed real files):
  `decodeTokenKAT` re-derives the envelope attestations through the library's
  fail-closed `BindPKCS11KAT` rules against the capability captured in the
  same file, keeps bare-array input decodable for compatibility, and fails
  closed (exit 2) on any other shape. Bindings are evaluated against the
  same-run PKCS#11 capability: the 4.1.1 provider inventory (pkcs11
  not_enumerated) stays all-unavailable and never borrows another run's
  kat_pass.
- [x] End-to-end on ci17 with the built binary: the 2026-12-13 enumeration
  inventory plus the 2026-12-14 envelope now renders kat_pass token cells
  for ML-KEM-512/768/1024 and ML-DSA-44/65/87 with all twelve SLH-DSA rows
  unavailable — the real Soft-token migration decision this view exists to
  deliver (the OpenSSL column stays unavailable there because that capture
  ran under system OpenSSL 3.0.2, which lists no ML algorithms).
- [x] Gates re-run independently: gofmt -l empty, go vet clean, go build
  clean, git diff --check clean, go test ./pkg/pqc -count=1 and -race pass,
  full go test ./... -count=1 green this run (the known
  TestCompareAgainstOwnBaselineIsStable flake did not trigger; the threshold
  is unchanged and the observation open). CI on 33a8de5: 6/6 success.
- [ ] EP11/CCA token paths remain unavailable (no assigned CEX card).
- [ ] 4 vCPU / 12 GB / 150 GB remains unproven; this fix adds zero resource
  consumption (read-file + in-memory projection only).

## Live-collection environment checkpoint (2026-12-21)

- [x] Demand-first audit first: the queued candidate from 2026-12-20 was the
  unverified end-to-end `-probe` collection path. Executed the real entry
  point on ci17 instead of trusting tests: system OpenSSL (exit 0, all 18 rows
  honestly unavailable), isolated 3.5.10 OpenSSL (6 ML usable, 12 SLH
  advertised), full private-prefix token environment plus the committed
  token-KAT envelope (6 ML usable + kat_pass, 12 SLH rows, hardware_bound
  false everywhere, wall clock ~0.5 s, ~12 MB peak RSS). The collection code
  is correct: every weak state traced to a real, honest cause.
- [x] Real defect found and fixed at the documentation layer: the
  `pkcs11-ep11` regeneration recipe shipped a bare PATH export, but `pkcsconf`
  lives in the private `/opt/opencryptoki-dist/sbin` prefix and loads
  libraries from `/opt/opencryptoki-dist/lib`. Verified both directions live:
  the recipe as written yields `not_enumerated` / 0 mechanisms (contradicting
  the committed recording), the completed recipe reproduces
  `ci17-pkcs11-ep11-2026-12-13.json` exactly (enumerated_list, 175 mechanisms,
  slot_count 1). Same failure mode as the 2026-12-20 token-KAT defect:
  evidence consumers must be verified against the repository's real evidence.
- [x] `docs/pkcs11-ep11-evidence.md` records the completed recipe and states
  that the environment is part of it; `docs/pqc-capability-schema.md` gains a
  "Live collection (`-probe`)" section documenting both environment halves and
  the honest weaker states observed without them (system `pkeyutl` lacks
  `-encap`; `pkcs11` `not_enumerated`). Docs-only change: no code, no tests,
  no collection; `git diff --check`, gofmt, build, and the cmd/pkg test
  packages re-run clean.
- [ ] EP11/CCA token paths remain unavailable (no assigned CEX card).
- [ ] 4 vCPU / 12 GB / 150 GB remains unproven; this checkpoint adds zero
  resource consumption (two doc files only; the audits re-ran existing
  collection entry points once each, seconds-scale, no new persistent state).

## Backend-version qualification checkpoint (2026-12-22)

- [x] Demand-first gate audited first: HEAD `3534113` (clean-main), worktree
  clean, HEAD == origin/main, no provider-sprint residue, zero uncommitted
  state. The work item serves the gate's migration-decision path directly: an
  operator deciding whether this host can carry the openCryptoki Soft-token
  PQC path must know which library version the kat_pass conclusion describes.
- [x] Upstream evidence verified first-hand (GitHub API, 2026-12-22): issue
  #1002 (wrong-length ML-DSA/ML-KEM keys accepted by C_CreateObject, failing
  late at C_Verify with CKR_FUNCTION_FAILED, violating PKCS#11 5.15.2) is
  fixed on master by c0c5b89d (COMMON length validation) + edd72b19/65649df5
  (SOFT import validation) + testcase 999d2d64, but NO release carries the
  fix: v3.28.0 (2026-11-04) and v3.27.0 both predate the 2026-11-19..25
  commits, and master configure.ac still reads 3.28.0. Verified on ci17:
  the installed 3.27.0 source tree and PKCS11_SW.so carry no validation
  (strings scan 0 hits).
- [x] Smallest user-facing behavior: the token KAT binding carries the
  backend version through the attestation (`backend_version`) and a
  kat_pass reason on a release version predating the master fix states the
  #1002 qualification explicitly
  ("backend opencryptoki-3.27.0: kat_pass is qualified by upstream issue
  #1002 (fixed on master only; releases through v3.28.0 lack the fix)").
  A binding without a recorded version keeps the count-only reason; the
  view never invents a version. End-to-end verified against the committed
  evidence: preflight -inventory ... -token-kat ... renders the qualified
  reason on all six ML rows.
- [x] Strict TDD: RED first (unknown field BackendVersion; then the view
  dropped the qualification), GREEN minimal implementation in
  pkg/pqc/pkcs11_kat.go (field passthrough + backendVersionQualification +
  exact-release predicate) and pkg/pqc/preflight.go (tokenKATReason
  prefers the binding reason, derives the qualification for decoded
  recordings whose Reason is empty). Recorded ci17 KAT envelope gains the
  recorded backend_version (4 inserted lines, JSON re-validated).
  Gates re-run independently: go build, go vet, gofmt clean, git diff
  --check clean, full go test ./... -count=1 green, race on pkg/pqc and
  cmd/pqc-capability green.
- [x] Upstream contribution policy read before any target decision
  (CONTRIBUTING.md): DCO Signed-off-by is human-only and this session is
  unattended, so no code PR today; a maintainer-ready release-visibility
  issue draft (no DCO needed) is prepared at
  /root/zcrypt-daily/upstream-issue-draft-20261222.md for operator review.
- [ ] EP11/CCA token paths remain unavailable (no assigned CEX card).
- [ ] 4 vCPU / 12 GB / 150 GB remains unproven; this change is in-memory
  string plumbing over already-committed evidence: zero collection, zero
  probing, no new persistent state, no capacity implication.

## Token KAT runtime-prerequisite checkpoint (2026-12-23)

- [x] Demand-first gate audited first: HEAD `ba0736d`, worktree clean, HEAD ==
  origin/main, no provider-sprint residue, zero uncommitted state. The prior
  backend-version qualification (2026-12-22) audits as serving the
  migration-decision path, not resource filling.
- [x] Work item: the recorded ci17 Soft-token KAT envelope carries its runtime
  at the top level (`token.openssl_version: 3.5.10`), and the release notes
  state that the openCryptoki Soft token's ML-KEM/ML-DSA requires OpenSSL
  3.5+ or the OQS provider - but `decodeTokenKAT` only read the
  attestations/bindings/pkcs11 sections, so the decision table's token `kat_pass`
  reason showed the library-version qualification alone and presented a
  conditional conclusion as unconditional. An operator deploying the same
  library against a runtime older than 3.5 would not find ML-KEM/ML-DSA
  working, and the table did not say why.
- [x] Minimal behavior: `PKCS11KATAttestation`/`PKCS11KATBinding` gain a
  `runtime_openssl` field; `decodeTokenKAT` propagates the envelope's
  `token.openssl_version` onto the derived bindings; `tokenKATReason` appends
  the runtime prerequisite line to the kat_pass reason. A record without a
  recorded runtime keeps its existing reason lines (no invented prerequisite).
- [x] Strict TDD: RED first (unknown field `RuntimeOpenSSL`; then the
  envelope-driven view lacked the prerequisite text), GREEN minimal
  implementation. Acceptance tests load the committed real evidence
  (`ci17-pkcs11-kat-2026-12-14.json` + `pkcs11-softtoken-enumeration-20261213.json`)
  and assert all six ML token reasons carry both the #1002 qualification and
  the `runtime openssl 3.5.10` prerequisite; the no-runtime negative test
  asserts no invented line.
- [x] End-to-end on ci17 with the built binary: the real `preflight` entry
  point renders the qualified reason on all six ML rows; the twelve SLH rows
  stay unavailable and the provider column stays unavailable on that
  enumeration-only inventory, exactly as the evidence records.
- [x] Gates re-run independently: gofmt -l empty, go vet clean, go build
  clean, git diff --check clean, full `go test ./... -count=1` (the known
  `TestCompareAgainstOwnBaselineIsStable` performance-gate failure under the
  orphan `probe4` load is retained unchanged; threshold untouched), race on
  pkg/pqc and cmd/pqc-capability green.
- [ ] EP11/CCA token paths remain unavailable (no assigned CEX card).
- [ ] 4 vCPU / 12 GB / 150 GB remains unproven; this change is in-memory JSON
  decoding plus string rendering over already-committed evidence: zero
  collection, zero probing, no new persistent state, no capacity implication.

## Ordered work queue

3. [x] Add a fail-closed KAT harness and execute pinned external FIPS 203/
   FIPS 204 ACVP comparisons through isolated Cloudflare CIRCL v1.6.5 on
   native s390x using a checksum-verified, user-directory Go 1.25.14 toolchain.
   The main module remains standard-library-only. ML-KEM 512/768/1024
   keyGen+encapDecap and ML-DSA 44/65/87 keyGen+sigGen+sigVer passed exact
   expected-result comparison. Source `HEAD`, corpora, license, toolchain, and
   complete outputs are pinned; this is software evidence, not OpenSSL-provider,
   PKCS#11, CPACF-PQC, or FIPS-module certification.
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
8. [x] Add auditable CPACF/MSA evidence tables from `facilities`, `/proc/crypto`,
   and verified hardware-driver selection; include software-baseline controls.
   Shipped as the inventory `hardware` section: the verdict for each measured
   primitive comes from the driver the kernel elected, not from a driver merely
   existing, and the six ML-KEM/ML-DSA sets are reported `software_only` with a
   stated reason. Baseline control via `OPENSSL_s390xcap=stfle:0:0:0:0`
   measured 91.4x at 16 KiB on AES-256-GCM. Fixing this also corrected the
   interesting-algorithm list, which had named the CRC driver (`crc32-vx`)
   instead of the kernel algorithm (`crc32c`).
9. [x] Add provider compatibility and negative downgrade integration tests
   for the classical fallback boundary. Delivered as
   `SelectionCandidates` (pkg/pqc/selection_projection.go): the pure
   projection from a real capability Inventory to the candidates
   Select/SelectRequested consume, previously only ever exercised on
   hand-built fixtures. Fail-closed ladder derived from the evidence:
   listed-on-active-provider -> advertised, usability record -> usable,
   kat_pass binding with backend `openssl-official-evp_test` -> kat_pass;
   software backends (recorded CIRCL) and kat_ignored never promote,
   inactive providers contribute nothing, repeated listings merge to the
   strongest state, OID-canonical spellings collapse onto the registry
   name via the 2026-12-17 algorithmNamesMatch fix. Integration tests run
   against the committed real evidence: kat-binding-openssl-4.1.1.json
   projects 18 candidates (6 ML kat_pass, 12 SLH advertised) and selects a
   verified ML set; system-openssl-3.0.2.json projects empty and fails
   closed under RequirePQC and classical fallback. The AF_ALG boundary is
   covered by the same fail-closed rule: the committed inventories carry no
   AF_ALG interface entry, so an unlisted interface contributes no
   candidate and cannot soften the downgrade boundary. (2026-12-18)
10. [x] Produce a native s390x build/test/resource matrix covering pinned
    CIRCL v1.6.5 FIPS 203/204 ACVP workloads, classical exact-vector tests,
    AF_ALG, controlled cache growth, worker=1/2 execution, verified git source
    revisions, and checksummed artifacts. The current measurements are
    explicitly insufficient to justify 12 GB RAM or 150 GB disk;
    provider/compiler matrix and retention growth remain work.
11. [ ] Prepare one real upstream contribution or maintainer-ready issue/patch
    for a verified provider, PKCS#11, or s390x crypto compatibility gap. If no
    contribution target passes its policy and technical gates, record the exact
    blocker instead of opening a low-quality PR.
12. [x] Assemble the first reproducible security artifact set: versioned plans,
    tool/source revisions, raw JSON reports, complete-output hashes, per-file
    corpus hashes, and a credential-free evidence index. Refresh it after each
    future provider/compiler matrix; this is not the final evidence freeze.
13. [ ] Freeze the 4 vCPU / 12 GB RAM / 150 GB disk application evidence pack,
    mapping each requested resource to measured build/test/cache/artifact use.
14. [x] Bind provider-executed official PQC vectors into the inventory state (`kat[]`) with
   fail-closed promotion and an explicit `kat_ignored` state for non-provider backends.


## Provider sprint evidence (2026-12-10)

- [x] Build the official OpenSSL 3.5.10 LTS patch release from the published tarball (`809c7302...ca03`) with a signature-checked private GNU Make 4.4.1 bootstrap; all prefix, modules, and configuration remain under `/root/ci17-crypto-workloads/native-openssl`.
- [x] Replace provider discovery's fail-open parsing with timeout/error propagation and independent canonical-name, alias, provider-ID, and algorithm records. The OpenSSL 3.5.10 default provider is accepted as a valid PQC provider; `version`/`status` metadata is not mistaken for a provider or algorithm.
- [x] Execute official OpenSSL `evp_test` ML-KEM and ML-DSA ACVP-derived files through strict TAP evidence.
- [x] Measure `usable`, not only `advertised`: a bounded ML-KEM encapsulation/decapsulation and ML-DSA sign/verify round trip promotes a parameter set to `usable` only on success, with system OpenSSL 3.0.2 as the unchanged negative control. The schema separates terminal TAP test count from official vector count and rejects bailout, missing/zero plan, invalid, all-skip, truncated, and exit-zero failure output.
- [x] Bind provider matrix inputs to SHA-256 checksums and reject dirty git trees and symlinked input files. Preserve raw streams only as hashes; stored evidence is redacted.
- [x] Bind official vector execution into the capability inventory (`-kat-plan`). Coverage is derived from the checksum-pinned fixture text, a parameter set reaches `kat_pass` only when the vectors ran on the provider under test and the set was already `usable`, and any non-provider backend (CIRCL software ACVP) is `kat_ignored`. ci17 evidence: 6/6 `kat_pass` on isolated OpenSSL 3.5.10; system 3.0.2 promotes nothing even though the same vectors executed.
- [ ] Resource evidence is still insufficient by itself for 12 GB RAM or 150 GB disk. The current one/two-worker native provider runs are bounded measurements on 2 vCPU/4 GB; capacity claims remain a measured plan, not a conclusion.

## Hardware-binding evidence (2026-12-12)

- [x] Surface hardware binding as a first-class inventory section with its own vocabulary, so a provider/vector result is never read as silicon support: `hardware.classical[]` (verdict from the `/proc/crypto` driver election, with priority and alternatives), `hardware.pqc[]` (always `software_only`, with the CPACF instruction-set reason), and `hardware.cpacf` (MSA ladder from the `facilities` line).
- [x] ci17 measurement: MSA-12 from the `facilities` line alone (bit 86), MSA-13
  once the CPACF `KMA` Query is consulted (function code 127, Query
  Authentication Information; MSA-13 has no facility bit), 30/47 kernel algorithms hardware-dispatched, 14 classical layers `hardware_bound` (13 CPACF + `crc32c` on the vector facility), 6/6 PQC parameter sets `software_only`, 0 promoted.
- [x] Software-baseline control with `OPENSSL_s390xcap=stfle:0:0:0:0`: AES-256-GCM 12,656,573 kB/s vs 138,537 kB/s at 16 KiB blocks (91.4x), same 18.00 s wall, 7.3 MiB peak RSS. Recorded in `docs/evidence/native-provider/hardware-binding-openssl-3.5.10.json` and the baseline-control files under the workload tree.
- [x] Fixed the interesting-algorithm list to name the kernel algorithm `crc32c` rather than its driver `crc32-vx`, which had produced a phantom `unavailable` layer.
- [ ] This section does not change the capacity picture: the full inventory run costs 0.25-2 s wall and ~6.6 MiB peak RSS. 4 vCPU / 12 GB / 150 GB remain unproven.

## 2026-12-25 application-readiness deadline

The development and evidence package must be frozen by 2026-12-24 23:59 CST;
2026-12-25 is reserved for final review and application preparation. Work is
now an immediate core sprint rather than a one-item-per-day queue. Skip already
completed items and continue, in risk order, with:

- auditable CPACF/MSA and `/proc/crypto` hardware-path evidence plus a valid
  software-baseline control;
- AF_ALG/provider boundary and downgrade integration tests;
- an upstream target only after its contribution, DCO, architecture, test, and
  packaging requirements are verified;
- real provider/compiler/version matrix runs and retained-data growth
  measurements needed to test the 4 vCPU / 12 GB / 150 GB capacity plan;
- final artifact refresh, negative-test rerun, clean-history verification, and
  evidence freeze by 2026-12-24.

No work waits for an assigned calendar date. Do not fabricate utilization when
measured workloads remain below requested capacity.

Hard rules: use the current ci17 HEAD, do not modify ci15 or infrastructure,
do not claim a provider/token/mechanism is usable from names or device
visibility, and do not claim IBM approval.


## OpenSSL 4.0.4 second-series checkpoint (2026-12-12)

- [x] Verify official 4.0.4 release, security advisory, support lifecycle, tag/commit, and published tarball SHA-256; build isolated on ci17 with `-j1` and private prefix.
- [x] Run OpenSSL 4.0.4 default-provider discovery, real usability probes, and checksum-pinned official ML-KEM/ML-DSA `evp_test` vectors. All seven recipe jobs pass; exact vectors/resources are recorded in `docs/evidence/native-provider/openssl-4.0.4-provenance.json` and `docs/evidence/crypto-matrix/20261212T-openssl-4.0.4-provider-w1/`.
- [ ] Continue collecting repeatable concurrent multi-version/sanitizer and retention-growth measurements before claiming requested capacity.


## OpenSSL 4.1.1 current-stable checkpoint (2026-12-12)

- [x] Checked the official Downloads/lifecycle pages and 2026-12-01 security advisory; built the latest 4.1 patch release 4.1.1 from its SHA-256-verified source tarball, privately with Make 4.4.1 and `-j1`.
- [x] Verified a real active default provider, six usable ML-KEM/ML-DSA sets, seven checksum-bound upstream `evp_test` jobs / 762 vectors, and six provider-bound `kat_pass` results. Ran official codec/ML-DSA recipes and a separate functional negative probe for altered signatures, modified/truncated ciphertext, and malformed public-key length.
- [x] Kept all builds isolated from system OpenSSL, libcrypto, and `/etc/ssl`; current native-openssl workload tree is ~3.21 GB with >8 GiB free disk remaining. No services/probe4 were changed; build concurrency remained one.
- [ ] Capacity evidence still does not prove a 4 vCPU / 12 GiB / 150 GB allocation. The one-worker OpenSSL builds and provider runs are real evidence, not a request-size proof; collect representative core CI workloads and longitudinal retained-run growth without padding or artificial load.
- [ ] Root `go test ./... -count=1` passes on the recorded HEAD, but `./scripts/check-regression.sh --strict` currently fails four existing baseline performance metrics beyond the unchanged 20% threshold. Preserve and investigate; do not alter threshold or claim all gates green.

## PKCS#11 Soft token checkpoint (2026-12-13)

- [x] Built openCryptoki v3.27.0 (tarball SHA-256 pinned) in a private prefix
  on ci17 against the isolated OpenSSL 3.5.10 build; ICA/EP11 tokens
  auto-disabled because libica headers are absent (host capability fact).
- [x] Real mechanism enumeration via `pkcsconf` on the live Soft token:
  `enumerated_list`, 175 mechanisms, **20 PQC mechanisms** (PKCS#11 v3.2
  CKM_ML_KEM/ML_DSA sets, hash-ML-DSA set, IBM vendor sets), `slot_count: 1`.
- [x] Usable-layer probe through the token: `p11sak` generated real ML-KEM-768,
  ML-DSA-65 and ML-DSA-44 key pairs. This is software-token evidence for the
  migration decision (Soft token ML-KEM/ML-DSA requires OpenSSL 3.5+), not
  CCA/EP11/hardware evidence.
- [x] Fixed a real parser defect found only by this live run: `parseSlotCount`
  expected `Slot #N` for `pkcsconf -t` but the output is `Token #N Info:`;
  the new `TestParseSlotCountPKCSConfTokenFormat` (TDD RED first) now pins the
  pkcsconf branch. Evidence recordings: `pkg/pqc/testdata/ci17-pkcs11-ep11-2026-12-13.json`,
  `docs/evidence/native-provider/pkcs11-softtoken-enumeration-20261213.json`,
  `docs/evidence/native-provider/pkcs11-usable-probe-p11sak-20261213.txt`.
- [ ] EP11 token layer and CCA token layer remain `unavailable` on this guest
  (no assigned CEX card); the token-level migration preflight is complete only
  for the Soft path.
- [ ] 4 vCPU / 12 GB / 150 GB remains unproven: the Soft-token build (2:46
  wall, 139 MB peak RSS) and enumeration runs are real usage but far below
  the requested allocation; no capacity work was added.

## PKCS#11 Soft token KAT checkpoint (2026-12-14)

- [x] Token-layer **kat_tested** layer produced: the openCryptoki v3.27.0
  release's own `ml_kem_tests` / `ml_dsa_tests` runners (built natively on
  s390x; single-TU framework, linked directly against `p11util.o` +
  `mechtable.o`) executed the shipped KAT vector tables against the live
  Soft token on slot 3 — **ML-KEM 90/90 assertions, ML-DSA 177/177
  assertions passed, 0 failures, 0 errors** (6 vendor-runner skips for
  multi-part sign, recorded as skips). Coverage: ML-KEM-512/768/1024,
  ML-DSA-44/65/87 (pure and SHA-512-prehash). ML-DSA KAT compares token
  signatures against expected bytes with `memcmp`; the ML-KEM import +
  KEM round trip proves the seed-derived private key pairs with the
  official vector's public key.
- [x] Binding rules implemented TDD-first in `pkg/pqc/pkcs11_kat.go`
  (`ParseOpenCryptokiKATSummary`, `BindPKCS11KAT`): `kat_pass` requires the
  openCryptoki testcase-runner backend, a registered and advertised
  mechanism, a named token, a passed runner status, executed tests, and
  zero failures/errors; software KAT backends are `kat_ignored` for the
  token layer (the two layers never borrow each other's evidence).
  Recorded attestations and bindings in
  `pkg/pqc/testdata/ci17-pkcs11-kat-2026-12-14.json`; a recording regression
  test re-derives the bindings and requires them to match.
- [x] Evidence: raw runner outputs in
  `docs/evidence/native-provider/pkcs11-kat-testcases-mlkem-20261214.txt`
  and `pkcs11-kat-testcases-mldsa-20261214.txt` (SHA-256 in
  `SHA256SUMS`); docs updated (`docs/pkcs11-ep11-evidence.md`,
  `docs/native-provider-matrix.md`).
- [x] Soft token restored and re-verified on 2026-12-14 after the daemon
  was restarted with `LD_LIBRARY_PATH=/opt/opencryptoki-dist/lib` (the
  private OpenSSL 3.5.10 libcrypto; the system 3.0.2 lacks the
  `OPENSSL_3.4.0` symbols the token binaries require). Token data, sockets
  and system OpenSSL were untouched.
- [ ] EP11 token layer and CCA token layer remain `unavailable` on this
  guest (no assigned CEX card); the Soft path is now
  advertised/usable/kat_tested, which is software-token evidence only.
- [ ] 4 vCPU / 12 GB / 150 GB still unproven: the testcase runs are
  second-scale with negligible memory; no capacity work was added.

## Migration preflight view checkpoint (2026-12-15)

- [x] Demand-first gate written (`workitem` in the daily state dir): the six
  evidence layers had independent producers but no correlating decision view —
  the deliverable the gate file itself names for an operator deciding whether a
  concrete host can carry the OpenSSL/openCryptoki PQC migration path.
- [x] `pkg/pqc/preflight.go`: `BuildPreflightView` correlates the provider
  inventory, token capability, and official-testcase KAT bindings into a
  per-parameter-set × per-path decision table (10 tests, strict TDD; provider
  ladder unavailable→advertised→usable→kat_pass is fail-closed, KAT can never
  skip the usable step; token path accepts only the openCryptoki testcase
  backend, software ACVP never promotes a token; PQC `hardware_bound` is
  impossible in the view and a misprojected claim is overridden, since
  z/Architecture defines no PQC instruction). No new collection, no probing,
  no resource use: pure correlation of already-bound evidence.
- [ ] Full-suite `go test ./... -count=1` still shows the known
  `TestCompareAgainstOwnBaselineIsStable` performance-gate flake under
  contention from the orphan `probe4` process (2 vCPU host, probe4 at ~97%
  CPU since 2026-12-01): self-comparison failed at -65.0% on sha256.1mib with
  load 1.79, passed at -10.2% with the same code when re-measured. Recorded as
  observation; the threshold is unchanged and the failure is not hidden.
- [ ] EP11/CCA token paths remain `unavailable` (no assigned CEX card:
  `lszcrypt` finds no devices). The view reports that honestly instead of
  borrowing Soft-token evidence.
- [ ] 4 vCPU / 12 GB / 150 GB remains unproven; the view adds no resource
  consumption.
