package pqc

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// KATBackendOpenCryptokiTestcases is the only backend whose results may bind a
// PKCS#11 token's capability state. It names the openCryptoki release's own
// testcase runners (ml_kem_tests, ml_dsa_tests) executing the release's KAT
// vector tables against the token itself: the vectors run on the very token
// whose state is being decided. Any other backend (the OpenSSL provider
// evp_test runner, a software ACVP implementation, a checksum fetch) describes
// a different implementation and must never raise a token's state.
const KATBackendOpenCryptokiTestcases = "opencryptoki-official-testcases"

// tokenKATMechanisms are the registered PKCS#11 v3.2 standard PQC mechanisms
// whose KAT state the migration preflight decides. Key-pair-generation,
// hash-ML-DSA and vendor (CKM_IBM_*) mechanisms are not KAT-bound by the
// release testcase runner and never reach KATPassed through it.
var tokenKATMechanisms = map[string]bool{
	"CKM_ML_KEM": true,
	"CKM_ML_DSA": true,
}

// PKCS11KATAttestation is one openCryptoki testcase-runner result projected
// onto the PKCS#11 token layer.
type PKCS11KATAttestation struct {
	Mechanisms     []string `json:"mechanisms"`
	TokenLabel     string   `json:"token_label"`
	SlotID         *uint    `json:"slot_id,omitempty"`
	Backend        string   `json:"backend"`
	BackendVersion string   `json:"backend_version,omitempty"`
	RuntimeOpenSSL string   `json:"runtime_openssl,omitempty"`
	RunnerStatus   string   `json:"runner_status"`
	Executed       int      `json:"executed"`
	Passed         int      `json:"passed"`
	Failed         int      `json:"failed"`
	Skipped        int      `json:"skipped"`
	Errors         int      `json:"errors"`
	Total          int      `json:"total"`
	Variants       []string `json:"variants,omitempty"`
	EvidenceSHA256 string   `json:"evidence_sha256,omitempty"`
}

// PKCS11KATBinding is the auditable outcome for one token mechanism.
type PKCS11KATBinding struct {
	Mechanism      string   `json:"mechanism"`
	State          State    `json:"state"`
	Reason         string   `json:"reason,omitempty"`
	Backend        string   `json:"backend,omitempty"`
	BackendVersion string   `json:"backend_version,omitempty"`
	RuntimeOpenSSL string   `json:"runtime_openssl,omitempty"`
	Executed       int      `json:"executed,omitempty"`
	Passed         int      `json:"passed,omitempty"`
	Failed         int      `json:"failed,omitempty"`
	Skipped        int      `json:"skipped,omitempty"`
	Errors         int      `json:"errors,omitempty"`
	Evidence       []string `json:"evidence,omitempty"`
}

var (
	katSummaryRe = regexp.MustCompile(`Total=(\d+), Ran=(\d+), Passed=(\d+), Failed=(\d+), Skipped=(\d+), Errors=(\d+)`)
	katVariantRe = regexp.MustCompile(`ML-KEM[ -](512|768|1024)|ML-DSA[ -](44|65|87)`)
)

// ParseOpenCryptokiKATSummary extracts the runner's terminal summary line and
// the standard parameter sets it mentions from raw testcase output. The second
// return is false when the output carries no summary line, which means the
// runner did not complete a run whose counts can be audited.
func ParseOpenCryptokiKATSummary(output string) (PKCS11KATAttestation, bool) {
	var att PKCS11KATAttestation
	m := katSummaryRe.FindStringSubmatch(output)
	if m == nil {
		return att, false
	}
	num := func(i int) int {
		n, err := strconv.Atoi(m[i])
		if err != nil {
			return 0
		}
		return n
	}
	att.Total = num(1)
	att.Executed = num(2)
	att.Passed = num(3)
	att.Failed = num(4)
	att.Skipped = num(5)
	att.Errors = num(6)

	seen := map[string]bool{}
	for _, v := range katVariantRe.FindAllStringSubmatch(output, -1) {
		name := ""
		if v[1] != "" {
			name = "ML-KEM-" + v[1]
		} else if v[2] != "" {
			name = "ML-DSA-" + v[2]
		}
		if name != "" && !seen[name] {
			seen[name] = true
			att.Variants = append(att.Variants, name)
		}
	}
	sort.Strings(att.Variants)
	return att, true
}

// BindPKCS11KAT classifies one token-layer attestation against a token's
// enumerated capability and returns one binding per requested mechanism.
// Promotion to KATPassed is fail-closed and conditional on all of:
//   - the mechanism is a registered PKCS#11 v3.2 standard PQC mechanism,
//   - the mechanism is already advertised by the token (enumerated),
//   - the backend is the openCryptoki testcase runner,
//   - the attestation names the token it executed on,
//   - the runner reported a passed status, at least one executed test, and
//     zero failures and zero errors.
//
// A claim that cannot bind to this token's state is reported as kat_ignored
// with its reason; a defect in a claim made about this token is kat_fail.
func BindPKCS11KAT(cap PKCS11Capability, att PKCS11KATAttestation) []PKCS11KATBinding {
	out := make([]PKCS11KATBinding, 0, len(att.Mechanisms))
	for _, mech := range att.Mechanisms {
		out = append(out, classifyTokenKAT(cap, att, mech))
	}
	return out
}

func classifyTokenKAT(cap PKCS11Capability, att PKCS11KATAttestation, mech string) PKCS11KATBinding {
	b := PKCS11KATBinding{
		Mechanism:      mech,
		Backend:        att.Backend,
		BackendVersion: att.BackendVersion,
		RuntimeOpenSSL: att.RuntimeOpenSSL,
		Executed:       att.Executed,
		Passed:         att.Passed,
		Failed:         att.Failed,
		Skipped:        att.Skipped,
		Errors:         att.Errors,
	}
	if !tokenKATMechanisms[mech] {
		b.State = KATIgnored
		b.Reason = fmt.Sprintf("mechanism %s is not a registered PKCS#11 v3.2 standard PQC mechanism", mech)
		return b
	}
	if cap.EnumerationState != EnumeratedList || !containsString(cap.Mechanisms, mech) {
		b.State = KATIgnored
		b.Reason = fmt.Sprintf("mechanism %s is not advertised by this token", mech)
		return b
	}
	if att.Backend != KATBackendOpenCryptokiTestcases {
		b.State = KATIgnored
		b.Reason = fmt.Sprintf("backend %q is not the openCryptoki testcase runner; a software KAT is not token evidence", att.Backend)
		return b
	}
	if strings.TrimSpace(att.TokenLabel) == "" {
		b.State = KATIgnored
		b.Reason = "attestation does not name the token it executed on"
		return b
	}
	switch {
	case strings.TrimSpace(att.RunnerStatus) != "passed":
		b.State = KATFailed
		b.Reason = fmt.Sprintf("testcase runner finished with status %q, so its counts are incomplete evidence", att.RunnerStatus)
	case att.Executed <= 0:
		b.State = KATFailed
		b.Reason = "no executed testcase assertions"
	case att.Failed > 0:
		b.State = KATFailed
		b.Reason = fmt.Sprintf("%d testcase assertion failures", att.Failed)
	case att.Errors > 0:
		b.State = KATFailed
		b.Reason = fmt.Sprintf("%d testcase runner errors", att.Errors)
	default:
		b.State = KATPassed
		b.Evidence = append(b.Evidence,
			fmt.Sprintf("kat:%s:%s", att.Backend, strings.TrimSpace(att.TokenLabel)),
			fmt.Sprintf("kat-executed:%d", att.Executed),
			fmt.Sprintf("kat-total:%d", att.Total))
		if v := strings.TrimSpace(att.BackendVersion); v != "" {
			b.Evidence = append(b.Evidence, "kat-backend-version:"+v)
			b.Reason = backendVersionQualification(v)
		}
	}
	return b
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// backendVersionQualification renders the backend-version line a kat_pass
// reason carries. The openCryptoki release version decides whether the KAT
// conclusion is qualified by upstream issue #1002: C_CreateObject accepted
// ML-DSA/ML-KEM keys whose CKA_VALUE length did not match their
// CKA_PARAMETER_SET, failing late in C_Verify with CKR_FUNCTION_FAILED.
// The fix (upstream commits c0c5b89d and edd72b19, testcase 999d2d64) is on
// master only: every release up to and including v3.28.0 predates it, so a
// release-versioned backend gets the explicit qualification. Unrecognized
// version spellings stay unqualified rather than guessed.
func backendVersionQualification(version string) string {
	if opencryptokiReleasePredates1002Fix(version) {
		return fmt.Sprintf("backend %s: kat_pass is qualified by upstream issue #1002 (fixed on master only; releases through v3.28.0 lack the fix)", version)
	}
	return fmt.Sprintf("backend %s: no known upstream issue qualification for this version spelling", version)
}

// opencryptokiReleasePredates1002Fix reports whether the version string names
// an openCryptoki release that predates the master-only #1002 fix. Only exact
// release spellings qualify; anything else returns false so the view never
// claims a qualification it cannot check.
func opencryptokiReleasePredates1002Fix(version string) bool {
	for _, rel := range []string{"3.25.0", "3.26.0", "3.27.0", "3.28.0"} {
		if strings.Contains(version, rel) {
			return true
		}
	}
	return false
}
