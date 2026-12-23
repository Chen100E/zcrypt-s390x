package pqc

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Real vendor runner summaries recorded on ci17 (openCryptoki v3.27.0 Soft
// token, slot 3, 2026-12-14). The summary line is the runner's own terminal
// result over its full assertion stream.
const mlKemTestcaseSummary = "Total=90, Ran=90, Passed=90, Failed=0, Skipped=0, Errors=0 (total elapsed time 0s 503142us)"
const mlDsaTestcaseSummary = "Total=183, Ran=177, Passed=177, Failed=0, Skipped=6, Errors=0 (total elapsed time 0s 919559us)"

func TestParseOpenCryptokiKATSummaryExtractsRunnerCounts(t *testing.T) {
	att, ok := ParseOpenCryptokiKATSummary("some log noise\n" + mlKemTestcaseSummary + "\ntrailing lines\n")
	if !ok {
		t.Fatal("summary line not parsed")
	}
	if att.Total != 90 || att.Executed != 90 || att.Passed != 90 || att.Failed != 0 || att.Skipped != 0 || att.Errors != 0 {
		t.Fatalf("counts = %+v", att)
	}
}

func TestParseOpenCryptokiKATSummaryRejectsOutputWithoutSummary(t *testing.T) {
	if _, ok := ParseOpenCryptokiKATSummary("no summary here\n* TESTCASE something PASS\n"); ok {
		t.Fatal("parsed a summary that is not present")
	}
}

func TestParseOpenCryptokiKATSummaryExtractsParameterSetVariants(t *testing.T) {
	out := "Starting ML-KEM import key pair, ML-KEM 512 (priv only) index=0\n" +
		"Starting ML-KEM import key pair, ML-KEM 768 (seed only) index=2\n" +
		"Starting ML-DSA KAT, ML-DSA 44 deterministic, pure index=0\n" +
		mlDsaTestcaseSummary + "\n"
	att, ok := ParseOpenCryptokiKATSummary(out)
	if !ok {
		t.Fatal("summary line not parsed")
	}
	want := []string{"ML-DSA-44", "ML-KEM-512", "ML-KEM-768"}
	if strings.Join(att.Variants, ",") != strings.Join(want, ",") {
		t.Fatalf("variants = %v, want %v", att.Variants, want)
	}
}

func softTokenCapability() PKCS11Capability {
	return PKCS11Capability{
		EnumerationState: EnumeratedList,
		Mechanisms:       []string{"CKM_AES_GCM", "CKM_ML_KEM", "CKM_ML_DSA", "CKM_ML_KEM_KEY_PAIR_GEN"},
	}
}

func TestBindPKCS11KATPromotesOfficialTokenRunnerToKATPass(t *testing.T) {
	att := PKCS11KATAttestation{
		Mechanisms:   []string{"CKM_ML_KEM", "CKM_ML_DSA"},
		TokenLabel:   "preflight-ci17",
		Backend:      KATBackendOpenCryptokiTestcases,
		RunnerStatus: "passed",
		Executed:     90,
		Passed:       90,
		Total:        90,
	}
	bindings := BindPKCS11KAT(softTokenCapability(), att)
	if len(bindings) != 2 {
		t.Fatalf("bindings = %+v", bindings)
	}
	for _, b := range bindings {
		if b.State != KATPassed {
			t.Fatalf("mechanism %s state = %q, want %q (reason %q)", b.Mechanism, b.State, KATPassed, b.Reason)
		}
		if b.Executed <= 0 || len(b.Evidence) == 0 {
			t.Fatalf("binding lacks executed counts or evidence: %+v", b)
		}
	}
}

func TestBindPKCS11KATAllowsVendorSkipsButNotFailures(t *testing.T) {
	// The recorded ML-DSA run skips 6 multi-part sign assertions (Soft token
	// capability boundary, skipped by the vendor runner's own logic). Skips
	// are not failures and must not block promotion.
	att := PKCS11KATAttestation{
		Mechanisms:   []string{"CKM_ML_DSA"},
		TokenLabel:   "preflight-ci17",
		Backend:      KATBackendOpenCryptokiTestcases,
		RunnerStatus: "passed",
		Executed:     177,
		Passed:       177,
		Skipped:      6,
		Total:        183,
	}
	if got := BindPKCS11KAT(softTokenCapability(), att)[0]; got.State != KATPassed {
		t.Fatalf("state = %q, want %q (reason %q)", got.State, KATPassed, got.Reason)
	}
}

func TestBindPKCS11KATIgnoresSoftwareKATBackends(t *testing.T) {
	for _, backend := range []string{KATBackendOpenSSLEvpTest, "circl-acvp-software", "checksum-fetch"} {
		att := PKCS11KATAttestation{
			Mechanisms:   []string{"CKM_ML_KEM"},
			TokenLabel:   "preflight-ci17",
			Backend:      backend,
			RunnerStatus: "passed",
			Executed:     90,
			Passed:       90,
		}
		bindings := BindPKCS11KAT(softTokenCapability(), att)
		if len(bindings) != 1 || bindings[0].State != KATIgnored {
			t.Fatalf("backend %q: bindings = %+v, want kat_ignored", backend, bindings)
		}
		if bindings[0].Reason == "" {
			t.Fatalf("backend %q: ignored binding carries no reason", backend)
		}
	}
}

func TestBindPKCS11KATRequiresAdvertisedMechanism(t *testing.T) {
	att := PKCS11KATAttestation{
		Mechanisms:   []string{"CKM_ML_KEM"},
		TokenLabel:   "preflight-ci17",
		Backend:      KATBackendOpenCryptokiTestcases,
		RunnerStatus: "passed",
		Executed:     90,
		Passed:       90,
	}
	cap := softTokenCapability()
	cap.Mechanisms = []string{"CKM_AES_GCM"} // ML-KEM is not advertised on this token
	bindings := BindPKCS11KAT(cap, att)
	if bindings[0].State != KATIgnored {
		t.Fatalf("state = %q, want %q", bindings[0].State, KATIgnored)
	}
	if !strings.Contains(bindings[0].Reason, "advertised") {
		t.Fatalf("reason does not mention advertisement: %q", bindings[0].Reason)
	}
}

func TestBindPKCS11KATFailsOnRunnerFailuresZeroExecutionAndBadStatus(t *testing.T) {
	base := PKCS11KATAttestation{
		Mechanisms:   []string{"CKM_ML_KEM"},
		TokenLabel:   "preflight-ci17",
		Backend:      KATBackendOpenCryptokiTestcases,
		RunnerStatus: "passed",
		Executed:     90,
		Passed:       88,
		Failed:       2,
		Total:        90,
	}
	if got := BindPKCS11KAT(softTokenCapability(), base)[0]; got.State != KATFailed {
		t.Fatalf("failed-runner state = %q, want %q", got.State, KATFailed)
	}

	zero := base
	zero.Failed = 0
	zero.Executed = 0
	zero.Passed = 0
	if got := BindPKCS11KAT(softTokenCapability(), zero)[0]; got.State != KATFailed {
		t.Fatalf("zero-executed state = %q, want %q", got.State, KATFailed)
	}

	badStatus := base
	badStatus.Failed = 0
	badStatus.RunnerStatus = "timed_out"
	if got := BindPKCS11KAT(softTokenCapability(), badStatus)[0]; got.State != KATFailed {
		t.Fatalf("non-passed runner status state = %q, want %q", got.State, KATFailed)
	}
}

func TestBindPKCS11KATRequiresTokenIdentity(t *testing.T) {
	att := PKCS11KATAttestation{
		Mechanisms:   []string{"CKM_ML_KEM"},
		Backend:      KATBackendOpenCryptokiTestcases,
		RunnerStatus: "passed",
		Executed:     90,
		Passed:       90,
	}
	if got := BindPKCS11KAT(softTokenCapability(), att)[0]; got.State != KATIgnored {
		t.Fatalf("anonymous-token state = %q, want %q", got.State, KATIgnored)
	}
}

func TestBindPKCS11KATIgnoresUnregisteredMechanisms(t *testing.T) {
	att := PKCS11KATAttestation{
		Mechanisms:   []string{"CKM_IBM_ML_KEM_KEY_PAIR_GEN"},
		TokenLabel:   "preflight-ci17",
		Backend:      KATBackendOpenCryptokiTestcases,
		RunnerStatus: "passed",
		Executed:     90,
		Passed:       90,
	}
	bindings := BindPKCS11KAT(softTokenCapability(), att)
	if bindings[0].State != KATIgnored {
		t.Fatalf("vendor-mechanism state = %q, want %q", bindings[0].State, KATIgnored)
	}
	if !strings.Contains(bindings[0].Reason, "registered") {
		t.Fatalf("reason does not mention registration: %q", bindings[0].Reason)
	}
}

// TestRecordedCI17TokenKATEvidenceRebinds verifies that the checked-in live
// recording of the ci17 Soft-token KAT runs re-derives exactly the bindings
// it records: the evidence file is the auditable artifact, and the binder is
// the rule that must reproduce it.
func TestRecordedCI17TokenKATEvidenceRebinds(t *testing.T) {
	data, err := os.ReadFile("testdata/ci17-pkcs11-kat-2026-12-14.json")
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		SchemaVersion string                 `json:"schema_version"`
		PKCS11        PKCS11Capability       `json:"pkcs11"`
		Attestations  []PKCS11KATAttestation `json:"attestations"`
		Bindings      []PKCS11KATBinding     `json:"bindings"`
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.SchemaVersion != "pkcs11-token-kat/v1" {
		t.Fatalf("schema_version = %q", rec.SchemaVersion)
	}
	if len(rec.Attestations) == 0 || len(rec.Bindings) == 0 {
		t.Fatal("recording carries no attestations or bindings")
	}
	derived := BindPKCS11KAT(rec.PKCS11, rec.Attestations[0])
	for _, b := range derived {
		want, ok := findBinding(rec.Bindings, b.Mechanism)
		if !ok {
			t.Fatalf("no recorded binding for mechanism %s", b.Mechanism)
		}
		if b.State != want.State {
			t.Fatalf("mechanism %s: derived state %q != recorded %q", b.Mechanism, b.State, want.State)
		}
	}
}

func findBinding(bindings []PKCS11KATBinding, mechanism string) (PKCS11KATBinding, bool) {
	for _, b := range bindings {
		if b.Mechanism == mechanism {
			return b, true
		}
	}
	return PKCS11KATBinding{}, false
}

// BackendVersion qualification (2026-12-22): the kat_pass a token binding
// reports is a statement about a specific openCryptoki library version. Upstream
// issue #1002 (wrong-length ML-DSA/ML-KEM keys accepted by C_CreateObject,
// failure deferred to C_Verify as CKR_FUNCTION_FAILED) is fixed on master
// (c0c5b89d, edd72b19, testcase 999d2d64) but shipped in no release: both
// v3.27.0 and v3.28.0 predate the fix. A decision table that prints kat_pass
// without the backend version hides exactly the information an operator needs
// to decide whether the KAT conclusion carries the #1002 qualification.
func TestTokenKATReasonCarriesBackendVersionQualification(t *testing.T) {
	att := PKCS11KATAttestation{
		Mechanisms:     []string{"CKM_ML_DSA"},
		TokenLabel:     "preflight-ci17",
		Backend:        KATBackendOpenCryptokiTestcases,
		BackendVersion: "opencryptoki-3.27.0",
		RunnerStatus:   "passed",
		Executed:       177,
		Passed:         177,
		Total:          183,
	}
	bindings := BindPKCS11KAT(softTokenCapability(), att)
	if len(bindings) != 1 {
		t.Fatalf("bindings = %+v", bindings)
	}
	b := bindings[0]
	if b.State != KATPassed {
		t.Fatalf("state = %q, want %q (reason %q)", b.State, KATPassed, b.Reason)
	}
	if !strings.Contains(b.BackendVersion, "3.27.0") {
		t.Errorf("binding BackendVersion = %q, want the attestation's backend version carried through", b.BackendVersion)
	}
	if !strings.Contains(b.Reason, "opencryptoki-3.27.0") {
		t.Errorf("reason %q, want it to name the backend version so the KAT conclusion is version-qualified", b.Reason)
	}
	if !strings.Contains(b.Reason, "#1002") {
		t.Errorf("reason %q, want the upstream #1002 qualification for release versions predating the master fix", b.Reason)
	}
}

// No invented versions: an attestation without BackendVersion must not grow a
// version string or a #1002 qualification from nowhere.
func TestTokenKATReasonWithoutBackendVersionStaysUnqualified(t *testing.T) {
	att := PKCS11KATAttestation{
		Mechanisms:   []string{"CKM_ML_DSA"},
		TokenLabel:   "preflight-ci17",
		Backend:      KATBackendOpenCryptokiTestcases,
		RunnerStatus: "passed",
		Executed:     177,
		Passed:       177,
		Total:        183,
	}
	bindings := BindPKCS11KAT(softTokenCapability(), att)
	if len(bindings) != 1 {
		t.Fatalf("bindings = %+v", bindings)
	}
	b := bindings[0]
	if b.BackendVersion != "" {
		t.Errorf("binding BackendVersion = %q, want empty when the attestation records none", b.BackendVersion)
	}
	if strings.Contains(b.Reason, "#1002") || strings.Contains(b.Reason, "3.27") {
		t.Errorf("reason %q must not invent a version or qualification the evidence does not carry", b.Reason)
	}
}

// The recorded ci17 evidence names its backend version; the derived binding
// must carry it, so the committed 2026-12-14 KAT stays reproducible with the
// qualification visible.
func TestRecordedCI17TokenKATCarriesBackendVersion(t *testing.T) {
	data, err := os.ReadFile("testdata/ci17-pkcs11-kat-2026-12-14.json")
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Attestations []PKCS11KATAttestation `json:"attestations"`
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	if len(rec.Attestations) == 0 {
		t.Fatal("recording carries no attestations")
	}
	ver := rec.Attestations[0].BackendVersion
	if !strings.Contains(ver, "3.27") {
		t.Fatalf("recorded attestation BackendVersion = %q, want the recorded opencryptoki version (add the field to the recording if it was never captured)", ver)
	}
	bindings := BindPKCS11KAT(softTokenCapability(), rec.Attestations[0])
	if len(bindings) == 0 {
		t.Fatal("no bindings derived")
	}
	for _, b := range bindings {
		if b.State == KATPassed && !strings.Contains(b.Reason, ver) {
			t.Errorf("mechanism %s kat_pass reason %q lacks the recorded backend version %q", b.Mechanism, b.Reason, ver)
		}
	}
}

// Runtime-prerequisite qualification (2026-12-23): the ci17 Soft-token KAT
// ran against an isolated OpenSSL 3.5.10 runtime. openCryptoki v3.27'\”s Soft
// token ML-KEM/ML-DSA requires OpenSSL 3.5+ or the OQS provider, so a
// kat_pass reason without the recorded runtime version presents a
// conditional conclusion as unconditional. The recorded envelope carries
// the version at its top level (token.openssl_version); the binding must
// carry it into the reason.
func TestTokenKATReasonCarriesRuntimeOpenSSLPrerequisite(t *testing.T) {
	b := PKCS11KATBinding{
		Mechanism:      "CKM_ML_KEM",
		State:          KATPassed,
		Backend:        KATBackendOpenCryptokiTestcases,
		BackendVersion: "opencryptoki-3.27.0",
		RuntimeOpenSSL: "3.5.10",
		Executed:       90,
		Passed:         90,
	}
	reason := tokenKATReason(b)
	if !strings.Contains(reason, "3.5.10") {
		t.Errorf("reason %q lacks the recorded runtime openssl version", reason)
	}
	if !strings.Contains(reason, "OpenSSL 3.5+") {
		t.Errorf("reason %q lacks the Soft-token OpenSSL 3.5+/OQS runtime prerequisite", reason)
	}
	if !strings.Contains(reason, "opencryptoki-3.27.0") {
		t.Errorf("reason %q lost the backend-version qualification line", reason)
	}
}

// No invented runtimes: a binding without a recorded RuntimeOpenSSL keeps
// its existing reason lines and never grows a prerequisite from nowhere.
func TestTokenKATReasonWithoutRuntimeOpenSSLStaysCountOnly(t *testing.T) {
	b := PKCS11KATBinding{
		Mechanism: "CKM_ML_KEM", State: KATPassed,
		Backend: KATBackendOpenCryptokiTestcases, BackendVersion: "opencryptoki-3.27.0",
		Executed: 90, Passed: 90,
	}
	reason := tokenKATReason(b)
	if strings.Contains(reason, "3.5.10") || strings.Contains(reason, "OpenSSL 3.5+") {
		t.Errorf("reason %q invents a runtime prerequisite the binding does not record", reason)
	}
	if !strings.Contains(reason, "opencryptoki-3.27.0") {
		t.Errorf("reason %q lost the backend-version qualification", reason)
	}
}
