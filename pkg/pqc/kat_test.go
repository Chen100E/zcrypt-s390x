package pqc

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestNISTKATManifestHasPinnedOfficialSources(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..")
	if err := LoadKATManifest(filepath.Join(root, "testdata", "nist", "manifest.json")); err != nil {
		t.Fatal(err)
	}
}
func TestProviderBackedKATsAreExplicitlyUnavailableOrSkipped(t *testing.T) {
	result := RunKAT("testdata/nist/manifest.json", "ML-KEM-768")
	if result.State == KATPass {
		t.Fatal("KAT pass was reported without executing an approved provider")
	}
	if result.State != KATUnavailable && result.State != KATSkip {
		t.Fatalf("unexpected KAT state: %#v", result)
	}
	if result.Reason == "" {
		t.Fatal("unavailable/skip result must explain why it did not pass")
	}
}
func TestSelectRequestedRejectsAbsentPQCInsteadOfDowngrading(t *testing.T) {
	_, err := SelectRequested("ML-KEM-768", []Algorithm{{Name: "ECDSA", State: KATPassed}}, Policy{RequireKAT: true, AllowClassicalFallback: true})
	if err == nil {
		t.Fatal("absent requested PQC algorithm silently downgraded")
	}
}
func TestSelectRequestedRejectsUnapprovedPQC(t *testing.T) {
	_, err := SelectRequested("ML-KEM-999", []Algorithm{{Name: "ML-KEM-999", State: Advertised}, {Name: "ECDSA", State: KATPassed}}, Policy{RequireKAT: true, AllowClassicalFallback: true})
	if err == nil {
		t.Fatal("unverified requested PQC algorithm was accepted")
	}
}
func TestSelectRequestedRequiresExplicitClassicalFallback(t *testing.T) {
	_, err := SelectRequested("ECDSA", []Algorithm{{Name: "ECDSA", State: KATPassed}}, Policy{RequireKAT: true})
	if err == nil {
		t.Fatal("classical selection succeeded without explicit fallback")
	}
}

func TestSelectRequestedRejectsClassicalWhenPQCRequired(t *testing.T) {
	_, err := SelectRequested("ECDSA", []Algorithm{{Name: "ECDSA", State: KATPassed}}, Policy{RequirePQC: true, RequireKAT: true, AllowClassicalFallback: true})
	if err == nil {
		t.Fatal("explicit classical request bypassed RequirePQC")
	}
}

func TestSelectRequestedRejectsClassicalDowngradeWithPQCCandidate(t *testing.T) {
	for _, state := range []State{Advertised, KATPassed} {
		_, err := SelectRequested("ECDSA", []Algorithm{
			{Name: "ML-KEM-768", Kind: "kem", State: state},
			{Name: "ECDSA", State: KATPassed},
		}, Policy{RejectDowngrade: true, RequireKAT: true, AllowClassicalFallback: true})
		if err == nil {
			t.Fatalf("explicit classical request bypassed RejectDowngrade with PQC state %s", state)
		}
	}
}

func TestSelectRequestedRejectsUnknownStandardParameterEvenWhenMarkedKATPassed(t *testing.T) {
	_, err := SelectRequested("ML-KEM-999", []Algorithm{{Name: "ML-KEM-999", Kind: "kem", State: KATPassed}}, Policy{RequirePQC: true, RequireKAT: true})
	if err == nil {
		t.Fatal("unknown ML-KEM parameter set accepted as verified")
	}
}

func TestSelectRequestedRejectsWrongAlgorithmKind(t *testing.T) {
	_, err := SelectRequested("ML-DSA-65", []Algorithm{{Name: "ML-DSA-65", Kind: "kem", State: KATPassed}}, Policy{RequirePQC: true, RequireKAT: true})
	if err == nil {
		t.Fatal("signature algorithm accepted from KEM evidence")
	}
}
