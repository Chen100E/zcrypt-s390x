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
