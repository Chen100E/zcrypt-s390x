package pqc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestPreflightViewSLHAdvertisedFromOIDCcanonicalEvidence covers the provider
// path matching against the evidence shape OpenSSL actually records: the
// canonical name of an SLH-DSA set is its OID short name
// (id-slh-dsa-sha2-128s), and the standard FIPS 205 spelling appears only in
// the alias list. The view must follow the evidence, not the letter of one
// name field, or an operator reading the table concludes the host lists no
// SLH-DSA at all while the provider advertises all twelve sets.
func TestPreflightViewSLHAdvertisedFromOIDCcanonicalEvidence(t *testing.T) {
	inv := preflightProviderFixture()
	inv.Providers[0].Algorithms = append(inv.Providers[0].Algorithms,
		Algorithm{
			Name:          "id-slh-dsa-sha2-128s",
			CanonicalName: "id-slh-dsa-sha2-128s",
			Aliases:       []string{"2.16.840.1.101.3.4.3.20", "id-slh-dsa-sha2-128s", "SLH-DSA-SHA2-128s"},
			Kind:          "signature",
			ProviderID:    "default",
			State:         Advertised,
		},
	)
	v := BuildPreflightView(inv, preflightTokenFixture(), preflightTokenKAT())
	for _, r := range v.Rows {
		switch r.ParameterSet {
		case "SLH-DSA-SHA2-128s":
			if r.ProviderPath.State != Advertised {
				t.Errorf("%s: provider path %q, want advertised from OID-canonical evidence", r.ParameterSet, r.ProviderPath.State)
			}
		case "SLH-DSA-SHAKE-256s":
			if r.ProviderPath.State != Unavailable {
				t.Errorf("%s: provider path %q, want unavailable (no evidence lists it)", r.ParameterSet, r.ProviderPath.State)
			}
		}
	}
}

// TestPreflightViewSLHAdvertisedFromCommittedEvidenceFile is the acceptance
// test against the real recorded evidence: the committed
// docs/evidence/native-provider/native-openssl-4.1.1.json lists all twelve
// SLH-DSA sets under their OID canonical names. Loading that file straight
// into an Inventory must yield advertised provider rows for every SLH set,
// and the six ML sets must stay at their recorded usable state (the file
// carries usability but no KAT bindings, so no row may leap to kat_pass).
func TestPreflightViewSLHAdvertisedFromCommittedEvidenceFile(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..")
	data, err := os.ReadFile(filepath.Join(root, "docs", "evidence", "native-provider", "native-openssl-4.1.1.json"))
	if err != nil {
		t.Fatalf("read committed evidence: %v", err)
	}
	var inv Inventory
	if err := json.Unmarshal(data, &inv); err != nil {
		t.Fatalf("unmarshal committed evidence: %v", err)
	}
	v := BuildPreflightView(inv, preflightTokenFixture(), preflightTokenKAT())
	slh, ml := 0, 0
	for _, r := range v.Rows {
		switch {
		case strings.HasPrefix(r.ParameterSet, "SLH-DSA"):
			slh++
			if r.ProviderPath.State != Advertised {
				t.Errorf("%s: provider path %q, want advertised from committed OID-named evidence", r.ParameterSet, r.ProviderPath.State)
			}
		case strings.HasPrefix(r.ParameterSet, "ML-"):
			ml++
			if r.ProviderPath.State != Usable {
				t.Errorf("%s: provider path %q, want usable (recorded evidence has no KAT binding)", r.ParameterSet, r.ProviderPath.State)
			}
		}
	}
	if slh != 12 {
		t.Fatalf("SLH rows = %d, want 12", slh)
	}
	if ml != 6 {
		t.Fatalf("ML rows = %d, want 6", ml)
	}
}
