package pqc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// loadCommittedEvidence loads a committed evidence file straight from the
// repository into an Inventory. The integration tests below must run against
// the real recorded evidence shape, not hand-built fixtures, because the
// projection under test exists precisely to bridge that evidence to the
// selection policy.
func loadCommittedEvidence(t *testing.T, rel string) Inventory {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..")
	data, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatalf("read committed evidence %s: %v", rel, err)
	}
	var inv Inventory
	if err := json.Unmarshal(data, &inv); err != nil {
		t.Fatalf("unmarshal committed evidence %s: %v", rel, err)
	}
	return inv
}

// TestSelectionCandidatesFromCommittedEvidence411 is the acceptance test
// against the real recorded 4.1.1 evidence: the committed inventory lists six
// ML sets (standard spelling, usable) and twelve SLH sets (OID canonical
// names, standard spelling only in the alias list, advertised), and carries
// six provider-bound kat_pass bindings. Projecting that inventory must yield
// eighteen candidates in the recorded ladder: ML at kat_pass, SLH at
// advertised, and the selection policy must pick a verified ML set rather
// than a classical fallback.
func TestSelectionCandidatesFromCommittedEvidence411(t *testing.T) {
	inv := loadCommittedEvidence(t, filepath.Join("docs", "evidence", "native-provider", "kat-binding-openssl-4.1.1.json"))

	cands := SelectionCandidates(inv)
	if len(cands) != 18 {
		t.Fatalf("projected %d candidates, want 18 (6 ML + 12 SLH)", len(cands))
	}

	byName := make(map[string]Algorithm, len(cands))
	for _, c := range cands {
		byName[c.Name] = c
	}
	for _, set := range pqcParameterSetOrder {
		c, ok := byName[set]
		if !ok {
			t.Errorf("ML set %s missing from projection", set)
			continue
		}
		if c.State != KATPassed {
			t.Errorf("ML set %s: state %q, want kat_pass from committed bindings", set, c.State)
		}
	}
	slhCount := 0
	for name, c := range byName {
		if strings.HasPrefix(name, "SLH-DSA") {
			slhCount++
			if c.State != Advertised {
				t.Errorf("SLH set %s: state %q, want advertised (evidence carries no usability or KAT binding for it)", name, c.State)
			}
		}
	}
	if slhCount != 12 {
		t.Errorf("projected %d SLH candidates, want 12", slhCount)
	}

	got, err := Select(cands, Policy{RequirePQC: true, RequireKAT: true})
	if err != nil {
		t.Fatalf("Select on projected real evidence: %v", err)
	}
	if !strings.HasPrefix(got.Algorithm.Name, "ML-") || got.UsedClassicalFallback {
		t.Fatalf("selection = %#v, want a verified ML candidate without classical fallback", got)
	}

	gotReq, err := SelectRequested("ML-KEM-768", cands, Policy{RequirePQC: true, RequireKAT: true})
	if err != nil {
		t.Fatalf("SelectRequested on projected real evidence: %v", err)
	}
	if gotReq.Algorithm.Name != "ML-KEM-768" {
		t.Fatalf("selection = %#v, want ML-KEM-768", gotReq)
	}
}

// TestSelectionCandidatesFromCommittedEvidence302 is the fail-closed
// acceptance test against the real negative-control evidence: the system
// OpenSSL 3.0.2 inventory has an active provider that lists no algorithms and
// six kat_ignored bindings. The projection must be empty, and both the
// PQC-required and the classical-fallback selection must fail closed instead
// of inventing a candidate from the ignored bindings.
func TestSelectionCandidatesFromCommittedEvidence302(t *testing.T) {
	inv := loadCommittedEvidence(t, filepath.Join("docs", "evidence", "native-provider", "system-openssl-3.0.2.json"))

	cands := SelectionCandidates(inv)
	if len(cands) != 0 {
		t.Fatalf("projected %d candidates from the 3.0.2 negative-control inventory, want 0", len(cands))
	}

	if _, err := Select(cands, Policy{RequirePQC: true, RequireKAT: true}); err == nil {
		t.Fatal("Select succeeded on an empty projection under RequirePQC")
	}
	if _, err := Select(cands, Policy{AllowClassicalFallback: true, RequireKAT: true}); err == nil {
		t.Fatal("Select invented a classical fallback from an empty projection")
	}
}

// TestSelectionCandidatesIgnoresNonProviderKATBackend is the backend
// boundary: a kat_pass binding whose backend is not the OpenSSL provider
// vector runner (here the exact backend string the committed CIRCL matrix
// evidence records) must never promote a candidate to kat_pass. The same
// inventory with the provider backend does promote.
func TestSelectionCandidatesIgnoresNonProviderKATBackend(t *testing.T) {
	base := func(backend string) Inventory {
		return Inventory{
			Providers: []Provider{{
				Name:   "default",
				Active: true,
				Algorithms: []Algorithm{{
					Name:          "ML-KEM-768",
					CanonicalName: "ML-KEM-768",
					Kind:          "kem",
					Provider:      "default",
					State:         Usable,
				}},
			}},
			Usability: []UsabilityResult{{Algorithm: "ML-KEM-768", Kind: "kem", State: Usable}},
			KAT: []KATBinding{{
				ParameterSet: "ML-KEM-768",
				State:        KATPassed,
				Backend:      backend,
			}},
		}
	}

	soft := SelectionCandidates(base("Cloudflare CIRCL software"))
	if len(soft) != 1 {
		t.Fatalf("projected %d candidates, want 1", len(soft))
	}
	if soft[0].State == KATPassed {
		t.Fatal("a software-backend kat_pass binding promoted the candidate to kat_pass; software KAT is not provider evidence")
	}
	if soft[0].State != Usable {
		t.Fatalf("candidate state = %q, want usable (advertised/usable ladder, no promotion)", soft[0].State)
	}

	provider := SelectionCandidates(base(KATBackendOpenSSLEvpTest))
	if len(provider) != 1 || provider[0].State != KATPassed {
		t.Fatalf("provider-backend projection = %#v, want one kat_pass candidate", provider)
	}
}

// TestSelectionCandidatesMergesRepeatedListingsTakeStrongest covers the
// projection's dedup rule: the same parameter set listed more than once
// yields one candidate carrying the strongest recorded state.
func TestSelectionCandidatesMergesRepeatedListingsTakeStrongest(t *testing.T) {
	inv := Inventory{
		Providers: []Provider{{
			Name:   "default",
			Active: true,
			Algorithms: []Algorithm{
				{Name: "ML-KEM-768", Kind: "kem", State: Advertised},
				{Name: "ML-KEM-768", Kind: "kem", State: Usable},
			},
		}},
		Usability: []UsabilityResult{{Algorithm: "ML-KEM-768", Kind: "kem", State: Usable}},
	}

	cands := SelectionCandidates(inv)
	if len(cands) != 1 {
		t.Fatalf("projected %d candidates for one parameter set, want 1", len(cands))
	}
	if cands[0].State != Usable {
		t.Fatalf("merged state = %q, want usable (strongest of the listings)", cands[0].State)
	}
}

// TestSelectionCandidatesExcludesInactiveProvider is the offered boundary:
// an inactive provider's listing is not evidence the host can offer the
// algorithm, so it must not enter the projection at all.
func TestSelectionCandidatesExcludesInactiveProvider(t *testing.T) {
	inv := Inventory{
		Providers: []Provider{{
			Name:   "stale",
			Active: false,
			Algorithms: []Algorithm{
				{Name: "ML-KEM-768", Kind: "kem", State: KATPassed},
			},
		}},
	}

	cands := SelectionCandidates(inv)
	if len(cands) != 0 {
		t.Fatalf("projected %d candidates from an inactive provider, want 0", len(cands))
	}
	if _, err := Select(cands, Policy{RequirePQC: true, RequireKAT: true}); err == nil {
		t.Fatal("Select succeeded on a projection that must be empty")
	}
}

// TestSelectFailsClosedWithOnlySLHAdvertised covers the PQC-looking but
// unregistered boundary on real projection output: SLH-DSA sets are PQC for
// downgrade detection but can never be selected as verified standard PQC.
// An inventory that advertises SLH only must fail closed under
// RequirePQC+RequireKAT, and an explicit classical request must be refused
// as a downgrade while a PQC candidate was offered.
func TestSelectFailsClosedWithOnlySLHAdvertised(t *testing.T) {
	inv := Inventory{
		Providers: []Provider{{
			Name:   "default",
			Active: true,
			Algorithms: []Algorithm{
				{
					Name:          "id-slh-dsa-sha2-128s",
					CanonicalName: "id-slh-dsa-sha2-128s",
					Aliases:       []string{"2.16.840.1.101.3.4.3.20", "id-slh-dsa-sha2-128s", "SLH-DSA-SHA2-128s"},
					Kind:          "signature",
					Provider:      "default",
					State:         Advertised,
				},
				{Name: "ECDSA", Kind: "signature", Provider: "default", State: Usable},
			},
		}},
		Usability: []UsabilityResult{{Algorithm: "ECDSA", Kind: "signature", State: Usable}},
	}

	cands := SelectionCandidates(inv)
	if len(cands) != 2 {
		t.Fatalf("projected %d candidates, want 2 (one SLH, one classical)", len(cands))
	}

	if _, err := Select(cands, Policy{RequirePQC: true, RequireKAT: true}); err == nil {
		t.Fatal("Select accepted an inventory whose only PQC-looking sets are unregistered SLH")
	}

	got, err := Select(cands, Policy{RejectDowngrade: true, AllowClassicalFallback: true, RequireKAT: true})
	if err == nil || !got.DowngradeRejected {
		t.Fatalf("selection = %#v, err = %v; want explicit downgrade rejection while SLH was offered", got, err)
	}
}

// TestSelectRequestedClassicalFallbackBoundary covers the explicit
// classical-request boundary on projected candidates: with an explicit
// classical listing in the inventory, a classical request with fallback
// allowed selects the verified classical candidate, and the same request
// under RequirePQC is refused before any candidate is consulted.
func TestSelectRequestedClassicalFallbackBoundary(t *testing.T) {
	inv := Inventory{
		Providers: []Provider{{
			Name:   "default",
			Active: true,
			Algorithms: []Algorithm{
				{Name: "ML-KEM-768", Kind: "kem", Provider: "default", State: Advertised},
				{Name: "ECDSA", Kind: "signature", Provider: "default", State: Usable},
			},
		}},
		Usability: []UsabilityResult{{Algorithm: "ECDSA", Kind: "signature", State: Usable}},
	}

	cands := SelectionCandidates(inv)
	if len(cands) != 2 {
		t.Fatalf("projected %d candidates, want 2", len(cands))
	}

	got, err := SelectRequested("ECDSA", cands, Policy{AllowClassicalFallback: true})
	if err != nil {
		t.Fatalf("SelectRequested classical fallback: %v", err)
	}
	if got.Algorithm.Name != "ECDSA" || !got.UsedClassicalFallback {
		t.Fatalf("selection = %#v, want the verified classical fallback", got)
	}

	if _, err := SelectRequested("ECDSA", cands, Policy{RequirePQC: true, AllowClassicalFallback: true}); err == nil {
		t.Fatal("explicit classical request bypassed RequirePQC on projected candidates")
	}
}
