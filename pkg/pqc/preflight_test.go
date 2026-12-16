package pqc

import (
	"encoding/json"
	"strings"
	"testing"
)

// Software inventory with the recorded ci17 provider evidence shape: default
// provider advertises all six sets, usability probe promoted them, evp_test
// KAT run bound them. Provider evidence describes the OpenSSL path.
func preflightProviderFixture() Inventory {
	sets := []string{
		"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
		"ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
	}
	inv := Inventory{
		SchemaVersion: "pqc-capability/v1",
		Host:          "linuxone",
		Arch:          "s390x",
		OpenSSL:       "OpenSSL 3.5.10",
		Providers: []Provider{{
			Name:    "default",
			Version: "3.5.10",
			Active:  true,
		}},
		Usability: []UsabilityResult{},
		KAT:       []KATBinding{},
	}
	for _, s := range sets {
		inv.Providers[0].Algorithms = append(inv.Providers[0].Algorithms, Algorithm{
			Name: s, Kind: preflightKind(s), ProviderID: "default", State: Advertised,
		})
		inv.Usability = append(inv.Usability, UsabilityResult{
			Algorithm: s, Kind: preflightKind(s), State: Usable,
		})
		inv.KAT = append(inv.KAT, KATBinding{
			ParameterSet: s, State: KATPassed,
			Backend: KATBackendOpenSSLEvpTest, Executed: 10, Vectors: 10,
		})
	}
	return inv
}

func preflightKind(set string) string {
	if strings.HasPrefix(set, "ML-KEM") {
		return "kem"
	}
	return "signature"
}

// Recorded ci17 token evidence shape: Soft token enumerated CKM_ML_KEM and
// CKM_ML_DSA, official testcase runners bound kat_pass with variants.
func preflightTokenFixture() PKCS11Capability {
	return PKCS11Capability{
		ModulePaths:      []string{"/opt/opencryptoki-dist/lib/pkcs11/libopencryptoki.so"},
		SlotCount:        preflightIntPtr(3),
		EnumerationState: EnumeratedList,
		Mechanisms:       []string{"CKM_ML_KEM", "CKM_ML_DSA"},
		EnumerationTool:  "pkcsconf -m",
	}
}

func preflightIntPtr(n int) *int { return &n }

// Token KAT bindings as BindPKCS11KAT produces them from the recorded
// attestations (ML-KEM 90/90, ML-DSA 177/177).
func preflightTokenKAT() []PKCS11KATBinding {
	return []PKCS11KATBinding{
		{
			Mechanism: "CKM_ML_KEM", State: KATPassed,
			Backend: KATBackendOpenCryptokiTestcases, Executed: 90, Passed: 90,
		},
		{
			Mechanism: "CKM_ML_DSA", State: KATPassed,
			Backend: KATBackendOpenCryptokiTestcases, Executed: 177, Passed: 177,
		},
	}
}

// The view exists: building it must not panic and must return a non-empty
// table for the recorded evidence.
func TestPreflightViewBuildsFromRecordedEvidence(t *testing.T) {
	v := BuildPreflightView(preflightProviderFixture(), preflightTokenFixture(), preflightTokenKAT())
	if len(v.Rows) == 0 {
		t.Fatal("preflight view has no rows for recorded evidence")
	}
	if v.SchemaVersion == "" {
		t.Fatal("preflight view carries no schema version")
	}
}

// One row per parameter set across FIPS 203/204/205, in registry order, with
// both paths present.
func TestPreflightViewOneRowPerParameterSet(t *testing.T) {
	v := BuildPreflightView(preflightProviderFixture(), preflightTokenFixture(), preflightTokenKAT())
	want := preflightParameterSets()
	if len(v.Rows) != len(want) {
		t.Fatalf("got %d rows, want %d", len(v.Rows), len(want))
	}
	for i, r := range v.Rows {
		if r.ParameterSet != want[i] {
			t.Errorf("row %d: got set %q, want %q", i, r.ParameterSet, want[i])
		}
	}
}

// The preflight registry extends the FIPS 203/204 hardware/probe registry with
// the twelve FIPS 205 SLH-DSA parameter sets, in the exact spelling the
// committed OpenSSL evidence lists them.
func TestPreflightViewRegistryCoversSLHDSA(t *testing.T) {
	got := preflightParameterSets()
	want := []string{
		"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
		"ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
		"SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s",
		"SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-192s",
		"SLH-DSA-SHA2-256f", "SLH-DSA-SHA2-256s",
		"SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-128s",
		"SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-192s",
		"SLH-DSA-SHAKE-256f", "SLH-DSA-SHAKE-256s",
	}
	if len(got) != len(want) {
		t.Fatalf("registry has %d sets, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("registry[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

// The recorded ci17 evidence lists no SLH-DSA set, so all twelve SLH rows must
// show unavailable provider paths — not a borrowed or promoted state.
func TestPreflightViewSLHProviderUnavailableWhenNotListed(t *testing.T) {
	v := BuildPreflightView(preflightProviderFixture(), preflightTokenFixture(), preflightTokenKAT())
	for _, r := range v.Rows {
		if !strings.HasPrefix(r.ParameterSet, "SLH-DSA") {
			continue
		}
		if r.ProviderPath.State != Unavailable {
			t.Errorf("%s: provider path %q, want unavailable when no provider lists it", r.ParameterSet, r.ProviderPath.State)
		}
	}
}

// An SLH set bound in the inventory is advertised, including under a
// case-variant spelling: the state follows the evidence, not the letter case.
func TestPreflightViewSLHProviderAdvertisedFromBoundEvidence(t *testing.T) {
	inv := preflightProviderFixture()
	inv.Providers[0].Algorithms = append(inv.Providers[0].Algorithms,
		Algorithm{Name: "SLH-DSA-SHA2-128f", Kind: "signature", ProviderID: "default", State: Advertised},
		Algorithm{Name: "slh-dsa-shake-256s", Kind: "signature", ProviderID: "default", State: Advertised},
	)
	v := BuildPreflightView(inv, preflightTokenFixture(), preflightTokenKAT())
	for _, r := range v.Rows {
		if !strings.HasPrefix(r.ParameterSet, "SLH-DSA") {
			continue
		}
		switch r.ParameterSet {
		case "SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-256s":
			if r.ProviderPath.State != Advertised {
				t.Errorf("%s: provider path %q, want advertised (case-insensitive binding)", r.ParameterSet, r.ProviderPath.State)
			}
		default:
			if r.ProviderPath.State != Unavailable {
				t.Errorf("%s: provider path %q, want unavailable (not listed)", r.ParameterSet, r.ProviderPath.State)
			}
		}
	}
}

// The provider promotion ladder applies to SLH sets exactly as to ML sets:
// usable without KAT stays usable, KAT on top of usable reaches kat_pass, and
// a KAT binding without a completed round trip can never skip the usable step.
func TestPreflightViewSLHProviderLadderFailClosed(t *testing.T) {
	inv := preflightProviderFixture()
	inv.Providers[0].Algorithms = append(inv.Providers[0].Algorithms,
		Algorithm{Name: "SLH-DSA-SHA2-128f", Kind: "signature", ProviderID: "default", State: Advertised},
		Algorithm{Name: "SLH-DSA-SHAKE-128s", Kind: "signature", ProviderID: "default", State: Advertised},
	)
	inv.Usability = append(inv.Usability, UsabilityResult{
		Algorithm: "SLH-DSA-SHA2-128f", Kind: "signature", State: Usable,
	})
	inv.KAT = append(inv.KAT,
		KATBinding{ParameterSet: "SLH-DSA-SHA2-128f", State: KATPassed, Backend: KATBackendOpenSSLEvpTest, Executed: 12, Vectors: 12},
		KATBinding{ParameterSet: "SLH-DSA-SHAKE-128s", State: KATPassed, Backend: KATBackendOpenSSLEvpTest, Executed: 12, Vectors: 12},
	)
	v := BuildPreflightView(inv, preflightTokenFixture(), preflightTokenKAT())
	for _, r := range v.Rows {
		switch r.ParameterSet {
		case "SLH-DSA-SHA2-128f":
			if r.ProviderPath.State != KATPassed {
				t.Errorf("%s: provider path %q, want kat_pass (usable + official vectors)", r.ParameterSet, r.ProviderPath.State)
			}
		case "SLH-DSA-SHAKE-128s":
			if r.ProviderPath.State == KATPassed {
				t.Errorf("%s: kat_pass without a completed round trip", r.ParameterSet)
			}
			if r.ProviderPath.State != Advertised {
				t.Errorf("%s: provider path %q, want advertised (listed, never probed)", r.ParameterSet, r.ProviderPath.State)
			}
		}
	}
}

// The token path decides SLH rows by CKM_SLH_DSA, the separate PKCS#11 v3.2
// standard mechanism (OASIS pkcs11t.h 0x2e). The recorded Soft token
// enumerates only the ML mechanisms, so every SLH token row is unavailable and
// names the mechanism it asked for.
func TestPreflightViewSLHTokenUsesSeparateMechanism(t *testing.T) {
	v := BuildPreflightView(preflightProviderFixture(), preflightTokenFixture(), preflightTokenKAT())
	for _, r := range v.Rows {
		if !strings.HasPrefix(r.ParameterSet, "SLH-DSA") {
			continue
		}
		if r.TokenPath == nil || r.TokenPath.State != Unavailable {
			t.Errorf("%s: token path %v, want unavailable", r.ParameterSet, r.TokenPath)
			continue
		}
		if !strings.Contains(r.TokenPath.Reason, "CKM_SLH_DSA") {
			t.Errorf("%s: token reason %q, want it to name CKM_SLH_DSA", r.ParameterSet, r.TokenPath.Reason)
		}
	}
}

// Evidence isolation: a token that advertises CKM_ML_DSA with a kat_pass
// binding keeps ML-DSA rows kat_pass while every SLH row stays unavailable.
// CKM_SLH_DSA state can never be borrowed from CKM_ML_DSA evidence.
func TestPreflightViewSLHTokenNeverBorrowsMLDSAEvidence(t *testing.T) {
	v := BuildPreflightView(preflightProviderFixture(), preflightTokenFixture(), preflightTokenKAT())
	for _, r := range v.Rows {
		switch {
		case strings.HasPrefix(r.ParameterSet, "SLH-DSA"):
			if r.TokenPath == nil || r.TokenPath.State != Unavailable {
				t.Errorf("%s: token path %q, want unavailable despite ML-DSA evidence", r.ParameterSet, r.TokenPath.State)
			}
		case strings.HasPrefix(r.ParameterSet, "ML-DSA"):
			if r.TokenPath == nil || r.TokenPath.State != KATPassed {
				t.Errorf("%s: token path %q, want kat_pass", r.ParameterSet, r.TokenPath.State)
			}
		}
	}
}

// Provider path state: the strongest bound state of the parameter set on the
// OpenSSL provider path. With usable + kat_pass recorded, the row must show
// kat_pass, never a weaker state.
func TestPreflightViewProviderPathReflectsKAT(t *testing.T) {
	v := BuildPreflightView(preflightProviderFixture(), preflightTokenFixture(), preflightTokenKAT())
	for _, r := range v.Rows {
		if !strings.HasPrefix(r.ParameterSet, "ML-") {
			continue // SLH ladder semantics are covered by the dedicated SLH tests
		}
		if r.ProviderPath.State != KATPassed {
			t.Errorf("%s: provider path state %q, want kat_pass", r.ParameterSet, r.ProviderPath.State)
		}
	}
}

// Provider path must stay advertised when the usability probe never ran, even
// though the algorithm is listed: listing alone is not usable evidence.
func TestPreflightViewProviderPathNotPromotedWithoutUsability(t *testing.T) {
	inv := preflightProviderFixture()
	inv.Usability = nil
	inv.KAT = nil
	v := BuildPreflightView(inv, preflightTokenFixture(), preflightTokenKAT())
	for _, r := range v.Rows {
		if !strings.HasPrefix(r.ParameterSet, "ML-") {
			continue
		}
		if r.ProviderPath.State != Advertised {
			t.Errorf("%s: provider path state %q, want advertised (no usability/KAT)", r.ParameterSet, r.ProviderPath.State)
		}
	}
}

// KAT may only promote the provider path when the set was usable first.
func TestPreflightViewProviderPathKATRequiresUsable(t *testing.T) {
	inv := preflightProviderFixture()
	inv.Usability = nil
	v := BuildPreflightView(inv, preflightTokenFixture(), preflightTokenKAT())
	for _, r := range v.Rows {
		if r.ProviderPath.State == KATPassed {
			t.Errorf("%s: kat_pass without usable round trip", r.ParameterSet)
		}
	}
}

// Token path state: the mechanism binding for the row's parameter set decides
// the state; token kat_pass requires the token to have advertised the
// mechanism.
func TestPreflightViewTokenPathReflectsBinding(t *testing.T) {
	v := BuildPreflightView(preflightProviderFixture(), preflightTokenFixture(), preflightTokenKAT())
	for _, r := range v.Rows {
		if !strings.HasPrefix(r.ParameterSet, "ML-") {
			continue
		}
		if r.TokenPath == nil {
			t.Errorf("%s: token path missing although token advertised the mechanism", r.ParameterSet)
			continue
		}
		if r.TokenPath.State != KATPassed {
			t.Errorf("%s: token path state %q, want kat_pass", r.ParameterSet, r.TokenPath.State)
		}
	}
}

// A host without an enumerated token must show unavailable token paths, not a
// weaker promoted state borrowed from the provider layer.
func TestPreflightViewTokenPathUnavailableWithoutToken(t *testing.T) {
	inv := preflightProviderFixture()
	tok := PKCS11Capability{EnumerationState: EnumeratedEmpty, Mechanisms: nil}
	v := BuildPreflightView(inv, tok, nil)
	for _, r := range v.Rows {
		if r.TokenPath == nil || r.TokenPath.State != Unavailable {
			t.Errorf("%s: token path must be unavailable with no enumerated mechanisms", r.ParameterSet)
		}
	}
}

// Software KAT bindings must never reach the token path: a CIRCL ACVP run is
// implementation-correctness evidence for a different backend, not token
// evidence.
func TestPreflightViewTokenPathRejectsSoftwareKAT(t *testing.T) {
	softwareKAT := []PKCS11KATBinding{
		{Mechanism: "CKM_ML_KEM", State: KATPassed, Backend: "cloudflare-circl-acvp", Executed: 180, Passed: 180},
	}
	v := BuildPreflightView(preflightProviderFixture(), preflightTokenFixture(), softwareKAT)
	for _, r := range v.Rows {
		if r.ParameterSet != "ML-KEM-512" {
			continue
		}
		if r.TokenPath == nil || r.TokenPath.State == KATPassed {
			t.Errorf("ML-KEM-512: token path promoted by software KAT backend")
		}
	}
}

// Hardware binding: on s390x every PQC row must carry software_only, because
// z/Architecture defines no PQC instruction. A hardware_bound verdict must be
// impossible in the view.
func TestPreflightViewPQCHardwareIsSoftwareOnly(t *testing.T) {
	inv := preflightProviderFixture()
	inv.Hardware = &HardwareEvidence{
		PQC: []HardwareLayer{
			{Name: "ML-KEM-512", State: HardwareBound},
			{Name: "ML-KEM-768", State: SoftwareOnly},
		},
	}
	v := BuildPreflightView(inv, preflightTokenFixture(), preflightTokenKAT())
	for _, r := range v.Rows {
		if r.HardwareBound {
			t.Errorf("%s: view reports hardware_bound PQC", r.ParameterSet)
		}
	}
}

// The view is JSON-emittable: an operator pipes it into a report.
func TestPreflightViewJSONRoundTrip(t *testing.T) {
	v := BuildPreflightView(preflightProviderFixture(), preflightTokenFixture(), preflightTokenKAT())
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back PreflightView
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(back.Rows) != len(v.Rows) {
		t.Fatalf("round trip lost rows")
	}
}
