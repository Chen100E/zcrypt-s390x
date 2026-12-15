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

// One row per parameter set, in registry order, with both paths present.
func TestPreflightViewOneRowPerParameterSet(t *testing.T) {
	v := BuildPreflightView(preflightProviderFixture(), preflightTokenFixture(), preflightTokenKAT())
	want := pqcParameterSetOrder
	if len(v.Rows) != len(want) {
		t.Fatalf("got %d rows, want %d", len(v.Rows), len(want))
	}
	for i, r := range v.Rows {
		if r.ParameterSet != want[i] {
			t.Errorf("row %d: got set %q, want %q", i, r.ParameterSet, want[i])
		}
	}
}

// Provider path state: the strongest bound state of the parameter set on the
// OpenSSL provider path. With usable + kat_pass recorded, the row must show
// kat_pass, never a weaker state.
func TestPreflightViewProviderPathReflectsKAT(t *testing.T) {
	v := BuildPreflightView(preflightProviderFixture(), preflightTokenFixture(), preflightTokenKAT())
	for _, r := range v.Rows {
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
