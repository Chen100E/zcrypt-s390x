package pqc

import "testing"

func TestSelectPrefersVerifiedPQCOverClassical(t *testing.T) {
	got, err := Select([]Algorithm{
		{Name: "ECDSA", State: KATPassed},
		{Name: "ML-DSA-65", Kind: "signature", Provider: "oqsprovider", State: KATPassed},
	}, Policy{RequireKAT: true, AllowClassicalFallback: true, RejectDowngrade: true})
	if err != nil {
		t.Fatalf("Select returned error: %v", err)
	}
	if got.Algorithm.Name != "ML-DSA-65" || got.UsedClassicalFallback {
		t.Fatalf("selection = %#v, want verified PQC", got)
	}
}

func TestSelectRejectsDowngradeWhenPQCIsOnlyAdvertised(t *testing.T) {
	got, err := Select([]Algorithm{
		{Name: "ML-KEM-768", Kind: "kem", Provider: "oqsprovider", State: Advertised},
		{Name: "ECDSA", State: KATPassed},
	}, Policy{RequireKAT: true, AllowClassicalFallback: true, RejectDowngrade: true})
	if err == nil || !got.DowngradeRejected {
		t.Fatalf("selection = %#v, err = %v; want explicit downgrade rejection", got, err)
	}
}

func TestSelectAllowsExplicitVerifiedClassicalFallback(t *testing.T) {
	got, err := Select([]Algorithm{
		{Name: "ML-KEM-768", Kind: "kem", Provider: "oqsprovider", State: Unavailable},
		{Name: "ECDSA", State: KATPassed},
	}, Policy{RequireKAT: true, AllowClassicalFallback: true})
	if err != nil {
		t.Fatalf("Select returned error: %v", err)
	}
	if got.Algorithm.Name != "ECDSA" || !got.UsedClassicalFallback {
		t.Fatalf("selection = %#v, want classical fallback", got)
	}
}

func TestSelectRejectsUnverifiedPQCWhenPQCIsRequired(t *testing.T) {
	got, err := Select([]Algorithm{{Name: "ML-KEM-768", Kind: "kem", State: Usable}}, Policy{RequirePQC: true, RequireKAT: true})
	if err == nil || got.Algorithm.Name != "" {
		t.Fatalf("selection = %#v, err = %v; want no selection", got, err)
	}
}

func TestSelectDoesNotTreatAdvertisementAsUsableFallback(t *testing.T) {
	got, err := Select([]Algorithm{{Name: "RSA", State: Advertised}}, Policy{AllowClassicalFallback: true})
	if err == nil || got.Algorithm.Name != "" {
		t.Fatalf("selection = %#v, err = %v; want rejected advertisement", got, err)
	}
}

func TestSelectRejectsUnknownOrWrongKindPQCDespiteKATLabel(t *testing.T) {
	for _, candidate := range []Algorithm{
		{Name: "ML-KEM-999", Kind: "kem", State: KATPassed},
		{Name: "ML-DSA-65", Kind: "kem", State: KATPassed},
		{Name: "Kyber768", Kind: "kem", State: KATPassed},
	} {
		got, err := Select([]Algorithm{candidate}, Policy{RequirePQC: true, RequireKAT: true})
		if err == nil || got.Algorithm.Name != "" {
			t.Fatalf("candidate %#v was accepted: selection=%#v err=%v", candidate, got, err)
		}
	}
}
