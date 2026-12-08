package pqc

import "testing"

func TestNormalizeAdvertisementsNeedActiveProvider(t *testing.T) {
	lines := "ML-KEM-768 @ oqsprovider\nML-DSA-65 @ oqsprovider\nRSA @ default\n"
	got := Normalize("oqsprovider", "0.9", true, "kem", lines)
	if len(got) != 2 || got[0].State != Advertised || got[1].State != Advertised {
		t.Fatalf("active provider normalization = %#v", got)
	}
	if got[0].State == Usable || got[0].State == KATPassed {
		t.Fatal("algorithm listing must not imply usability or KAT success")
	}
}

func TestNormalizeInactiveProviderIsUnavailable(t *testing.T) {
	got := Normalize("oqsprovider", "0.9", false, "signature", "ML-DSA-65")
	if len(got) != 1 || got[0].State != Unavailable {
		t.Fatalf("inactive provider normalization = %#v", got)
	}
}

func TestNormalizeIgnoresClassicalOnlyListing(t *testing.T) {
	if got := Normalize("default", "3.0.2", true, "kem", "RSA @ default\nECDH @ default"); len(got) != 0 {
		t.Fatalf("classical listing produced PQC records: %#v", got)
	}
}
