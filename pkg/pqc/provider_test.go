package pqc

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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

func fakeOpenSSL(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "openssl")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDiscoverOpenSSLDefaultProviderOwnsMLAlgorithms(t *testing.T) {
	bin := fakeOpenSSL(t, `
case "$2" in
-providers) printf 'Providers:\n  default\n    name: OpenSSL Default Provider\n    version: 3.5.10\n    status: active\n' ;;
-kem-algorithms) printf '  { 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default\n' ;;
-signature-algorithms) printf '  { 2.16.840.1.101.3.4.3.18, id-ml-dsa-65, ML-DSA-65, MLDSA65 } @ default\n' ;;
esac`)
	providers, err := DiscoverOpenSSL(context.Background(), bin, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(providers) != 1 || providers[0].Name != "default" || len(providers[0].Algorithms) != 2 {
		t.Fatalf("providers=%#v", providers)
	}
	for _, a := range providers[0].Algorithms {
		if a.ProviderID != "default" || a.CanonicalName == "" || len(a.Aliases) < 2 {
			t.Fatalf("algorithm=%#v", a)
		}
	}
	ok, reason := ProbeOpenSSLPQCWithBinary(context.Background(), bin, time.Second)
	if !ok {
		t.Fatalf("default provider PQC rejected: %s", reason)
	}
}

func TestDiscoverOpenSSLMixedProvidersKeepOwnership(t *testing.T) {
	bin := fakeOpenSSL(t, `
case "$2" in
-providers) printf 'Providers:\n  default\n    name: OpenSSL Default Provider\n    version: 3.5.10\n    status: active\n  oqsprovider\n    name: OQS Provider\n    version: 0.9\n    status: active\n' ;;
-kem-algorithms) printf 'ML-KEM-768 @ default\nML-KEM-1024 @ oqsprovider\n' ;;
-signature-algorithms) printf 'ML-DSA-65 @ oqsprovider\n' ;;
esac`)
	providers, err := DiscoverOpenSSL(context.Background(), bin, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ownership := map[string][]string{}
	for _, p := range providers {
		for _, a := range p.Algorithms {
			ownership[p.Name] = append(ownership[p.Name], a.CanonicalName)
		}
	}
	if strings.Join(ownership["default"], ",") != "ML-KEM-768" || strings.Join(ownership["oqsprovider"], ",") != "ML-KEM-1024,ML-DSA-65" {
		t.Fatalf("ownership=%v", ownership)
	}
}

func TestDiscoverOpenSSLPropagatesAlgorithmListFailure(t *testing.T) {
	bin := fakeOpenSSL(t, `
case "$2" in
-providers) printf 'Providers:\n  default\n    status: active\n' ;;
-kem-algorithms) echo 'ML-KEM-768 misleading failure text'; exit 7 ;;
-signature-algorithms) printf 'ML-DSA-65 @ default\n' ;;
esac`)
	_, err := DiscoverOpenSSL(context.Background(), bin, time.Second)
	if err == nil || !strings.Contains(err.Error(), "-kem-algorithms") {
		t.Fatalf("error=%v", err)
	}
}

func TestProbeOpenSSLPQCRejectsPartialMLKEMOnly(t *testing.T) {
	bin := fakeOpenSSL(t, `
case "$2" in
-providers) printf 'Providers:\n  default\n    status: active\n' ;;
-kem-algorithms) printf 'ML-KEM-768 @ default\n' ;;
-signature-algorithms) printf 'RSA @ default\n' ;;
esac`)
	ok, _ := ProbeOpenSSLPQCWithBinary(context.Background(), bin, time.Second)
	if ok {
		t.Fatal("ML-KEM-only provider reported complete PQC support")
	}
}
