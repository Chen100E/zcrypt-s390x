package pqc

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeUsabilityOpenSSL writes an executable that emulates only the openssl
// subcommands the usability probe issues, so the probe's own command sequence
// and file comparison logic are exercised end to end.
func fakeUsabilityOpenSSL(t *testing.T, decapSecret string, verifyExit int, keygenPrefix string) string {
	t.Helper()
	script := fmt.Sprintf(`#!/bin/sh
args="$*"
out=""; secret=""
prev=""
for a in "$@"; do
  case "$prev" in
    -out) out="$a";;
    -secret) secret="$a";;
  esac
  prev="$a"
done
case "$args" in
  genpkey*) %s : > "$out";;
  "pkey -in"*) : > "$out";;
  *-encap*) printf 'CIPHERTEXT' > "$out"; printf 'SHAREDSECRET' > "$secret";;
  *-decap*) printf '%s' > "$out";;
  *-sign*) printf 'SIGNATURE' > "$out";;
  *-verify*) if [ %d -ne 0 ]; then printf 'Signature Verification Failure\n' >&2; exit 1; fi; printf 'Signature Verified Successfully\n';;
esac
`, keygenPrefix, decapSecret, verifyExit)
	path := filepath.Join(t.TempDir(), "openssl")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestProbeUsabilityMarksKEMUsableOnlyAfterSharedSecretMatch(t *testing.T) {
	bin := fakeUsabilityOpenSSL(t, "SHAREDSECRET", 0, "")
	got := ProbeUsability(context.Background(), bin, 5*time.Second, []Algorithm{{Name: "ML-KEM-768", CanonicalName: "ML-KEM-768", Kind: "kem"}})
	if len(got) != 1 {
		t.Fatalf("results = %#v", got)
	}
	if got[0].State != Usable {
		t.Fatalf("state = %q reason = %q", got[0].State, got[0].Reason)
	}
	if len(got[0].Steps) < 4 {
		t.Fatalf("steps = %#v", got[0].Steps)
	}
}

func TestProbeUsabilityRejectsSharedSecretMismatch(t *testing.T) {
	bin := fakeUsabilityOpenSSL(t, "OTHER-SECRET", 0, "")
	got := ProbeUsability(context.Background(), bin, 5*time.Second, []Algorithm{{Name: "ML-KEM-1024", Kind: "kem"}})
	if len(got) != 1 || got[0].State != Unavailable {
		t.Fatalf("results = %#v", got)
	}
	if !strings.Contains(got[0].Reason, "shared secret") {
		t.Fatalf("reason = %q", got[0].Reason)
	}
}

func TestProbeUsabilityRejectsEmptySharedSecret(t *testing.T) {
	bin := fakeUsabilityOpenSSL(t, "", 0, "")
	got := ProbeUsability(context.Background(), bin, 5*time.Second, []Algorithm{{Name: "ML-KEM-512", Kind: "kem"}})
	if len(got) != 1 || got[0].State != Unavailable {
		t.Fatalf("empty secret incorrectly accepted: %#v", got)
	}
}

func TestProbeUsabilitySignatureVerifyFailureIsUnavailable(t *testing.T) {
	bin := fakeUsabilityOpenSSL(t, "SHAREDSECRET", 1, "")
	got := ProbeUsability(context.Background(), bin, 5*time.Second, []Algorithm{{Name: "ML-DSA-65", Kind: "signature"}})
	if len(got) != 1 || got[0].State != Unavailable {
		t.Fatalf("results = %#v", got)
	}
	if !strings.Contains(got[0].Reason, "verify") {
		t.Fatalf("reason = %q", got[0].Reason)
	}
}

func TestProbeUsabilityMarksSignatureUsableAfterVerifiedRoundtrip(t *testing.T) {
	bin := fakeUsabilityOpenSSL(t, "SHAREDSECRET", 0, "")
	got := ProbeUsability(context.Background(), bin, 5*time.Second, []Algorithm{{Name: "ML-DSA-44", Kind: "signature"}})
	if len(got) != 1 || got[0].State != Usable {
		t.Fatalf("results = %#v", got)
	}
}

func TestProbeUsabilityTimeoutIsUnavailableNotUsable(t *testing.T) {
	bin := fakeUsabilityOpenSSL(t, "SHAREDSECRET", 0, "sleep 2;")
	got := ProbeUsability(context.Background(), bin, 200*time.Millisecond, []Algorithm{{Name: "ML-KEM-768", Kind: "kem"}})
	if len(got) != 1 || got[0].State != Unavailable {
		t.Fatalf("timeout produced usable evidence: %#v", got)
	}
	if !strings.Contains(got[0].Reason, "timed out") {
		t.Fatalf("reason = %q", got[0].Reason)
	}
}

func TestProbeUsabilitySkipsUnregisteredPQCName(t *testing.T) {
	bin := fakeUsabilityOpenSSL(t, "SHAREDSECRET", 0, "")
	got := ProbeUsability(context.Background(), bin, 5*time.Second, []Algorithm{{Name: "Kyber768", Kind: "kem"}})
	if len(got) != 0 {
		t.Fatalf("unregistered name probed: %#v", got)
	}
}

func TestApplyUsabilityPromotesOnlyMatchingAdvertisedAlgorithm(t *testing.T) {
	providers := []Provider{{Name: "default", Active: true, Algorithms: []Algorithm{
		{Name: "ML-KEM-768", Kind: "kem", State: Advertised},
		{Name: "ML-DSA-65", Kind: "signature", State: Advertised},
	}}}
	ApplyUsability(providers, []UsabilityResult{{Algorithm: "ML-KEM-768", Kind: "kem", State: Usable, Steps: []string{"genpkey"}}})
	if providers[0].Algorithms[0].State != Usable {
		t.Fatalf("kem state = %q", providers[0].Algorithms[0].State)
	}
	if providers[0].Algorithms[1].State != Advertised {
		t.Fatalf("unmeasured algorithm state = %q", providers[0].Algorithms[1].State)
	}
}

func TestApplyUsabilityNeverPromotesInactiveProvider(t *testing.T) {
	providers := []Provider{{Name: "default", Active: false, Algorithms: []Algorithm{{Name: "ML-KEM-768", Kind: "kem", State: Unavailable}}}}
	ApplyUsability(providers, []UsabilityResult{{Algorithm: "ML-KEM-768", Kind: "kem", State: Usable}})
	if providers[0].Algorithms[0].State != Unavailable {
		t.Fatalf("inactive provider promoted: %q", providers[0].Algorithms[0].State)
	}
}

func TestApplyUsabilityPromotionRequiresKindMatch(t *testing.T) {
	providers := []Provider{{Name: "default", Active: true, Algorithms: []Algorithm{{Name: "ML-DSA-65", Kind: "signature", State: Advertised}}}}
	ApplyUsability(providers, []UsabilityResult{{Algorithm: "ML-DSA-65", Kind: "kem", State: Usable}})
	if providers[0].Algorithms[0].State != Advertised {
		t.Fatalf("kind mismatch promoted: %q", providers[0].Algorithms[0].State)
	}
}
