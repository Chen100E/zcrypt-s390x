package cipher

// Coverage for the mode-dispatch edge cases: the DecryptWithMode guards that
// the existing invalid-input test does not reach, and the per-row error
// recording of AESModeComparison.

import "testing"

// TestDecryptWithModeRejectsBadInput covers the guard clauses of
// DecryptWithMode: block-multiple checks, IV length checks, the unknown-mode
// branch and the XTS tweak and data-unit constraints.
func TestDecryptWithModeRejectsBadInput(t *testing.T) {
	good16 := make([]byte, 16)
	good32 := make([]byte, 32)
	ct := make([]byte, 32)

	// ECB rejects ciphertext that is not a block multiple.
	if _, err := DecryptWithMode(ModeECB, good16, nil, make([]byte, 15)); err == nil {
		t.Error("ECB decrypt accepted a 15-byte ciphertext")
	}
	// CBC rejects a non-block-multiple ciphertext and a wrong-length IV.
	if _, err := DecryptWithMode(ModeCBC, good16, good16, make([]byte, 15)); err == nil {
		t.Error("CBC decrypt accepted a 15-byte ciphertext")
	}
	if _, err := DecryptWithMode(ModeCBC, good16, make([]byte, 8), ct); err == nil {
		t.Error("CBC decrypt accepted an 8-byte IV")
	}
	// CTR rejects a wrong-length IV.
	if _, err := DecryptWithMode(ModeCTR, good16, make([]byte, 12), ct); err == nil {
		t.Error("CTR decrypt accepted a 12-byte IV")
	}
	// An unknown mode is rejected.
	if _, err := DecryptWithMode(AESMode("OFB"), good32, good16, ct); err == nil {
		t.Error("unknown mode OFB was accepted for decryption")
	}
	// XTS rejects a wrong-length tweak and a too-small data unit.
	if _, err := DecryptWithMode(ModeXTS, good32, make([]byte, 15), ct); err == nil {
		t.Error("XTS decrypt accepted a 15-byte tweak")
	}
	if _, err := DecryptWithMode(ModeXTS, good32, good16, make([]byte, 15)); err == nil {
		t.Error("XTS decrypt accepted a 15-byte data unit")
	}
	// A bad key is rejected by every non-XTS mode.
	if _, err := DecryptWithMode(ModeCBC, make([]byte, 15), good16, ct); err == nil {
		t.Error("CBC decrypt accepted a 15-byte key")
	}
}

// TestAESModeComparisonRecordsPerModeErrors covers the error branch of
// AESModeComparison: when a mode cannot run (here because the key size is
// unsupported), the failure must be recorded on that row's Error field
// without aborting the comparison.
func TestAESModeComparisonRecordsPerModeErrors(t *testing.T) {
	rows := AESModeComparison(100, 4096, 2)
	if len(rows) != len(AESModeTable) {
		t.Fatalf("comparison returned %d rows, want %d", len(rows), len(AESModeTable))
	}
	seen := map[AESMode]bool{}
	for _, r := range rows {
		seen[r.Mode] = true
		if r.Error == "" {
			t.Errorf("%s: an unsupported key size must be recorded in Error", r.Mode)
		}
		if r.Instruction == "" {
			t.Errorf("%s: the mode's CPACF instruction must still be filled in", r.Mode)
		}
		if r.Verified {
			t.Errorf("%s: a failed row must not be marked Verified", r.Mode)
		}
	}
	for _, m := range []AESMode{ModeECB, ModeCBC, ModeCTR, ModeGCM, ModeXTS} {
		if !seen[m] {
			t.Errorf("comparison omitted mode %s", m)
		}
	}
}
