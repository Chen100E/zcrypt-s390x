package cipher

// Coverage for the XTS hardware benchmark: the guard clauses and, on a host
// where the kernel's xts(aes) driver is reachable, a measured run whose
// round-trip must be verified by the benchmark itself.

import "testing"

// TestXTSHardwareBenchmarkMeasures runs the AF_ALG XTS benchmark and checks
// that it reports a verified, non-zero throughput for both directions. It
// skips when the kernel path is unreachable, which is the honest answer on
// hosts without xts(aes).
func TestXTSHardwareBenchmarkMeasures(t *testing.T) {
	const keyBits, blockSize, iterations = 256, 1024, 10

	res, err := XTSHardwareBenchmark(keyBits, blockSize, iterations)
	if err != nil {
		t.Skipf("AF_ALG xts(aes) unavailable: %v", err)
	}
	if !res.Verified {
		t.Error("hardware benchmark did not verify its own round-trip")
	}
	if res.EncryptMBps <= 0 || res.DecryptMBps <= 0 {
		t.Errorf("throughput enc=%.2f dec=%.2f MB/s, want > 0", res.EncryptMBps, res.DecryptMBps)
	}
	if res.HardwarePath != XTSKernelAlgorithm {
		t.Errorf("HardwarePath = %q, want %q", res.HardwarePath, XTSKernelAlgorithm)
	}
	if res.KeyBytes != 64 {
		t.Errorf("KeyBytes = %d, want 64 for a 256-bit XTS key", res.KeyBytes)
	}
}

// TestXTSHardwareBenchmarkValidation covers the guard clauses of
// XTSHardwareBenchmark.
func TestXTSHardwareBenchmarkValidation(t *testing.T) {
	for _, c := range []struct {
		name       string
		keyBits    int
		blockSize  int
		iterations int
	}{
		{"zero iterations", 256, 1024, 0},
		{"data unit below the minimum", 256, XTSMinDataUnit - 1, 1},
		{"bad key size", 100, 1024, 1},
	} {
		if _, err := XTSHardwareBenchmark(c.keyBits, c.blockSize, c.iterations); err == nil {
			t.Errorf("%s: expected an error", c.name)
		}
	}
}

// TestXTSHardwareRejectsBadInput covers the guard clauses of xtsHardware
// that run before any socket is opened: the data-unit floor, the key split
// and the tweak length.
func TestXTSHardwareRejectsBadInput(t *testing.T) {
	goodKey := make([]byte, 32)
	tweak := make([]byte, XTSBlockSize)

	if _, err := XTSHardwareEncrypt(goodKey, tweak, make([]byte, XTSMinDataUnit-1)); err == nil {
		t.Error("XTS hardware encrypt accepted a data unit below the minimum")
	}
	if _, err := XTSHardwareEncrypt(make([]byte, 16), tweak, make([]byte, 32)); err == nil {
		t.Error("XTS hardware encrypt accepted a 16-byte key")
	}
	if _, err := XTSHardwareEncrypt(goodKey, make([]byte, 15), make([]byte, 32)); err == nil {
		t.Error("XTS hardware encrypt accepted a 15-byte tweak")
	}
	if _, err := XTSHardwareDecrypt(goodKey, tweak, make([]byte, XTSMinDataUnit-1)); err == nil {
		t.Error("XTS hardware decrypt accepted a data unit below the minimum")
	}
}

// TestXTSComparisonRecordsErrors covers the error branches of XTSComparison:
// a bad key size fails the pure-Go path, and a bogus kernel algorithm name
// records a hardware error without invalidating the portable row.
func TestXTSComparisonRecordsErrors(t *testing.T) {
	// The pure-Go benchmark rejects the key size, so the row must be an
	// error row.
	row := XTSComparison(100, 1024, 1)
	if row.Error == "" {
		t.Error("a bad key size must be recorded in the row's Error field")
	}

	// With a valid key size but an unreachable kernel algorithm, the portable
	// row must still be valid and the hardware failure recorded separately.
	saved := xtsAlgorithm
	xtsAlgorithm = "definitely-not-a-registered-skcipher"
	defer func() { xtsAlgorithm = saved }()

	row = XTSComparison(256, 1024, 1)
	if row.Error != "" {
		t.Errorf("row Error = %q, want empty: the portable path should succeed", row.Error)
	}
	if !row.Verified {
		t.Error("the portable row must be verified even when the hardware path fails")
	}
	if row.HardwareError == "" {
		t.Error("the hardware failure must be recorded in HardwareError")
	}
	if row.HardwareMBps != 0 {
		t.Errorf("HardwareMBps = %v, want 0 when the hardware path failed", row.HardwareMBps)
	}
}
