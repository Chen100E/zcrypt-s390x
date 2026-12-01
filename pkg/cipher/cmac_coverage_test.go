package cipher

// Coverage for the pure-Go CMAC benchmark helpers, which had no direct
// tests: the shared benchmark buffer, the key-size mapping, and
// CMACSoftwareBenchmark with its guard clauses. The Sum recorded by the
// benchmark is checked against the one-shot reference on the same buffer, so
// the throughput row is tied to a computation that was actually performed.

import "testing"

// TestCMACBenchDataShape pins the deterministic benchmark buffer the two
// CMAC backends share. Both backends must MAC identical bytes, which is what
// makes the Sum fields of a software row and a hardware row comparable.
func TestCMACBenchDataShape(t *testing.T) {
	const blockSize = 64
	data := cmacBenchData(blockSize)
	if len(data) != blockSize {
		t.Fatalf("cmacBenchData(%d) returned %d bytes", blockSize, len(data))
	}
	for i, b := range data {
		if b != byte((i*7)%251) {
			t.Fatalf("byte %d = %#x, want %#x", i, b, byte((i*7)%251))
		}
	}
}

// TestCMACKeyBytes covers the AES key-size mapping and its error branch.
func TestCMACKeyBytes(t *testing.T) {
	for keyBits, want := range map[int]int{128: 16, 192: 24, 256: 32} {
		got, err := cmacKeyBytes(keyBits)
		if err != nil {
			t.Errorf("cmacKeyBytes(%d): unexpected error %v", keyBits, err)
			continue
		}
		if got != want {
			t.Errorf("cmacKeyBytes(%d) = %d, want %d", keyBits, got, want)
		}
	}
	for _, keyBits := range []int{0, 64, 100, 512} {
		if _, err := cmacKeyBytes(keyBits); err == nil {
			t.Errorf("cmacKeyBytes(%d) accepted an unsupported key size", keyBits)
		}
	}
}

// TestCMACSoftwareBenchmark checks the benchmark's shape and that its recorded
// Sum is the tag of the shared benchmark buffer, then covers the guard
// clauses.
func TestCMACSoftwareBenchmark(t *testing.T) {
	const keyBits, blockSize, iterations = 256, 1024, 5

	res, err := CMACSoftwareBenchmark(keyBits, blockSize, iterations)
	if err != nil {
		t.Fatalf("CMACSoftwareBenchmark: %v", err)
	}
	if res.Backend != "pure-go" || res.Algorithm != "CMAC-AES" {
		t.Errorf("identity = %q/%q, want pure-go/CMAC-AES", res.Backend, res.Algorithm)
	}
	if res.KeyBits != keyBits || res.KeyBytes != 32 || res.BlockSize != blockSize || res.Iterations != iterations {
		t.Errorf("result parameters = %d/%d/%d/%d, want %d/32/%d/%d",
			res.KeyBits, res.KeyBytes, res.BlockSize, res.Iterations,
			keyBits, blockSize, iterations)
	}
	if res.MBps <= 0 {
		t.Errorf("MBps = %v, want > 0", res.MBps)
	}

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i*13 + 3)
	}
	sum, err := CMACSum(key, cmacBenchData(blockSize))
	if err != nil {
		t.Fatalf("CMACSum: %v", err)
	}
	if want := hexEncode(sum); res.Sum != want {
		t.Errorf("Sum = %s, want %s (one-shot reference on the shared buffer)", res.Sum, want)
	}

	for _, c := range []struct {
		name       string
		keyBits    int
		blockSize  int
		iterations int
	}{
		{"zero block size", 256, 0, 5},
		{"zero iterations", 256, 1024, 0},
		{"bad key size", 100, 1024, 5},
	} {
		if _, err := CMACSoftwareBenchmark(c.keyBits, c.blockSize, c.iterations); err == nil {
			t.Errorf("%s: expected an error", c.name)
		}
	}
}
