package cipher

// Coverage for the AES-256-GCM benchmark suite's error propagation: a
// malformed key must fail the whole suite rather than run with a
// half-initialized result set.

import "testing"

// TestAESGCMBenchmarkSuitePropagatesErrors covers the error branch of
// AESGCMBenchmarkSuite. A key of the wrong length makes every per-size
// benchmark fail, and the suite must return the error instead of a partial
// result.
func TestAESGCMBenchmarkSuitePropagatesErrors(t *testing.T) {
	results, err := AESGCMBenchmarkSuite(make([]byte, 16), 1)
	if err == nil {
		t.Fatal("AESGCMBenchmarkSuite accepted a 16-byte key")
	}
	if len(results) != 0 {
		t.Errorf("suite returned %d partial results alongside the error, want none", len(results))
	}
}

// TestBytesEqualLengthMismatch covers the length guard of the byte-slice
// equality helper, which the vector comparisons reach only when lengths
// disagree.
func TestBytesEqualLengthMismatch(t *testing.T) {
	if bytesEqual([]byte{1, 2, 3}, []byte{1, 2}) {
		t.Error("bytesEqual reported equality for different lengths")
	}
	if bytesEqual([]byte{1, 2}, []byte{1, 2, 3}) {
		t.Error("bytesEqual reported equality when b is longer")
	}
	if !bytesEqual(nil, nil) {
		t.Error("bytesEqual(nil, nil) = false, want true")
	}
	if !bytesEqual([]byte{1, 2, 3}, []byte{1, 2, 3}) {
		t.Error("bytesEqual reported inequality for identical slices")
	}
}
