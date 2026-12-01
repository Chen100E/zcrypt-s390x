package cipher

// Coverage for the SHA-3 surface: the convenience constructors that had no
// direct test, the hex nibble decoder's invalid-character branch, and the
// AF_ALG hardware benchmark with its guard clauses. The digests below are
// the FIPS 202 one-block known-answer values for "abc", reproduced
// independently with Python hashlib before being transcribed.

import (
	"hash"
	"testing"
)

// TestNewSHA3ConvenienceConstructors covers NewSHA3_224 and NewSHA3_384,
// which the vector suite never calls directly, against the FIPS 202
// known-answer digests of the one-block message "abc".
func TestNewSHA3ConvenienceConstructors(t *testing.T) {
	const msg = "abc"
	cases := []struct {
		name string
		h    hash.Hash
		want string
	}{
		{"SHA3-224", NewSHA3_224(), "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf"},
		{"SHA3-256", NewSHA3_256(), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"},
		{"SHA3-384", NewSHA3_384(), "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"},
		{"SHA3-512", NewSHA3_512(), "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"},
	}
	for _, c := range cases {
		if _, err := c.h.Write([]byte(msg)); err != nil {
			t.Fatalf("%s: write: %v", c.name, err)
		}
		if got := hexEncode(c.h.Sum(nil)); got != c.want {
			t.Errorf("%s(\"abc\") = %s, want %s", c.name, got, c.want)
		}
	}
}

// TestHexNibble covers the valid and invalid character branches of the
// vector-message hex decoder. Invalid characters must decode to 0 rather than
// panic, because a malformed vector's digest comparison must fail cleanly.
func TestHexNibble(t *testing.T) {
	valid := map[byte]byte{
		'0': 0, '5': 5, '9': 9,
		'a': 10, 'f': 15,
		'A': 10, 'F': 15,
	}
	for c, want := range valid {
		if got := hexNibble(c); got != want {
			t.Errorf("hexNibble(%q) = %d, want %d", c, got, want)
		}
	}
	for _, c := range []byte{'g', 'G', 'z', ' ', ':', '@', 0x7f} {
		if got := hexNibble(c); got != 0 {
			t.Errorf("hexNibble(%q) = %d, want 0 for an invalid character", c, got)
		}
	}
}

// TestSHA3HardwareBenchmark measures the AF_ALG SHA-3 path and checks its
// digest against the pure-Go reference, so the throughput figure is tied to
// a computation that was actually performed. The guard clauses run
// deterministically on every host.
func TestSHA3HardwareBenchmark(t *testing.T) {
	const blockSize, iterations = 1024, 10

	res, err := SHA3HardwareBenchmark(SHA3_256, blockSize, iterations)
	if err != nil {
		t.Skipf("AF_ALG sha3-256 unavailable: %v", err)
	}
	data := make([]byte, blockSize)
	for i := range data {
		data[i] = byte((i * 11) % 251)
	}
	if want := hexEncode(SHA3Sum(SHA3_256, data)); res.Digest != want {
		t.Errorf("hardware digest = %s, want %s (pure-Go reference)", res.Digest, want)
	}
	if res.MBps <= 0 {
		t.Errorf("MBps = %v, want > 0", res.MBps)
	}
	if res.Backend != "af_alg" || res.Variant != "SHA3-256" {
		t.Errorf("result identity = %q/%q, want af_alg/SHA3-256", res.Backend, res.Variant)
	}

	if _, err := SHA3HardwareBenchmark(SHA3_256, 0, iterations); err == nil {
		t.Error("zero block size was accepted")
	}
	if _, err := SHA3HardwareBenchmark(SHA3_256, blockSize, 0); err == nil {
		t.Error("zero iterations were accepted")
	}
}

// TestSHA3KernelInfoUnknownVariant covers the guard in SHA3KernelInfo that
// rejects a variant without a kernel name before it reads /proc/crypto.
func TestSHA3KernelInfoUnknownVariant(t *testing.T) {
	info := SHA3KernelInfo(SHA3Variant(999))
	if info.Error == "" {
		t.Error("an unknown SHA-3 variant must be reported with an error")
	}
	if info.KernelDriver != "" {
		t.Errorf("KernelDriver = %q, want empty for an unknown variant", info.KernelDriver)
	}
	if info.AFALGAvailable {
		t.Error("an unknown variant must not report AF_ALG availability")
	}
}
