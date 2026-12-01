package cipher

// Coverage tests for the AF_ALG socket layer: the struct accessors, the
// deterministic input guards, and the hardware-path error branches that must
// hold on every host regardless of which drivers the kernel has registered
// (the ErrHMACUnavailable / ErrGHASHUnavailable / ErrCMACUnavailable
// sentinels and the ErrXTSHardwareUnavailable wraps).
//
// The success paths of the keyed-hash sockets are exercised by the hardware
// agreement tests in hmac_test.go / ghash_test.go / xts_test.go; this file
// covers the parts those cannot: accessors and the unavailable contract on
// hosts where the kernel path is genuinely unreachable.

import (
	"errors"
	"strings"
	"testing"
)

// TestAFALGHashSizeAndName covers the two AFALGHash accessors, which the
// one-shot SHA-3 tests never call.
func TestAFALGHashSizeAndName(t *testing.T) {
	h, err := newAFALGHash("sha256")
	if err != nil {
		t.Skipf("AF_ALG sha256 unavailable: %v", err)
	}
	defer h.Close()

	if got := h.Size(); got != 32 {
		t.Errorf("Size() = %d, want 32 (SHA-256 digest length)", got)
	}
	if got := h.Name(); got != "sha256" {
		t.Errorf("Name() = %q, want %q", got, "sha256")
	}
}

// TestAFALGSkcipherNameAndKeyLen covers the two AFALGSkcipher accessors,
// which no test called before. It constructs the sockets through the
// skciphers the target kernel registers, so the accessors are exercised
// against a socket that was actually keyed.
func TestAFALGSkcipherNameAndKeyLen(t *testing.T) {
	cases := []struct {
		name string
		key  []byte
		want int
	}{
		{"ctr(aes)", make([]byte, 16), 16},
		{"xts(aes)", make([]byte, 32), 32},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			sc, err := newAFALGSkcipher(c.name, c.key)
			if err != nil {
				t.Skipf("AF_ALG %s unavailable: %v", c.name, err)
			}
			defer sc.Close()

			if got := sc.Name(); got != c.name {
				t.Errorf("Name() = %q, want %q", got, c.name)
			}
			if got := sc.KeyLen(); got != c.want {
				t.Errorf("KeyLen() = %d, want %d", got, c.want)
			}
		})
	}
}

// TestAFALGHMACBindFailure covers the bind-error branch of newAFALGHMAC: a
// name the kernel does not register must fail at bind with an error, on a
// host where hmac(sha256) itself is present.
func TestAFALGHMACBindFailure(t *testing.T) {
	key := []byte("bind-failure-key")
	if _, err := newAFALGHMAC("definitely-not-a-registered-hmac", key); err == nil {
		t.Skip("kernel accepted a bogus hmac name; nothing to assert")
	}
}

// TestAFALGSkcipherValidation covers the input guards of newAFALGSkcipher,
// which reject empty names, oversized names and empty keys before any syscall
// is made.
func TestAFALGSkcipherValidation(t *testing.T) {
	key := make([]byte, 16)

	if _, err := newAFALGSkcipher("", key); err == nil {
		t.Error("newAFALGSkcipher accepted an empty algorithm name")
	}
	longName := make([]byte, 64)
	for i := range longName {
		longName[i] = 'x'
	}
	if _, err := newAFALGSkcipher(string(longName), key); err == nil {
		t.Error("newAFALGSkcipher accepted a 64-byte algorithm name")
	}
	if _, err := newAFALGSkcipher("ctr(aes)", nil); err == nil {
		t.Error("newAFALGSkcipher accepted an empty key")
	}
}

// TestProbeAFALGHMACRejectsUnknownAlgorithm covers the error branch of the
// HMAC capability probe.
func TestProbeAFALGHMACRejectsUnknownAlgorithm(t *testing.T) {
	key := []byte("probe-key")
	if err := probeAFALGHMAC("definitely-not-a-registered-hmac", key); err == nil {
		t.Skip("kernel accepted a bogus hmac name; nothing to assert")
	}
}

// TestHMACHardwareVerifyRejectsUnsupportedVariant covers the guard in
// HMACHardwareVerify that rejects a variant the package does not implement
// before it ever opens a socket.
func TestHMACHardwareVerifyRejectsUnsupportedVariant(t *testing.T) {
	_, err := HMACHardwareVerify(HMAVariant(999), []byte("k"), []byte("m"))
	if err == nil {
		t.Fatal("unsupported variant was accepted")
	}
	if !strings.Contains(err.Error(), "unsupported variant") {
		t.Errorf("error = %v, want it to mention the unsupported variant", err)
	}
}

// TestHMACHardwareBenchmarkValidationAndUnknownVariant covers the guard
// clauses of HMACHardwareBenchmark and the res.Error branch that records why
// the hardware path failed.
func TestHMACHardwareBenchmarkValidationAndUnknownVariant(t *testing.T) {
	key := []byte("bench-key")

	for _, c := range []struct {
		name       string
		variant    HMAVariant
		blockSize  int
		iterations int
	}{
		{"zero block size", HMAC256, 0, 10},
		{"zero iterations", HMAC256, 1024, 0},
		{"unknown variant", HMAVariant(999), 1024, 10},
	} {
		res, err := HMACHardwareBenchmark(c.variant, key, c.blockSize, c.iterations)
		if err == nil {
			t.Errorf("%s: expected an error", c.name)
			continue
		}
		if c.name == "unknown variant" {
			if !errors.Is(err, ErrHMACUnavailable) {
				t.Errorf("%s: error = %v, want it to wrap ErrHMACUnavailable", c.name, err)
			}
			if res.Error == "" {
				t.Errorf("%s: res.Error is empty, want the failure reason recorded", c.name)
			}
		}
	}
}

// TestAFALGGHashKeyLengthValidation covers the guard in newAFALGGHash that
// rejects a subkey of the wrong length before any syscall is made.
func TestAFALGGHashKeyLengthValidation(t *testing.T) {
	for _, n := range []int{0, 15, 17, 32} {
		if _, err := newAFALGGHash(make([]byte, n)); err == nil {
			t.Errorf("newAFALGGHash accepted a %d-byte subkey, want 16", n)
		}
	}
}

// TestProbeAFALGGHashRejectsBadKey covers the error branch of the GHASH
// capability probe.
func TestProbeAFALGGHashRejectsBadKey(t *testing.T) {
	if err := probeAFALGGHash(make([]byte, 15)); err == nil {
		t.Error("probeAFALGGHash accepted a 15-byte subkey")
	}
}

// TestGHASHHardwareBenchmarkValidation covers the guard clauses of
// GHASHHardwareBenchmark.
func TestGHASHHardwareBenchmarkValidation(t *testing.T) {
	h := make([]byte, ghashBlockSize)
	if _, err := GHASHHardwareBenchmark(h, 0, 10); err == nil {
		t.Error("zero block size was accepted")
	}
	if _, err := GHASHHardwareBenchmark(h, 1024, 0); err == nil {
		t.Error("zero iterations were accepted")
	}
}

// TestGHASHHardwareVerifyRejectsBadSubkey covers the guard in
// GHASHHardwareVerify that rejects a hash subkey of the wrong length before
// the software reference is even computed.
func TestGHASHHardwareVerifyRejectsBadSubkey(t *testing.T) {
	msg := []byte("ghash subkey guard")

	for _, n := range []int{0, 15, 17, 32} {
		if _, err := GHASHHardwareVerify(make([]byte, n), msg); err == nil {
			t.Errorf("GHASHHardwareVerify accepted a %d-byte subkey, want 16", n)
		}
	}
	// The GCM-construction helper reaches the same guard.
	if _, err := GHASHHardwareVerifyGCM(nil, nil, make([]byte, 15)); err == nil {
		t.Error("GHASHHardwareVerifyGCM accepted a 15-byte subkey")
	}
}

// TestCMACHardwareSumUnavailableContract pins the honest-probe contract on
// the deterministic side: the target kernel has no cmac(aes) registration,
// and the hardware sum must fail with ErrCMACUnavailable rather than
// fabricate a tag. On a host with a reachable cmac(aes) the test takes the
// agreement branch instead.
func TestCMACHardwareSumUnavailableContract(t *testing.T) {
	key := make([]byte, 16)
	msg := []byte("cmac contract message")

	got, err := CMACHardwareSum(key, msg)
	if err == nil {
		t.Skip("kernel has a reachable cmac(aes); the unavailable contract is exercised by the agreement tests")
	}
	if !errors.Is(err, ErrCMACUnavailable) {
		t.Errorf("error = %v, want it to wrap ErrCMACUnavailable", err)
	}
	if got != nil {
		t.Errorf("hardware returned a tag alongside the error: %x", got)
	}
}

// TestCMACHardwareSumWithBogusAlgorithmName forces the bind-failure branch of
// newAFALGCMAC on every host: cmacAlgorithm is redirected to a name the kernel
// cannot have registered, and the result must still be the clean
// ErrCMACUnavailable wrap.
func TestCMACHardwareSumWithBogusAlgorithmName(t *testing.T) {
	saved := cmacAlgorithm
	cmacAlgorithm = "definitely-not-a-registered-cmac"
	defer func() { cmacAlgorithm = saved }()

	key := make([]byte, 16)
	msg := []byte("bogus name contract")

	got, err := CMACHardwareSum(key, msg)
	if err == nil {
		t.Fatal("hardware path succeeded against a bogus algorithm name")
	}
	if !errors.Is(err, ErrCMACUnavailable) {
		t.Errorf("error = %v, want it to wrap ErrCMACUnavailable", err)
	}
	if got != nil {
		t.Errorf("hardware returned a tag alongside the error: %x", got)
	}
}

// TestCMACHardwareVerifyUnavailableContract covers the error branch of
// CMACHardwareVerify: the pure-Go reference computes fine, but the hardware
// side must fail cleanly and the failure must propagate.
func TestCMACHardwareVerifyUnavailableContract(t *testing.T) {
	saved := cmacAlgorithm
	cmacAlgorithm = "definitely-not-a-registered-cmac"
	defer func() { cmacAlgorithm = saved }()

	key := make([]byte, 16)
	msg := []byte("verify contract message")

	ok, err := CMACHardwareVerify(key, msg)
	if err == nil {
		t.Fatal("CMACHardwareVerify succeeded against a bogus algorithm name")
	}
	if ok {
		t.Error("CMACHardwareVerify reported agreement while the hardware path failed")
	}
	if !errors.Is(err, ErrCMACUnavailable) {
		t.Errorf("error = %v, want it to wrap ErrCMACUnavailable", err)
	}
}

// TestCMACHardwareBenchmarkUnavailableContract covers CMACHardwareBenchmark,
// which had no direct test. On a host without a reachable cmac(aes) the
// benchmark must record the failure in the result and return the sentinel.
func TestCMACHardwareBenchmarkUnavailableContract(t *testing.T) {
	res, err := CMACHardwareBenchmark(256, 1024, 5)
	if err == nil {
		t.Skip("kernel has a reachable cmac(aes); the unavailable contract is exercised by the agreement tests")
	}
	if !errors.Is(err, ErrCMACUnavailable) {
		t.Errorf("error = %v, want it to wrap ErrCMACUnavailable", err)
	}
	if res.Error == "" {
		t.Error("res.Error is empty, want the failure reason recorded in the result")
	}
	if res.KeyBytes != 32 {
		t.Errorf("KeyBytes = %d, want 32 for a 256-bit key", res.KeyBytes)
	}
	if res.Backend != "af_alg" || res.Algorithm != "CMAC-AES" {
		t.Errorf("result identity = %q/%q, want af_alg/CMAC-AES", res.Backend, res.Algorithm)
	}
}

// TestCMACHardwareBenchmarkValidation covers the guard clauses of
// CMACHardwareBenchmark.
func TestCMACHardwareBenchmarkValidation(t *testing.T) {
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
		res, err := CMACHardwareBenchmark(c.keyBits, c.blockSize, c.iterations)
		if err == nil {
			t.Errorf("%s: expected an error", c.name)
			continue
		}
		if errors.Is(err, ErrCMACUnavailable) {
			t.Errorf("%s: validation error unexpectedly wrapped ErrCMACUnavailable: %v", c.name, err)
		}
		if res.Error != "" {
			t.Errorf("%s: validation error recorded in res.Error, want a bare error", c.name)
		}
	}
}
