package cipher

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

// TestCMACNISTVectors is the correctness gate for the CMAC primitive: every
// NIST SP 800-38B Appendix D case must reproduce the standard's published tag
// bit for bit, for all three AES key sizes.
func TestCMACNISTVectors(t *testing.T) {
	passed, err := VerifyCMACVectors()
	if err != nil {
		t.Fatalf("CMAC known-answer vectors failed: %v", err)
	}
	if want := len(NISTCMACVectors); passed != want {
		t.Fatalf("passed = %d, want %d", passed, want)
	}
	t.Logf("%d/%d NIST SP 800-38B CMAC vectors bit-exact", passed, len(NISTCMACVectors))
}

// TestCMACVectorShape validates the vectors themselves so a mistyped hex
// constant fails as a data error rather than looking like a broken CMAC.
func TestCMACVectorShape(t *testing.T) {
	for _, v := range NISTCMACVectors {
		key, err := hex.DecodeString(v.Key)
		if err != nil {
			t.Errorf("%s: bad Key hex: %v", v.Name, err)
			continue
		}
		wantKeyLen := v.KeyBits / 8
		if len(key) != wantKeyLen {
			t.Errorf("%s: Key is %d bytes, want %d for %d-bit AES", v.Name, len(key), wantKeyLen, v.KeyBits)
		}
		if _, err := hex.DecodeString(v.Msg); err != nil {
			t.Errorf("%s: bad Msg hex: %v", v.Name, err)
		}
		mac, err := hex.DecodeString(v.MAC)
		if err != nil {
			t.Errorf("%s: bad MAC hex: %v", v.Name, err)
			continue
		}
		if len(mac) != CMACBlockSize {
			t.Errorf("%s: MAC is %d bytes, want %d", v.Name, len(mac), CMACBlockSize)
		}
	}
}

// TestCMACStreamingMatchesOneShot proves the streaming path: writing a
// message in arbitrary chunks must give the same tag as one Write, for all
// three AES key sizes and for messages both aligned and unaligned to the
// block size.
func TestCMACStreamingMatchesOneShot(t *testing.T) {
	keys := map[int][]byte{
		128: {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10},
		192: {0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28},
		256: {0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48},
	}
	// 67 bytes: four full blocks plus a 3-byte tail, so the streaming path
	// exercises both the block folding and the partial-block buffering.
	msg := make([]byte, 67)
	for i := range msg {
		msg[i] = byte(i*13 + 7)
	}

	for bits, key := range keys {
		want, err := CMACSum(key, msg)
		if err != nil {
			t.Fatalf("AES-%d: %v", bits, err)
		}

		for split := 0; split <= len(msg); split++ {
			c, err := NewCMAC(key)
			if err != nil {
				t.Fatalf("AES-%d: %v", bits, err)
			}
			if _, err := c.Write(msg[:split]); err != nil {
				t.Fatalf("AES-%d split %d: write: %v", bits, split, err)
			}
			if _, err := c.Write(msg[split:]); err != nil {
				t.Fatalf("AES-%d split %d: write: %v", bits, split, err)
			}
			if got := c.Sum(); !bytes.Equal(got, want) {
				t.Fatalf("AES-%d split %d: got %s want %s",
					bits, split, hex.EncodeToString(got), hex.EncodeToString(want))
			}
		}
	}
}

// TestCMACStreamingByteAtATime is the worst case for the streaming path: one
// byte per Write, so every block is assembled across sixteen calls and the
// partial-block buffer is refilled on every call.
func TestCMACStreamingByteAtATime(t *testing.T) {
	key := []byte("byte-at-a-time-key-0123456789abc") // 32 bytes -> AES-256
	msg := make([]byte, 80)
	for i := range msg {
		msg[i] = byte(i)
	}
	want, err := CMACSum(key, msg)
	if err != nil {
		t.Fatal(err)
	}

	c, err := NewCMAC(key)
	if err != nil {
		t.Fatal(err)
	}
	for i := range msg {
		if _, err := c.Write(msg[i : i+1]); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	if got := c.Sum(); !bytes.Equal(got, want) {
		t.Fatalf("got %s want %s", hex.EncodeToString(got), hex.EncodeToString(want))
	}
}

// TestCMACSumIsIdempotent checks that Sum does not consume the state: calling
// it twice must give the same answer, and a Write after Sum must extend the
// message rather than start a new one.
func TestCMACSumIsIdempotent(t *testing.T) {
	key := make([]byte, 32) // AES-256
	for i := range key {
		key[i] = byte(i + 1)
	}
	c, err := NewCMAC(key)
	if err != nil {
		t.Fatal(err)
	}
	head := []byte("abcdefghijklmnopq") // 17 bytes: one full block plus one
	if _, err := c.Write(head); err != nil {
		t.Fatal(err)
	}
	first := c.Sum()
	second := c.Sum()
	if !bytes.Equal(first, second) {
		t.Fatalf("Sum is not idempotent: %s then %s",
			hex.EncodeToString(first), hex.EncodeToString(second))
	}

	tail := []byte("rstuvwxyz")
	if _, err := c.Write(tail); err != nil {
		t.Fatal(err)
	}
	want, err := CMACSum(key, append(append([]byte(nil), head...), tail...))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Sum(); !bytes.Equal(got, want) {
		t.Fatalf("after continuation: got %s want %s", hex.EncodeToString(got), hex.EncodeToString(want))
	}
}

// TestCMACReset checks that Reset returns the instance to the empty-message
// state: the tag after Reset must equal the one-shot tag of the empty
// message, for all three AES key sizes.
func TestCMACReset(t *testing.T) {
	for _, bits := range []int{128, 192, 256} {
		key := make([]byte, bits/8)
		for i := range key {
			key[i] = byte(i + 1)
		}
		c, err := NewCMAC(key)
		if err != nil {
			t.Fatalf("AES-%d: %v", bits, err)
		}
		if _, err := c.Write([]byte("something")); err != nil {
			t.Fatalf("AES-%d: %v", bits, err)
		}
		c.Reset()
		got := c.Sum()
		want, err := CMACSum(key, nil)
		if err != nil {
			t.Fatalf("AES-%d: %v", bits, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("AES-%d: after Reset: got %s want %s",
				bits, hex.EncodeToString(got), hex.EncodeToString(want))
		}
	}
}

// TestCMACSize pins the tag length: every key size produces a 16-byte tag.
func TestCMACSize(t *testing.T) {
	for _, bits := range []int{128, 192, 256} {
		key := make([]byte, bits/8)
		c, err := NewCMAC(key)
		if err != nil {
			t.Fatalf("AES-%d: %v", bits, err)
		}
		if c.Size() != CMACBlockSize {
			t.Errorf("AES-%d: Size() = %d, want %d", bits, c.Size(), CMACBlockSize)
		}
		if n := len(c.Sum()); n != CMACBlockSize {
			t.Errorf("AES-%d: len(Sum()) = %d, want %d", bits, n, CMACBlockSize)
		}
	}
}

// TestCMACKeySizes pins the accepted key lengths: 16, 24 and 32 bytes are
// the three AES key sizes, and anything else must be rejected by both the
// streaming constructor and the one-shot helper.
func TestCMACKeySizes(t *testing.T) {
	for _, bits := range []int{128, 192, 256} {
		key := make([]byte, bits/8)
		if _, err := NewCMAC(key); err != nil {
			t.Errorf("AES-%d: NewCMAC rejected a valid key: %v", bits, err)
		}
		if _, err := CMACSum(key, []byte("message")); err != nil {
			t.Errorf("AES-%d: CMACSum rejected a valid key: %v", bits, err)
		}
	}

	for _, n := range []int{0, 1, 15, 17, 23, 25, 31, 33, 64} {
		key := make([]byte, n)
		if _, err := NewCMAC(key); err == nil {
			t.Errorf("NewCMAC accepted a %d-byte key, want error", n)
		}
		if got, err := CMACSum(key, []byte("message")); err == nil {
			t.Errorf("CMACSum accepted a %d-byte key and returned %s, want error", n, hex.EncodeToString(got))
		}
	}
}

// TestCMACBoundaryVectors runs the four partial-block boundary cases
// (1, 15, 17 and 33 bytes) explicitly. They exercise the pad-and-XOR-K2
// final-block path at the lengths where it is most likely to be wrong, and
// they were agreed with an independent CMAC implementation before being
// transcribed.
func TestCMACBoundaryVectors(t *testing.T) {
	passed, err := VerifyCMACVectors()
	if err != nil {
		t.Fatalf("VerifyCMACVectors: %v", err)
	}
	boundary := 0
	for _, v := range NISTCMACVectors {
		if v.Source != "generated; agreed by Python cryptography CMAC" {
			continue
		}
		boundary++
	}
	if passed != len(NISTCMACVectors) {
		t.Fatalf("passed = %d, want %d", passed, len(NISTCMACVectors))
	}
	if boundary != 4 {
		t.Fatalf("boundary vectors = %d, want 4", boundary)
	}
	t.Logf("%d boundary vectors (1B, 15B, 17B, 33B) bit-exact", boundary)
}

// TestCMACHardwareVerify exercises the AF_ALG CMAC path against the pure-Go
// reference. It skips when the kernel has no reachable cmac(aes) driver,
// which is the case on the target host.
func TestCMACHardwareVerify(t *testing.T) {
	key := make([]byte, 32) // AES-256
	for i := range key {
		key[i] = byte(i + 1)
	}
	msg := []byte("the quick brown fox jumps over the lazy dog")

	ok, err := CMACHardwareVerify(key, msg)
	if err != nil {
		t.Skipf("AF_ALG cmac unavailable: %v", err)
	}
	if !ok {
		t.Fatal("hardware and software CMAC disagree")
	}
	t.Log("AF_ALG CMAC and the pure-Go reference agree on the test message")
}

// TestCMACHardwareMatchesVectors runs every NIST SP 800-38B vector through
// AF_ALG as well, so the vectors prove both implementations rather than only
// the software one. It skips when the kernel has no reachable cmac(aes).
func TestCMACHardwareMatchesVectors(t *testing.T) {
	probeKey := make([]byte, 16)
	for i := range probeKey {
		probeKey[i] = 0x42
	}
	if err := probeAFALGCMAC(CMACKernelAlgorithm, probeKey); err != nil {
		t.Skipf("AF_ALG cmac unavailable: %v", err)
	}

	for _, v := range NISTCMACVectors {
		key, err := hex.DecodeString(v.Key)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		msg, err := hex.DecodeString(v.Msg)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		got, err := CMACHardwareSum(key, msg)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if hex.EncodeToString(got) != v.MAC {
			t.Errorf("%s: hardware got %s want %s", v.Name, hex.EncodeToString(got), v.MAC)
		}
	}
}

// TestCMACKernelInfo reports what the kernel registered, and skips the
// hardware assertions when there is no cmac(aes) driver. The informational
// part runs everywhere so the test output always says what was seen.
func TestCMACKernelInfo(t *testing.T) {
	info := CMACKernelInfo()
	if info.KernelDriver == "" {
		t.Logf("cmac(aes): no kernel driver registered (%s)", info.Error)
		return
	}
	t.Logf("cmac(aes): driver=%s priority=%d hardware=%v af_alg=%v",
		info.KernelDriver, info.KernelPriority, info.Hardware, info.AFALGAvailable)
	if info.Hardware && !info.AFALGAvailable {
		t.Errorf("hardware driver %s is registered but AF_ALG cannot reach it: %s",
			info.KernelDriver, info.Error)
	}
}

// TestCMACHardwareUnavailableIsClean pins the honest-probe contract: when the
// kernel has no cmac(aes) driver the hardware path must fail with the
// ErrCMACUnavailable sentinel, never with a fabricated result. On a host that
// does have the driver the test takes the other branch and proves the two
// implementations agree instead.
func TestCMACHardwareUnavailableIsClean(t *testing.T) {
	key := make([]byte, 32) // AES-256
	for i := range key {
		key[i] = byte(i + 1)
	}
	msg := []byte("probe message")

	got, err := CMACHardwareSum(key, msg)
	if err == nil {
		// Hardware is reachable here: the contract is that it agrees with the
		// reference, bit for bit.
		ok, verr := CMACHardwareVerify(key, msg)
		if verr != nil {
			t.Fatalf("hardware reachable but verify failed: %v", verr)
		}
		if !ok {
			t.Fatal("hardware and software CMAC disagree on a reachable host")
		}
		if len(got) != CMACBlockSize {
			t.Errorf("hardware tag is %d bytes, want %d", len(got), CMACBlockSize)
		}
		return
	}
	if !errors.Is(err, ErrCMACUnavailable) {
		t.Errorf("hardware error = %v, want it to wrap ErrCMACUnavailable", err)
	}
	if got != nil {
		t.Errorf("hardware returned a tag alongside the error: %s", hex.EncodeToString(got))
	}
}

// TestAFALGCMACValidation checks the socket-layer input validation directly:
// an empty algorithm name and a name longer than the 63-byte sockaddr_alg
// field must be rejected before any syscall is made. These paths are
// deterministic and run on every host, unlike the socket operations
// themselves.
func TestAFALGCMACValidation(t *testing.T) {
	key := make([]byte, 32) // AES-256
	for i := range key {
		key[i] = byte(i + 1)
	}

	if _, err := newAFALGCMAC("", key); err == nil {
		t.Error("newAFALGCMAC with an empty name accepted, want error")
	}
	longName := make([]byte, 64)
	for i := range longName {
		longName[i] = 'x'
	}
	if _, err := newAFALGCMAC(string(longName), key); err == nil {
		t.Error("newAFALGCMAC with a 64-byte name accepted, want error")
	}
}

// TestCMACHardwareEmptyMessage exercises the zero-length Write branch of the
// AF_ALG path: an empty message must produce the same tag as the pure-Go
// reference's empty-message computation, and the socket's Size/Name must
// report the bound algorithm. It skips when the kernel has no reachable
// cmac(aes) driver.
func TestCMACHardwareEmptyMessage(t *testing.T) {
	key := make([]byte, 16)
	for i := range key {
		key[i] = byte(i)
	}
	h, err := newAFALGCMAC(CMACKernelAlgorithm, key)
	if err != nil {
		t.Skipf("AF_ALG cmac unavailable: %v", err)
	}
	defer h.Close()

	if _, err := h.Write(nil); err != nil {
		t.Fatalf("empty write: %v", err)
	}
	got, err := h.Sum()
	if err != nil {
		t.Fatalf("empty sum: %v", err)
	}
	want, err := CMACSum(key, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("empty message: got %s want %s", hex.EncodeToString(got), hex.EncodeToString(want))
	}
	if h.Size() != CMACBlockSize {
		t.Errorf("Size() = %d, want %d", h.Size(), CMACBlockSize)
	}
	if h.Name() != CMACKernelAlgorithm {
		t.Errorf("Name() = %q, want %q", h.Name(), CMACKernelAlgorithm)
	}
}

// BenchmarkCMACSoftware measures the pure-Go CMAC over a 64 KiB message.
func BenchmarkCMACSoftware(b *testing.B) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i*13 + 3)
	}
	data := cmacBenchData(64 * 1024)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := CMACSum(key, data); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkCMACHardware measures the same operation through AF_ALG. It skips
// when the kernel has no reachable cmac(aes) driver.
func BenchmarkCMACHardware(b *testing.B) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i*13 + 3)
	}
	data := cmacBenchData(64 * 1024)

	h, err := newAFALGCMAC(CMACKernelAlgorithm, key)
	if err != nil {
		b.Skipf("AF_ALG cmac unavailable: %v", err)
	}
	defer h.Close()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := h.Reset(); err != nil {
			b.Fatal(err)
		}
		if _, err := h.Write(data); err != nil {
			b.Fatal(err)
		}
		if _, err := h.Sum(); err != nil {
			b.Fatal(err)
		}
	}
}
