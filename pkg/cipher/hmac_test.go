package cipher

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

// TestHMACNISTVectors is the correctness gate for the HMAC primitive: every
// RFC 4231 case must reproduce the standard's published MAC bit for bit.
func TestHMACNISTVectors(t *testing.T) {
	passed, err := VerifyHMACVectors()
	if err != nil {
		t.Fatalf("HMAC known-answer vectors failed: %v", err)
	}
	if want := len(NISTHMACVectors); passed != want {
		t.Fatalf("passed = %d, want %d", passed, want)
	}
	t.Logf("%d/%d RFC 4231 HMAC vectors bit-exact", passed, len(NISTHMACVectors))
}

// TestHMACVectorShape validates the vectors themselves so a mistyped hex
// constant fails as a data error rather than looking like a broken HMAC.
func TestHMACVectorShape(t *testing.T) {
	for _, v := range NISTHMACVectors {
		key, err := hex.DecodeString(v.Key)
		if err != nil {
			t.Errorf("%s: bad Key hex: %v", v.Name, err)
			continue
		}
		if len(key) == 0 {
			t.Errorf("%s: Key is empty", v.Name)
		}
		if _, err := hex.DecodeString(v.Msg); err != nil {
			t.Errorf("%s: bad Msg hex: %v", v.Name, err)
		}
		mac, err := hex.DecodeString(v.MAC)
		if err != nil {
			t.Errorf("%s: bad MAC hex: %v", v.Name, err)
			continue
		}
		// Test Case 5 is the truncation case: 128 bits, not the full digest.
		// Every other vector carries the variant's complete output.
		wantLen := v.Variant.Size()
		if v.Name[:4] == "TC5-" {
			wantLen = 16
		}
		if len(mac) != wantLen {
			t.Errorf("%s: MAC is %d bytes, want %d", v.Name, len(mac), wantLen)
		}
	}
}

// TestHMACStreamingMatchesOneShot proves the streaming path: writing a message
// in arbitrary chunks must give the same MAC as one Write, for both variants.
func TestHMACStreamingMatchesOneShot(t *testing.T) {
	for _, v := range []HMAVariant{HMAC256, HMAC512} {
		key := []byte("streaming-key-0123456789")
		msg := make([]byte, 67)
		for i := range msg {
			msg[i] = byte(i*13 + 7)
		}
		want := HMACSum(v, key, msg)

		for split := 0; split <= len(msg); split++ {
			h, err := NewHMAC(v, key)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.Write(msg[:split]); err != nil {
				t.Fatalf("%s split %d: write: %v", v, split, err)
			}
			if _, err := h.Write(msg[split:]); err != nil {
				t.Fatalf("%s split %d: write: %v", v, split, err)
			}
			if got := h.Sum(); !bytes.Equal(got, want) {
				t.Fatalf("%s split %d: got %s want %s",
					v, split, hex.EncodeToString(got), hex.EncodeToString(want))
			}
		}
	}
}

// TestHMACStreamingByteAtATime is the worst case for the streaming path: one
// byte per Write, so every block is assembled across sixty-four calls.
func TestHMACStreamingByteAtATime(t *testing.T) {
	for _, v := range []HMAVariant{HMAC256, HMAC512} {
		key := []byte("byte-at-a-time")
		msg := make([]byte, 80)
		for i := range msg {
			msg[i] = byte(i)
		}
		want := HMACSum(v, key, msg)

		h, err := NewHMAC(v, key)
		if err != nil {
			t.Fatal(err)
		}
		for i := range msg {
			if _, err := h.Write(msg[i : i+1]); err != nil {
				t.Fatalf("%s write %d: %v", v, i, err)
			}
		}
		if got := h.Sum(); !bytes.Equal(got, want) {
			t.Fatalf("%s: got %s want %s", v, hex.EncodeToString(got), hex.EncodeToString(want))
		}
	}
}

// TestHMACSumIsIdempotent checks that Sum does not consume the state: calling
// it twice must give the same answer, and a Write after Sum must extend the
// message rather than start a new one.
func TestHMACSumIsIdempotent(t *testing.T) {
	for _, v := range []HMAVariant{HMAC256, HMAC512} {
		key := []byte("idempotent-key")
		h, err := NewHMAC(v, key)
		if err != nil {
			t.Fatal(err)
		}
		head := []byte("abcdefghijklmnopq") // 17 bytes: one full block plus one
		if _, err := h.Write(head); err != nil {
			t.Fatal(err)
		}
		first := h.Sum()
		second := h.Sum()
		if !bytes.Equal(first, second) {
			t.Fatalf("%s: Sum is not idempotent: %s then %s",
				v, hex.EncodeToString(first), hex.EncodeToString(second))
		}

		tail := []byte("rstuvwxyz")
		if _, err := h.Write(tail); err != nil {
			t.Fatal(err)
		}
		want := HMACSum(v, key, append(append([]byte(nil), head...), tail...))
		if got := h.Sum(); !bytes.Equal(got, want) {
			t.Fatalf("%s: after continuation: got %s want %s",
				v, hex.EncodeToString(got), hex.EncodeToString(want))
		}
	}
}

// TestHMACReset checks that Reset returns the instance to the empty-message
// state: the MAC after Reset must equal the one-shot MAC of the empty message.
func TestHMACReset(t *testing.T) {
	for _, v := range []HMAVariant{HMAC256, HMAC512} {
		key := []byte("reset-key")
		h, err := NewHMAC(v, key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.Write([]byte("something")); err != nil {
			t.Fatal(err)
		}
		h.Reset()
		got := h.Sum()
		want := HMACSum(v, key, nil)
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: after Reset: got %s want %s",
				v, hex.EncodeToString(got), hex.EncodeToString(want))
		}
	}
}

// TestHMACSizeAndBlockSize pins the hash-like parameters.
func TestHMACSizeAndBlockSize(t *testing.T) {
	cases := []struct {
		v         HMAVariant
		size      int
		blockSize int
	}{
		{HMAC256, 32, 64},
		{HMAC512, 64, 128},
	}
	for _, c := range cases {
		h, err := NewHMAC(c.v, []byte("sizes"))
		if err != nil {
			t.Fatal(err)
		}
		if h.Size() != c.size {
			t.Errorf("%s: Size() = %d, want %d", c.v, h.Size(), c.size)
		}
		if h.BlockSize() != c.blockSize {
			t.Errorf("%s: BlockSize() = %d, want %d", c.v, h.BlockSize(), c.blockSize)
		}
		if n := len(h.Sum()); n != c.size {
			t.Errorf("%s: len(Sum()) = %d, want %d", c.v, n, c.size)
		}
	}
}

// TestHMACUnknownVariant checks the constructor rejects a variant it does not
// implement rather than silently hashing with the wrong digest.
func TestHMACUnknownVariant(t *testing.T) {
	for _, v := range []HMAVariant{0, 224, 384, 1024} {
		if _, err := NewHMAC(v, []byte("k")); err == nil {
			t.Errorf("NewHMAC(%d) accepted, want error", int(v))
		}
		if HMACSum(v, []byte("k"), []byte("m")) != nil {
			t.Errorf("HMACSum(%d) should return nil for an unsupported variant", int(v))
		}
	}
}

// TestHMACConvenienceWrappers pins the per-variant entry points: the
// constructors and one-shot helpers must agree with the variant-based forms
// they wrap, and Variant must report the variant back.
func TestHMACConvenienceWrappers(t *testing.T) {
	key := []byte("wrapper-key")
	msg := []byte("wrapper message")

	for _, c := range []struct {
		v         HMAVariant
		oneShot   func([]byte, []byte) []byte
		newStream func([]byte) (*HMAC, error)
	}{
		{HMAC256, HMAC256Sum, NewHMAC256},
		{HMAC512, HMAC512Sum, NewHMAC512},
	} {
		want := HMACSum(c.v, key, msg)
		if got := c.oneShot(key, msg); !bytes.Equal(got, want) {
			t.Errorf("%s: one-shot wrapper got %s want %s",
				c.v, hex.EncodeToString(got), hex.EncodeToString(want))
		}

		h, err := c.newStream(key)
		if err != nil {
			t.Fatalf("%s: %v", c.v, err)
		}
		if h.Variant() != c.v {
			t.Errorf("%s: Variant() = %d, want %d", c.v, h.Variant(), c.v)
		}
		if _, err := h.Write(msg); err != nil {
			t.Fatalf("%s: %v", c.v, err)
		}
		if got := h.Sum(); !bytes.Equal(got, want) {
			t.Errorf("%s: streaming wrapper got %s want %s",
				c.v, hex.EncodeToString(got), hex.EncodeToString(want))
		}
	}
}

// TestHMACEmptyKey checks the degenerate but legal case of an empty key:
// RFC 2104 permits keys of any length including zero, and the result must
// equal the one-shot computation with the same empty key.
func TestHMACEmptyKey(t *testing.T) {
	for _, v := range []HMAVariant{HMAC256, HMAC512} {
		msg := []byte("message under an empty key")
		h, err := NewHMAC(v, nil)
		if err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		if _, err := h.Write(msg); err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		if got, want := h.Sum(), HMACSum(v, nil, msg); !bytes.Equal(got, want) {
			t.Fatalf("%s: got %s want %s", v, hex.EncodeToString(got), hex.EncodeToString(want))
		}
	}
}

// TestHMACHardwareVerify exercises the AF_ALG HMAC path against the pure-Go
// reference. It skips when the kernel has no reachable hmac driver, which is
// the case on hosts without the hmac module in /proc/crypto.
func TestHMACHardwareVerify(t *testing.T) {
	for _, v := range []HMAVariant{HMAC256, HMAC512} {
		key := []byte("hardware-verify-key")
		msg := []byte("the quick brown fox jumps over the lazy dog")

		ok, err := HMACHardwareVerify(v, key, msg)
		if err != nil {
			t.Skipf("%s AF_ALG unavailable: %v", v, err)
		}
		if !ok {
			t.Fatalf("%s: hardware and software HMAC disagree", v)
		}
	}
	t.Log("AF_ALG HMAC and the pure-Go reference agree on the test message")
}

// TestHMACHardwareMatchesVectors runs every RFC 4231 vector through AF_ALG as
// well, so the vectors prove both implementations rather than only the
// software one.
func TestHMACHardwareMatchesVectors(t *testing.T) {
	probeKey := make([]byte, 16)
	for i := range probeKey {
		probeKey[i] = 0x42
	}
	if err := probeAFALGHMAC(HMAC256.KernelName(), probeKey); err != nil {
		t.Skipf("AF_ALG hmac unavailable: %v", err)
	}

	for _, v := range NISTHMACVectors {
		key, err := hex.DecodeString(v.Key)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		msg, err := hex.DecodeString(v.Msg)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		got, err := HMACHardwareSum(v.Variant, key, msg)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		// Test Case 5 publishes a truncated MAC; compare the prefix. Every
		// other vector carries the variant's complete output.
		want, err := hex.DecodeString(v.MAC)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if len(want) > len(got) {
			t.Errorf("%s: hardware MAC is %d bytes, expected at least %d",
				v.Name, len(got), len(want))
			continue
		}
		if hex.EncodeToString(got[:len(want)]) != v.MAC {
			t.Errorf("%s: hardware got %s want %s", v.Name, hex.EncodeToString(got), v.MAC)
		}
	}
}

// TestHMACKernelInfo reports what the kernel registered, and skips the
// hardware assertions when there is no hmac driver. The informational part
// runs everywhere so the test output always says what was seen.
func TestHMACKernelInfo(t *testing.T) {
	for _, v := range []HMAVariant{HMAC256, HMAC512} {
		info := HMACKernelInfo(v)
		if info.KernelDriver == "" {
			t.Logf("%s: no kernel driver registered (%s)", v, info.Error)
			continue
		}
		t.Logf("%s: driver=%s priority=%d hardware=%v af_alg=%v",
			v, info.KernelDriver, info.KernelPriority, info.Hardware, info.AFALGAvailable)
		if info.Hardware && !info.AFALGAvailable {
			t.Errorf("%s: hardware driver %s is registered but AF_ALG cannot reach it: %s",
				v, info.KernelDriver, info.Error)
		}
	}
}

// TestHMACHardwareUnavailableIsClean pins the honest-probe contract: when the
// kernel has no hmac driver the hardware path must fail with the
// ErrHMACUnavailable sentinel, never with a fabricated result. On a host that
// does have the driver the test takes the other branch and proves the two
// implementations agree instead.
func TestHMACHardwareUnavailableIsClean(t *testing.T) {
	key := []byte("unavailable-contract-key")
	msg := []byte("probe message")

	got, err := HMACHardwareSum(HMAC256, key, msg)
	if err == nil {
		// Hardware is reachable here: the contract is that it agrees with the
		// reference, bit for bit.
		ok, verr := HMACHardwareVerify(HMAC256, key, msg)
		if verr != nil {
			t.Fatalf("hardware reachable but verify failed: %v", verr)
		}
		if !ok {
			t.Fatal("hardware and software HMAC disagree on a reachable host")
		}
		if len(got) != HMAC256.Size() {
			t.Errorf("hardware MAC is %d bytes, want %d", len(got), HMAC256.Size())
		}
		return
	}
	if !errors.Is(err, ErrHMACUnavailable) {
		t.Errorf("hardware error = %v, want it to wrap ErrHMACUnavailable", err)
	}
	if got != nil {
		t.Errorf("hardware returned a MAC alongside the error: %s", hex.EncodeToString(got))
	}
}

// TestAFALGHMACValidation checks the socket-layer input validation directly:
// an empty algorithm name and a name longer than the 63-byte sockaddr_alg
// field must be rejected before any syscall is made. These paths are
// deterministic and run on every host, unlike the socket operations themselves.
func TestAFALGHMACValidation(t *testing.T) {
	key := []byte("validation-key")

	if _, err := newAFALGHMAC("", key); err == nil {
		t.Error("newAFALGHMAC with an empty name accepted, want error")
	}
	longName := make([]byte, 64)
	for i := range longName {
		longName[i] = 'x'
	}
	if _, err := newAFALGHMAC(string(longName), key); err == nil {
		t.Error("newAFALGHMAC with a 64-byte name accepted, want error")
	}
}

// TestHMACHardwareEmptyMessage exercises the zero-length Write branch of the
// AF_ALG path: an empty message must produce the same MAC as the pure-Go
// reference's empty-message computation, and the socket's Size/Name must
// report the bound algorithm. It skips when the kernel has no reachable hmac
// driver.
func TestHMACHardwareEmptyMessage(t *testing.T) {
	for _, v := range []HMAVariant{HMAC256, HMAC512} {
		key := []byte("empty-message-key")

		h, err := newAFALGHMAC(v.KernelName(), key)
		if err != nil {
			t.Skipf("%s AF_ALG unavailable: %v", v, err)
		}
		defer h.Close()

		if h.Name() != v.KernelName() {
			t.Errorf("%s: Name() = %q, want %q", v, h.Name(), v.KernelName())
		}
		if h.Size() != v.Size() {
			t.Errorf("%s: Size() = %d, want %d", v, h.Size(), v.Size())
		}

		if _, err := h.Write(nil); err != nil {
			t.Fatalf("%s: empty write: %v", v, err)
		}
		got, err := h.Sum()
		if err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		want := HMACSum(v, key, nil)
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: empty-message MAC got %s want %s",
				v, hex.EncodeToString(got), hex.EncodeToString(want))
		}
	}
}

// TestHMACSoftwareBenchmark checks the benchmark returns a plausible figure and
// the same MAC the reference produces, so a report never shows throughput for
// a computation that was not actually performed.
func TestHMACSoftwareBenchmark(t *testing.T) {
	for _, v := range []HMAVariant{HMAC256, HMAC512} {
		key := []byte("benchmark-key")
		res, err := HMACSoftwareBenchmark(v, key, 1024, 50)
		if err != nil {
			t.Fatalf("%s benchmark: %v", v, err)
		}
		if res.MBps <= 0 {
			t.Errorf("%s: MBps = %v, want > 0", v, res.MBps)
		}
		if res.Backend != "pure-go" {
			t.Errorf("%s: Backend = %q, want pure-go", v, res.Backend)
		}
		data := hmacBenchData(1024)
		if want := hexEncode(HMACSum(v, key, data)); res.Sum != want {
			t.Errorf("%s: Sum = %s, want %s", v, res.Sum, want)
		}
	}
}

// TestHMACBenchmarkSumsAgree checks that both benchmarks hash the same bytes,
// so the Sum in a report's software row and hardware row are comparable.
// Without a shared buffer the two rows would each be self-consistent and
// jointly meaningless.
func TestHMACBenchmarkSumsAgree(t *testing.T) {
	key := []byte("agree-key")
	soft, err := HMACSoftwareBenchmark(HMAC256, key, 1024, 2)
	if err != nil {
		t.Fatalf("software: %v", err)
	}
	hard, err := HMACHardwareBenchmark(HMAC256, key, 1024, 2)
	if err != nil {
		t.Skipf("AF_ALG hmac unavailable: %v", err)
	}
	if soft.Sum != hard.Sum {
		t.Fatalf("benchmarks hashed different data: software %s hardware %s", soft.Sum, hard.Sum)
	}
}

// TestHMACHardwareBenchmark measures the AF_ALG path, skipping when unavailable.
func TestHMACHardwareBenchmark(t *testing.T) {
	key := []byte("hardware-bench-key")
	res, err := HMACHardwareBenchmark(HMAC256, key, 1024, 50)
	if err != nil {
		t.Skipf("AF_ALG hmac unavailable: %v", err)
	}
	if res.MBps <= 0 {
		t.Errorf("MBps = %v, want > 0", res.MBps)
	}
	if res.Backend != "af_alg" {
		t.Errorf("Backend = %q, want af_alg", res.Backend)
	}
	t.Logf("AF_ALG HMAC-SHA-256 %.1f MB/s at %d-byte messages", res.MBps, 1024)
}
