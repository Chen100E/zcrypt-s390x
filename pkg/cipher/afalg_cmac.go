package cipher

// AF_ALG for CMAC: the kernel's cmac(aes) keyed hash.
//
// afalg_hmac.go covers HMAC-SHA-256/512; CMAC is the second keyed hash the
// kernel crypto API can serve, and it uses exactly the same socket dance,
// because on kernel 5.15 the kernel registers CMAC as a stream hash rather
// than a symmetric cipher:
//
//	bind(tfm, "shash", "cmac(aes)")
//	setsockopt(tfm, SOL_ALG, ALG_SET_KEY, key, len(key))
//	accept4(tfm) -> op
//	write(op, message)
//	read(op, 16)
//
// The kernel's crypto/cmac.c registers a "cmac" template whose instances are
// shash instances with digestsize = blocksize = 16, so the tag arrives on
// read exactly like an HMAC digest does, for any message length including the
// empty one. (Older kernels registered cmac(aes) as an skcipher instead; the
// shash form is what the 5.15 target kernel uses, and the honest-probe
// contract below is unaffected either way.)
//
// The honest-probe contract from the SHAKE chapter applies here verbatim: the
// capability test really opens the socket and really computes a tag, and when
// the kernel has no cmac(aes) registration the result is a clean
// ErrCMACUnavailable, never a fabricated number.
//
// On the target host the kernel has no cmac(aes) at all, and the finding is
// worth stating precisely because it is not the usual "module not loaded"
// case: the cmac module loads cleanly (insmod returns 0 and the module appears
// in lsmod), but 5.15's crypto/cmac.c registers only the *template* at module
// init — the cmac(aes) *instance* is created on demand and nothing on this
// kernel ever creates it. /proc/crypto therefore has no cmac entry, and an
// AF_ALG bind for both "shash"/"cmac(aes)" and "skcipher"/"cmac(aes)" fails
// with ENOENT, which was verified directly on the host. The KMAC instruction
// itself is a different matter: its CMAC group (function codes 18/19/20, the
// AES-128/192/256 CMAC functions of SA22-7832) is present in the live Query
// bitmap on this machine, so the hardware supports CMAC at the instruction
// level even though the kernel crypto API does not expose it through AF_ALG.
// Every hardware call here therefore returns ErrCMACUnavailable on this host,
// and the report says so.

import (
	"errors"
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

// CMACKernelAlgorithm is the kernel algorithm name to bind an AF_ALG socket
// to. The kernel registers CMAC as cmac(aes) for the AES block cipher.
const CMACKernelAlgorithm = "cmac(aes)"

// cmacAlgorithm is the name the CMAC hardware path binds to. It is a variable
// rather than a constant so the test suite can point it at a name the kernel
// does not have and assert the ErrCMACUnavailable contract on a host where
// the real algorithm *is* present.
var cmacAlgorithm = CMACKernelAlgorithm

// ErrCMACUnavailable is returned when the AF_ALG CMAC path cannot be used,
// because the kernel has no cmac(aes) registration or the AF_ALG interface
// cannot reach it.
var ErrCMACUnavailable = errors.New("cmac: AF_ALG hardware path unavailable")

// AFALGCMAC is a CMAC instance backed by an AF_ALG socket pair.
//
// It has the same one-shot semantics as AFALGHMAC and AFALGHash: the kernel
// finalises on read, so there is no "sum without resetting". Reset re-accepts
// the operation socket, which is the documented way to start a new message.
type AFALGCMAC struct {
	tfm  int // the bound, keyed transformation socket
	op   int // the accepted operation socket
	name string
	size int
}

// newAFALGCMAC binds an AF_ALG socket to the named kernel CMAC algorithm,
// installs the key, and accepts one operation socket.
func newAFALGCMAC(name string, key []byte) (*AFALGCMAC, error) {
	if name == "" {
		return nil, errors.New("af_alg: empty algorithm name")
	}
	if len(name) > 63 {
		return nil, fmt.Errorf("af_alg: algorithm name %q exceeds 63 bytes", name)
	}

	fd, err := syscall.Socket(afALG, syscall.SOCK_SEQPACKET, 0)
	if err != nil {
		return nil, fmt.Errorf("af_alg: socket: %w", err)
	}

	if err := bindAFALG(fd, "shash", name); err != nil {
		syscall.Close(fd)
		return nil, err
	}

	// The key must be installed on the transformation socket before accept4:
	// once an operation socket exists the key is already bound into it.
	_, _, errno := syscall.Syscall6(syscall.SYS_SETSOCKOPT,
		uintptr(fd), solALG, algSetKey,
		uintptr(unsafe.Pointer(&key[0])), uintptr(len(key)), 0)
	if errno != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("af_alg: setsockopt(ALG_SET_KEY, %s): %w", name, errno)
	}

	op, _, errno := syscall.Syscall6(syscall.SYS_ACCEPT4,
		uintptr(fd), 0, 0, 0, 0, 0)
	if errno != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("af_alg: accept4(%s): %w", name, errno)
	}

	h := &AFALGCMAC{tfm: fd, op: int(op), name: name}
	// The tag length is fixed per algorithm (16 bytes, the AES block size);
	// discover it once by computing the tag of the empty message, which is
	// cheap and also proves the socket works.
	//
	// The probe leaves the socket in the "message consumed" state, so it must
	// be reset afterwards. Skipping that reset is subtle: the caller's first
	// Write would be appended to nothing and its first Sum would return the
	// empty message's tag, which looks like a correct-length tag of the wrong
	// data.
	d, err := h.Sum()
	if err != nil {
		h.Close()
		return nil, err
	}
	h.size = len(d)
	if err := h.Reset(); err != nil {
		h.Close()
		return nil, err
	}
	return h, nil
}

// Write submits the message. The kernel hashes whatever was written before
// the next Read.
func (h *AFALGCMAC) Write(p []byte) (int, error) {
	if len(p) == 0 {
		// A zero-length write is meaningful for CMAC: it is how the empty
		// message is submitted, and the kernel answers with the empty-message
		// tag.
		if _, err := syscall.Write(h.op, nil); err != nil {
			return 0, fmt.Errorf("af_alg: write: %w", err)
		}
		return 0, nil
	}
	n, err := syscall.Write(h.op, p)
	if err != nil {
		return n, fmt.Errorf("af_alg: write: %w", err)
	}
	return n, nil
}

// Sum reads the tag for everything written since the last Reset.
func (h *AFALGCMAC) Sum() ([]byte, error) {
	if h.size == 0 {
		h.size = 64 // upper bound while discovering the real length
	}
	buf := make([]byte, h.size)
	n, err := syscall.Read(h.op, buf)
	if err != nil {
		return nil, fmt.Errorf("af_alg: read: %w", err)
	}
	if n == 0 {
		return nil, errors.New("af_alg: read returned no tag")
	}
	h.size = n
	return buf[:n], nil
}

// Size reports the tag length in bytes.
func (h *AFALGCMAC) Size() int { return h.size }

// Name reports the kernel algorithm name.
func (h *AFALGCMAC) Name() string { return h.name }

// Reset starts a new message on the same socket pair.
//
// AF_ALG has no explicit reset operation. Closing and re-accepting the
// operation socket from the still-bound, still-keyed transformation socket is
// the documented way to start over, and it costs one syscall pair.
func (h *AFALGCMAC) Reset() error {
	if h.op >= 0 {
		syscall.Close(h.op)
		h.op = -1
	}
	op, _, errno := syscall.Syscall6(syscall.SYS_ACCEPT4,
		uintptr(h.tfm), 0, 0, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("af_alg: accept4 on reset: %w", errno)
	}
	h.op = int(op)
	return nil
}

// Close releases both sockets.
func (h *AFALGCMAC) Close() error {
	var first error
	if h.op >= 0 {
		if err := syscall.Close(h.op); err != nil {
			first = err
		}
		h.op = -1
	}
	if h.tfm >= 0 {
		if err := syscall.Close(h.tfm); err != nil && first == nil {
			first = err
		}
		h.tfm = -1
	}
	return first
}

// probeAFALGCMAC checks that AF_ALG can open the named CMAC algorithm with a
// key and produce a tag. It is the capability test behind
// CMACHardwareInfo.AFALGAvailable.
func probeAFALGCMAC(name string, key []byte) error {
	h, err := newAFALGCMAC(name, key)
	if err != nil {
		return err
	}
	defer h.Close()
	if _, err := h.Write([]byte("zcrypt")); err != nil {
		return err
	}
	d, err := h.Sum()
	if err != nil {
		return err
	}
	if len(d) == 0 {
		return errors.New("af_alg: empty tag")
	}
	return nil
}

// CMACHardwareInfo reports whether the kernel exposes a CMAC driver and
// whether the AF_ALG interface can reach it.
type CMACHardwareInfo struct {
	// KernelDriver is the /proc/crypto driver name, e.g. "cmac(aes-generic)".
	KernelDriver string `json:"kernel_driver"`
	// KernelPriority is that driver's priority.
	KernelPriority int `json:"kernel_priority"`
	// Hardware is true when the driver is a CPACF-backed implementation,
	// which the cpacf package decides from the driver name.
	Hardware bool `json:"hardware"`
	// AFALGAvailable is true when a keyed cmac socket was opened and used.
	AFALGAvailable bool   `json:"af_alg_available"`
	Error          string `json:"error,omitempty"`
}

// CMACKernelInfo reads /proc/crypto for cmac(aes) and, when a driver is
// registered, checks that AF_ALG can actually reach it.
//
// The two checks answer different questions, exactly as in GHASHKernelInfo
// and HMACKernelInfo: the /proc/crypto entry says which driver the kernel
// itself would use, and the AF_ALG probe says whether userspace can measure
// that driver. On the target host the first lookup misses — the kernel has
// no cmac(aes) instance at all — and the probe is not reached; the result
// carries the reason in Error.
func CMACKernelInfo() CMACHardwareInfo {
	info := CMACHardwareInfo{}
	report := detectKernelCryptoFor(CMACKernelAlgorithm)
	alg, ok := report[CMACKernelAlgorithm]
	if !ok {
		info.Error = "no cmac(aes) implementation registered in /proc/crypto"
	} else {
		info.KernelDriver = alg.Driver
		info.KernelPriority = alg.Priority
		info.Hardware = alg.Hardware
	}

	// The probe needs a key. Any key works: the point is to prove the socket
	// opens, the key is accepted and a tag comes back, not to check a value
	// here.
	probeKey := make([]byte, 16)
	for i := range probeKey {
		probeKey[i] = 0x42
	}
	if err := probeAFALGCMAC(CMACKernelAlgorithm, probeKey); err != nil {
		info.AFALGAvailable = false
		if info.Error == "" {
			info.Error = "AF_ALG probe: " + err.Error()
		}
	} else {
		info.AFALGAvailable = true
	}
	return info
}

// CMACHardwareSum computes CMAC(key, msg) through AF_ALG, which reaches the
// kernel's cmac(aes) stream hash when it is registered.
//
// When the kernel has no such registration the socket cannot be opened and
// the error wraps ErrCMACUnavailable: the caller gets a clean, honest
// "hardware path unavailable" rather than a result.
func CMACHardwareSum(key, msg []byte) ([]byte, error) {
	h, err := newAFALGCMAC(cmacAlgorithm, key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCMACUnavailable, err)
	}
	defer h.Close()
	if _, err := h.Write(msg); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCMACUnavailable, err)
	}
	return h.Sum()
}

// CMACHardwareVerify hashes the same CMAC input through both paths and
// reports whether they agree bit for bit. This is the correctness gate for
// the hardware path, mirroring GHASHHardwareVerify and HMACHardwareVerify: a
// fast wrong answer is worse than a slow right one.
func CMACHardwareVerify(key, msg []byte) (bool, error) {
	soft, err := CMACSum(key, msg)
	if err != nil {
		return false, err
	}
	hard, err := CMACHardwareSum(key, msg)
	if err != nil {
		return false, err
	}
	return bytesEqualConstTime(soft, hard), nil
}

// CMACHardwareBenchmark measures CMAC through AF_ALG, which reaches the
// kernel's cmac(aes) stream hash when it is registered.
//
// The message is the shared benchmark buffer, matching
// CMACSoftwareBenchmark, so the two throughput figures are directly
// comparable. It returns ErrCMACUnavailable (wrapped) when the kernel path
// is not reachable.
func CMACHardwareBenchmark(keyBits, blockSize, iterations int) (CMACResult, error) {
	res := CMACResult{
		Backend:    "af_alg",
		Algorithm:  "CMAC-AES",
		KeyBits:    keyBits,
		BlockSize:  blockSize,
		Iterations: iterations,
	}
	if blockSize <= 0 || iterations <= 0 {
		return res, errors.New("cmac: block size and iterations must be positive")
	}
	keyLen, err := cmacKeyBytes(keyBits)
	if err != nil {
		return res, err
	}
	res.KeyBytes = keyLen

	key := make([]byte, keyLen)
	for i := range key {
		key[i] = byte(i*13 + 3)
	}
	data := cmacBenchData(blockSize)

	h, err := newAFALGCMAC(cmacAlgorithm, key)
	if err != nil {
		res.Error = ErrCMACUnavailable.Error() + ": " + err.Error()
		return res, fmt.Errorf("%w: %v", ErrCMACUnavailable, err)
	}
	defer h.Close()

	t0 := time.Now()
	var tag []byte
	for i := 0; i < iterations; i++ {
		if err := h.Reset(); err != nil {
			return res, fmt.Errorf("cmac af_alg: reset: %w", err)
		}
		if _, err := h.Write(data); err != nil {
			return res, fmt.Errorf("cmac af_alg: write: %w", err)
		}
		tag, err = h.Sum()
		if err != nil {
			return res, fmt.Errorf("cmac af_alg: read: %w", err)
		}
	}
	dur := time.Since(t0).Seconds()

	totalMB := float64(len(data)) * float64(iterations) / (1024 * 1024)
	res.MBps = totalMB / dur
	res.Sum = hexEncode(tag)
	return res, nil
}
