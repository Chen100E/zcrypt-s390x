package cipher

// AF_ALG for keyed hashes: HMAC-SHA-256 and HMAC-SHA-512.
//
// afalg.go covers the unkeyed SHA family and afalg_ghash.go covers GHASH;
// HMAC is the third keyed hash the kernel crypto API can serve, and it needs
// exactly the same socket dance as GHASH, with one difference in the name:
//
//	bind(tfm, "hash", "hmac(sha256)")   // or "hmac(sha512)"
//	setsockopt(tfm, SOL_ALG, ALG_SET_KEY, key, len(key))
//	accept4(tfm) -> op
//	write(op, message)
//	read(op, 32 or 64)
//
// The kernel registers HMAC as a stream hash (shash), which is what the
// AF_ALG "hash" type dispatches to, so the key goes in through ALG_SET_KEY
// exactly as GHASH's subkey does. On a host whose kernel has the hmac module
// bound to a CPACF KMAC implementation the bytes genuinely pass through the
// KMAC instruction (MSA-11, function codes 113 and 115 for SHA-256 and
// SHA-512); on a host without that driver the bind fails and the callers
// treat the error as "hardware path unavailable" rather than failing.
//
// The honest-probe contract from the SHAKE chapter applies here verbatim: the
// capability test really opens the socket and really computes a MAC, and when
// the kernel has no hmac(sha256)/hmac(sha512) registration the result is a
// clean ErrHMACUnavailable, never a fabricated number. The target host for
// this work has no hmac entry in /proc/crypto at all (only the internal
// drbg_*_hmac_* drivers the kernel's DRBGs use, which are not reachable
// through AF_ALG), so on that machine every hardware call here returns
// ErrHMACUnavailable and the report says so.

import (
	"errors"
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

// AFALGHMAC is an HMAC instance backed by an AF_ALG socket pair.
//
// It has the same one-shot semantics as AFALGHash and AFALGGHash: the kernel
// finalises on read, so there is no "sum without resetting". Reset re-accepts
// the operation socket, which is the documented way to start a new message.
type AFALGHMAC struct {
	tfm  int // the bound, keyed transformation socket
	op   int // the accepted operation socket
	name string
	size int
}

// newAFALGHMAC binds an AF_ALG socket to the named kernel HMAC algorithm,
// installs the key, and accepts one operation socket.
func newAFALGHMAC(name string, key []byte) (*AFALGHMAC, error) {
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

	if err := bindAFALG(fd, "hash", name); err != nil {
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

	h := &AFALGHMAC{tfm: fd, op: int(op), name: name}
	// The digest length is fixed per algorithm; discover it once by computing
	// the MAC of the empty message, which is cheap and also proves the socket
	// works.
	//
	// The probe leaves the socket in the "message consumed" state, so it must
	// be reset afterwards. Skipping that reset is subtle: the caller's first
	// Write would be appended to nothing and its first Sum would return the
	// empty message's MAC, which looks like a correct-length MAC of the wrong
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

// Write submits the message. The kernel hashes whatever was written before the
// next Read.
func (h *AFALGHMAC) Write(p []byte) (int, error) {
	if len(p) == 0 {
		// A zero-length write is meaningful for HMAC: it is how the empty
		// message is submitted, and the kernel answers with the empty-message
		// MAC.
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

// Sum reads the MAC for everything written since the last Reset.
func (h *AFALGHMAC) Sum() ([]byte, error) {
	if h.size == 0 {
		h.size = 64 // upper bound while discovering the real length
	}
	buf := make([]byte, h.size)
	n, err := syscall.Read(h.op, buf)
	if err != nil {
		return nil, fmt.Errorf("af_alg: read: %w", err)
	}
	if n == 0 {
		return nil, errors.New("af_alg: read returned no MAC")
	}
	h.size = n
	return buf[:n], nil
}

// Size reports the MAC length in bytes.
func (h *AFALGHMAC) Size() int { return h.size }

// Name reports the kernel algorithm name.
func (h *AFALGHMAC) Name() string { return h.name }

// Reset starts a new message on the same socket pair.
//
// AF_ALG has no explicit reset operation. Closing and re-accepting the
// operation socket from the still-bound, still-keyed transformation socket is
// the documented way to start over, and it costs one syscall pair.
func (h *AFALGHMAC) Reset() error {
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
func (h *AFALGHMAC) Close() error {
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

// ErrHMACUnavailable is returned when the AF_ALG HMAC path cannot be used,
// because the kernel has no hmac(sha256)/hmac(sha512) registration or the
// AF_ALG interface cannot reach it.
var ErrHMACUnavailable = errors.New("hmac: AF_ALG hardware path unavailable")

// probeAFALGHMAC checks that AF_ALG can open the named HMAC algorithm with a
// key and produce a MAC. It is the capability test behind
// HMACHardwareInfo.AFALGAvailable.
func probeAFALGHMAC(name string, key []byte) error {
	h, err := newAFALGHMAC(name, key)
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
		return errors.New("af_alg: empty MAC")
	}
	return nil
}

// HMACHardwareInfo reports whether the kernel exposes an HMAC driver and
// whether the AF_ALG interface can reach it.
type HMACHardwareInfo struct {
	// KernelDriver is the /proc/crypto driver name, e.g. "hmac-sha256-s390".
	KernelDriver string `json:"kernel_driver"`
	// KernelPriority is that driver's priority. CPACF drivers register at 300.
	KernelPriority int `json:"kernel_priority"`
	// Hardware is true when the driver is a CPACF implementation, which the
	// cpacf package decides from the driver name.
	Hardware bool `json:"hardware"`
	// AFALGAvailable is true when a keyed hmac socket was opened and used.
	AFALGAvailable bool   `json:"af_alg_available"`
	Error          string `json:"error,omitempty"`
}

// HMACKernelInfo reads /proc/crypto for the variant's algorithm name and, when
// a driver is registered, checks that AF_ALG can actually reach it.
//
// The two checks answer different questions, exactly as in GHASHKernelInfo:
// the /proc/crypto entry says which driver the kernel itself will use, and the
// AF_ALG probe says whether userspace can measure that driver.
func HMACKernelInfo(v HMAVariant) HMACHardwareInfo {
	info := HMACHardwareInfo{}
	name := v.KernelName()
	report := detectKernelCryptoFor(name)
	alg, ok := report[name]
	if !ok {
		info.Error = "no driver registered for " + name
		return info
	}
	info.KernelDriver = alg.Driver
	info.KernelPriority = alg.Priority
	info.Hardware = alg.Hardware

	// The probe needs a key. Any key works: the point is to prove the socket
	// opens, the key is accepted and a MAC comes back, not to check a value
	// here.
	probeKey := make([]byte, 16)
	for i := range probeKey {
		probeKey[i] = 0x42
	}
	if err := probeAFALGHMAC(name, probeKey); err != nil {
		info.Error = "AF_ALG probe: " + err.Error()
	} else {
		info.AFALGAvailable = true
	}
	return info
}

// HMACHardwareSum computes HMAC_v(key, msg) through AF_ALG, which on s390x
// reaches the CPACF KMAC instruction (function code 113 for SHA-256, 115 for
// SHA-512) when the kernel has bound an s390 HMAC driver.
//
// When the kernel has no such driver the socket cannot be opened and the
// error wraps ErrHMACUnavailable: the caller gets a clean, honest "hardware
// path unavailable" rather than a result.
func HMACHardwareSum(v HMAVariant, key, msg []byte) ([]byte, error) {
	h, err := newAFALGHMAC(v.KernelName(), key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHMACUnavailable, err)
	}
	defer h.Close()
	if _, err := h.Write(msg); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHMACUnavailable, err)
	}
	return h.Sum()
}

// HMACHardwareVerify hashes the same HMAC input through both paths and reports
// whether they agree bit for bit. This is the correctness gate for the
// hardware path, mirroring GHASHHardwareVerify: a fast wrong answer is worse
// than a slow right one.
func HMACHardwareVerify(v HMAVariant, key, msg []byte) (bool, error) {
	soft := HMACSum(v, key, msg)
	if soft == nil {
		return false, fmt.Errorf("hmac: unsupported variant %d", int(v))
	}
	hard, err := HMACHardwareSum(v, key, msg)
	if err != nil {
		return false, err
	}
	return bytesEqualConstTime(soft, hard), nil
}

// HMACHardwareBenchmark measures HMAC through AF_ALG, which on s390x reaches
// the CPACF KMAC instruction.
//
// The message is the padded block size, matching HMACSoftwareBenchmark, so the
// two throughput figures are directly comparable.
func HMACHardwareBenchmark(v HMAVariant, key []byte, blockSize, iterations int) (HMACResult, error) {
	res := HMACResult{Backend: "af_alg", Algorithm: v.String(), BlockSize: blockSize, Iterations: iterations}
	if blockSize <= 0 || iterations <= 0 {
		return res, errors.New("hmac: block size and iterations must be positive")
	}

	h, err := newAFALGHMAC(v.KernelName(), key)
	if err != nil {
		res.Error = ErrHMACUnavailable.Error() + ": " + err.Error()
		return res, fmt.Errorf("%w: %v", ErrHMACUnavailable, err)
	}
	defer h.Close()

	data := hmacBenchData(blockSize)

	t0 := time.Now()
	var sum []byte
	for i := 0; i < iterations; i++ {
		if err := h.Reset(); err != nil {
			return res, fmt.Errorf("hmac af_alg: reset: %w", err)
		}
		if _, err := h.Write(data); err != nil {
			return res, fmt.Errorf("hmac af_alg: write: %w", err)
		}
		sum, err = h.Sum()
		if err != nil {
			return res, fmt.Errorf("hmac af_alg: read: %w", err)
		}
	}
	dur := time.Since(t0).Seconds()

	totalMB := float64(len(data)) * float64(iterations) / (1024 * 1024)
	res.MBps = totalMB / dur
	res.Sum = hexEncode(sum)
	return res, nil
}
