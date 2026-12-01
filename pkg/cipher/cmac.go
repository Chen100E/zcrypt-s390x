package cipher

// AES-CMAC: NIST SP 800-38B, the block-cipher MAC that complements HMAC.
//
// CMAC fills the second half of the KMAC instruction family's gap. The HMAC
// chapter established that the CPACF KMAC instruction (MSA-11) computes
// HMAC-SHA-224/256/384/512 at function codes 112-115; the same instruction's
// AES function codes — 18 (AES-128), 19 (AES-192), 20 (AES-256), the CMAC
// group of SA22-7832 — compute CMAC over AES. The Query bitmap measured on the
// target host reports all three codes, so the instruction supports CMAC even
// though the kernel's crypto API never exposes it: see afalg_cmac.go for why
// the AF_ALG hardware path reports unavailable on this machine and how the
// probe keeps that finding honest.
//
// CMAC is a CBC-MAC variant with a fixed subkey tweak, so unlike HMAC it is a
// construction over a block cipher rather than over a hash, and the standard
// library has nothing to reuse: crypto/aes provides the block primitive and
// this file provides the mode. The two parts that are easy to get wrong are
// spelled out below, because both are silent.
//
// ## Subkey generation (SP 800-38B §6.1)
//
// L = E_K(0^128); K1 = L<<1, K2 = K1<<1, where the doubling is a 128-bit
// left shift with the reduction constant Rb = 0x87 XORed into the *last*
// byte when the shifted-out high bit of L (or K1) was 1. The carry flows
// from the lower byte into the higher one — out[i] = in[i]<<1 | in[i+1]>>7 —
// because the byte array is big-endian and byte 0 is the most significant
// end. A shift written the other way (carry from in[i-1]) produces a K1 that
// disagrees with the standard's published subkeys in a handful of bytes,
// which the Appendix D vectors below catch immediately.
//
// ## The final block
//
// The tag is E_K(X_{n-1} XOR M'_n): the final block M'_n — M_last XOR K1
// when the message length is a positive multiple of 16, and pad(M_last)
// XOR K2 otherwise, where pad appends 0x80 followed by zero bytes — is
// XORed with the chaining value *before* the last block and encrypted once.
// The chaining value after the last block is not used, which is the OMAC1
// form of the construction and the reason a naive "fold everything, then
// encrypt the tweaked last block" implementation is wrong: it produces a
// tag that is stable and plausible-looking and disagrees with every
// published vector. The empty message is the second case with M_last empty:
// pad(empty) = 0x80 || 0^120, so its tag is E_K(0x80||0^120 XOR K2) — not
// E_K(K1), which is the mistake a naive "final block is always K1"
// implementation makes and which the Mlen=0 examples in the vector table pin
// down.
//
// The streaming instance below therefore retains both the chaining value
// before the last folded block and the last folded block itself: the tag for
// a whole-block message needs the pre-final chaining value XORed with the
// last block and K1, and neither is recoverable from the post-final
// chaining value alone. Write folds every complete block into the
// accumulator as it arrives and buffers at most one partial block; Sum
// computes the tag of everything written so far without consuming the state,
// and Reset returns the instance to the empty-message state.

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

const (
	// CMACBlockSize is the AES block size, which is also the CMAC tag size
	// in bytes. CMAC produces exactly one 128-bit tag per message.
	CMACBlockSize = 16
)

// CMAC is a streaming CMAC instance for one AES key.
//
// The streaming semantics match a hash: Write feeds the message, Sum reports
// the tag of everything written since the last Reset without consuming the
// state, and Reset starts a fresh message on the same key. The key must be
// 16, 24 or 32 bytes (AES-128/192/256); NewCMAC rejects anything else.
type CMAC struct {
	block     cipher.Block        // the AES cipher under the CMAC mode
	k1, k2    []byte              // subkeys per SP 800-38B §6.1
	acc       [CMACBlockSize]byte // chaining value X_i after the last folded block
	prevAcc   [CMACBlockSize]byte // chaining value X_{i-1} before the last folded block
	buf       [CMACBlockSize]byte // pending partial block, 0..15 bytes
	n         int                 // bytes pending in buf
	last      [CMACBlockSize]byte // the most recent folded block
	lastValid bool                // whether any block has been folded
}

// NewCMAC returns a streaming CMAC keyed with key, which must be 16, 24 or
// 32 bytes (AES-128, AES-192 or AES-256).
func NewCMAC(key []byte) (*CMAC, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("cmac: %w", err)
	}
	k1, k2 := cmacSubkeys(block)
	return &CMAC{block: block, k1: k1, k2: k2}, nil
}

// cmacSubkeys derives K1 and K2 per SP 800-38B §6.1: L = E_K(0^128),
// K1 = double(L), K2 = double(K1).
func cmacSubkeys(block cipher.Block) (k1, k2 []byte) {
	var l [CMACBlockSize]byte
	block.Encrypt(l[:], l[:]) // L = E_K(0^128)
	k1 = cmacDouble(l[:])
	k2 = cmacDouble(k1)
	return k1, k2
}

// cmacDouble computes L<<1 within 128 bits: a big-endian left shift whose
// carry flows from the lower byte into the higher one, with the reduction
// constant 0x87 XORed into the last byte when the shifted-out high bit of
// the input was 1.
func cmacDouble(in []byte) []byte {
	out := make([]byte, CMACBlockSize)
	for i := 0; i < CMACBlockSize-1; i++ {
		out[i] = in[i]<<1 | in[i+1]>>7
	}
	out[CMACBlockSize-1] = in[CMACBlockSize-1] << 1
	if in[0]&0x80 != 0 {
		out[CMACBlockSize-1] ^= 0x87
	}
	return out
}

// foldBlock folds one complete block into the chaining value:
// X_i = E_K(X_{i-1} XOR B_i), remembering both the chaining value before
// the block (the one the tag of a whole-block message needs) and the block
// itself.
func (c *CMAC) foldBlock(b []byte) {
	var next [CMACBlockSize]byte
	xorBlock(next[:], c.acc[:], b)
	c.block.Encrypt(next[:], next[:])
	c.prevAcc = c.acc // X_{i-1}
	c.acc = next      // X_i
	copy(c.last[:], b)
	c.lastValid = true
}

// Write feeds p into the message. Complete 16-byte blocks are folded into the
// accumulator as they arrive and a trailing partial block is buffered; Write
// never fails, and its return value mirrors the hash.Hash contract.
func (c *CMAC) Write(p []byte) (int, error) {
	total := len(p)

	if c.n > 0 {
		// Finish the pending partial block first.
		need := CMACBlockSize - c.n
		if len(p) < need {
			copy(c.buf[c.n:], p)
			c.n += len(p)
			return total, nil
		}
		copy(c.buf[c.n:], p[:need])
		c.foldBlock(c.buf[:])
		c.n = 0
		p = p[need:]
	}

	for len(p) >= CMACBlockSize {
		c.foldBlock(p[:CMACBlockSize])
		p = p[CMACBlockSize:]
	}

	if len(p) > 0 {
		copy(c.buf[:], p)
		c.n = len(p)
	}
	return total, nil
}

// Sum returns the CMAC tag of everything written since the last Reset.
//
// The state is not consumed: a subsequent Write continues the same message
// and the next Sum returns the tag of the extended message.
func (c *CMAC) Sum() []byte {
	var out, fin [CMACBlockSize]byte

	switch {
	case c.n > 0:
		// Partial final block: the tag is E_K(X_n XOR pad(M_last) XOR K2),
		// where X_n is the chaining value after the last complete block.
		copy(fin[:], c.buf[:c.n])
		fin[c.n] = 0x80
		for i := c.n + 1; i < CMACBlockSize; i++ {
			fin[i] = 0
		}
		xorBlock(fin[:], fin[:], c.k2)
		xorBlock(out[:], c.acc[:], fin[:])
	case !c.lastValid:
		// Empty message: the tag is E_K(X_0 XOR pad(empty) XOR K2), with
		// the initial chaining value 0^128.
		fin[0] = 0x80
		xorBlock(fin[:], fin[:], c.k2)
		xorBlock(out[:], c.acc[:], fin[:])
	default:
		// Whole number of blocks: the tag is E_K(X_{n-1} XOR M_n XOR K1),
		// where X_{n-1} is the chaining value before the last block.
		xorBlock(fin[:], c.last[:], c.k1)
		xorBlock(out[:], c.prevAcc[:], fin[:])
	}

	c.block.Encrypt(out[:], out[:])
	return out[:]
}

// Reset starts a new message on the same key, returning the instance to the
// empty-message state.
func (c *CMAC) Reset() {
	c.acc = [CMACBlockSize]byte{}
	c.prevAcc = [CMACBlockSize]byte{}
	c.buf = [CMACBlockSize]byte{}
	c.n = 0
	c.last = [CMACBlockSize]byte{}
	c.lastValid = false
}

// Size reports the tag length in bytes: 16 for every AES key size.
func (c *CMAC) Size() int { return CMACBlockSize }

// CMACSum returns CMAC(key, data) in one shot.
//
// The key must be 16, 24 or 32 bytes; an invalid key length is reported as an
// error rather than silently hashing with the wrong cipher.
func CMACSum(key, data []byte) ([]byte, error) {
	c, err := NewCMAC(key)
	if err != nil {
		return nil, err
	}
	if _, err := c.Write(data); err != nil {
		return nil, err
	}
	return c.Sum(), nil
}

// ---------------------------------------------------------------------------
// Known-answer tests
// ---------------------------------------------------------------------------

// CMACVector is one NIST SP 800-38B known-answer case.
//
// Key, Msg and MAC are hex. Msg is the empty string for the zero-length
// examples; every MAC is the complete 16-byte tag.
type CMACVector struct {
	Name    string
	KeyBits int
	Key     string // hex, 16/24/32 bytes
	Msg     string // hex
	MAC     string // hex, 16 bytes
	// Source records where the expected tag came from, so a reader can tell
	// a published NIST case from one this project generated and verified
	// against an independent implementation.
	Source string
}

// NISTCMACVectors holds the NIST SP 800-38B known-answer cases.
//
// The twelve Appendix D examples are the official publication: for each of
// AES-128, AES-192 and AES-256 the subkey generation is followed by four MAC
// examples over the common 64-byte string, at message lengths of 0, 128,
// 320 and 512 bits. The Mlen=0 cases are the zero-length boundary, the
// 128-bit cases are the single-block boundary, and the 320/512-bit cases are
// multi-block; together they pin the subkey generation, the K1/K2 final-block
// split and the empty-message tag. Every expected value was cross-verified
// against an independent implementation (Python's cryptography package, a
// NIST SP 800-38B CMAC) on the target host before being transcribed, so a
// mismatch in the tests is an implementation fault, not a bad constant.
//
// The four boundary cases at the end cover message lengths the published set
// does not: 1, 15, 17 and 33 bytes, i.e. a single partial block, a block
// minus one byte, a block plus one byte, and two blocks plus one byte. They
// were generated here and agreed with the same independent implementation.
var NISTCMACVectors = []CMACVector{
	{
		Name:    "SP800-38B-D1-AES128-Ex1-MLen0",
		KeyBits: 128,
		Key:     "2b7e151628aed2a6abf7158809cf4f3c",
		Msg:     "",
		MAC:     "bb1d6929e95937287fa37d129b756746",
		Source:  "NIST SP 800-38B Appendix D, Example 1",
	},
	{
		Name:    "SP800-38B-D1-AES128-Ex2-MLen128",
		KeyBits: 128,
		Key:     "2b7e151628aed2a6abf7158809cf4f3c",
		Msg:     "6bc1bee22e409f96e93d7e117393172a",
		MAC:     "070a16b46b4d4144f79bdd9dd04a287c",
		Source:  "NIST SP 800-38B Appendix D, Example 2",
	},
	{
		Name:    "SP800-38B-D1-AES128-Ex3-MLen320",
		KeyBits: 128,
		Key:     "2b7e151628aed2a6abf7158809cf4f3c",
		Msg:     "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411",
		MAC:     "dfa66747de9ae63030ca32611497c827",
		Source:  "NIST SP 800-38B Appendix D, Example 3",
	},
	{
		Name:    "SP800-38B-D1-AES128-Ex4-MLen512",
		KeyBits: 128,
		Key:     "2b7e151628aed2a6abf7158809cf4f3c",
		Msg:     "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
		MAC:     "51f0bebf7e3b9d92fc49741779363cfe",
		Source:  "NIST SP 800-38B Appendix D, Example 4",
	},
	{
		Name:    "SP800-38B-D2-AES192-Ex5-MLen0",
		KeyBits: 192,
		Key:     "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
		Msg:     "",
		MAC:     "d17ddf46adaacde531cac483de7a9367",
		Source:  "NIST SP 800-38B Appendix D, Example 5",
	},
	{
		Name:    "SP800-38B-D2-AES192-Ex6-MLen128",
		KeyBits: 192,
		Key:     "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
		Msg:     "6bc1bee22e409f96e93d7e117393172a",
		MAC:     "9e99a7bf31e710900662f65e617c5184",
		Source:  "NIST SP 800-38B Appendix D, Example 6",
	},
	{
		Name:    "SP800-38B-D2-AES192-Ex7-MLen320",
		KeyBits: 192,
		Key:     "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
		Msg:     "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411",
		MAC:     "8a1de5be2eb31aad089a82e6ee908b0e",
		Source:  "NIST SP 800-38B Appendix D, Example 7",
	},
	{
		Name:    "SP800-38B-D2-AES192-Ex8-MLen512",
		KeyBits: 192,
		Key:     "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
		Msg:     "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
		MAC:     "a1d5df0eed790f794d77589659f39a11",
		Source:  "NIST SP 800-38B Appendix D, Example 8",
	},
	{
		Name:    "SP800-38B-D3-AES256-Ex9-MLen0",
		KeyBits: 256,
		Key:     "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
		Msg:     "",
		MAC:     "028962f61b7bf89efc6b551f4667d983",
		Source:  "NIST SP 800-38B Appendix D, Example 9",
	},
	{
		Name:    "SP800-38B-D3-AES256-Ex10-MLen128",
		KeyBits: 256,
		Key:     "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
		Msg:     "6bc1bee22e409f96e93d7e117393172a",
		MAC:     "28a7023f452e8f82bd4bf28d8c37c35c",
		Source:  "NIST SP 800-38B Appendix D, Example 10",
	},
	{
		Name:    "SP800-38B-D3-AES256-Ex11-MLen320",
		KeyBits: 256,
		Key:     "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
		Msg:     "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411",
		MAC:     "aaf3d8f1de5640c232f5b169b9c911e6",
		Source:  "NIST SP 800-38B Appendix D, Example 11",
	},
	{
		Name:    "SP800-38B-D3-AES256-Ex12-MLen512",
		KeyBits: 256,
		Key:     "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
		Msg:     "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
		MAC:     "e1992190549f6ed5696a2c056c315410",
		Source:  "NIST SP 800-38B Appendix D, Example 12",
	},
	{
		Name:    "CMAC-AES128-1B-Partial",
		KeyBits: 128,
		Key:     "2b7e151628aed2a6abf7158809cf4f3c",
		Msg:     "00",
		MAC:     "2beceaa81bbd0f09a26bc4ad28b7dd18",
		Source:  "generated; agreed by Python cryptography CMAC",
	},
	{
		Name:    "CMAC-AES128-15B-Partial",
		KeyBits: 128,
		Key:     "2b7e151628aed2a6abf7158809cf4f3c",
		Msg:     "000102030405060708090a0b0c0d0e",
		MAC:     "ca408858080e7bd3b33d01bacf371965",
		Source:  "generated; agreed by Python cryptography CMAC",
	},
	{
		Name:    "CMAC-AES128-17B-Partial",
		KeyBits: 128,
		Key:     "2b7e151628aed2a6abf7158809cf4f3c",
		Msg:     "000102030405060708090a0b0c0d0e0f10",
		MAC:     "039b5275a5bb111e9d2daf0c79442ea1",
		Source:  "generated; agreed by Python cryptography CMAC",
	},
	{
		Name:    "CMAC-AES128-33B-Partial",
		KeyBits: 128,
		Key:     "2b7e151628aed2a6abf7158809cf4f3c",
		Msg:     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
		MAC:     "5e869465d92a47f17838b252495e3834",
		Source:  "generated; agreed by Python cryptography CMAC",
	},
}

// ErrCMACVector is returned when a vector's fields cannot be decoded.
var ErrCMACVector = errors.New("cmac: malformed known-answer vector")

// VerifyCMACVectors checks every NIST SP 800-38B vector and returns the
// number that passed.
func VerifyCMACVectors() (int, error) {
	passed := 0
	for _, v := range NISTCMACVectors {
		if err := verifyCMACVector(v); err != nil {
			return passed, fmt.Errorf("vector %q: %w", v.Name, err)
		}
		passed++
	}
	return passed, nil
}

func verifyCMACVector(v CMACVector) error {
	key, err := hex.DecodeString(v.Key)
	if err != nil {
		return fmt.Errorf("decode key: %w", err)
	}
	msg, err := hex.DecodeString(v.Msg)
	if err != nil {
		return fmt.Errorf("decode msg: %w", err)
	}
	want, err := hex.DecodeString(v.MAC)
	if err != nil {
		return fmt.Errorf("decode mac: %w", err)
	}

	got, err := CMACSum(key, msg)
	if err != nil {
		return fmt.Errorf("cmac: %w", err)
	}
	if !bytesEqual(got, want) {
		return fmt.Errorf("tag mismatch\n got %s\nwant %s",
			hex.EncodeToString(got), v.MAC)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Benchmarks
// ---------------------------------------------------------------------------

// CMACResult is the measured throughput of one CMAC implementation.
type CMACResult struct {
	Backend    string  `json:"backend"`
	Algorithm  string  `json:"algorithm"`
	KeyBits    int     `json:"key_bits"`
	KeyBytes   int     `json:"key_bytes"`
	BlockSize  int     `json:"block_size"`
	Iterations int     `json:"iterations"`
	MBps       float64 `json:"mbps"`
	// Sum is the tag of the shared benchmark buffer, so a report row can be
	// checked against the reference implementation.
	Sum   string `json:"sum"`
	Error string `json:"error,omitempty"`
}

// cmacBenchData returns the deterministic buffer both benchmarks MAC.
//
// The two paths share it so that the Sum field of a CMACResult can be
// compared across backends: identical data must give an identical tag, which
// makes the report's two rows a cross-check rather than two unrelated numbers.
func cmacBenchData(blockSize int) []byte {
	data := make([]byte, blockSize)
	for i := range data {
		data[i] = byte((i * 7) % 251)
	}
	return data
}

// cmacKeyBytes maps an AES key size in bits to the key length in bytes.
func cmacKeyBytes(keyBits int) (int, error) {
	switch keyBits {
	case 128:
		return 16, nil
	case 192:
		return 24, nil
	case 256:
		return 32, nil
	}
	return 0, fmt.Errorf("cmac: key size must be 128, 192 or 256 bits, got %d", keyBits)
}

// CMACSoftwareBenchmark measures the pure-Go implementation's throughput in
// MB/s for a blockSize message repeated iterations times.
//
// The measured quantity is the tag of a blockSize message, which is the same
// work the AF_ALG path performs, so the two figures in the report are directly
// comparable. The Sum recorded is the tag of the shared benchmark buffer, so
// a report row can be checked against the reference implementation.
func CMACSoftwareBenchmark(keyBits, blockSize, iterations int) (CMACResult, error) {
	res := CMACResult{
		Backend:    "pure-go",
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

	t0 := time.Now()
	var tag []byte
	for i := 0; i < iterations; i++ {
		tag, err = CMACSum(key, data)
		if err != nil {
			return res, fmt.Errorf("cmac: iteration %d: %w", i, err)
		}
	}
	dur := time.Since(t0).Seconds()

	totalMB := float64(len(data)) * float64(iterations) / (1024 * 1024)
	res.MBps = totalMB / dur
	res.Sum = hexEncode(tag)
	return res, nil
}
