package cipher

// Coverage for the known-answer vector verifiers' malformed-input branches.
// Every verifier decodes hex fields before running the vector; a malformed
// field must fail the vector with a decode error rather than silently
// comparing against garbage. These branches were previously untested because
// the committed vector tables are all well-formed.

import (
	"strings"
	"testing"
)

// TestVerifyAESModeVectorRejectsMalformedHex covers every hex decode guard of
// the SP 800-38A mode-vector verifier.
func TestVerifyAESModeVectorRejectsMalformedHex(t *testing.T) {
	base := AESModeVector{
		Name:       "base",
		Mode:       ModeECB,
		Key:        "000102030405060708090a0b0c0d0e0f",
		Plaintext:  "000102030405060708090a0b0c0d0e0f",
		Ciphertext: "000102030405060708090a0b0c0d0e0f",
	}
	cases := []struct {
		field  string
		mutate func(*AESModeVector)
	}{
		{"key", func(v *AESModeVector) { v.Key = "zz" }},
		{"iv", func(v *AESModeVector) { v.IV = "zz" }},
		{"plaintext", func(v *AESModeVector) { v.Plaintext = "zz" }},
		{"ciphertext", func(v *AESModeVector) { v.Ciphertext = "zz" }},
	}
	for _, c := range cases {
		v := base
		c.mutate(&v)
		if err := verifyAESModeVector(v); err == nil {
			t.Errorf("verifyAESModeVector accepted a malformed %s field", c.field)
		}
	}
}

// TestVerifyAESGCMVectorRejectsMalformedHex covers every hex decode guard of
// the AES-256-GCM vector verifier in aes.go.
func TestVerifyAESGCMVectorRejectsMalformedHex(t *testing.T) {
	base := AESGCMVector{
		Name:       "base",
		Key:        strings.Repeat("00", 32),
		Nonce:      "000000000000000000000000",
		AAD:        "",
		Plaintext:  "",
		Ciphertext: "",
	}
	cases := []struct {
		field  string
		mutate func(*AESGCMVector)
	}{
		{"key", func(v *AESGCMVector) { v.Key = "zz" }},
		{"nonce", func(v *AESGCMVector) { v.Nonce = "zz" }},
		{"aad", func(v *AESGCMVector) { v.AAD = "zz" }},
		{"plaintext", func(v *AESGCMVector) { v.Plaintext = "zz" }},
		{"ciphertext", func(v *AESGCMVector) { v.Ciphertext = "zz" }},
	}
	for _, c := range cases {
		v := base
		c.mutate(&v)
		if err := verifyAESGCMVector(v); err == nil {
			t.Errorf("verifyAESGCMVector accepted a malformed %s field", c.field)
		}
	}
}

// TestVerifyCMACVectorRejectsMalformedHex covers every hex decode guard of
// the SP 800-38B CMAC vector verifier.
func TestVerifyCMACVectorRejectsMalformedHex(t *testing.T) {
	base := CMACVector{
		Name: "base",
		Key:  strings.Repeat("00", 16),
		Msg:  "",
		MAC:  "bb1d6929e95937287fa37d129b756746",
	}
	cases := []struct {
		field  string
		mutate func(*CMACVector)
	}{
		{"key", func(v *CMACVector) { v.Key = "zz" }},
		{"message", func(v *CMACVector) { v.Msg = "zz" }},
		{"mac", func(v *CMACVector) { v.MAC = "zz" }},
	}
	for _, c := range cases {
		v := base
		c.mutate(&v)
		if err := verifyCMACVector(v); err == nil {
			t.Errorf("verifyCMACVector accepted a malformed %s field", c.field)
		}
	}
}

// TestVerifyGCMNonStdIVVectorRejectsMalformedHex covers every hex decode
// guard of the non-standard-IV GCM verifier.
func TestVerifyGCMNonStdIVVectorRejectsMalformedHex(t *testing.T) {
	base := GCMNonStdIVVector{
		Name:       "base",
		Key:        strings.Repeat("00", 32),
		IV:         "000102030405060708090a0b0c0d0e0f",
		AAD:        "",
		Plaintext:  "",
		Ciphertext: "",
		Tag:        "",
	}
	cases := []struct {
		field  string
		mutate func(*GCMNonStdIVVector)
	}{
		{"key", func(v *GCMNonStdIVVector) { v.Key = "zz" }},
		{"iv", func(v *GCMNonStdIVVector) { v.IV = "zz" }},
		{"aad", func(v *GCMNonStdIVVector) { v.AAD = "zz" }},
		{"plaintext", func(v *GCMNonStdIVVector) { v.Plaintext = "zz" }},
		{"ciphertext", func(v *GCMNonStdIVVector) { v.Ciphertext = "zz" }},
		{"tag", func(v *GCMNonStdIVVector) { v.Tag = "zz" }},
	}
	for _, c := range cases {
		v := base
		c.mutate(&v)
		if err := verifyGCMNonStdIVVector(v); err == nil {
			t.Errorf("verifyGCMNonStdIVVector accepted a malformed %s field", c.field)
		}
	}
}

// TestVerifyGCMNonStdIVVectorRejects96BitIV covers the guard that keeps a
// 12-byte IV out of this vector set: the non-standard-IV path exists to
// exercise the GHASH-derived J0 construction, and a 96-bit IV would take
// the other branch and prove nothing about it.
func TestVerifyGCMNonStdIVVectorRejects96BitIV(t *testing.T) {
	v := GCMNonStdIVVector{
		Name:       "96-bit-iv",
		Key:        strings.Repeat("00", 32),
		IV:         "000102030405060708090a0b", // 12 bytes: the 96-bit case
		AAD:        "",
		Plaintext:  "",
		Ciphertext: "",
		Tag:        "",
	}
	err := verifyGCMNonStdIVVector(v)
	if err == nil {
		t.Fatal("a 96-bit IV was accepted by the non-standard-IV vector check")
	}
	if !strings.Contains(err.Error(), "96 bits") {
		t.Errorf("error = %v, want it to identify the 96-bit IV rejection", err)
	}
}

// TestVerifyGHASHVectorRejectsMalformedHex covers every hex decode guard of
// the GHASH vector verifier.
func TestVerifyGHASHVectorRejectsMalformedHex(t *testing.T) {
	base := GHASHVector{
		Name: "base",
		H:    "66e94bd4ef8a2c3b884cfa59ca342b2e",
		AAD:  "",
		CT:   "",
		Sum:  "00000000000000000000000000000000",
	}
	cases := []struct {
		field  string
		mutate func(*GHASHVector)
	}{
		{"H", func(v *GHASHVector) { v.H = "zz" }},
		{"aad", func(v *GHASHVector) { v.AAD = "zz" }},
		{"ciphertext", func(v *GHASHVector) { v.CT = "zz" }},
		{"sum", func(v *GHASHVector) { v.Sum = "zz" }},
	}
	for _, c := range cases {
		v := base
		c.mutate(&v)
		if err := verifyGHASHVector(v); err == nil {
			t.Errorf("verifyGHASHVector accepted a malformed %s field", c.field)
		}
	}
}

// TestVerifyHMACVectorRejectsMalformedHex covers every hex decode guard of
// the RFC 4231 HMAC vector verifier.
func TestVerifyHMACVectorRejectsMalformedHex(t *testing.T) {
	base := HMACVector{
		Name:    "base",
		Variant: HMAC256,
		Key:     "",
		Msg:     "",
		MAC:     strings.Repeat("00", 32),
	}
	cases := []struct {
		field  string
		mutate func(*HMACVector)
	}{
		{"key", func(v *HMACVector) { v.Key = "zz" }},
		{"message", func(v *HMACVector) { v.Msg = "zz" }},
		{"mac", func(v *HMACVector) { v.MAC = "zz" }},
	}
	for _, c := range cases {
		v := base
		c.mutate(&v)
		if err := verifyHMACVector(v); err == nil {
			t.Errorf("verifyHMACVector accepted a malformed %s field", c.field)
		}
	}
}

// TestVerifyXTSVectorRejectsMalformedHex covers every hex decode guard of
// the XTS vector verifier.
func TestVerifyXTSVectorRejectsMalformedHex(t *testing.T) {
	base := XTSVector{
		Name:       "base",
		Key:        strings.Repeat("11", 32),
		Tweak:      "000102030405060708090a0b0c0d0e0f",
		Plaintext:  "000102030405060708090a0b0c0d0e0f",
		Ciphertext: "000102030405060708090a0b0c0d0e0f",
	}
	cases := []struct {
		field  string
		mutate func(*XTSVector)
	}{
		{"key", func(v *XTSVector) { v.Key = "zz" }},
		{"tweak", func(v *XTSVector) { v.Tweak = "zz" }},
		{"plaintext", func(v *XTSVector) { v.Plaintext = "zz" }},
		{"ciphertext", func(v *XTSVector) { v.Ciphertext = "zz" }},
	}
	for _, c := range cases {
		v := base
		c.mutate(&v)
		if err := verifyXTSVector(v); err == nil {
			t.Errorf("verifyXTSVector accepted a malformed %s field", c.field)
		}
	}
}
