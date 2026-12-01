package cipher

// Coverage for the HMAC variant helpers' unknown-variant branches. The two
// supported variants are exercised throughout hmac_test.go; these constants
// guard the zero/default answers a future third variant must not inherit by
// accident.

import "testing"

// TestHMACVariantUnknown covers the default branches of Size and newHash:
// an unrecognised variant reports a zero size and no hash, so a caller
// cannot silently compute a MAC under the wrong algorithm.
func TestHMACVariantUnknown(t *testing.T) {
	unknown := HMAVariant(999)

	if got := unknown.Size(); got != 0 {
		t.Errorf("Size() = %d, want 0 for an unknown variant", got)
	}
	if h := unknown.newHash([]byte("key")); h != nil {
		t.Error("newHash returned a non-nil hash for an unknown variant")
	}
	if got := unknown.KernelName(); got != "" {
		t.Errorf("KernelName() = %q, want empty for an unknown variant", got)
	}
	if got := unknown.String(); got == "" {
		t.Error("String must always be populated")
	}
}
