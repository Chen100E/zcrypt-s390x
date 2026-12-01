package cipher

// Coverage for the SHAKE surface: the String accessor, which had no direct
// test, and the unknown-variant guard of SHAKEKernelInfoFor.

import "testing"

// TestSHAKEStringAndAccessors covers SHAKE.String, which no test called
// before, alongside the variant identity accessors so the string is checked
// against the same instance it is derived from.
func TestSHAKEStringAndAccessors(t *testing.T) {
	cases := []struct {
		variant SHAKEVariant
		name    string
		size    int
		rate    int
	}{
		{SHAKE128, "SHAKE128", 32, 168},
		{SHAKE256, "SHAKE256", 64, 136},
	}
	for _, c := range cases {
		s := NewSHAKE(c.variant)
		if got := s.String(); got != c.name {
			t.Errorf("String() = %q, want %q", got, c.name)
		}
		if got := s.Variant(); got != c.variant {
			t.Errorf("Variant() = %v, want %v", got, c.variant)
		}
		if got := s.Size(); got != c.size {
			t.Errorf("Size() = %d, want %d", got, c.size)
		}
		if got := s.BlockSize(); got != c.rate {
			t.Errorf("BlockSize() = %d, want %d", got, c.rate)
		}
	}
}

// TestSHAKEKernelInfoForUnknownVariant covers the guard in
// SHAKEKernelInfoFor that rejects a variant without a kernel name before it
// looks anything up in /proc/crypto.
func TestSHAKEKernelInfoForUnknownVariant(t *testing.T) {
	info := SHAKEKernelInfoFor(SHAKEVariant(999))
	if info.Error == "" {
		t.Error("an unknown SHAKE variant must be reported with an error")
	}
	if info.AFALGAvailable {
		t.Error("an unknown variant must not report AF_ALG availability")
	}
	if info.KernelDriver != "" {
		t.Errorf("KernelDriver = %q, want empty for an unknown variant", info.KernelDriver)
	}
}
