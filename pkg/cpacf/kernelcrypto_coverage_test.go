package cpacf

// Coverage for the kernel crypto report: the DetectKernelCrypto entry point
// that reads the real /proc/crypto, and the ParseKernelCrypto edge cases a
// kernel update or a stripped-down host can produce (malformed lines,
// unparsable fields, blocks without a name or driver, priority ties, and
// algorithm names outside the interesting set).

import (
	"strings"
	"testing"
)

// TestDetectKernelCryptoOnThisHost covers the only uncovered function in the
// package: the /proc/crypto reader. The assertions are about the report's
// internal consistency, so they hold on any host where the file exists,
// regardless of which drivers the kernel registered.
func TestDetectKernelCryptoOnThisHost(t *testing.T) {
	rep := DetectKernelCrypto()
	if !rep.Available {
		t.Fatalf("DetectKernelCrypto: /proc/crypto unreadable: %s", rep.Error)
	}
	if rep.Error != "" {
		t.Errorf("Error = %q, want empty for a readable stream", rep.Error)
	}
	if len(rep.Algorithms) != rep.TotalCount {
		t.Errorf("len(Algorithms) = %d, want TotalCount = %d", len(rep.Algorithms), rep.TotalCount)
	}
	if rep.TotalCount == 0 {
		t.Fatal("parsed no algorithms from /proc/crypto")
	}

	// Hardware classification must agree with the driver naming rule for
	// every algorithm, and HardwareCount must be the count of hardware
	// winners.
	hwCount := 0
	for _, a := range rep.Algorithms {
		if a.Hardware != isHardwareDriver(a.Driver) {
			t.Errorf("%s: Hardware = %v but isHardwareDriver(%q) = %v",
				a.Name, a.Hardware, a.Driver, isHardwareDriver(a.Driver))
		}
		if a.Hardware {
			hwCount++
		}
	}
	if hwCount != rep.HardwareCount {
		t.Errorf("HardwareCount = %d, want %d", rep.HardwareCount, hwCount)
	}

	// The restricted hardware list must be a subset of the interesting set.
	for _, a := range rep.HardwareAlgorithms(true) {
		found := false
		for _, n := range InterestingAlgorithms {
			if a.Name == n {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("restricted list contains %q, which is not in InterestingAlgorithms", a.Name)
		}
	}

	t.Logf("DetectKernelCrypto: %d algorithms, %d hardware on this host",
		rep.TotalCount, rep.HardwareCount)
}

// TestParseKernelCryptoMalformedAndEdgeInputs covers the parser's tolerance
// for malformed and unusual input: lines without a colon, unparsable
// priority values, blocks without a name or driver, and the priority-tie
// election rule.
func TestParseKernelCryptoMalformedAndEdgeInputs(t *testing.T) {
	const in = `garbage line without a colon
name         : sha256
driver       : sha256-s390
priority     : not-a-number
async        : no
selftest     : passed
refcnt       : 3

driver       : cbc-aes-s390
priority     : 300

name         : ecb(aes)
priority     : 300
driver       : ecb-aes-s390

name         : ghash
driver       : ghash-s390
priority     : 300

name         : ghash
driver       : ghash-generic
priority     : 300
`
	rep := ParseKernelCrypto(strings.NewReader(in))
	if !rep.Available {
		t.Fatal("a readable stream must report Available")
	}

	// The block without a name is dropped entirely.
	if _, ok := rep.Lookup("cbc-aes-s390"); ok {
		t.Error("a block without a name was retained in the report")
	}

	// The block without a driver stays, with Hardware false.
	ecb, ok := rep.Lookup("ecb(aes)")
	if !ok {
		t.Fatal("ecb(aes) missing from the report")
	}
	if ecb.Driver != "ecb-aes-s390" {
		t.Errorf("ecb(aes) driver = %q, want ecb-aes-s390", ecb.Driver)
	}
	if !ecb.Hardware {
		t.Error("ecb-aes-s390 must be classified as hardware")
	}
	if ecb.Async {
		t.Error("async : no must parse to false")
	}
	if ecb.Module != "" {
		t.Errorf("module = %q, want empty when the field is absent", ecb.Module)
	}

	// An unparsable priority is ignored, so the s390 driver still wins and
	// the field stays at its zero value.
	sha, ok := rep.Lookup("sha256")
	if !ok {
		t.Fatal("sha256 missing from the report")
	}
	if sha.Driver != "sha256-s390" {
		t.Errorf("sha256 driver = %q, want sha256-s390", sha.Driver)
	}
	if sha.Priority != 0 {
		t.Errorf("sha256 priority = %d, want 0 for an unparsable value", sha.Priority)
	}
	if !sha.Hardware {
		t.Error("sha256-s390 must be classified as hardware")
	}
	if sha.Selftest != "passed" {
		t.Errorf("sha256 selftest = %q, want passed", sha.Selftest)
	}
	if sha.Async {
		t.Error("sha256 async : no must parse to false")
	}

	// Two drivers at equal priority: the tie is broken by driver name, so
	// "ghash-generic" (lexically smaller) wins and is classified software.
	ghash, ok := rep.Lookup("ghash")
	if !ok {
		t.Fatal("ghash missing from the report")
	}
	if ghash.Driver != "ghash-generic" {
		t.Errorf("tie-break: ghash driver = %q, want ghash-generic (lexically first)",
			ghash.Driver)
	}
	if ghash.Hardware {
		t.Error("ghash-generic must be classified as software")
	}
	if len(ghash.Alternatives) != 2 {
		t.Errorf("ghash alternatives = %v, want both drivers", ghash.Alternatives)
	}

	if rep.TotalCount != 3 {
		t.Errorf("TotalCount = %d, want 3 distinct names (sha256, ecb(aes), ghash)", rep.TotalCount)
	}
	if rep.HardwareCount != 2 {
		t.Errorf("HardwareCount = %d, want 2 (sha256, ecb(aes))", rep.HardwareCount)
	}
}

// TestParseKernelCryptoUnknownAlgorithmNames covers the parser's handling of
// algorithm names outside InterestingAlgorithms: they are parsed and
// reportable, and the restricted hardware list keeps them out.
func TestParseKernelCryptoUnknownAlgorithmNames(t *testing.T) {
	const in = `name         : blake2b-512
driver       : blake2b-512-generic
priority     : 100

name         : lzo
driver       : lzo-scomp
priority     : 100

name         : aes
driver       : aes-s390
priority     : 300
`
	rep := ParseKernelCrypto(strings.NewReader(in))

	if _, ok := rep.Lookup("blake2b-512"); !ok {
		t.Error("an unknown algorithm name must still be parsed and reportable")
	}
	if _, ok := rep.Lookup("lzo"); !ok {
		t.Error("an unknown algorithm name must still be parsed and reportable")
	}

	// Neither blake2b-512-generic nor lzo-scomp is a hardware driver, so the
	// only hardware algorithm is aes.
	all := rep.HardwareAlgorithms(false)
	if len(all) != 1 || all[0].Name != "aes" {
		t.Errorf("HardwareAlgorithms(false) = %v, want just aes", all)
	}
	restricted := rep.HardwareAlgorithms(true)
	if len(restricted) != 1 || restricted[0].Name != "aes" {
		t.Errorf("HardwareAlgorithms(true) = %v, want just aes", restricted)
	}
}

// TestIsHardwareDriverMixedCase covers the case-folding branch of the
// hardware driver test: kernel driver names are matched case-insensitively.
func TestIsHardwareDriverMixedCase(t *testing.T) {
	cases := []struct {
		driver string
		want   bool
	}{
		{"AES-S390", true},
		{"GCM-AES-S390", true},
		{"Sha256-S390", true},
		{"CRC32-VX", true},
		{"crc32c-VX", true},
		{"CBC-AES-S390-EXTRA", true}, // "-s390" in the middle still counts
		{"AES-GENERIC", false},
		{"Kernel", false},
		{"SHA256-GENERIC", false},
	}
	for _, c := range cases {
		if got := isHardwareDriver(c.driver); got != c.want {
			t.Errorf("isHardwareDriver(%q) = %v, want %v", c.driver, got, c.want)
		}
	}
}
