package pqc

import (
	"strings"
	"testing"

	"github.com/Chen100E/zcrypt-s390x/pkg/cpacf"
)

func findHWLayer(t *testing.T, layers []HardwareLayer, name string) HardwareLayer {
	t.Helper()
	for _, l := range layers {
		if l.Name == name {
			return l
		}
	}
	t.Fatalf("no hardware layer %q in %v", name, layerNames(layers))
	return HardwareLayer{}
}

func layerNames(layers []HardwareLayer) []string {
	out := make([]string, 0, len(layers))
	for _, l := range layers {
		out = append(out, l.Name)
	}
	return out
}

// A host with full CPACF AES/SHA/ECC acceleration still executes ML-KEM and
// ML-DSA in software: z/Architecture defines no PQC instruction. The report
// must never promote a PQC parameter set to hardware_bound because classical
// primitives won a CPACF driver.
func TestBuildHardwareEvidenceKeepsPQCSoftwareOnly(t *testing.T) {
	caps := cpacf.HardwareCapabilities{
		Arch: "s390x", MachineType: "9175", HasCPACF: true,
		MaxMSALevel: 9, HasAES: true, HasAESGCM: true, HasECC: true, HasSHA3: true,
		FacilityBits: []int{17, 77, 146, 155},
	}
	kernel := cpacf.KernelCryptoReport{
		Available: true, TotalCount: 2, HardwareCount: 1,
		Algorithms: []cpacf.KernelAlgorithm{
			{Name: "aes", Driver: "aes-s390", Priority: 300, Hardware: true,
				Alternatives: []string{"aes-s390", "aes-generic"}},
			// A hand-set Hardware flag must not be trusted: this driver is
			// portable C, so the builder has to classify it from the driver
			// name and report software, not hardware.
			{Name: "sha256", Driver: "sha256-generic", Priority: 100, Hardware: true,
				Alternatives: []string{"sha256-generic"}},
		},
	}
	hw := BuildHardwareEvidence(caps, kernel)

	aes := findHWLayer(t, hw.Classical, "aes")
	if aes.State != HardwareBound || !aes.HardwareBound {
		t.Fatalf("aes layer = %#v, want hardware_bound", aes)
	}
	if aes.Driver != "aes-s390" || aes.Priority != 300 || len(aes.Alternatives) != 2 {
		t.Fatalf("aes evidence fields = %#v, want driver/priority/alternatives preserved", aes)
	}
	sha := findHWLayer(t, hw.Classical, "sha256")
	if sha.State != SoftwareOnly || sha.HardwareBound {
		t.Fatalf("sha256 layer = %#v, want software_only despite Hardware=true input flag", sha)
	}
	if sha.Reason == "" {
		t.Fatal("sha256 software verdict must carry a reason")
	}

	if len(hw.PQC) != 6 {
		t.Fatalf("pqc layers = %v, want the six registered parameter sets", layerNames(hw.PQC))
	}
	for _, l := range hw.PQC {
		if l.State != SoftwareOnly || l.HardwareBound {
			t.Fatalf("pqc layer %q = %s hardware_bound=%t, want software_only", l.Name, l.State, l.HardwareBound)
		}
		if !strings.Contains(l.Reason, "no ML-KEM or ML-DSA instruction") {
			t.Fatalf("pqc layer %q reason = %q, want the CPACF instruction-set reason", l.Name, l.Reason)
		}
	}
}

// "Hardware exists" is not "hardware won". The verdict must come from the
// highest-priority driver elected out of /proc/crypto, the same data an
// auditor can re-read.
func TestBuildHardwareEvidenceUsesWinningDriverFromProcCrypto(t *testing.T) {
	proc := `name         : ctr(aes)
driver       : ctr(aes-generic)
priority     : 100
type         : skcipher

name         : ctr(aes)
driver       : ctr-aes-s390
priority     : 402
type         : skcipher
`
	rep := cpacf.ParseKernelCrypto(strings.NewReader(proc))
	hw := BuildHardwareEvidence(cpacf.HardwareCapabilities{HasCPACF: true, MaxMSALevel: 8, HasAES: true}, rep)
	l := findHWLayer(t, hw.Classical, "ctr(aes)")
	if l.State != HardwareBound || l.Driver != "ctr-aes-s390" || l.Priority != 402 {
		t.Fatalf("ctr(aes) = %#v, want hardware_bound on ctr-aes-s390/402", l)
	}
	if len(l.Alternatives) != 2 {
		t.Fatalf("alternatives = %v, want both registered drivers so the claim is auditable", l.Alternatives)
	}

	softwareOnly := `name         : ctr(aes)
driver       : ctr(aes-generic)
priority     : 100
type         : skcipher
`
	hw2 := BuildHardwareEvidence(cpacf.HardwareCapabilities{HasCPACF: true, MaxMSALevel: 8, HasAES: true},
		cpacf.ParseKernelCrypto(strings.NewReader(softwareOnly)))
	l2 := findHWLayer(t, hw2.Classical, "ctr(aes)")
	if l2.State != SoftwareOnly || l2.Driver != "ctr(aes-generic)" {
		t.Fatalf("ctr(aes) with only the generic driver = %#v, want software_only", l2)
	}
}

// A failed /proc/crypto read must surface as unavailable with the
// underlying error, never as "this host has no hardware".
func TestBuildHardwareEvidenceDistinguishesUnreadableKernelCrypto(t *testing.T) {
	hw := BuildHardwareEvidence(
		cpacf.HardwareCapabilities{Arch: "s390x", HasCPACF: true, MaxMSALevel: 12, HasAES: true},
		cpacf.KernelCryptoReport{Available: false, Error: "open /proc/crypto: permission denied"},
	)
	if hw.KernelCrypto.Available || !strings.Contains(hw.KernelCrypto.Error, "permission denied") {
		t.Fatalf("kernel crypto section = %#v, want the read error preserved", hw.KernelCrypto)
	}
	if len(hw.Classical) != len(cpacf.InterestingAlgorithms) {
		t.Fatalf("classical layers = %d, want one per interesting algorithm", len(hw.Classical))
	}
	for _, l := range hw.Classical {
		if l.State != HardwareUnavailable || l.HardwareBound {
			t.Fatalf("classical layer %q = %s, want unavailable", l.Name, l.State)
		}
		if !strings.Contains(l.Reason, "permission denied") {
			t.Fatalf("classical layer %q reason = %q, want the read error", l.Name, l.Reason)
		}
	}
	for _, l := range hw.PQC {
		if l.State != SoftwareOnly || l.HardwareBound {
			t.Fatalf("pqc layer %q = %s, want software_only independent of kernel crypto", l.Name, l.State)
		}
	}
}

// MSA levels live on the facilities line. A features line that only carries
// the single "msa" token must not be read as a level, and the hardware section
// has to reproduce the level the parser proved.
func TestBuildHardwareEvidenceKeepsFacilityDerivedMSALevel(t *testing.T) {
	cpuinfo := "vendor_id\t: IBM/S390\nfeatures\t: esan3 zarch stfle msa vx\n" +
		"facilities\t: 0 1 2 3 7 17 77 146 155\nmachine\t\t: 9175\n"
	caps := cpacf.DetectFrom(strings.NewReader(cpuinfo))
	if caps.MaxMSALevel != 9 || !caps.HasECC {
		t.Fatalf("detect caps = msa %d ecc %t, want msa 9 and ECC", caps.MaxMSALevel, caps.HasECC)
	}
	hw := BuildHardwareEvidence(caps, cpacf.KernelCryptoReport{})
	if hw.CPACF.MaxMSALevel != 9 {
		t.Fatalf("hardware section msa level = %d, want 9 from facilities", hw.CPACF.MaxMSALevel)
	}
	sha := findHWLayer(t, hw.Classical, "sha3-256")
	if len(sha.Evidence) == 0 {
		t.Fatalf("sha3-256 layer = %#v, want evidence noting the facilities-only MSA state", sha)
	}
}

// The interesting set must name kernel algorithms as /proc/crypto spells them,
// not as the driver is spelled. A driver name in the list produces a permanent
// phantom "unavailable" layer for a primitive the host actually accelerates.
func TestBuildHardwareEvidenceReportsRegisteredCRCName(t *testing.T) {
	rep := cpacf.ParseKernelCrypto(strings.NewReader("name         : crc32c\ndriver       : crc32c-vx\npriority     : 200\ntype         : shash\n"))
	hw := BuildHardwareEvidence(cpacf.HardwareCapabilities{}, rep)
	l := findHWLayer(t, hw.Classical, "crc32c")
	if l.State != HardwareBound || l.Accelerator != "vector" || l.HardwareBound != true {
		t.Fatalf("crc32c layer = %#v, want hardware_bound on the vector facility", l)
	}
	for _, x := range hw.Classical {
		if x.Name == "crc32-vx" {
			t.Fatal("a driver name must not be reported as an algorithm name")
		}
	}
}

// The PQC list is exactly the standard registry. Aliases such as Kyber768 or
// Dilithium3 are downgrade signals, not reportable parameter sets.
func TestBuildHardwareEvidencePQCSetsAreRegistryOnly(t *testing.T) {
	hw := BuildHardwareEvidence(cpacf.HardwareCapabilities{}, cpacf.KernelCryptoReport{})
	want := []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
	if len(hw.PQC) != len(want) {
		t.Fatalf("pqc layers = %v, want %v", layerNames(hw.PQC), want)
	}
	for i, name := range want {
		if hw.PQC[i].Name != name {
			t.Fatalf("pqc[%d] = %q, want %q", i, hw.PQC[i].Name, name)
		}
		kind, ok := standardPQCKind(name)
		if !ok {
			t.Fatalf("%s is not in the standard registry", name)
		}
		if hw.PQC[i].Kind != kind {
			t.Fatalf("pqc[%d] kind = %q, want %q", i, hw.PQC[i].Kind, kind)
		}
	}
	// Unknown names outside the interesting set must not appear as layers.
	hw2 := BuildHardwareEvidence(cpacf.HardwareCapabilities{}, cpacf.KernelCryptoReport{
		Available: true, TotalCount: 1,
		Algorithms: []cpacf.KernelAlgorithm{{Name: "blake2b-512", Driver: "blake2b-512-generic", Priority: 100}},
	})
	if len(hw2.Classical) != len(cpacf.InterestingAlgorithms) {
		t.Fatalf("classical layers = %d, want only the interesting set", len(hw2.Classical))
	}
	for _, l := range hw2.Classical {
		if l.Name == "blake2b-512" {
			t.Fatal("blake2b-512 must not be reported")
		}
	}
}
