package cpacf

// Coverage for the /proc/cpuinfo detection edge cases and the
// RefineWithQuery bitmap branches: non-numeric facility tokens, the
// vendor_id machine-type fallback, garbage lines, the maxInt helper, and
// each rung of the MSA level ladder as driven by the Query bitmaps.

import (
	"strings"
	"testing"
)

// TestDetectFromNonNumericFacilityTokens covers the facilities-line parser's
// error branch: tokens that are not numbers must be skipped, not parsed as
// zero or as a bogus bit number.
func TestDetectFromNonNumericFacilityTokens(t *testing.T) {
	const cpuinfo = `features	: msa vx
facilities      : 17 abc 129 xyz 77
machine         : 8561
`
	caps := DetectFrom(strings.NewReader(cpuinfo))

	if !caps.HasCPACF {
		t.Fatal("msa feature token must set HasCPACF")
	}
	if !caps.HasVector {
		t.Error("vx feature token must set HasVector")
	}
	if !caps.HasGHASH {
		t.Error("bit 77 (MSA-4) must set HasGHASH")
	}
	// 17, 77 and 129 are the numeric tokens; "abc" and "xyz" must be skipped.
	if len(caps.FacilityBits) != 3 {
		t.Errorf("FacilityBits = %v, want 3 numeric tokens", caps.FacilityBits)
	}
	// MSA-4 owns the highest bit present, so the level is 4.
	if caps.MaxMSALevel != 4 {
		t.Errorf("MaxMSALevel = %d, want 4 (bit 77)", caps.MaxMSALevel)
	}
}

// TestDetectFromVendorIdFallback covers the machine-type fallback: with no
// "machine" line, the vendor_id value is used.
func TestDetectFromVendorIdFallback(t *testing.T) {
	const cpuinfo = `vendor_id       : IBM/S390
`
	caps := DetectFrom(strings.NewReader(cpuinfo))
	if caps.MachineType != "IBM/S390" {
		t.Errorf("MachineType = %q, want the vendor_id fallback IBM/S390", caps.MachineType)
	}
}

// TestDetectFromGarbageLines covers the tolerance of the line parser: lines
// without a colon and lines with a leading colon are ignored, and the
// remaining valid lines are still processed.
func TestDetectFromGarbageLines(t *testing.T) {
	const cpuinfo = `this line has no colon at all
: leading colon only
machine         : 9175
features	: msa
`
	caps := DetectFrom(strings.NewReader(cpuinfo))
	if caps.MachineType != "9175" {
		t.Errorf("MachineType = %q, want 9175", caps.MachineType)
	}
	if !caps.HasCPACF {
		t.Error("HasCPACF must be true despite the garbage lines")
	}
}

// TestMaxInt covers both branches of the level-comparison helper.
func TestMaxInt(t *testing.T) {
	if got := maxInt(3, 5); got != 5 {
		t.Errorf("maxInt(3, 5) = %d, want 5", got)
	}
	if got := maxInt(5, 3); got != 5 {
		t.Errorf("maxInt(5, 3) = %d, want 5", got)
	}
	if got := maxInt(4, 4); got != 4 {
		t.Errorf("maxInt(4, 4) = %d, want 4", got)
	}
}

// TestRefineWithQueryKMOnly covers the KM bitmap branch: all three AES key
// sizes confirmed by the Query function codes raise HasAES. DetectFrom
// always sets HasAES together with HasCPACF, so the pre-refinement state is
// constructed directly here; this is the only state in which the KM branch
// has anything to prove.
func TestRefineWithQueryKMOnly(t *testing.T) {
	base := HardwareCapabilities{}
	if base.HasAES {
		t.Fatal("precondition: HasAES must be false before refinement")
	}

	var km FunctionBitmap
	km = setFunc(km, FuncKMAES128)
	km = setFunc(km, FuncKMAES192)
	km = setFunc(km, FuncKMAES256)

	got := RefineWithQuery(base, Query{Available: true, KM: km})
	if !got.HasAES {
		t.Error("HasAES = false with all three KM-AES function codes present")
	}
	// The KM bitmap proves no rung of the MSA ladder on its own.
	if got.MaxMSALevel != 0 {
		t.Errorf("MaxMSALevel = %d, want 0 from the KM bitmap alone", got.MaxMSALevel)
	}
}

// TestRefineWithQueryKMAOnly covers the KMA branch: the MSA-8 AES-GCM
// function code raises HasAESGCM and the level to 8.
func TestRefineWithQueryKMAOnly(t *testing.T) {
	base := DetectFrom(strings.NewReader(`features	: msa vx
facilities      : 17 129
`))

	var kma FunctionBitmap
	kma = setFunc(kma, FuncKMQuery)
	kma = setFunc(kma, FuncKMAAES256)

	got := RefineWithQuery(base, Query{Available: true, KMA: kma})
	if !got.HasAESGCM {
		t.Error("HasAESGCM = false with KMA-AES-256 present")
	}
	if got.MaxMSALevel != 8 {
		t.Errorf("MaxMSALevel = %d, want 8 (KMA is MSA-8)", got.MaxMSALevel)
	}
}

// TestRefineWithQueryKMCTRPlusGHASH covers the MSA-4 AES-GCM pair:
// KMCTR-AES-256 plus KIMD-GHASH proves HasAESGCM and HasGHASH.
func TestRefineWithQueryKMCTRPlusGHASH(t *testing.T) {
	base := DetectFrom(strings.NewReader(`features	: msa vx
facilities      : 17 129
`))
	if base.HasGHASH {
		t.Fatal("precondition: HasGHASH must be false without bit 77")
	}

	var kmctr, kimd FunctionBitmap
	kmctr = setFunc(kmctr, FuncKMQuery)
	kmctr = setFunc(kmctr, FuncKMCTRAES256)
	kimd = setFunc(kimd, FuncKMQuery)
	kimd = setFunc(kimd, FuncKIMDGHASH)

	got := RefineWithQuery(base, Query{Available: true, KMCTR: kmctr, KIMD: kimd})
	if !got.HasAESGCM {
		t.Error("HasAESGCM = false with KMCTR-AES-256 and KIMD-GHASH present")
	}
	if !got.HasGHASH {
		t.Error("HasGHASH = false with KIMD-GHASH present")
	}
	// This pair proves no rung of its own: the ladder only raises the level
	// for QAI, KDSA, KMA and SHA-3/SHAKE.
	if got.MaxMSALevel != base.MaxMSALevel {
		t.Errorf("MaxMSALevel = %d, want the base level %d for this pair",
			got.MaxMSALevel, base.MaxMSALevel)
	}
}

// TestRefineWithQueryKDSAOnly covers the KDSA branch: a KDSA Query bitmap
// proves HasECC and raises the level to 9.
func TestRefineWithQueryKDSAOnly(t *testing.T) {
	base := DetectFrom(strings.NewReader(`features	: msa vx
facilities      : 17 129
`))

	var kdsa FunctionBitmap
	kdsa = setFunc(kdsa, FuncKMQuery)
	kdsa = setFunc(kdsa, FuncKDSAVerifyP256)

	got := RefineWithQuery(base, Query{Available: true, KDSA: kdsa})
	if !got.HasECC {
		t.Error("HasECC = false with a KDSA Query bitmap present")
	}
	if got.MaxMSALevel != 9 {
		t.Errorf("MaxMSALevel = %d, want 9 (KDSA is MSA-9)", got.MaxMSALevel)
	}
}

// TestRefineWithQueryHasQAI covers the top rung: the MSA-13 Query
// Authentication Information function code raises the level to 13.
func TestRefineWithQueryHasQAI(t *testing.T) {
	base := DetectFrom(strings.NewReader(`features	: msa vx
facilities      : 17 129
`))

	var kma FunctionBitmap
	kma = setFunc(kma, FuncKMQuery)
	kma = setFunc(kma, FuncQAI)

	got := RefineWithQuery(base, Query{Available: true, KMA: kma})
	if got.MaxMSALevel != 13 {
		t.Errorf("MaxMSALevel = %d, want 13 (QAI is MSA-13)", got.MaxMSALevel)
	}
	// The feature list is rebuilt from the refined level and must not
	// contradict it.
	want := msaFeatureList(13)
	if len(got.CryptoFeatures) != len(want) {
		t.Fatalf("CryptoFeatures = %v, want %v", got.CryptoFeatures, want)
	}
	for i := range want {
		if got.CryptoFeatures[i] != want[i] {
			t.Errorf("CryptoFeatures[%d] = %q, want %q", i, got.CryptoFeatures[i], want[i])
		}
	}
}
