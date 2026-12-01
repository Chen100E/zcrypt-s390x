package cpacf

import "testing"

// TestKMACQueryOnThisMachine executes the live KMAC Query instruction and
// records the function-code bitmap the machine reports.
//
// The KMAC bitmap is the only way to confirm MSA-11 on a host: KMAC owns no
// STFLE facility bit of its own, so a facility-bit-only detection cannot see
// it at all. The two function codes the project's HMAC implementation depends
// on — 113 (KMAC-HMAC-SHA-256) and 115 (KMAC-HMAC-SHA-512) — are asserted
// against the live bitmap, and the full bitmap is logged as evidence either
// way. On a host without CPACF (an amd64 CI runner, where ProbeQuery is the
// !s390x stub) there is nothing to prove, so the test skips rather than
// failing, the same contract the SHA-3 and SHAKE hardware tests use.
func TestKMACQueryOnThisMachine(t *testing.T) {
	caps := Detect()
	if !caps.HasCPACF {
		t.Skip("no CPACF on this host; KMAC detection needs an s390x machine")
	}
	q := ProbeQuery(caps)
	if !q.Available {
		t.Skipf("CPACF Query unavailable: %s", q.Error)
	}

	t.Logf("KMAC query bitmap: %x", q.KMAC)

	if !q.KMAC.Has(FuncKMACHMACSHA256) {
		t.Error("KMAC function code 113 (HMAC-SHA-256) not reported by the Query bitmap")
	}
	if !q.KMAC.Has(FuncKMACHMACSHA512) {
		t.Error("KMAC function code 115 (HMAC-SHA-512) not reported by the Query bitmap")
	}
}

// TestKMACCMACGroupOnThisMachine executes the live KMAC Query instruction and
// asserts the CMAC group is present in the reported bitmap.
//
// KMAC has no dedicated CMAC function codes: the AES codes 18/19/20 are the
// CMAC functions (KMAC computes CMAC over AES-128/192/256 with them, per
// SA22-7832), and they are what the cipher package's CMAC work relies on at
// the instruction level. The bitmap measured on the target host reports all
// three codes, so the assertion pins that finding: the KMAC CMAC functions
// exist in this machine's instruction set even though the kernel crypto API
// never exposes cmac(aes) through AF_ALG. A host that does not implement the
// CMAC group fails here, which is the honest signal that the KMAC CMAC
// functions are unavailable there.
func TestKMACCMACGroupOnThisMachine(t *testing.T) {
	caps := Detect()
	if !caps.HasCPACF {
		t.Skip("no CPACF on this host; KMAC detection needs an s390x machine")
	}
	q := ProbeQuery(caps)
	if !q.Available {
		t.Skipf("CPACF Query unavailable: %s", q.Error)
	}

	t.Logf("KMAC query bitmap: %x", q.KMAC)

	for _, fc := range []uint{FuncKMACAES128, FuncKMACAES192, FuncKMACAES256} {
		if !q.KMAC.Has(fc) {
			t.Errorf("KMAC function code %d (CMAC group) not reported by the Query bitmap", fc)
		}
	}
}

// TestKMACQueryShape pins the constants against the bitmap layout: the Query
// function code is the marker that the instruction itself is implemented, and
// the HMAC codes must sit inside the 128-function-code space the bitmap
// covers. This runs everywhere, including non-s390x hosts, so a transcription
// error in the constants is caught without a mainframe.
func TestKMACQueryShape(t *testing.T) {
	if FuncKMACQuery != 0 {
		t.Errorf("FuncKMACQuery = %d, want 0", FuncKMACQuery)
	}
	for _, fc := range []uint{
		FuncKMACDEA, FuncKMACTDEA128, FuncKMACTDEA192,
		FuncKMACEncDEA, FuncKMACEncTDEA128, FuncKMACEncTDEA192,
		FuncKMACAES128, FuncKMACAES192, FuncKMACAES256,
		FuncKMACEncAES128, FuncKMACEncAES192, FuncKMACEncAES256,
		FuncKMACHMACSHA224, FuncKMACHMACSHA256, FuncKMACHMACSHA384, FuncKMACHMACSHA512,
		FuncKMACPHMACSHA224, FuncKMACPHMACSHA256, FuncKMACPHMACSHA384, FuncKMACPHMACSHA512,
		FuncKMACQAI,
	} {
		if fc >= 128 {
			t.Errorf("KMAC function code %d is outside the 128-code bitmap", fc)
		}
	}

	// The bitmap helper must agree with the constants: a code set in a
	// bitmap is reported by Has, and the HMAC codes are distinct values.
	var b FunctionBitmap
	b = setFunc(b, FuncKMACHMACSHA256)
	b = setFunc(b, FuncKMACHMACSHA512)
	if !b.Has(FuncKMACHMACSHA256) || !b.Has(FuncKMACHMACSHA512) {
		t.Error("FunctionBitmap.Has does not see the KMAC HMAC function codes")
	}
	if b.Has(FuncKMACHMACSHA384) {
		t.Error("FunctionBitmap.Has reports SHA-384 present in a bitmap that does not set it")
	}
}

// TestProbeQueryIncludesKMAC checks that ProbeQuery wires the KMAC bitmap into
// the Query result. On a CPACF host the bitmap comes from the live instruction;
// off s390x the stub returns an unavailable Query whose KMAC field is zero,
// which is what this assertion expects there.
func TestProbeQueryIncludesKMAC(t *testing.T) {
	caps := Detect()
	q := ProbeQuery(caps)
	if !q.Available {
		if q.KMAC.Count() != 0 {
			t.Errorf("unavailable Query carries a non-empty KMAC bitmap: %x", q.KMAC)
		}
		return
	}
	// A live Query must report the Query function code itself for KMAC, the
	// same way it does for the other instruction families.
	if !q.KMAC.Has(FuncKMACQuery) {
		t.Error("live KMAC bitmap does not report the Query function code")
	}
}
