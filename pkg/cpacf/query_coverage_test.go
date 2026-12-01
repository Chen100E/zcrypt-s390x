package cpacf

// Coverage for the Query probe's safety guard: the instruction must never be
// executed on a host that did not report the CPACF facility, because it would
// raise SIGILL, which the Go runtime cannot recover from.

import "testing"

// TestProbeQueryRejectsNoCPACF covers the guard at the top of ProbeQuery.
// On s390x it must return an error without executing the instruction; on a
// non-s390x build the stub returns an unavailable Query for the same reason.
// Either way a zero-capability set must never report Available.
func TestProbeQueryRejectsNoCPACF(t *testing.T) {
	q := ProbeQuery(HardwareCapabilities{Arch: "s390x"})
	if q.Error == "" {
		t.Fatal("ProbeQuery without CPACF must report an error")
	}
	if q.Available {
		t.Error("ProbeQuery without CPACF must not report Available")
	}
}
