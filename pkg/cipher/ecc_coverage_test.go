package cipher

// Coverage for SignSuite's per-curve error recording: when a curve cannot be
// benchmarked (here because the iteration count is rejected), the failure
// must land on that row rather than aborting the suite.

import "testing"

// TestSignSuiteRecordsPerCurveErrors covers the error branch of SignSuite.
// A zero iteration count makes every SignBenchmark call fail, and the suite
// must return one error row per curve.
func TestSignSuiteRecordsPerCurveErrors(t *testing.T) {
	rows := SignSuite(0)
	if len(rows) != len(CurveTable) {
		t.Fatalf("SignSuite returned %d rows, want %d", len(rows), len(CurveTable))
	}
	for _, r := range rows {
		if r.Error == "" {
			t.Errorf("%s: the failure must be recorded in Error", r.Curve)
		}
		if r.Algorithm == "" {
			t.Errorf("%s: the algorithm name must still be filled in", r.Curve)
		}
	}
}
