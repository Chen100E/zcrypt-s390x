package cipher

// Coverage for the sweep error path: when a calibration probe fails for
// every ladder point, the sweep must record the failure on each point
// rather than returning a curve of silent zeros.

import "testing"

// TestSweepAESGCMRecordsPointErrors covers the per-point error branch of
// SweepAESGCM. An unsupported key size makes every calibration probe fail,
// so every point must carry the error and no throughput value.
func TestSweepAESGCMRecordsPointErrors(t *testing.T) {
	curve := SweepAESGCM(100, 1)

	if len(curve.Points) != len(SweepSizes) {
		t.Fatalf("curve has %d points, want %d", len(curve.Points), len(SweepSizes))
	}
	for _, p := range curve.Points {
		if p.Error == "" {
			t.Errorf("point at %d bytes has no error recorded", p.BlockSize)
		}
		if p.MBps != 0 {
			t.Errorf("point at %d bytes reports MBps = %.2f despite the failure", p.BlockSize, p.MBps)
		}
	}
}
