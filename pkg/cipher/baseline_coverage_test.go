package cipher

// Coverage for the atomic baseline write: the failure path when the target
// directory cannot be written, which is the guard that keeps a corrupt
// baseline from being silently skipped.

import (
	"os"
	"path/filepath"
	"testing"
)

// TestWriteBaselineRejectsUnwritablePath covers the temp-file creation
// failure of WriteBaseline: a path whose directory does not exist must fail
// with an error rather than writing nothing and reporting success.
func TestWriteBaselineRejectsUnwritablePath(t *testing.T) {
	dir := t.TempDir()
	// A nested path whose parent directory does not exist: os.CreateTemp
	// must fail and the error must propagate.
	missing := filepath.Join(dir, "no-such-dir")

	b := NewBaseline(fpFor(), []BaselineMetric{{Name: "m", MBps: 1, Unit: "MB/s"}}, "coverage test")
	err := WriteBaseline(filepath.Join(missing, "baseline.json"), b)
	if err == nil {
		t.Fatal("write to an unwritable path succeeded")
	}
	if _, statErr := os.Stat(filepath.Join(missing, "baseline.json")); statErr == nil {
		t.Error("a baseline was written to the unwritable path")
	}
}
