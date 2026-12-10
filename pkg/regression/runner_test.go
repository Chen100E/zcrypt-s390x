package regression

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func validPlan(t *testing.T) Plan {
	t.Helper()
	root := t.TempDir()
	return Plan{SchemaVersion: PlanSchemaV1, RunID: "test-run", Workers: 1, Deadline: Duration{30 * time.Second}, ArtifactRoot: filepath.Join(root, "artifacts"), ArtifactBudgetBytes: 1 << 20, KeepRuns: 2, AllowedRoots: []string{root}, Jobs: []Job{{ID: "ok", Backend: "helper", Algorithm: "SHA-256", Operation: "kat", SourceRevision: "test", WorkDir: root, Exec: os.Args[0], Args: []string{"-test.run=TestHelperProcess", "--", "pass"}, Env: map[string]string{"GO_WANT_HELPER_PROCESS": "1"}, Timeout: Duration{5 * time.Second}, OutputLimitBytes: 4096, Evidence: Evidence{Format: "go-test-json", MinimumExecuted: 1}}}}
}

func TestValidatePlanRejectsInvalidInputs(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Plan)
	}{
		{"schema", func(p *Plan) { p.SchemaVersion = "v0" }},
		{"workers-zero", func(p *Plan) { p.Workers = 0 }},
		{"duplicate-id", func(p *Plan) { p.Jobs = append(p.Jobs, p.Jobs[0]) }},
		{"relative-workdir", func(p *Plan) { p.Jobs[0].WorkDir = "." }},
		{"relative-exec", func(p *Plan) { p.Jobs[0].Exec = "go" }},
		{"zero-timeout", func(p *Plan) { p.Jobs[0].Timeout = Duration{0} }},
		{"output-too-large", func(p *Plan) { p.Jobs[0].OutputLimitBytes = MaxJobOutputBytes + 1 }},
		{"traversal-run-id", func(p *Plan) { p.RunID = "../escape" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := validPlan(t)
			tc.mutate(&p)
			if err := ValidatePlan(&p); err == nil {
				t.Fatal("accepted invalid plan")
			}
		})
	}
}

func TestRunStableOrderConcurrencyAndFailurePropagation(t *testing.T) {
	p := validPlan(t)
	p.Workers = 2
	p.Jobs = []Job{
		helperJob(p, "slow", "pass-slow"),
		helperJob(p, "failed", "fail"),
		helperJob(p, "skipped", "skip"),
	}
	r, err := Run(context.Background(), p)
	if err == nil {
		t.Fatal("failed job did not propagate run error")
	}
	want := []Status{Passed, Failed, Unavailable}
	if len(r.Jobs) != 3 {
		t.Fatalf("jobs=%d", len(r.Jobs))
	}
	for i, w := range want {
		if r.Jobs[i].ID != p.Jobs[i].ID || r.Jobs[i].Status != w {
			t.Fatalf("job[%d]=%#v want id=%s status=%s", i, r.Jobs[i], p.Jobs[i].ID, w)
		}
	}
	if r.MaxConcurrent > 2 {
		t.Fatalf("max concurrent=%d", r.MaxConcurrent)
	}
}

func TestTimeoutKillsProcessGroup(t *testing.T) {
	p := validPlan(t)
	marker := filepath.Join(p.Jobs[0].WorkDir, "orphan-marker")
	p.Jobs = []Job{helperJob(p, "timeout", "spawn-child:"+marker)}
	p.Jobs[0].Timeout = Duration{150 * time.Millisecond}
	r, err := Run(context.Background(), p)
	if err == nil || r.Jobs[0].Status != TimedOut {
		t.Fatalf("result=%#v err=%v", r, err)
	}
	time.Sleep(450 * time.Millisecond)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("child survived process-group kill: %v", err)
	}
}

func TestCancellationAndOutputCap(t *testing.T) {
	p := validPlan(t)
	p.Jobs = []Job{helperJob(p, "cancel", "sleep")}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	r, err := Run(ctx, p)
	if err == nil || r.Jobs[0].Status != Cancelled {
		t.Fatalf("status=%s err=%v", r.Jobs[0].Status, err)
	}
	p = validPlan(t)
	p.Jobs = []Job{helperJob(p, "cap", "output")}
	p.Jobs[0].OutputLimitBytes = 32
	r, err = Run(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	j := r.Jobs[0]
	if !j.OutputTruncated || len(j.Output) != 32 || j.OutputBytes <= int64(len(j.Output)) || len(j.OutputSHA256) != 64 {
		t.Fatalf("output accounting=%#v", j)
	}
}

func TestZeroExitWithoutEvidenceIsFailed(t *testing.T) {
	p := validPlan(t)
	p.Jobs = []Job{helperJob(p, "no-evidence", "no-evidence")}
	r, err := Run(context.Background(), p)
	if err == nil || r.Jobs[0].Status != Failed || r.Jobs[0].Executed != 0 {
		t.Fatalf("result=%#v err=%v", r, err)
	}
}

func TestZeroExitWithFailedEvidenceIsFailed(t *testing.T) {
	p := validPlan(t)
	p.Jobs = []Job{helperJob(p, "false-pass", "fail-zero")}
	r, err := Run(context.Background(), p)
	if err == nil || r.Jobs[0].Status != Failed {
		t.Fatalf("failed test event accepted: result=%#v err=%v", r, err)
	}
}

func TestOverallDeadlineDoesNotStartQueuedJobs(t *testing.T) {
	p := validPlan(t)
	p.Deadline = Duration{120 * time.Millisecond}
	first := helperJob(p, "blocking", "sleep")
	first.Timeout = Duration{120 * time.Millisecond}
	p.Jobs = []Job{first}
	var markers []string
	for i := 0; i < 8; i++ {
		marker := filepath.Join(p.Jobs[0].WorkDir, fmt.Sprintf("queued-%d", i))
		markers = append(markers, marker)
		j := helperJob(p, fmt.Sprintf("queued-%d", i), "touch:"+marker)
		j.Timeout = Duration{120 * time.Millisecond}
		p.Jobs = append(p.Jobs, j)
	}
	_, _ = Run(context.Background(), p)
	for _, marker := range markers {
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("queued job started after overall deadline: %s", marker)
		}
	}
}

func TestLoadPlanRejectsTrailingJSON(t *testing.T) {
	p := validPlan(t)
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "plan.json")
	if err := os.WriteFile(path, append(data, []byte(" {}")...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPlan(path); err == nil {
		t.Fatal("trailing JSON accepted")
	}
}

func TestArtifactVerifyDetectsTamperAndRetentionStaysInsideRoot(t *testing.T) {
	p := validPlan(t)
	p.KeepRuns = 1
	r, err := Run(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := WriteArtifacts(p, r)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyArtifacts(dir); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(dir, "report.json")
	if err := os.WriteFile(report, []byte("tamper"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyArtifacts(dir); err == nil {
		t.Fatal("tamper accepted")
	}
	outside := filepath.Join(filepath.Dir(p.ArtifactRoot), "outside")
	if err := os.MkdirAll(outside, 0700); err != nil {
		t.Fatal(err)
	}
	if err := ApplyRetention(p.ArtifactRoot, 1, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("retention escaped managed root: %v", err)
	}
}

func helperJob(p Plan, id, mode string) Job {
	j := p.Jobs[0]
	j.ID = id
	j.Args = []string{"-test.run=TestHelperProcess", "--", mode}
	return j
}

func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	mode := os.Args[len(os.Args)-1]
	switch {
	case mode == "pass":
		printGoJSON("TestVector", "pass")
		os.Exit(0)
	case mode == "pass-slow":
		time.Sleep(120 * time.Millisecond)
		printGoJSON("TestVector", "pass")
		os.Exit(0)
	case mode == "fail":
		printGoJSON("TestVector", "fail")
		os.Exit(1)
	case mode == "fail-zero":
		printGoJSON("TestVector", "fail")
		os.Exit(0)
	case strings.HasPrefix(mode, "touch:"):
		_ = os.WriteFile(strings.TrimPrefix(mode, "touch:"), []byte("started"), 0600)
		printGoJSON("TestVector", "pass")
		os.Exit(0)
	case mode == "skip":
		printGoJSON("TestVector", "skip")
		os.Exit(0)
	case mode == "sleep":
		time.Sleep(5 * time.Second)
		os.Exit(0)
	case mode == "output":
		os.Stdout.Write(append(make([]byte, 512), '\n'))
		printGoJSON("TestVector", "pass")
		os.Exit(0)
	case mode == "no-evidence":
		os.Stdout.WriteString("PASS but no structured evidence\n")
		os.Exit(0)
	case len(mode) > 12 && mode[:12] == "spawn-child:":
		marker := mode[12:]
		if runtime.GOOS == "linux" {
			os.StartProcess("/bin/sh", []string{"sh", "-c", "sleep .35; : > \"$1\"", "sh", marker}, &os.ProcAttr{Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}})
		}
		time.Sleep(5 * time.Second)
		os.Exit(0)
	}
}
func printGoJSON(name, action string) {
	b, _ := json.Marshal(map[string]any{"Action": action, "Test": name})
	os.Stdout.Write(append(b, '\n'))
}
