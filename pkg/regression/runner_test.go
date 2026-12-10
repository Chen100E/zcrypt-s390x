package regression

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func validPlan(t *testing.T) Plan {
	t.Helper()
	root := t.TempDir()
	return Plan{SchemaVersion: PlanSchemaV1, RunID: "test-run", Workers: 1, Deadline: Duration{30 * time.Second}, ArtifactRoot: filepath.Join(root, "artifacts"), ArtifactBudgetBytes: 1 << 20, KeepRuns: 2, AllowedRoots: []string{root}, Jobs: []Job{{ID: "ok", Backend: "helper", BackendVersion: "test-v1", Algorithm: "SHA-256", Operation: "kat", SourceRevision: "test", SourceVerification: "declared", WorkDir: root, Exec: os.Args[0], Args: []string{"-test.run=TestHelperProcess", "--", "pass"}, Env: map[string]string{"GO_WANT_HELPER_PROCESS": "1"}, Timeout: Duration{5 * time.Second}, OutputLimitBytes: 4096, Evidence: Evidence{Format: "go-test-json", MinimumExecuted: 1}}}}
}

func TestValidatePlanRejectsInvalidInputs(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Plan)
	}{
		{"schema", func(p *Plan) { p.SchemaVersion = "v0" }},
		{"workers-zero", func(p *Plan) { p.Workers = 0 }},
		{"duplicate-id", func(p *Plan) { p.Jobs = append(p.Jobs, p.Jobs[0]) }},
		{"missing-backend-version", func(p *Plan) { p.Jobs[0].BackendVersion = "" }},
		{"invalid-source-verification", func(p *Plan) { p.Jobs[0].SourceVerification = "trust-me" }},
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

func TestStructuredOutputPayloadIsRedacted(t *testing.T) {
	p := validPlan(t)
	p.Jobs = []Job{helperJob(p, "redact", "secret-output")}
	r, err := Run(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	j := r.Jobs[0]
	if strings.Contains(j.Output, "seed-value-must-not-persist") || !strings.Contains(j.Output, "[REDACTED]") || !j.OutputRedacted {
		t.Fatalf("sensitive structured output not redacted: %#v", j)
	}
	if len(j.OutputSHA256) != 64 {
		t.Fatalf("missing full-stream hash: %q", j.OutputSHA256)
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

func TestValidatePlanDefaultsSourceVerificationToDeclared(t *testing.T) {
	p := validPlan(t)
	p.Jobs[0].SourceVerification = ""
	if err := ValidatePlan(&p); err != nil {
		t.Fatalf("legacy v1 plan rejected: %v", err)
	}
	if p.Jobs[0].SourceVerification != "declared" {
		t.Fatalf("source verification=%q want declared", p.Jobs[0].SourceVerification)
	}
}

func TestRunJobDoesNotStartWhenContextAlreadyCancelled(t *testing.T) {
	p := validPlan(t)
	marker := filepath.Join(p.Jobs[0].WorkDir, "pre-cancel-started")
	j := helperJob(p, "pre-cancel", "touch:"+marker)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := runJob(ctx, j)
	if got.Status != Cancelled {
		t.Fatalf("status=%s want cancelled", got.Status)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("cancelled job started: %v", err)
	}
}

func TestPackageFailEventCannotPassWithZeroExit(t *testing.T) {
	p := validPlan(t)
	p.Jobs = []Job{helperJob(p, "package-fail", "package-fail-zero")}
	r, err := Run(context.Background(), p)
	if err == nil || r.Jobs[0].Status != Failed || r.Jobs[0].FailedTests == 0 {
		t.Fatalf("package failure accepted: result=%#v err=%v", r, err)
	}
}

func TestLoadPlanRejectsOversizeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large-plan.json")
	if err := os.WriteFile(path, make([]byte, MaxPlanBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPlan(path); err == nil {
		t.Fatal("oversize plan accepted")
	}
}

func TestRetentionLimitIncludesCurrentRun(t *testing.T) {
	p := validPlan(t)
	p.KeepRuns = 10
	var dirs []string
	for i := 0; i < 3; i++ {
		p.RunID = fmt.Sprintf("retention-%d", i)
		r, err := Run(context.Background(), p)
		if err != nil {
			t.Fatal(err)
		}
		dir, err := WriteArtifacts(p, r)
		if err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, dir)
		tm := time.Now().Add(time.Duration(i) * time.Hour)
		if err := os.Chtimes(dir, tm, tm); err != nil {
			t.Fatal(err)
		}
	}
	if err := ApplyRetention(p.ArtifactRoot, 1, dirs[0]); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(p.ArtifactRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || filepath.Clean(filepath.Join(p.ArtifactRoot, entries[0].Name())) != filepath.Clean(dirs[0]) {
		t.Fatalf("retained entries=%v want only current %s", entries, dirs[0])
	}
}

func TestGitHeadSourceVerification(t *testing.T) {
	p := validPlan(t)
	repo := p.Jobs[0].WorkDir
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("/usr/bin/git", append([]string{"-C", repo}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-q")
	runGit("config", "user.name", "Regression Test")
	runGit("config", "user.email", "regression@example.invalid")
	if err := os.WriteFile(filepath.Join(repo, "source.txt"), []byte("fixed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "source.txt")
	runGit("commit", "-q", "-m", "source")
	head := runGit("rev-parse", "HEAD")
	p.Jobs[0].SourceRevision = head
	p.Jobs[0].SourceVerification = "git-head"
	r, err := Run(context.Background(), p)
	if err != nil || !r.Jobs[0].SourceVerified {
		t.Fatalf("verified run: result=%#v err=%v", r, err)
	}
	p.Jobs[0] = helperJob(p, "mismatch", "pass")
	p.Jobs[0].SourceRevision = strings.Repeat("0", len(head))
	r, err = Run(context.Background(), p)
	if err == nil || r.Jobs[0].Status != Failed || r.Jobs[0].SourceVerified {
		t.Fatalf("mismatched source accepted: result=%#v err=%v", r, err)
	}
}

func TestVerifyArtifactsRejectsSymlinkMarker(t *testing.T) {
	p := validPlan(t)
	r, err := Run(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := WriteArtifacts(p, r)
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, ".crypto-matrix-managed")
	target := filepath.Join(filepath.Dir(dir), "marker-target")
	data, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, marker); err != nil {
		t.Fatal(err)
	}
	if err := VerifyArtifacts(dir); err == nil {
		t.Fatal("symlink marker accepted")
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

func tapJob(p Plan, id, mode string) Job {
	j := helperJob(p, id, mode)
	j.Evidence = Evidence{Format: "tap13", MinimumExecuted: 1, MinimumVectors: 1}
	return j
}

func TestTAP13EvidenceRejectsMalformedAndFalsePasses(t *testing.T) {
	for _, mode := range []string{"tap-fail-zero", "tap-bailout", "tap-missing-plan", "tap-zero", "tap-allskip", "tap-invalid"} {
		t.Run(mode, func(t *testing.T) {
			p := validPlan(t)
			p.Jobs = []Job{tapJob(p, mode, mode)}
			r, err := Run(context.Background(), p)
			if err == nil || r.Jobs[0].Status == Passed {
				t.Fatalf("mode=%s result=%#v err=%v", mode, r, err)
			}
		})
	}
}

func TestTAP13EvidenceRecordsTestsAndVectors(t *testing.T) {
	p := validPlan(t)
	p.Jobs = []Job{tapJob(p, "tap-pass", "tap-pass")}
	r, err := Run(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	j := r.Jobs[0]
	if j.Executed != 1 || j.VectorCount != 105 || j.Skipped != 0 {
		t.Fatalf("counts=%#v", j)
	}
	if strings.Contains(j.Output, "SECRET-SEED") || !j.OutputRedacted {
		t.Fatalf("TAP raw output persisted: %#v", j)
	}
}

func TestGitHeadSourceVerificationRejectsDirtyTrackedTree(t *testing.T) {
	p := validPlan(t)
	repo := p.Jobs[0].WorkDir
	run := func(args ...string) string {
		out, err := exec.Command("/usr/bin/git", append([]string{"-C", repo}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git: %v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-q")
	run("config", "user.name", "Test")
	run("config", "user.email", "test@example.invalid")
	path := filepath.Join(repo, "tracked.txt")
	if err := os.WriteFile(path, []byte("clean\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("add", "tracked.txt")
	run("commit", "-q", "-m", "base")
	p.Jobs[0].SourceRevision = run("rev-parse", "HEAD")
	p.Jobs[0].SourceVerification = "git-head"
	if err := os.WriteFile(path, []byte("dirty\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Run(context.Background(), p)
	if err == nil || r.Jobs[0].SourceVerified || !strings.Contains(r.Jobs[0].Error, "dirty") {
		t.Fatalf("dirty source accepted: %#v err=%v", r, err)
	}
}

func TestGitHeadSourceVerificationRejectsUntrackedTree(t *testing.T) {
	p := validPlan(t)
	repo := p.Jobs[0].WorkDir
	run := func(args ...string) string {
		out, err := exec.Command("/usr/bin/git", append([]string{"-C", repo}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git: %v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-q")
	run("config", "user.name", "Test")
	run("config", "user.email", "test@example.invalid")
	path := filepath.Join(repo, "tracked.txt")
	if err := os.WriteFile(path, []byte("clean\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("add", "tracked.txt")
	run("commit", "-q", "-m", "base")
	p.Jobs[0].SourceRevision = run("rev-parse", "HEAD")
	p.Jobs[0].SourceVerification = "git-head"
	if err := os.WriteFile(filepath.Join(repo, "untracked.txt"), []byte("not part of commit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Run(context.Background(), p)
	if err == nil || r.Jobs[0].SourceVerified || !strings.Contains(r.Jobs[0].Error, "dirty") {
		t.Fatalf("untracked source accepted: %#v err=%v", r, err)
	}
}

func TestInputSHA256RejectsSymlinkedInput(t *testing.T) {
	p := validPlan(t)
	outside := filepath.Join(filepath.Dir(p.Jobs[0].WorkDir), "outside-vector.txt")
	data := []byte("official vector\n")
	if err := os.WriteFile(outside, data, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(p.Jobs[0].WorkDir, "vector.txt")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(data))
	p.Jobs[0].SourceVerification = "input-sha256"
	p.Jobs[0].SourceRevision = sum
	p.Jobs[0].InputSHA256 = map[string]string{"vector.txt": sum}
	r, err := Run(context.Background(), p)
	if err == nil || r.Jobs[0].SourceVerified {
		t.Fatalf("symlinked evidence input accepted: %#v err=%v", r, err)
	}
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
	case mode == "package-fail-zero":
		printGoJSON("TestVector", "pass")
		b, _ := json.Marshal(map[string]any{"Action": "fail", "Package": "example.test"})
		os.Stdout.Write(append(b, '\n'))
		os.Exit(0)
	case mode == "secret-output":
		b, _ := json.Marshal(map[string]any{"Action": "output", "Package": "example.test", "Test": "TestVector", "Output": "seed-value-must-not-persist"})
		os.Stdout.Write(append(b, '\n'))
		printGoJSON("TestVector", "pass")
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
	case mode == "tap-pass":
		os.Stdout.WriteString("# SECRET-SEED must be redacted\n# Completed 105 tests with 0 errors and 0 skipped\n1..1\nok 1 - official vectors\n")
		os.Exit(0)
	case mode == "tap-fail-zero":
		os.Stdout.WriteString("# Completed 1 tests with 1 errors and 0 skipped\n1..1\nnot ok 1 - vector\n")
		os.Exit(0)
	case mode == "tap-bailout":
		os.Stdout.WriteString("1..1\nBail out! crash\n")
		os.Exit(0)
	case mode == "tap-missing-plan":
		os.Stdout.WriteString("ok 1 - no plan\n")
		os.Exit(0)
	case mode == "tap-zero":
		os.Stdout.WriteString("1..0\n")
		os.Exit(0)
	case mode == "tap-allskip":
		os.Stdout.WriteString("1..1\nok 1 - unavailable # SKIP no provider\n")
		os.Exit(0)
	case mode == "tap-invalid":
		os.Stdout.WriteString("garbage\n1..1\nok x - malformed\n")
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
