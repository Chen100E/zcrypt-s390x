// Package regression executes bounded, auditable cryptographic validation plans.
package regression

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	PlanSchemaV1      = "crypto-regression-plan/v1"
	ResultSchemaV1    = "crypto-regression-result/v1"
	MaxWorkers        = 32
	MaxPlanBytes      = 4 << 20
	MaxJobOutputBytes = 16 << 20
	MaxArtifactBudget = 1 << 30
)

type Duration struct{ time.Duration }

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.Duration.String()) }
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	d.Duration = v
	return err
}

type Evidence struct {
	Format          string `json:"format"`
	MinimumExecuted int    `json:"minimum_executed"`
	MinimumVectors  int    `json:"minimum_vectors,omitempty"`
}
type Job struct {
	ID                 string            `json:"id"`
	Backend            string            `json:"backend"`
	BackendVersion     string            `json:"backend_version"`
	Algorithm          string            `json:"algorithm"`
	Operation          string            `json:"operation"`
	SourceRevision     string            `json:"source_revision"`
	SourceVerification string            `json:"source_verification"`
	WorkDir            string            `json:"work_dir"`
	Exec               string            `json:"exec"`
	Args               []string          `json:"args"`
	Env                map[string]string `json:"env,omitempty"`
	Timeout            Duration          `json:"timeout"`
	OutputLimitBytes   int64             `json:"output_limit_bytes"`
	Evidence           Evidence          `json:"evidence"`
	InputSHA256        map[string]string `json:"input_sha256,omitempty"`
}
type Plan struct {
	SchemaVersion       string   `json:"schema_version"`
	RunID               string   `json:"run_id"`
	Workers             int      `json:"workers"`
	Deadline            Duration `json:"deadline"`
	ArtifactRoot        string   `json:"artifact_root"`
	ArtifactBudgetBytes int64    `json:"artifact_budget_bytes"`
	KeepRuns            int      `json:"keep_runs"`
	AllowedRoots        []string `json:"allowed_roots"`
	Jobs                []Job    `json:"jobs"`
}
type Status string

const (
	Passed      Status = "passed"
	Failed      Status = "failed"
	TimedOut    Status = "timed_out"
	Cancelled   Status = "cancelled"
	Unavailable Status = "unavailable"
)

type JobResult struct {
	ID                 string `json:"id"`
	Status             Status `json:"status"`
	ExitCode           int    `json:"exit_code"`
	Backend            string `json:"backend"`
	BackendVersion     string `json:"backend_version"`
	Algorithm          string `json:"algorithm"`
	Operation          string `json:"operation"`
	SourceRevision     string `json:"source_revision"`
	SourceVerification string `json:"source_verification"`
	SourceVerified     bool   `json:"source_verified"`
	WallMillis         int64  `json:"wall_ms"`
	UserCPUMillis      int64  `json:"user_cpu_ms"`
	SystemCPUMillis    int64  `json:"system_cpu_ms"`
	PeakRSSKiB         int64  `json:"peak_rss_kib"`
	ResourceScope      string `json:"resource_scope"`
	Executed           int    `json:"executed"`
	Skipped            int    `json:"skipped"`
	FailedTests        int    `json:"failed_tests"`
	VectorCount        int    `json:"vector_count"`
	Output             string `json:"output"`
	OutputBytes        int64  `json:"output_bytes"`
	OutputTruncated    bool   `json:"output_truncated"`
	OutputRedacted     bool   `json:"output_redacted"`
	OutputSHA256       string `json:"output_sha256"`
	Error              string `json:"error,omitempty"`
}
type Result struct {
	SchemaVersion string      `json:"schema_version"`
	RunID         string      `json:"run_id"`
	StartedAt     string      `json:"started_at"`
	FinishedAt    string      `json:"finished_at"`
	Workers       int         `json:"workers"`
	MaxConcurrent int32       `json:"max_concurrent"`
	Jobs          []JobResult `json:"jobs"`
}

func ValidatePlan(p *Plan) error {
	if p.SchemaVersion != PlanSchemaV1 {
		return fmt.Errorf("unsupported schema %q", p.SchemaVersion)
	}
	if !safeName(p.RunID) {
		return fmt.Errorf("invalid run id")
	}
	if p.Workers < 1 || p.Workers > MaxWorkers {
		return fmt.Errorf("workers must be 1..%d", MaxWorkers)
	}
	if p.Deadline.Duration <= 0 {
		return fmt.Errorf("deadline must be positive")
	}
	if p.ArtifactBudgetBytes < 1024 || p.ArtifactBudgetBytes > MaxArtifactBudget {
		return fmt.Errorf("invalid artifact budget")
	}
	if p.KeepRuns < 1 {
		return fmt.Errorf("keep_runs must be positive")
	}
	if !filepath.IsAbs(p.ArtifactRoot) || len(p.AllowedRoots) == 0 {
		return fmt.Errorf("artifact_root and allowed_roots must be absolute")
	}
	roots := make([]string, len(p.AllowedRoots))
	for i, r := range p.AllowedRoots {
		if !filepath.IsAbs(r) {
			return fmt.Errorf("allowed root is relative")
		}
		x, err := filepath.EvalSymlinks(r)
		if err != nil {
			return fmt.Errorf("allowed root: %w", err)
		}
		roots[i] = x
	}
	if err := pathWithinAny(p.ArtifactRoot, roots, true); err != nil {
		return fmt.Errorf("artifact root: %w", err)
	}
	seen := map[string]bool{}
	if len(p.Jobs) == 0 {
		return fmt.Errorf("plan has no jobs")
	}
	for i := range p.Jobs {
		j := &p.Jobs[i]
		if !safeName(j.ID) || seen[j.ID] {
			return fmt.Errorf("invalid or duplicate job id %q", j.ID)
		}
		seen[j.ID] = true
		if j.Backend == "" || j.BackendVersion == "" || j.Algorithm == "" || j.Operation == "" || j.SourceRevision == "" {
			return fmt.Errorf("job %s missing metadata", j.ID)
		}
		if j.SourceVerification == "" {
			j.SourceVerification = "declared"
		}
		if j.SourceVerification != "declared" && j.SourceVerification != "git-head" && j.SourceVerification != "input-sha256" && j.SourceVerification != "git-head+input-sha256" {
			return fmt.Errorf("job %s invalid source verification mode", j.ID)
		}
		if strings.Contains(j.SourceVerification, "git-head") && !isCommitHash(j.SourceRevision) {
			return fmt.Errorf("job %s git-head source revision must be a full commit hash", j.ID)
		}
		if !filepath.IsAbs(j.WorkDir) || !filepath.IsAbs(j.Exec) {
			return fmt.Errorf("job %s paths must be absolute", j.ID)
		}
		if err := pathWithinAny(j.WorkDir, roots, false); err != nil {
			return fmt.Errorf("job %s workdir: %w", j.ID, err)
		}
		if j.Timeout.Duration <= 0 || j.Timeout.Duration > p.Deadline.Duration {
			return fmt.Errorf("job %s invalid timeout", j.ID)
		}
		if j.OutputLimitBytes < 1 || j.OutputLimitBytes > MaxJobOutputBytes {
			return fmt.Errorf("job %s invalid output limit", j.ID)
		}
		for k, v := range j.Env {
			if k == "" || strings.Contains(k, "=") || sensitiveEnvKey(k) || strings.ContainsRune(v, '\x00') {
				return fmt.Errorf("job %s invalid or sensitive environment key %q", j.ID, k)
			}
		}
		if (j.Evidence.Format != "go-test-json" && j.Evidence.Format != "tap13") || j.Evidence.MinimumExecuted < 1 {
			return fmt.Errorf("job %s invalid evidence policy", j.ID)
		}
		if j.Evidence.Format == "tap13" && j.Evidence.MinimumVectors < 1 {
			return fmt.Errorf("job %s TAP evidence requires minimum_vectors", j.ID)
		}
		if strings.Contains(j.SourceVerification, "input-sha256") {
			if len(j.InputSHA256) == 0 {
				return fmt.Errorf("job %s input-sha256 requires inputs", j.ID)
			}
			for rel, sum := range j.InputSHA256 {
				if rel == "" || filepath.IsAbs(rel) || strings.HasPrefix(filepath.Clean(rel), "..") || !isCommitHash(sum) || len(sum) != 64 {
					return fmt.Errorf("job %s invalid input checksum", j.ID)
				}
			}
		}
	}
	return nil
}
func safeName(s string) bool {
	if s == "" || s == "." || s == ".." || strings.ContainsAny(s, "/\\") {
		return false
	}
	for _, r := range s {
		if !(r == '-' || r == '_' || r == '.' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}
func isCommitHash(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
			return false
		}
	}
	return true
}
func sensitiveEnvKey(s string) bool {
	u := strings.ToUpper(s)
	for _, word := range []string{"SECRET", "TOKEN", "PASSWORD", "PRIVATE", "CREDENTIAL"} {
		if strings.Contains(u, word) {
			return true
		}
	}
	return false
}
func pathWithinAny(path string, roots []string, allowMissing bool) error {
	clean := filepath.Clean(path)
	real, err := filepath.EvalSymlinks(clean)
	if err != nil && allowMissing {
		parent, e := filepath.EvalSymlinks(filepath.Dir(clean))
		if e != nil {
			return e
		}
		real = filepath.Join(parent, filepath.Base(clean))
	} else if err != nil {
		return err
	}
	for _, r := range roots {
		rel, e := filepath.Rel(r, real)
		if e == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return nil
		}
	}
	return fmt.Errorf("%s escapes allowed roots", path)
}

func Run(parent context.Context, p Plan) (Result, error) {
	if err := ValidatePlan(&p); err != nil {
		return Result{}, err
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(parent, p.Deadline.Duration)
	defer cancel()
	r := Result{SchemaVersion: ResultSchemaV1, RunID: p.RunID, StartedAt: started.UTC().Format(time.RFC3339Nano), Workers: p.Workers, Jobs: make([]JobResult, len(p.Jobs))}
	indices := make(chan int)
	var wg sync.WaitGroup
	var active, maxActive int32
	for n := 0; n < p.Workers; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range indices {
				a := atomic.AddInt32(&active, 1)
				for {
					m := atomic.LoadInt32(&maxActive)
					if a <= m || atomic.CompareAndSwapInt32(&maxActive, m, a) {
						break
					}
				}
				r.Jobs[i] = runJob(ctx, p.Jobs[i])
				atomic.AddInt32(&active, -1)
			}
		}()
	}
sendJobs:
	for i := range p.Jobs {
		select {
		case indices <- i:
		case <-ctx.Done():
			for k := i; k < len(p.Jobs); k++ {
				r.Jobs[k] = cancelledBeforeStart(p.Jobs[k], ctx.Err())
			}
			break sendJobs
		}
	}
	close(indices)
	wg.Wait()
	r.MaxConcurrent = maxActive
	r.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
	var bad []string
	for _, j := range r.Jobs {
		if j.Status != Passed {
			bad = append(bad, j.ID+"="+string(j.Status))
		}
	}
	if len(bad) > 0 {
		return r, fmt.Errorf("matrix failed: %s", strings.Join(bad, ", "))
	}
	return r, nil
}
func cancelledBeforeStart(j Job, err error) JobResult {
	return JobResult{ID: j.ID, Status: Cancelled, ExitCode: -1, Backend: j.Backend, BackendVersion: j.BackendVersion, Algorithm: j.Algorithm, Operation: j.Operation, SourceRevision: j.SourceRevision, SourceVerification: j.SourceVerification, ResourceScope: "not started", Error: err.Error()}
}

type cappedWriter struct {
	mu        sync.Mutex
	format    string
	raw       bytes.Buffer
	buf       bytes.Buffer
	line      bytes.Buffer
	cap       int64
	total     int64
	h         hash.Hash
	executed  int
	skipped   int
	failed    int
	truncated bool
	redacted  bool
}

func newCappedWriter(cap int64, format string) *cappedWriter {
	return &cappedWriter{cap: cap, h: sha256.New(), format: format}
}
func (w *cappedWriter) consumeLine(line []byte) {
	var e struct{ Action, Test, Package string }
	if json.Unmarshal(line, &e) != nil {
		return
	}
	if e.Test != "" {
		switch e.Action {
		case "pass":
			w.executed++
		case "fail":
			w.executed++
			w.failed++
		case "skip":
			w.skipped++
		}
		return
	}
	if e.Action == "fail" && e.Package != "" {
		w.failed++
	}
}
func (w *cappedWriter) storeLine(line []byte, newline bool) {
	w.consumeLine(line)
	stored := line
	if w.format == "tap13" {
		trim := strings.TrimSpace(string(line))
		keep := strings.HasPrefix(trim, "1..") || strings.HasPrefix(trim, "ok ") || strings.HasPrefix(trim, "not ok ") || strings.HasPrefix(strings.ToLower(trim), "bail out!") || strings.Contains(trim, "Completed ")
		if !keep {
			w.redacted = true
			return
		}
		stored = []byte(trim)
		w.redacted = true
	}
	var event map[string]any
	if json.Unmarshal(line, &event) == nil {
		if _, ok := event["Output"]; ok {
			event["Output"] = "[REDACTED]"
			if encoded, err := json.Marshal(event); err == nil {
				stored = encoded
				w.redacted = true
			}
		}
	}
	needed := len(stored)
	if newline {
		needed++
	}
	remain := w.cap - int64(w.buf.Len())
	if remain <= 0 {
		if needed > 0 {
			w.truncated = true
		}
		return
	}
	if int64(needed) > remain {
		w.truncated = true
	}
	if int64(len(stored)) > remain {
		stored = stored[:remain]
	}
	_, _ = w.buf.Write(stored)
	remain = w.cap - int64(w.buf.Len())
	if newline && remain > 0 {
		_ = w.buf.WriteByte('\n')
	}
}
func (w *cappedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.total += int64(len(p))
	_, _ = w.h.Write(p)
	if w.raw.Len() < MaxJobOutputBytes {
		remain := MaxJobOutputBytes - w.raw.Len()
		q := p
		if len(q) > remain {
			q = q[:remain]
		}
		_, _ = w.raw.Write(q)
	}
	for _, b := range p {
		if b == '\n' {
			w.storeLine(w.line.Bytes(), true)
			w.line.Reset()
		} else if w.line.Len() < MaxJobOutputBytes {
			w.line.WriteByte(b)
		} else {
			w.truncated = true
		}
	}
	return len(p), nil
}
func (w *cappedWriter) snapshot() (string, int64, bool, bool, string, int, int, int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.line.Len() > 0 {
		w.storeLine(w.line.Bytes(), false)
		w.line.Reset()
	}
	return w.buf.String(), w.total, w.truncated, w.redacted, hex.EncodeToString(w.h.Sum(nil)), w.executed, w.skipped, w.failed
}
func runJob(ctx context.Context, j Job) JobResult {
	if err := ctx.Err(); err != nil {
		return cancelledBeforeStart(j, err)
	}
	start := time.Now()
	jr := JobResult{ID: j.ID, ExitCode: -1, Backend: j.Backend, BackendVersion: j.BackendVersion, Algorithm: j.Algorithm, Operation: j.Operation, SourceRevision: j.SourceRevision, SourceVerification: j.SourceVerification, ResourceScope: "wait4 process and waited-for descendants; peak RSS in KiB"}
	jctx, cancel := context.WithTimeout(ctx, j.Timeout.Duration)
	defer cancel()
	if strings.Contains(j.SourceVerification, "git-head") {
		cmd := exec.CommandContext(jctx, "/usr/bin/git", "-C", j.WorkDir, "rev-parse", "HEAD")
		out, err := cmd.Output()
		if err != nil {
			jr.Status = Failed
			jr.ResourceScope = "source verification only"
			jr.Error = fmt.Sprintf("verify git HEAD: %v", err)
			jr.WallMillis = time.Since(start).Milliseconds()
			return jr
		}
		actual := strings.TrimSpace(string(out))
		if !strings.EqualFold(actual, j.SourceRevision) {
			jr.Status = Failed
			jr.ResourceScope = "source verification only"
			jr.Error = fmt.Sprintf("source revision mismatch: expected %s, got %s", j.SourceRevision, actual)
			jr.WallMillis = time.Since(start).Milliseconds()
			return jr
		}
		status := exec.CommandContext(jctx, "/usr/bin/git", "-C", j.WorkDir, "status", "--porcelain")
		dirty, err := status.Output()
		if err != nil || len(bytes.TrimSpace(dirty)) != 0 {
			jr.Status = Failed
			jr.ResourceScope = "source verification only"
			jr.Error = "source worktree is dirty"
			jr.WallMillis = time.Since(start).Milliseconds()
			return jr
		}
		jr.SourceVerified = true
	}
	if strings.Contains(j.SourceVerification, "input-sha256") {
		for rel, expected := range j.InputSHA256 {
			path := filepath.Join(j.WorkDir, filepath.Clean(rel))
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				jr.Status = Failed
				jr.ResourceScope = "source verification only"
				jr.Error = fmt.Sprintf("input is not a regular non-symlink file: %s", rel)
				return jr
			}
			data, err := os.ReadFile(path)
			if err != nil {
				jr.Status = Failed
				jr.ResourceScope = "source verification only"
				jr.Error = fmt.Sprintf("verify input %s: %v", rel, err)
				return jr
			}
			sum := sha256.Sum256(data)
			if !strings.EqualFold(hex.EncodeToString(sum[:]), expected) {
				jr.Status = Failed
				jr.ResourceScope = "source verification only"
				jr.Error = fmt.Sprintf("input checksum mismatch: %s", rel)
				return jr
			}
		}
		jr.SourceVerified = true
	}
	cmd := exec.Command(j.Exec, j.Args...)
	cmd.Dir = j.WorkDir
	cmd.Env = os.Environ()
	for k, v := range j.Env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out := newCappedWriter(j.OutputLimitBytes, j.Evidence.Format)
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		jr.Status = Failed
		jr.Error = err.Error()
		return jr
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var waitErr error
	select {
	case waitErr = <-done:
	case <-jctx.Done():
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		waitErr = <-done
		if errors.Is(jctx.Err(), context.DeadlineExceeded) {
			jr.Status = TimedOut
		} else {
			jr.Status = Cancelled
		}
		jr.Error = jctx.Err().Error()
	}
	jr.WallMillis = time.Since(start).Milliseconds()
	jr.Output, jr.OutputBytes, jr.OutputTruncated, jr.OutputRedacted, jr.OutputSHA256, jr.Executed, jr.Skipped, jr.FailedTests = out.snapshot()
	var tapErr error
	if j.Evidence.Format == "tap13" {
		jr.Executed, jr.Skipped, jr.FailedTests, jr.VectorCount, tapErr = parseTAP13(out.raw.String())
	}
	if ps := cmd.ProcessState; ps != nil {
		jr.ExitCode = ps.ExitCode()
		jr.UserCPUMillis = ps.UserTime().Milliseconds()
		jr.SystemCPUMillis = ps.SystemTime().Milliseconds()
		if ru, ok := ps.SysUsage().(*syscall.Rusage); ok {
			jr.PeakRSSKiB = ru.Maxrss
		}
	}
	if jr.Status == TimedOut || jr.Status == Cancelled {
		return jr
	}
	if waitErr != nil {
		jr.Status = Failed
		jr.Error = waitErr.Error()
		return jr
	}
	if jr.OutputTruncated && j.Evidence.Format == "tap13" {
		jr.Status = Failed
		jr.Error = "truncated TAP evidence"
		return jr
	}
	if tapErr != nil {
		jr.Status = Failed
		jr.Error = tapErr.Error()
		return jr
	}
	if j.Evidence.Format == "tap13" && jr.VectorCount < j.Evidence.MinimumVectors {
		jr.Status = Failed
		jr.Error = fmt.Sprintf("expected at least %d vectors, got %d", j.Evidence.MinimumVectors, jr.VectorCount)
		return jr
	}
	if jr.FailedTests > 0 {
		jr.Status = Failed
		jr.Error = fmt.Sprintf("structured evidence contains %d failed test events", jr.FailedTests)
		return jr
	}
	if jr.Executed < j.Evidence.MinimumExecuted {
		if jr.Executed == 0 && jr.Skipped > 0 {
			jr.Status = Unavailable
			jr.Error = "all declared tests skipped"
		} else {
			jr.Status = Failed
			jr.Error = fmt.Sprintf("expected at least %d executed tests, got %d", j.Evidence.MinimumExecuted, jr.Executed)
		}
		return jr
	}
	jr.Status = Passed
	return jr
}

var tapPlanRE = regexp.MustCompile(`^1\.\.([0-9]+)(?:\s*#.*)?$`)
var tapResultRE = regexp.MustCompile(`^(ok|not ok)\s+([0-9]+)(?:\s*[-#].*)?$`)
var tapSummaryRE = regexp.MustCompile(`Completed\s+([0-9]+)\s+tests\s+with\s+([0-9]+)\s+errors\s+and\s+([0-9]+)\s+skipped`)

func parseTAP13(raw string) (executed, skipped, failed, vectors int, err error) {
	plan, results, summaries := -1, 0, 0
	for _, rawLine := range strings.Split(raw, "\n") {
		if strings.TrimSpace(rawLine) == "" {
			continue
		}
		trim := strings.TrimSpace(rawLine)
		lower := strings.ToLower(trim)
		if strings.HasPrefix(lower, "bail out!") {
			return 0, 0, 1, 0, fmt.Errorf("TAP bailout")
		}
		if m := tapSummaryRE.FindStringSubmatch(trim); m != nil {
			n, _ := strconv.Atoi(m[1])
			e, _ := strconv.Atoi(m[2])
			sk, _ := strconv.Atoi(m[3])
			vectors = n
			summaries++
			if e > 0 {
				failed += e
			}
			_ = sk
			continue
		}
		indented := len(rawLine) != len(strings.TrimLeft(rawLine, " \t"))
		if m := tapPlanRE.FindStringSubmatch(trim); m != nil {
			if !indented {
				if plan >= 0 {
					return 0, 0, 1, 0, fmt.Errorf("multiple TAP plans")
				}
				plan, _ = strconv.Atoi(m[1])
			}
			continue
		}
		if m := tapResultRE.FindStringSubmatch(trim); m != nil {
			if strings.HasPrefix(m[1], "not") {
				failed++
			}
			if !indented {
				results++
				if strings.Contains(strings.ToUpper(trim), "# SKIP") {
					skipped++
				} else {
					executed++
				}
			}
			continue
		}
		if strings.HasPrefix(trim, "#") {
			continue
		}
		return 0, 0, 1, 0, fmt.Errorf("invalid TAP line")
	}
	if plan <= 0 {
		return executed, skipped, failed, vectors, fmt.Errorf("TAP missing or zero plan")
	}
	if results != plan {
		return executed, skipped, failed, vectors, fmt.Errorf("TAP plan mismatch: plan=%d results=%d", plan, results)
	}
	if executed == 0 {
		return executed, skipped, failed, vectors, fmt.Errorf("TAP has zero executed tests")
	}
	if summaries != 1 {
		return executed, skipped, failed, vectors, fmt.Errorf("TAP missing unique vector summary")
	}
	if failed > 0 {
		return executed, skipped, failed, vectors, fmt.Errorf("TAP contains failures")
	}
	return executed, skipped, failed, vectors, nil
}

func WriteArtifacts(p Plan, r Result) (string, error) {
	if err := ValidatePlan(&p); err != nil {
		return "", err
	}
	if err := ensureNoSymlinkPath(p.ArtifactRoot); err != nil {
		return "", err
	}
	if err := os.MkdirAll(p.ArtifactRoot, 0700); err != nil {
		return "", err
	}
	dir := filepath.Join(p.ArtifactRoot, p.RunID)
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		return "", fmt.Errorf("run directory already exists")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	data = append(data, '\n')
	if int64(len(data)+256) > p.ArtifactBudgetBytes {
		os.RemoveAll(dir)
		return "", fmt.Errorf("artifact budget insufficient")
	}
	if err = atomicWrite(filepath.Join(dir, "report.json"), data); err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	manifest := fmt.Sprintf("%x  report.json\n", sum)
	if err = atomicWrite(filepath.Join(dir, "SHA256SUMS"), []byte(manifest)); err != nil {
		return "", err
	}
	if err = atomicWrite(filepath.Join(dir, ".crypto-matrix-managed"), []byte(ResultSchemaV1+"\n")); err != nil {
		return "", err
	}
	if err = ApplyRetention(p.ArtifactRoot, p.KeepRuns, dir); err != nil {
		return "", err
	}
	return dir, nil
}
func atomicWrite(path string, data []byte) error {
	f, err := os.OpenFile(path+".tmp", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(name, path)
}
func VerifyArtifacts(dir string) error {
	if err := ensureNoSymlinkPath(dir); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("invalid artifact directory")
	}
	markerPath := filepath.Join(dir, ".crypto-matrix-managed")
	markerInfo, err := os.Lstat(markerPath)
	if err != nil || !markerInfo.Mode().IsRegular() {
		return fmt.Errorf("invalid managed marker")
	}
	marker, err := os.ReadFile(markerPath)
	if err != nil || strings.TrimSpace(string(marker)) != ResultSchemaV1 {
		return fmt.Errorf("not a managed run")
	}
	manifestPath := filepath.Join(dir, "SHA256SUMS")
	manifestInfo, err := os.Lstat(manifestPath)
	if err != nil || !manifestInfo.Mode().IsRegular() || manifestInfo.Size() > 4096 {
		return fmt.Errorf("invalid checksum manifest")
	}
	m, err := os.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	fields := strings.Fields(string(m))
	if len(fields) != 2 || fields[1] != "report.json" || strings.Contains(fields[1], "/") {
		return fmt.Errorf("invalid checksum manifest")
	}
	rf, err := os.Lstat(filepath.Join(dir, "report.json"))
	if err != nil || !rf.Mode().IsRegular() || rf.Size() > MaxArtifactBudget {
		return fmt.Errorf("invalid report")
	}
	data, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	if !strings.EqualFold(fields[0], hex.EncodeToString(sum[:])) {
		return fmt.Errorf("checksum mismatch")
	}
	var r Result
	if json.Unmarshal(data, &r) != nil || r.SchemaVersion != ResultSchemaV1 {
		return fmt.Errorf("invalid report schema")
	}
	return nil
}
func ApplyRetention(root string, keep int, current string) error {
	if keep < 1 {
		return fmt.Errorf("keep must be positive")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	type ent struct {
		name string
		mod  time.Time
	}
	var managed []ent
	for _, e := range entries {
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		d := filepath.Join(root, e.Name())
		if _, err := os.Stat(filepath.Join(d, ".crypto-matrix-managed")); err != nil {
			continue
		}
		if err := VerifyArtifacts(d); err != nil {
			continue
		}
		info, _ := e.Info()
		managed = append(managed, ent{e.Name(), info.ModTime()})
	}
	sort.Slice(managed, func(i, j int) bool { return managed[i].mod.After(managed[j].mod) })
	current = filepath.Clean(current)
	retain := make(map[string]bool, keep)
	for _, e := range managed {
		d := filepath.Clean(filepath.Join(root, e.name))
		if d == current {
			retain[d] = true
			break
		}
	}
	for _, e := range managed {
		if len(retain) >= keep {
			break
		}
		d := filepath.Clean(filepath.Join(root, e.name))
		retain[d] = true
	}
	for _, e := range managed {
		d := filepath.Clean(filepath.Join(root, e.name))
		if retain[d] {
			continue
		}
		if err := os.RemoveAll(d); err != nil {
			return err
		}
	}
	return nil
}
func ensureNoSymlinkPath(path string) error {
	for p := filepath.Clean(path); p != "/" && p != "."; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink component rejected: %s", p)
		}
	}
	return nil
}

func LoadPlan(path string) (Plan, error) {
	var p Plan
	f, err := os.Open(path)
	if err != nil {
		return p, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return p, err
	}
	if !info.Mode().IsRegular() {
		return p, fmt.Errorf("plan must be a regular file")
	}
	if info.Size() > MaxPlanBytes {
		return p, fmt.Errorf("plan size %d exceeds limit %d", info.Size(), MaxPlanBytes)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxPlanBytes+1))
	if err != nil {
		return p, err
	}
	if len(b) > MaxPlanBytes {
		return p, fmt.Errorf("plan exceeds limit %d", MaxPlanBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&p); err != nil {
		return p, err
	}
	if err = ValidatePlan(&p); err != nil {
		return p, err
	}
	var trailing any
	if err = dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = fmt.Errorf("trailing JSON value")
		}
		return p, err
	}
	return p, nil
}
