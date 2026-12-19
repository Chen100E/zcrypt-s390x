package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Chen100E/zcrypt-s390x/pkg/cpacf"
	"github.com/Chen100E/zcrypt-s390x/pkg/pqc"
	"github.com/Chen100E/zcrypt-s390x/pkg/regression"
)

// maxFixtureBytes bounds the vector-file read used to derive parameter-set
// coverage. A fixture is a text recipe, so this is far above any real file and
// still keeps a stray huge path from being slurped into memory.
const maxFixtureBytes = 4 << 20

func run(name string, args ...string) string {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return strings.TrimSpace(string(out))
	}
	return strings.TrimSpace(string(out))
}

func main() {
	// `preflight` is dispatched before flag.Parse so the existing bare
	// pqc-capability invocation keeps working unchanged.
	if len(os.Args) > 1 && os.Args[1] == "preflight" {
		os.Exit(runPreflightCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	probeUsability := flag.Bool("usability", true, "execute a bounded ML-KEM/ML-DSA round trip for each advertised algorithm")
	probeTimeout := flag.Duration("usability-timeout", 20*time.Second, "per-step timeout for the usability probe")
	katPlan := flag.String("kat-plan", "", "execute this crypto-regression plan of official OpenSSL evp_test vector jobs and bind the results to the inventory")
	flag.Parse()
	inv, err := collectInventory(*probeUsability, *probeTimeout)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// KAT binding runs after usability: published vectors may only raise a
	// parameter set that already completed a real operation, never leapfrog it.
	if *katPlan != "" {
		kat, berr := bindVectorPlan(*katPlan, inv.Providers)
		if berr != nil {
			fmt.Fprintln(os.Stderr, "kat: "+berr.Error())
			os.Exit(1)
		}
		inv.KAT = kat
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(inv); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// collectInventory gathers a fresh capability inventory on this host. It is
// the only collection entry point the preflight subcommand may use, so the
// -probe path produces exactly the inventory shape `pqc-capability` records.
func collectInventory(probeUsability bool, probeTimeout time.Duration) (*pqc.Inventory, error) {
	opensslBinary := os.Getenv("OPENSSL_BINARY")
	if opensslBinary == "" {
		opensslBinary = "openssl"
	}
	providers, err := pqc.DiscoverOpenSSL(context.Background(), opensslBinary, 10*time.Second)
	if err != nil {
		return nil, err
	}
	version := run(opensslBinary, "version")
	// Usability is measured after discovery so a listing alone never becomes
	// usable evidence; failures keep the weaker advertised/unavailable state.
	var usability []pqc.UsabilityResult
	if probeUsability {
		var candidates []pqc.Algorithm
		for _, p := range providers {
			if p.Active {
				candidates = append(candidates, p.Algorithms...)
			}
		}
		usability = pqc.ProbeUsability(context.Background(), opensslBinary, probeTimeout, candidates)
		pqc.ApplyUsability(providers, usability)
	}
	hardware := pqc.CollectPKCS11EP11(context.Background())
	// Hardware binding is measured, not asserted: the CPACF facility ladder comes
	// from /proc/cpuinfo "facilities" and each verdict comes from the driver the
	// kernel actually elected in /proc/crypto.
	hwEvidence := pqc.BuildHardwareEvidence(cpacf.Detect(), cpacf.DetectKernelCrypto())
	inv := pqc.Inventory{
		SchemaVersion: "pqc-capability/v1",
		Host:          run("hostname"),
		Arch:          runtime.GOARCH,
		OpenSSL:       version,
		Providers:     providers,
		Interfaces: []pqc.Interface{
			{Name: "CEX/AP", State: interfaceState("/dev/z90crypt", "/sys/bus/ap")},
			{Name: "openCryptoki/PKCS#11", State: commandState("pkcs11-tool", "p11tool")},
		},
		PKCS11:    &hardware.PKCS11,
		EP11:      &hardware.EP11,
		Usability: usability,
		Hardware:  &hwEvidence,
	}
	return &inv, nil
}

// bindVectorPlan executes the plan and projects each official vector job onto
// the parameter sets its checksum-pinned fixture actually exercises. Results
// from any other backend are never turned into attestations, so a third-party
// software KAT cannot be recorded as provider or hardware evidence.
func bindVectorPlan(planPath string, providers []pqc.Provider) ([]pqc.KATBinding, error) {
	plan, err := regression.LoadPlan(planPath)
	if err != nil {
		return nil, err
	}
	result, err := regression.Run(context.Background(), plan)
	if err != nil {
		return nil, err
	}
	// Persist the raw runner report (counts, wall/CPU time, peak RSS, redacted
	// output hash) so the binding can be audited against the run that produced
	// it. A pre-existing run directory is refused by the writer, which is why
	// this is a warning rather than a fatal error.
	if dir, werr := regression.WriteArtifacts(plan, result); werr != nil {
		fmt.Fprintf(os.Stderr, "kat: artifacts not written: %v\n", werr)
	} else {
		fmt.Fprintf(os.Stderr, "kat: runner report %s\n", dir)
	}
	byID := make(map[string]regression.JobResult, len(result.Jobs))
	for _, jr := range result.Jobs {
		byID[jr.ID] = jr
	}

	var attestations []pqc.KATAttestation
	official := 0
	for _, job := range plan.Jobs {
		jr, ok := byID[job.ID]
		if !ok {
			continue
		}
		if job.Backend != pqc.KATBackendOpenSSLEvpTest {
			continue
		}
		official++
		fixturePath, fixtureRel := fixtureOf(job)
		if fixturePath == "" {
			continue
		}
		text, err := readBounded(fixturePath, maxFixtureBytes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "kat: %s: unreadable fixture %s: %v\n", job.ID, fixturePath, err)
			continue
		}
		sets := pqc.CoverageFromFixtureText(string(text))
		if len(sets) == 0 {
			fmt.Fprintf(os.Stderr, "kat: %s: fixture names no registered PQC parameter set\n", job.ID)
			continue
		}
		for _, set := range sets {
			attestations = append(attestations, pqc.KATAttestation{
				ParameterSet:   set,
				Backend:        jr.Backend,
				BackendVersion: jr.BackendVersion,
				RunnerStatus:   string(jr.Status),
				Fixture:        fixturePath,
				FixtureSHA256:  job.InputSHA256[fixtureRel],
				Executed:       jr.Executed,
				Failed:         jr.FailedTests,
				Vectors:        jr.VectorCount,
				SourceVerified: jr.SourceVerified,
			})
		}
	}
	if official == 0 {
		return nil, fmt.Errorf("plan %s has no %s jobs; refusing to bind non-provider vector results", planPath, pqc.KATBackendOpenSSLEvpTest)
	}

	bindings := pqc.BindKAT(providers, attestations)
	pass, fail, ignored := 0, 0, 0
	for _, b := range bindings {
		switch b.State {
		case pqc.KATPassed:
			pass++
		case pqc.KATFailed:
			fail++
		default:
			ignored++
		}
	}
	fmt.Fprintf(os.Stderr, "kat: %d vector jobs, %d bindings (kat_pass=%d kat_fail=%d kat_ignored=%d)\n",
		official, len(bindings), pass, fail, ignored)
	return bindings, nil
}

// fixtureOf returns the absolute fixture path and its path relative to the
// job's work directory, which is the key the plan uses for input checksums.
func fixtureOf(job regression.Job) (abs, rel string) {
	if len(job.Args) == 0 {
		return "", ""
	}
	candidate := job.Args[len(job.Args)-1]
	if !strings.Contains(candidate, ".txt") {
		return "", ""
	}
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(job.WorkDir, candidate)
	}
	rel = candidate
	if job.WorkDir != "" {
		if trimmed, err := filepath.Rel(job.WorkDir, candidate); err == nil {
			rel = filepath.ToSlash(trimmed)
		}
	}
	return candidate, rel
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("fixture exceeds %d bytes", limit)
	}
	return data, nil
}

func interfaceState(paths ...string) pqc.State {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return pqc.Advertised
		}
	}
	return pqc.Unavailable
}

func commandState(names ...string) pqc.State {
	for _, name := range names {
		if _, err := exec.LookPath(name); err == nil {
			return pqc.Advertised
		}
	}
	return pqc.Unavailable
}
