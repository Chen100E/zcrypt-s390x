package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/Chen100E/zcrypt-s390x/pkg/pqc"
)

func run(name string, args ...string) string {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return strings.TrimSpace(string(out))
	}
	return strings.TrimSpace(string(out))
}

func main() {
	probeUsability := flag.Bool("usability", true, "execute a bounded ML-KEM/ML-DSA round trip for each advertised algorithm")
	probeTimeout := flag.Duration("usability-timeout", 20*time.Second, "per-step timeout for the usability probe")
	flag.Parse()
	opensslBinary := os.Getenv("OPENSSL_BINARY")
	if opensslBinary == "" {
		opensslBinary = "openssl"
	}
	providers, err := pqc.DiscoverOpenSSL(context.Background(), opensslBinary, 10*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	version := run(opensslBinary, "version")
	// Usability is measured after discovery so a listing alone never becomes
	// usable evidence; failures keep the weaker advertised/unavailable state.
	var usability []pqc.UsabilityResult
	if *probeUsability {
		var candidates []pqc.Algorithm
		for _, p := range providers {
			if p.Active {
				candidates = append(candidates, p.Algorithms...)
			}
		}
		usability = pqc.ProbeUsability(context.Background(), opensslBinary, *probeTimeout, candidates)
		pqc.ApplyUsability(providers, usability)
	}
	hardware := pqc.CollectPKCS11EP11(context.Background())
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
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(inv); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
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
