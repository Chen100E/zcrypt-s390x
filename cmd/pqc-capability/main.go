package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"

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
	providerText := run("openssl", "list", "-providers")
	active := strings.Contains(strings.ToLower(providerText), "status: active")
	providerName := "default"
	if i := strings.Index(providerText, "name:"); i >= 0 {
		line := strings.TrimSpace(strings.Split(strings.TrimSpace(providerText[i:]), "\n")[0])
		providerName = strings.TrimSpace(strings.TrimPrefix(line, "name:"))
	}
	kem := run("openssl", "list", "-kem-algorithms")
	sigs := run("openssl", "list", "-signature-algorithms")
	hardware := pqc.CollectPKCS11EP11(context.Background())
	inv := pqc.Inventory{
		SchemaVersion: "pqc-capability/v1",
		Host:          run("hostname"),
		Arch:          runtime.GOARCH,
		OpenSSL:       run("openssl", "version"),
		Providers: []pqc.Provider{{Name: providerName, Version: run("openssl", "version"), Active: active,
			Algorithms: append(pqc.Normalize(providerName, "", active, "kem", kem), pqc.Normalize(providerName, "", active, "signature", sigs)...)}},
		Interfaces: []pqc.Interface{
			{Name: "CEX/AP", State: interfaceState("/dev/z90crypt", "/sys/bus/ap")},
			{Name: "openCryptoki/PKCS#11", State: commandState("pkcs11-tool", "p11tool")},
		},
		PKCS11: &hardware.PKCS11,
		EP11:   &hardware.EP11,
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
