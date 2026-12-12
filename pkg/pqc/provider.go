// Package pqc defines the evidence model for live PQC/provider discovery.
package pqc

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"time"
)

type State string

const (
	Unavailable State = "unavailable"
	Advertised  State = "advertised"
	Usable      State = "usable"
	KATPassed   State = "kat_pass"
	KATFailed   State = "kat_fail"
)

type Algorithm struct {
	Name          string   `json:"name"`
	CanonicalName string   `json:"canonical_name,omitempty"`
	Aliases       []string `json:"aliases,omitempty"`
	Kind          string   `json:"kind"`
	Provider      string   `json:"provider,omitempty"`
	ProviderID    string   `json:"provider_id,omitempty"`
	State         State    `json:"state"`
	Evidence      []string `json:"evidence,omitempty"`
}
type Provider struct {
	Name       string      `json:"name"`
	Version    string      `json:"version,omitempty"`
	Active     bool        `json:"active"`
	Algorithms []Algorithm `json:"algorithms,omitempty"`
}
type Interface struct {
	Name     string   `json:"name"`
	State    State    `json:"state"`
	Evidence []string `json:"evidence,omitempty"`
}
type Inventory struct {
	SchemaVersion string            `json:"schema_version"`
	Host          string            `json:"host"`
	Arch          string            `json:"arch"`
	OpenSSL       string            `json:"openssl,omitempty"`
	Providers     []Provider        `json:"providers"`
	Interfaces    []Interface       `json:"interfaces"`
	PKCS11        *PKCS11Capability `json:"pkcs11,omitempty"`
	EP11          *EP11Capability   `json:"ep11,omitempty"`
	Usability     []UsabilityResult `json:"usability,omitempty"`
	// KAT records what happened to each provider vector claim: promoted,
	// failed, or ignored because it was not provider-bound evidence.
	KAT []KATBinding `json:"kat,omitempty"`
	// Hardware separates silicon-bound primitives from software-only ones, so a
	// kat_pass on ML-KEM/ML-DSA is never read as PQC hardware support.
	Hardware *HardwareEvidence `json:"hardware,omitempty"`
}

func Normalize(provider, version string, active bool, kind string, lines string) []Algorithm {
	var out []Algorithm
	for _, line := range strings.Split(lines, "\n") {
		a, ok := parseAlgorithmLine(kind, line)
		if !ok || (a.ProviderID != "" && provider != "" && !strings.EqualFold(a.ProviderID, provider)) {
			continue
		}
		if a.ProviderID == "" {
			a.ProviderID = provider
		}
		a.Provider = a.ProviderID
		a.State = Advertised
		if !active {
			a.State = Unavailable
		}
		out = append(out, a)
	}
	return out
}

func parseAlgorithmLine(kind, line string) (Algorithm, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return Algorithm{}, false
	}
	provider := ""
	if i := strings.LastIndex(line, " @ "); i >= 0 {
		provider = strings.TrimSpace(line[i+3:])
		line = strings.TrimSpace(line[:i])
	}
	var aliases []string
	if strings.HasPrefix(line, "{") && strings.HasSuffix(line, "}") {
		for _, a := range strings.Split(strings.TrimSpace(line[1:len(line)-1]), ",") {
			if a = strings.TrimSpace(a); a != "" {
				aliases = append(aliases, a)
			}
		}
	} else {
		aliases = []string{line}
	}
	canonical := ""
	for _, a := range aliases {
		if _, ok := standardPQCKind(a); ok {
			canonical = strings.ToUpper(strings.TrimSpace(a))
			break
		}
	}
	if canonical == "" {
		for _, a := range aliases {
			u := strings.ToUpper(strings.TrimSpace(a))
			for _, marker := range []string{"ML-KEM", "ML-DSA", "SLH-DSA", "KYBER", "DILITHIUM", "SPHINCS"} {
				if strings.Contains(u, marker) {
					canonical = strings.TrimSpace(a)
					break
				}
			}
			if canonical != "" {
				break
			}
		}
	}
	if canonical == "" {
		return Algorithm{}, false
	}
	return Algorithm{Name: canonical, CanonicalName: canonical, Aliases: aliases, Kind: kind, Provider: provider, ProviderID: provider, Evidence: []string{"openssl list -" + kind + "-algorithms"}}, true
}

func DiscoverOpenSSL(parent context.Context, binary string, timeout time.Duration) ([]Provider, error) {
	if timeout <= 0 {
		return nil, fmt.Errorf("OpenSSL discovery timeout must be positive")
	}
	run := func(label string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(parent, timeout)
		defer cancel()
		out, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
		if err != nil {
			if ctx.Err() != nil {
				return "", fmt.Errorf("openssl %s timed out: %w", label, ctx.Err())
			}
			return "", fmt.Errorf("openssl %s failed: %w", label, err)
		}
		return string(out), nil
	}
	pt, err := run("list -providers", "list", "-providers", "-verbose")
	if err != nil {
		return nil, err
	}
	providers := parseProviders(pt)
	if len(providers) == 0 {
		return nil, fmt.Errorf("openssl list -providers returned no providers")
	}
	kem, err := run("list -kem-algorithms", "list", "-kem-algorithms")
	if err != nil {
		return nil, err
	}
	sigs, err := run("list -signature-algorithms", "list", "-signature-algorithms")
	if err != nil {
		return nil, err
	}
	byID := map[string]*Provider{}
	for i := range providers {
		byID[strings.ToLower(providers[i].Name)] = &providers[i]
	}
	for kind, text := range map[string]string{"kem": kem, "signature": sigs} {
		for _, line := range strings.Split(text, "\n") {
			a, ok := parseAlgorithmLine(kind, line)
			if !ok {
				continue
			}
			p := byID[strings.ToLower(a.ProviderID)]
			if p == nil {
				continue
			}
			a.State = Advertised
			if !p.Active {
				a.State = Unavailable
			}
			p.Algorithms = append(p.Algorithms, a)
		}
	}
	for i := range providers {
		sort.SliceStable(providers[i].Algorithms, func(a, b int) bool { return providers[i].Algorithms[a].Kind < providers[i].Algorithms[b].Kind })
	}
	return providers, nil
}

func parseProviders(text string) []Provider {
	var out []Provider
	current := -1
	versionSeen, statusSeen := false, false
	for _, raw := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(raw)
		if trim == "" || trim == "Providers:" {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " \t"))
		if indent == 2 && !strings.Contains(trim, ":") {
			out = append(out, Provider{Name: trim})
			current = len(out) - 1
			versionSeen = false
			statusSeen = false
			continue
		}
		if current < 0 || indent != 4 {
			continue
		}
		lower := strings.ToLower(trim)
		switch {
		case strings.HasPrefix(lower, "version:") && !versionSeen:
			value := strings.TrimSpace(strings.SplitN(trim, ":", 2)[1])
			if value == "" || value[0] < '0' || value[0] > '9' {
				continue
			}
			out[current].Version = value
			versionSeen = true
		case strings.HasPrefix(lower, "status:") && !statusSeen:
			out[current].Active = strings.EqualFold(strings.TrimSpace(strings.SplitN(trim, ":", 2)[1]), "active")
			statusSeen = true
		}
	}
	return out
}

func ProbeOpenSSLPQCWithBinary(ctx context.Context, binary string, timeout time.Duration) (bool, string) {
	providers, err := DiscoverOpenSSL(ctx, binary, timeout)
	if err != nil {
		return false, err.Error()
	}
	hasKEM, hasDSA := false, false
	for _, p := range providers {
		if !p.Active {
			continue
		}
		for _, a := range p.Algorithms {
			u := strings.ToUpper(a.CanonicalName)
			hasKEM = hasKEM || strings.HasPrefix(u, "ML-KEM-")
			hasDSA = hasDSA || strings.HasPrefix(u, "ML-DSA-")
		}
	}
	if !hasKEM || !hasDSA {
		return false, fmt.Sprintf("active OpenSSL providers advertise ML-KEM=%t ML-DSA=%t", hasKEM, hasDSA)
	}
	return true, "active OpenSSL provider inventory advertises both ML-KEM and ML-DSA"
}
