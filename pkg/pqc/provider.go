// Package pqc defines the evidence model for live PQC/provider discovery.
// Names in an OpenSSL listing are only advertisements; they never become
// usable or KAT-passing without stronger evidence.
package pqc

import "strings"

type State string

const (
	Unavailable State = "unavailable"
	Advertised  State = "advertised"
	Usable      State = "usable"
	KATPassed   State = "kat_pass"
	KATFailed   State = "kat_fail"
)

type Algorithm struct {
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Provider string   `json:"provider,omitempty"`
	State    State    `json:"state"`
	Evidence []string `json:"evidence,omitempty"`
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
}

// Normalize turns raw OpenSSL algorithm-list lines into conservative records.
// A matching name proves only that an active provider advertises the name.
func Normalize(provider, version string, active bool, kind string, lines string) []Algorithm {
	wanted := []string{"ML-KEM", "ML-DSA", "SLH-DSA", "KYBER", "DILITHIUM", "SPHINCS"}
	seen := make(map[string]bool)
	var out []Algorithm
	for _, line := range strings.Split(lines, "\n") {
		upper := strings.ToUpper(strings.TrimSpace(line))
		if upper == "" {
			continue
		}
		for _, prefix := range wanted {
			if strings.Contains(upper, prefix) && !seen[upper] {
				seen[upper] = true
				state := Advertised
				if !active {
					state = Unavailable
				}
				out = append(out, Algorithm{Name: strings.TrimSpace(line), Kind: kind, Provider: provider, State: state, Evidence: []string{"openssl list -" + kind + "-algorithms"}})
				break
			}
		}
	}
	return out
}
