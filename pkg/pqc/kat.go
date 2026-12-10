package pqc

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

type KATState string

const (
	KATUnavailable KATState = "unavailable"
	KATSkip        KATState = "skip"
	KATPass        KATState = "pass"
)

type KATResult struct {
	Algorithm string   `json:"algorithm"`
	Fixture   string   `json:"fixture"`
	State     KATState `json:"state"`
	Reason    string   `json:"reason"`
}
type katManifest struct {
	SourceCommit string       `json:"source_commit"`
	Fixtures     []katFixture `json:"fixtures"`
}
type katFixture struct {
	Algorithm string `json:"algorithm"`
	Path      string `json:"path"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
}

func ProbeOpenSSLPQC() (bool, string) {
	return ProbeOpenSSLPQCWithBinary(context.Background(), "openssl", 10*time.Second)
}

func LoadKATManifest(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var m katManifest
	if err = json.Unmarshal(data, &m); err != nil {
		return err
	}
	if m.SourceCommit == "" || len(m.Fixtures) < 2 {
		return fmt.Errorf("incomplete NIST KAT manifest")
	}
	for _, f := range m.Fixtures {
		if f.Algorithm == "" || f.Path == "" || f.URL == "" || len(f.SHA256) != 64 {
			return fmt.Errorf("invalid fixture metadata for %q", f.Algorithm)
		}
	}
	return nil
}

func RunKAT(manifestPath, algorithm string) KATResult {
	ok, reason := ProbeOpenSSLPQC()
	if !ok {
		return KATResult{Algorithm: algorithm, State: KATUnavailable, Reason: reason}
	}
	return KATResult{Algorithm: algorithm, State: KATSkip, Reason: "legacy RunKAT is nonexecuting: manifest metadata is not consumed as vector evidence; use the audited regression adapter"}
}

func SelectRequested(requested string, candidates []Algorithm, policy Policy) (Selection, error) {
	expectedKind, standardPQC := standardPQCKind(requested)
	if isPQC(requested) && !standardPQC {
		return Selection{Reason: "requested PQC algorithm is not a registered standard parameter set"}, fmt.Errorf("requested PQC algorithm %q is unsupported or legacy", requested)
	}

	if !standardPQC {
		if policy.RequirePQC {
			return Selection{Reason: "PQC is required; explicit classical request rejected"}, fmt.Errorf("requested classical algorithm %q violates RequirePQC", requested)
		}
		if policy.RejectDowngrade {
			for _, candidate := range candidates {
				if isPQC(candidate.Name) {
					return Selection{DowngradeRejected: true, Reason: "explicit classical request would downgrade an offered PQC candidate"}, fmt.Errorf("requested classical algorithm %q is a rejected downgrade", requested)
				}
			}
		}
	}

	for _, candidate := range candidates {
		if !strings.EqualFold(strings.TrimSpace(candidate.Name), strings.TrimSpace(requested)) {
			continue
		}
		if standardPQC {
			if !strings.EqualFold(candidate.Kind, expectedKind) {
				return Selection{Reason: "requested PQC algorithm has mismatched operation kind"}, fmt.Errorf("requested PQC algorithm %q requires kind %q, got %q", requested, expectedKind, candidate.Kind)
			}
			if _, ok := verifiedCandidate([]Algorithm{candidate}, policy.RequireKAT); !ok {
				return Selection{Reason: "requested PQC algorithm lacks required evidence"}, fmt.Errorf("requested PQC algorithm %q is not verified", requested)
			}
			return Selection{Algorithm: candidate, Reason: "selected explicitly requested verified standard PQC"}, nil
		}
		if !policy.AllowClassicalFallback {
			return Selection{Reason: "classical fallback is disabled"}, fmt.Errorf("requested classical algorithm %q requires explicit fallback", requested)
		}
		if _, ok := verifiedCandidate([]Algorithm{candidate}, policy.RequireKAT); !ok {
			return Selection{Reason: "requested classical algorithm lacks required evidence"}, fmt.Errorf("requested classical algorithm %q is not verified", requested)
		}
		return Selection{Algorithm: candidate, UsedClassicalFallback: true, Reason: "selected explicitly requested classical fallback"}, nil
	}
	return Selection{Reason: "requested algorithm is absent or not approved"}, fmt.Errorf("requested algorithm %q is absent or not approved", requested)
}
