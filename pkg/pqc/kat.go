package pqc

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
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
	providers, err := exec.Command("openssl", "list", "-providers").CombinedOutput()
	if err != nil {
		return false, fmt.Sprintf("openssl list -providers failed: %v", err)
	}
	signatures, _ := exec.Command("openssl", "list", "-signature-algorithms").CombinedOutput()
	kems, _ := exec.Command("openssl", "list", "-kem-algorithms").CombinedOutput()
	all := strings.ToUpper(string(signatures) + "\n" + string(kems))
	if !strings.Contains(all, "ML-KEM") || !strings.Contains(all, "ML-DSA") {
		return false, "active OpenSSL providers do not advertise both ML-KEM and ML-DSA"
	}
	for _, line := range strings.Split(string(providers), "\n")[1:] {
		name := strings.TrimSpace(line)
		if name != "" && !strings.EqualFold(name, "default") && !strings.HasPrefix(name, "name:") {
			return true, "active non-default provider advertises ML-KEM and ML-DSA"
		}
	}
	return false, "only the OpenSSL default provider is active"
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
	return KATResult{Algorithm: algorithm, State: KATSkip, Reason: "provider detected but no approved compatibility adapter is configured"}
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
