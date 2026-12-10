package pqc

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// UsabilityResult is operational evidence, not certification: it records
// whether the supplied OpenSSL binary completed a real ML-KEM encapsulation/
// decapsulation or ML-DSA sign/verify round trip. It is strictly weaker than
// KATPassed, which requires published vectors; a listing alone never reaches
// this state.
type UsabilityResult struct {
	Algorithm string   `json:"algorithm"`
	Kind      string   `json:"kind"`
	State     State    `json:"state"`
	Steps     []string `json:"steps,omitempty"`
	Reason    string   `json:"reason,omitempty"`
}

// ProbeUsability executes one bounded round trip per registered PQC algorithm.
// Unregistered PQC-looking names (Kyber, Dilithium, malformed ML-* sets) are
// skipped rather than probed, so a vendor label cannot become usable evidence.
func ProbeUsability(parent context.Context, binary string, timeout time.Duration, algorithms []Algorithm) []UsabilityResult {
	var out []UsabilityResult
	for _, a := range algorithms {
		name := strings.ToUpper(strings.TrimSpace(a.CanonicalName))
		if name == "" {
			name = strings.ToUpper(strings.TrimSpace(a.Name))
		}
		kind, ok := standardPQCKind(name)
		if !ok {
			continue
		}
		out = append(out, probeUsabilityOne(parent, binary, timeout, name, kind))
	}
	return out
}

func probeUsabilityOne(parent context.Context, binary string, timeout time.Duration, name, kind string) UsabilityResult {
	result := UsabilityResult{Algorithm: name, Kind: kind, State: Unavailable}
	if timeout <= 0 {
		result.Reason = "probe timeout must be positive"
		return result
	}
	dir, err := os.MkdirTemp("", "pqc-usability-")
	if err != nil {
		result.Reason = "create probe work directory: " + err.Error()
		return result
	}
	defer os.RemoveAll(dir)

	run := func(step string, args ...string) error {
		ctx, cancel := context.WithTimeout(parent, timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Dir = dir
		// A provider helper that outlives the cancelled process must not hold
		// the probe open; stop waiting for inherited pipes after the deadline.
		cmd.WaitDelay = timeout
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err := cmd.Run()
		if err == nil {
			result.Steps = append(result.Steps, step)
			return nil
		}
		if ctx.Err() != nil {
			return fmt.Errorf("%s timed out after %s", step, timeout)
		}
		msg := strings.TrimSpace(stderr.String())
		if i := strings.IndexByte(msg, '\n'); i >= 0 {
			msg = msg[:i]
		}
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s failed: %s", step, msg)
	}

	priv := filepath.Join(dir, "priv.pem")
	pub := filepath.Join(dir, "pub.pem")
	steps := []struct {
		name string
		args []string
	}{}
	switch kind {
	case "kem":
		ciphertext := filepath.Join(dir, "ciphertext.bin")
		encSecret := filepath.Join(dir, "enc-secret.bin")
		decSecret := filepath.Join(dir, "dec-secret.bin")
		steps = []struct {
			name string
			args []string
		}{
			{"genpkey", []string{"genpkey", "-algorithm", name, "-out", priv}},
			{"pubout", []string{"pkey", "-in", priv, "-pubout", "-out", pub}},
			{"encap", []string{"pkeyutl", "-encap", "-inkey", pub, "-pubin", "-out", ciphertext, "-secret", encSecret}},
			{"decap", []string{"pkeyutl", "-decap", "-inkey", priv, "-in", ciphertext, "-out", decSecret}},
		}
		for _, step := range steps {
			if err := run(step.name, step.args...); err != nil {
				result.Reason = err.Error()
				return result
			}
		}
		enc, err := os.ReadFile(encSecret)
		if err != nil {
			result.Reason = "read encapsulated shared secret: " + err.Error()
			return result
		}
		dec, err := os.ReadFile(decSecret)
		if err != nil {
			result.Reason = "read decapsulated shared secret: " + err.Error()
			return result
		}
		if len(enc) == 0 || len(dec) == 0 {
			result.Reason = "empty shared secret produced by encapsulation or decapsulation"
			return result
		}
		if !bytes.Equal(enc, dec) {
			result.Reason = "shared secret mismatch between encapsulation and decapsulation"
			return result
		}
		ciphertextBytes, err := os.Stat(ciphertext)
		if err != nil || ciphertextBytes.Size() == 0 {
			result.Reason = "empty ciphertext produced by encapsulation"
			return result
		}
	case "signature":
		message := filepath.Join(dir, "message.bin")
		signature := filepath.Join(dir, "signature.bin")
		if err := os.WriteFile(message, []byte("pqc-usability-probe"), 0o600); err != nil {
			result.Reason = "write probe message: " + err.Error()
			return result
		}
		steps = []struct {
			name string
			args []string
		}{
			{"genpkey", []string{"genpkey", "-algorithm", name, "-out", priv}},
			{"pubout", []string{"pkey", "-in", priv, "-pubout", "-out", pub}},
			{"sign", []string{"pkeyutl", "-sign", "-rawin", "-inkey", priv, "-in", message, "-out", signature}},
			{"verify", []string{"pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pub, "-in", message, "-sigfile", signature}},
		}
		for _, step := range steps {
			if err := run(step.name, step.args...); err != nil {
				result.Reason = err.Error()
				return result
			}
		}
		info, err := os.Stat(signature)
		if err != nil || info.Size() == 0 {
			result.Reason = "empty signature produced by signing"
			return result
		}
	default:
		result.Reason = "unsupported algorithm kind " + kind
		return result
	}
	result.State = Usable
	return result
}

// ApplyUsability promotes an advertised algorithm to Usable only when the probe
// produced a matching kind and name on an active provider. Everything else
// keeps its weaker state.
func ApplyUsability(providers []Provider, results []UsabilityResult) {
	byKey := map[string]UsabilityResult{}
	for _, r := range results {
		if r.State != Usable {
			continue
		}
		byKey[usabilityKey(r.Algorithm, r.Kind)] = r
	}
	for i := range providers {
		if !providers[i].Active {
			continue
		}
		for j := range providers[i].Algorithms {
			algorithm := &providers[i].Algorithms[j]
			r, ok := byKey[usabilityKey(algorithm.Name, algorithm.Kind)]
			if !ok {
				continue
			}
			algorithm.State = Usable
			if len(r.Steps) > 0 {
				algorithm.Evidence = append(algorithm.Evidence, "evp-roundtrip:"+strings.Join(r.Steps, ","))
			}
		}
	}
}

func usabilityKey(name, kind string) string {
	return strings.ToUpper(strings.TrimSpace(name)) + "/" + strings.ToLower(strings.TrimSpace(kind))
}
