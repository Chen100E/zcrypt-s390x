package pqc

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// KATBackendOpenSSLEvpTest is the only backend whose results may bind an
// algorithm's capability state. It names the upstream OpenSSL test/evp_test
// runner executing the published FIPS 203/204 ACVP vector files: the vectors
// are therefore executed by the very provider whose state is being decided.
// Any other backend (a third-party software ACVP implementation, a checksum
// fetch, an empty listing) describes a different implementation and must never
// raise a provider's state.
const KATBackendOpenSSLEvpTest = "openssl-official-evp_test"

// KATIgnored is recorded when a vector claim exists but is not provider-bound
// evidence. It is deliberately distinct from kat_fail: an ignored claim says
// nothing about the provider's correctness, so it must not be read as a failure
// of the provider or of the host.
const KATIgnored State = "kat_ignored"

// KATAttestation is one vector-runner result projected onto a single parameter
// set. FixtureParameterSets expands a job that covers several parameter sets
// (for example the shared ML-KEM encap/decap file) into one attestation per set,
// so counts stay attributable instead of being smeared across a family.
type KATAttestation struct {
	ParameterSet   string
	Kind           string
	Backend        string
	BackendVersion string
	// RunnerStatus is the vector runner's own terminal status. An empty value
	// is treated as "not stated" so callers that only carry counts can still be
	// classified; any non-passed status fails the binding, because a timed-out
	// or cancelled runner can report executed tests without completing them.
	RunnerStatus   string
	Provider       string
	Fixture        string
	FixtureSHA256  string
	Executed       int
	Failed         int
	Vectors        int
	SourceVerified bool
}

// KATBinding is the auditable outcome for one parameter set: what was claimed,
// what happened to it, and the vector provenance. It is emitted alongside the
// inventory so a reader can see why a state was or was not promoted.
type KATBinding struct {
	ParameterSet string   `json:"parameter_set"`
	State        State    `json:"state"`
	Reason       string   `json:"reason,omitempty"`
	Backend      string   `json:"backend,omitempty"`
	Fixture      string   `json:"fixture,omitempty"`
	Executed     int      `json:"executed,omitempty"`
	Vectors      int      `json:"vectors,omitempty"`
	Evidence     []string `json:"evidence,omitempty"`
}

type katSlot struct {
	provider  int
	algorithm int
	ambiguous bool
}

// BindKAT binds official provider vector results to the inventory and returns
// the per-parameter-set decisions in sorted order.
//
// Promotion is fail-closed and conditional on all of:
//   - the parameter set is a registered standard PQC name,
//   - the backend is the OpenSSL provider vector runner,
//   - exactly one active provider offers it, at the same name and version,
//   - the parameter set already reached Usable, i.e. a real operation succeeded,
//   - the TAP stream executed at least one test, reported official vectors,
//     recorded no failures, and the input checksums were verified.
//
// Anything that fails one of the eligibility conditions is reported as
// kat_ignored with the reason, and the algorithm keeps its weaker state.
func BindKAT(providers []Provider, attestations []KATAttestation) []KATBinding {
	slots := indexActiveAlgorithms(providers)
	merged := make(map[string]KATBinding, len(attestations))
	var order []string

	for _, att := range attestations {
		key := strings.ToUpper(strings.TrimSpace(att.ParameterSet))
		if key == "" {
			key = "(unnamed parameter set)"
		}
		if _, seen := merged[key]; !seen {
			order = append(order, key)
		}
		b := classifyAttestation(providers, slots, key, att)
		merged[key] = mergeBinding(merged[key], b)
	}

	sort.Strings(order)
	out := make([]KATBinding, 0, len(order))
	for _, key := range order {
		b := merged[key]
		applyBinding(providers, slots, key, b)
		sort.Strings(b.Evidence)
		out = append(out, b)
	}
	return out
}

func classifyAttestation(providers []Provider, slots map[string]katSlot, key string, att KATAttestation) KATBinding {
	b := KATBinding{
		ParameterSet: key,
		Backend:      att.Backend,
		Fixture:      filepath.Base(att.Fixture),
		Executed:     att.Executed,
		Vectors:      att.Vectors,
	}

	kind, registered := standardPQCKind(key)
	if !registered {
		b.State = KATIgnored
		b.Reason = "parameter set is not a registered standard PQC name"
		return b
	}
	if strings.TrimSpace(att.Kind) != "" && !strings.EqualFold(strings.TrimSpace(att.Kind), kind) {
		b.State = KATIgnored
		b.Reason = fmt.Sprintf("attestation kind %q does not match the registered kind %q", att.Kind, kind)
		return b
	}
	if att.Backend != KATBackendOpenSSLEvpTest {
		b.State = KATIgnored
		b.Reason = fmt.Sprintf("backend %q is not the OpenSSL provider vector runner; a software KAT is not provider or hardware evidence", att.Backend)
		return b
	}

	slot, ok := slots[key]
	if !ok {
		b.State = KATIgnored
		b.Reason = "parameter set is not offered by an active provider"
		return b
	}
	if slot.ambiguous {
		b.State = KATIgnored
		b.Reason = "parameter set is offered by more than one active provider, so provider-bound evidence is ambiguous"
		return b
	}

	provider := providers[slot.provider]
	algorithm := provider.Algorithms[slot.algorithm]
	if att.Provider != "" && !strings.EqualFold(strings.TrimSpace(att.Provider), strings.TrimSpace(provider.Name)) {
		b.State = KATIgnored
		b.Reason = fmt.Sprintf("attestation provider %q does not match the active provider %q", att.Provider, provider.Name)
		return b
	}
	if att.BackendVersion != "" && provider.Version != "" && att.BackendVersion != provider.Version {
		b.State = KATIgnored
		b.Reason = fmt.Sprintf("vector backend version %q does not match the running provider version %q", att.BackendVersion, provider.Version)
		return b
	}
	if algorithm.State != Usable && algorithm.State != KATPassed {
		b.State = KATIgnored
		b.Reason = fmt.Sprintf("parameter set is %q on this provider; published vectors bind only to a parameter set that already completed a usable operation", algorithm.State)
		return b
	}

	switch {
	case !att.SourceVerified:
		b.State = KATFailed
		b.Reason = "vector input checksums were not verified"
	case strings.TrimSpace(att.RunnerStatus) != "" && att.RunnerStatus != "passed":
		b.State = KATFailed
		b.Reason = fmt.Sprintf("vector runner finished with status %q, so its counts are incomplete evidence", att.RunnerStatus)
	case att.Executed <= 0:
		b.State = KATFailed
		b.Reason = "no executed TAP tests"
	case att.Failed > 0:
		b.State = KATFailed
		b.Reason = fmt.Sprintf("%d official vector failures", att.Failed)
	case att.Vectors <= 0:
		b.State = KATFailed
		b.Reason = "no official vectors reported"
	default:
		b.State = KATPassed
		evidence := fmt.Sprintf("kat:%s:%s", att.Backend, b.Fixture)
		if att.FixtureSHA256 != "" {
			evidence += "@sha256:" + shortSHA(att.FixtureSHA256)
		}
		b.Evidence = append(b.Evidence, evidence, fmt.Sprintf("kat-vectors:%d", att.Vectors))
	}
	return b
}

func mergeBinding(prev, next KATBinding) KATBinding {
	if prev.State == "" {
		return next
	}
	rank := func(s State) int {
		switch s {
		case KATFailed:
			return 3
		case KATPassed:
			return 2
		default:
			return 1
		}
	}
	if rank(next.State) > rank(prev.State) {
		next.Evidence = append(prev.Evidence, next.Evidence...)
		return next
	}
	prev.Evidence = append(prev.Evidence, next.Evidence...)
	return prev
}

func applyBinding(providers []Provider, slots map[string]katSlot, key string, b KATBinding) {
	slot, ok := slots[key]
	if !ok || slot.ambiguous {
		return
	}
	algorithm := &providers[slot.provider].Algorithms[slot.algorithm]
	switch b.State {
	case KATPassed:
		algorithm.State = KATPassed
		algorithm.Evidence = appendUnique(algorithm.Evidence, b.Evidence...)
	case KATFailed:
		algorithm.State = KATFailed
		algorithm.Evidence = appendUnique(algorithm.Evidence, "kat-fail:"+b.Fixture)
	}
}

func indexActiveAlgorithms(providers []Provider) map[string]katSlot {
	slots := make(map[string]katSlot)
	for i := range providers {
		if !providers[i].Active {
			continue
		}
		for j := range providers[i].Algorithms {
			key := canonicalKey(providers[i].Algorithms[j])
			if key == "" {
				continue
			}
			if existing, dup := slots[key]; dup {
				if existing.provider == i {
					continue
				}
				slots[key] = katSlot{ambiguous: true}
				continue
			}
			slots[key] = katSlot{provider: i, algorithm: j}
		}
	}
	return slots
}

func canonicalKey(a Algorithm) string {
	if name := strings.TrimSpace(a.CanonicalName); name != "" {
		return strings.ToUpper(name)
	}
	return strings.ToUpper(strings.TrimSpace(a.Name))
}

func appendUnique(list []string, extra ...string) []string {
	seen := make(map[string]bool, len(list))
	for _, v := range list {
		seen[v] = true
	}
	for _, v := range extra {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		list = append(list, v)
	}
	return list
}

func shortSHA(sum string) string {
	sum = strings.TrimSpace(sum)
	if len(sum) > 12 {
		return sum[:12]
	}
	return sum
}

// CoverageFromFixtureText returns the registered standard PQC parameter sets a
// vector file actually exercises. Coverage is derived from the checksum-pinned
// file itself rather than from a job's label, so a fixture that does not mention
// ML-KEM-1024 cannot produce 1024 evidence. Aliases and PQC-looking legacy names
// (MLKEM768, Kyber768, Dilithium) never count.
func CoverageFromFixtureText(text string) []string {
	tokens := strings.FieldsFunc(text, func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', '\f', '\v', ',', ';', ':', '"', '\'', '(', ')', '[', ']', '{', '}', '<', '>', '=', '/', '\\', '*', '#', '|':
			return true
		}
		return false
	})
	seen := make(map[string]bool, 4)
	for _, token := range tokens {
		name := strings.ToUpper(strings.Trim(token, ".-_"))
		if _, ok := standardPQCKind(name); ok {
			seen[name] = true
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
