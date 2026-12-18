package pqc

import "strings"

// SelectionCandidates projects a capability Inventory into the candidate list
// the migration policy consumes. It is the integration layer between the
// recorded evidence and Select/SelectRequested: until this projection exists,
// the policy was only ever exercised against hand-built candidates, so a
// mismatch between the real evidence shape (OID canonical names, provider
// backends, inactive providers, ignored bindings) and the policy inputs could
// silently corrupt a migration decision with no test catching it.
//
// The projection is pure: it reads what the evidence layers already bound and
// performs no collection, no probing and no new resource use.
//
// Promotion ladder, fail-closed at each step, derived from the evidence:
//
//	listed by an active provider            -> advertised
//	a usability record matches the set      -> usable
//	a kat_pass binding matches AND its
//	backend is the OpenSSL provider vector
//	runner (KATBackendOpenSSLEvpTest)      -> kat_pass
//
// A kat binding from any other backend (a software ACVP implementation such
// as the recorded CIRCL runs, a checksum fetch) describes a different
// implementation and never promotes a candidate: software KAT is not
// provider evidence. A kat_ignored or kat_fail binding never promotes either.
// Inactive providers contribute no candidates at all: a listing on a
// provider that is not active is not evidence the host can offer the
// algorithm. Repeated listings of the same parameter set collapse into one
// candidate carrying the strongest recorded state.
func SelectionCandidates(inv Inventory) []Algorithm {
	rank := map[State]int{Unavailable: 0, Advertised: 1, Usable: 2, KATPassed: 3}
	stronger := func(a, b State) State {
		if rank[a] >= rank[b] {
			return a
		}
		return b
	}

	type entry struct {
		alg   Algorithm
		state State
	}
	byKey := map[string]entry{}
	order := []string{}
	add := func(key string, alg Algorithm, state State) {
		if e, ok := byKey[key]; ok {
			e.state = stronger(e.state, state)
			byKey[key] = e
			return
		}
		byKey[key] = entry{alg: alg, state: state}
		order = append(order, key)
	}

	// Layer 1: listings on active providers.
	for _, p := range inv.Providers {
		if !p.Active {
			continue
		}
		for _, a := range p.Algorithms {
			add(projectionKey(a), a, Advertised)
		}
	}

	// Layer 2: completed round trips recorded in the usability layer.
	for _, u := range inv.Usability {
		if u.State != Usable {
			continue
		}
		for key, e := range byKey {
			if algorithmNamesMatch(e.alg, u.Algorithm) {
				e.state = stronger(e.state, Usable)
				byKey[key] = e
			}
		}
	}

	// Layer 3: provider-bound official vector results.
	for _, k := range inv.KAT {
		if k.Backend != KATBackendOpenSSLEvpTest || k.State != KATPassed {
			continue
		}
		for key, e := range byKey {
			if algorithmNamesMatch(e.alg, k.ParameterSet) {
				e.state = stronger(e.state, KATPassed)
				byKey[key] = e
			}
		}
	}

	out := make([]Algorithm, 0, len(order))
	for _, key := range order {
		e := byKey[key]
		e.alg.State = e.state
		// A candidate whose evidence spelling collapsed onto a registered
		// preflight set carries the registry spelling as its Name, so the
		// policy layer sees standard names; the recorded spelling stays
		// available in CanonicalName and Aliases.
		for _, set := range preflightParameterSets() {
			if strings.EqualFold(set, key) {
				e.alg.Name = set
				break
			}
		}
		out = append(out, e.alg)
	}
	return out
}

// projectionKey collapses every spelling the evidence may use for one
// parameter set (listing name, canonical name, aliases) onto the registered
// preflight spelling, so an OID-canonical SLH entry and its standard-spelling
// alias cannot become two candidates. Algorithms outside the registered
// preflight registry keep their lowercased listing name as the key.
func projectionKey(a Algorithm) string {
	for _, set := range preflightParameterSets() {
		if algorithmNamesMatch(a, set) {
			return set
		}
	}
	return strings.ToLower(strings.TrimSpace(a.Name))
}
