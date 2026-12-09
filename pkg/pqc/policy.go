package pqc

import (
	"fmt"
	"strings"
)

// Policy controls algorithm selection during a migration. A PQC algorithm is
// considered ready only after a known-answer test has passed; an advertisement
// or a successful operation alone cannot satisfy RequireKAT.
type Policy struct {
	RequirePQC             bool
	AllowClassicalFallback bool
	RejectDowngrade        bool
	RequireKAT             bool
}

type Selection struct {
	Algorithm             Algorithm
	UsedClassicalFallback bool
	DowngradeRejected     bool
	Reason                string
}

// Select chooses the strongest verified candidate and makes downgrade decisions
// explicit. Candidates may be in provider/listing order; selection is stable
// within the PQC and classical groups.
func Select(candidates []Algorithm, policy Policy) (Selection, error) {
	var pqcCandidates, classicalCandidates []Algorithm
	for _, candidate := range candidates {
		if isPQC(candidate.Name) {
			pqcCandidates = append(pqcCandidates, candidate)
		} else {
			classicalCandidates = append(classicalCandidates, candidate)
		}
	}

	if selected, ok := verifiedCandidate(pqcCandidates, policy.RequireKAT); ok {
		return Selection{Algorithm: selected, Reason: "selected verified PQC candidate"}, nil
	}

	pqcWasOffered := len(pqcCandidates) > 0
	if policy.RequirePQC {
		return Selection{DowngradeRejected: pqcWasOffered, Reason: "no PQC candidate passed the required evidence"}, fmt.Errorf("PQC migration policy: no verified PQC candidate")
	}
	if policy.RejectDowngrade && pqcWasOffered {
		return Selection{DowngradeRejected: true, Reason: "classical fallback would downgrade an offered PQC candidate"}, fmt.Errorf("crypto-agility policy: downgrade rejected")
	}
	if !policy.AllowClassicalFallback {
		return Selection{Reason: "classical fallback is disabled"}, fmt.Errorf("crypto-agility policy: classical fallback disabled")
	}
	if selected, ok := verifiedCandidate(classicalCandidates, policy.RequireKAT); ok {
		return Selection{Algorithm: selected, UsedClassicalFallback: true, Reason: "selected verified classical fallback"}, nil
	}
	return Selection{Reason: "no classical candidate passed the required evidence"}, fmt.Errorf("crypto-agility policy: no verified fallback")
}

func verifiedCandidate(candidates []Algorithm, requireKAT bool) (Algorithm, bool) {
	for _, candidate := range candidates {
		if requireKAT {
			if candidate.State == KATPassed {
				return candidate, true
			}
			continue
		}
		if candidate.State == KATPassed || candidate.State == Usable {
			return candidate, true
		}
	}
	return Algorithm{}, false
}

func isPQC(name string) bool {
	upper := strings.ToUpper(name)
	for _, marker := range []string{"ML-KEM", "ML-DSA", "SLH-DSA", "KYBER", "DILITHIUM", "SPHINCS"} {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	return false
}
