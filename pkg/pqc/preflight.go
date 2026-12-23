package pqc

import (
	"strings"
)

// slhDSASets is the FIPS 205 SLH-DSA parameter-set registry of the migration
// preflight, in the exact spelling the committed OpenSSL evidence lists them
// (SHA2/SHAKE hash family, 128/192/256 size, f/s security variant). These
// sets are deliberately not probed by ProbeUsability or bound by the evp_test
// KAT plan (the hardware/probe registry stays ML-only); the preflight reports
// them from whatever evidence the producers actually bound, so an SLH row
// shows unavailable, advertised or kat_pass and never a borrowed state.
var slhDSASets = []string{
	"SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s",
	"SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-192s",
	"SLH-DSA-SHA2-256f", "SLH-DSA-SHA2-256s",
	"SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-128s",
	"SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-192s",
	"SLH-DSA-SHAKE-256f", "SLH-DSA-SHAKE-256s",
}

// preflightParameterSets is the parameter-set registry of the migration
// preflight view: the FIPS 203/204 hardware/probe registry first (which is
// also what BuildHardwareEvidence and ProbeUsability accept), followed by the
// FIPS 205 SLH-DSA family. One row is produced per set; the two registry
// lines are deliberately different scopes and the view is the only place
// where the SLH family is decided.
func preflightParameterSets() []string {
	out := make([]string, 0, len(pqcParameterSetOrder)+len(slhDSASets))
	out = append(out, pqcParameterSetOrder...)
	out = append(out, slhDSASets...)
	return out
}

// PreflightView is the per-path, per-parameter-set decision table the migration
// preflight exists to produce: for each standard NIST parameter set, what the
// OpenSSL provider path and the openCryptoki PKCS#11 token path can each
// actually do on this host. It correlates evidence already collected into the
// six-state vocabulary (advertised / loaded→advertised, usable, kat_pass /
// kat_fail / unavailable) and never invents a state a producer did not bind.
//
// Reading rule for an operator:
//   - provider path kat_pass  → the OpenSSL path can carry this parameter set.
//   - token path kat_pass     → the openCryptoki token path can carry it.
//   - usable without KAT      → works, correctness not yet vector-proven.
//   - advertised only         → listed, not proven instantiable.
//   - unavailable             → no evidence for that path on this host.
//
// The two paths never borrow each other's evidence, and PQC hardware_bound is
// impossible on z/Architecture, so the view reports software execution only.
type PreflightView struct {
	SchemaVersion string         `json:"schema_version"`
	Host          string         `json:"host"`
	Arch          string         `json:"arch"`
	Rows          []PreflightRow `json:"rows"`
}

// PreflightRow is one parameter set across both migration paths.
type PreflightRow struct {
	ParameterSet  string             `json:"parameter_set"`
	ProviderPath  *PreflightPathCell `json:"provider_path"`
	TokenPath     *PreflightPathCell `json:"token_path"`
	HardwareBound bool               `json:"hardware_bound"`
}

// PreflightPathCell is one path's strongest state for a parameter set, with the
// reason it stopped there.
type PreflightPathCell struct {
	State  State  `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// BuildPreflightView correlates the provider inventory and the token
// capability/bindings into the decision table. It is pure: no collection, no
// probing, no new resource use — it reads what earlier stages already bound.
//
// Provider path promotion ladder, fail-closed:
//
//	unavailable (not listed) → advertised (listed on an active provider) →
//	usable (a real round trip completed) → kat_pass (official evp_test vectors
//	bound on top of usable). A KAT binding can never skip the usable step.
//
// Token path promotion ladder, fail-closed:
//
//	unavailable (mechanism not enumerated) → advertised (mechanism listed) →
//	kat_pass (the openCryptoki official testcase runner bound it on this
//	token). Bindings from any other backend are ignored — a software ACVP run
//	describes a different implementation, never this token.
func BuildPreflightView(inv Inventory, token PKCS11Capability, tokenKAT []PKCS11KATBinding) PreflightView {
	v := PreflightView{
		SchemaVersion: "pqc-preflight/v1",
		Host:          inv.Host,
		Arch:          inv.Arch,
	}

	usable := make(map[string]bool)
	for _, u := range inv.Usability {
		if u.State == Usable {
			usable[u.Algorithm] = true
		}
	}
	katProvider := make(map[string]KATBinding)
	for _, k := range inv.KAT {
		katProvider[k.ParameterSet] = k
	}
	tokenAdvertised := make(map[string]bool)
	for _, m := range token.Mechanisms {
		tokenAdvertised[m] = true
	}
	tokenKATBound := make(map[string]PKCS11KATBinding)
	for _, b := range tokenKAT {
		if b.Backend == KATBackendOpenCryptokiTestcases {
			tokenKATBound[b.Mechanism] = b
		}
	}

	for _, set := range preflightParameterSets() {
		row := PreflightRow{ParameterSet: set}

		row.ProviderPath = providerCell(set, inv, usable, katProvider)

		mech := tokenMechanismFor(set)
		if tokenAdvertised[mech] {
			if b, ok := tokenKATBound[mech]; ok && b.State == KATPassed {
				row.TokenPath = &PreflightPathCell{
					State:  KATPassed,
					Reason: tokenKATReason(b),
				}
			} else {
				row.TokenPath = &PreflightPathCell{
					State:  Advertised,
					Reason: "mechanism enumerated on token; no official testcase KAT bound",
				}
			}
		} else {
			row.TokenPath = &PreflightPathCell{
				State:  Unavailable,
				Reason: "mechanism " + mech + " not enumerated on any token",
			}
		}

		// z/Architecture defines no ML-KEM, ML-DSA or SLH-DSA instruction, so
		// the view can never report hardware_bound PQC. If the evidence
		// section carries a hardware_bound verdict for a PQC parameter set,
		// that is a misprojection upstream of this view; the view overrides it
		// with software_only semantics (hardware_bound=false) instead of
		// propagating a claim the architecture cannot support.
		row.HardwareBound = false

		v.Rows = append(v.Rows, row)
	}
	return v
}

// providerCell derives the provider-path state for one parameter set from the
// inventory. The promotion ladder is fail-closed at each step.
func providerCell(set string, inv Inventory, usable map[string]bool, kat map[string]KATBinding) *PreflightPathCell {
	listed := false
	for _, p := range inv.Providers {
		if !p.Active {
			continue
		}
		for _, a := range p.Algorithms {
			// Matching is case-insensitive and follows every name the
			// evidence records for the set: the listing name, the
			// canonical name and the alias list. OpenSSL records SLH-DSA
			// sets under their OID short name (id-slh-dsa-sha2-128s) with
			// the standard FIPS 205 spelling only as an alias, so matching
			// a single name field would report the set as unlisted while
			// the provider advertises it.
			if algorithmNamesMatch(a, set) {
				listed = true
			}
		}
	}
	if !listed {
		return &PreflightPathCell{
			State:  Unavailable,
			Reason: "no active provider lists " + set,
		}
	}
	if !usable[set] {
		return &PreflightPathCell{
			State:  Advertised,
			Reason: "listed by an active provider; no completed round trip",
		}
	}
	k, ok := kat[set]
	if !ok || k.State != KATPassed {
		return &PreflightPathCell{
			State:  Usable,
			Reason: "round trip completed; official vectors not bound on the provider path",
		}
	}
	return &PreflightPathCell{
		State:  KATPassed,
		Reason: "official vectors executed on this provider",
	}
}

// algorithmNamesMatch reports whether the evidence algorithm entry is the
// requested parameter set under any name the evidence records: the listing
// name, the canonical name, or one of the aliases. Matching is
// case-insensitive so an upstream listing or producer cannot shift a set
// between spellings and change the verdict.
func algorithmNamesMatch(a Algorithm, set string) bool {
	if strings.EqualFold(strings.TrimSpace(a.Name), set) {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(a.CanonicalName), set) {
		return true
	}
	for _, alias := range a.Aliases {
		if strings.EqualFold(strings.TrimSpace(alias), set) {
			return true
		}
	}
	return false
}

// tokenMechanismFor maps a parameter set to its PKCS#11 v3.2 mechanism. Each
// parameter-set family maps to its own mechanism: SLH-DSA sets map to
// CKM_SLH_DSA (OASIS pkcs11t.h 0x2e), which is a standard mechanism distinct
// from CKM_ML_DSA, so a token's ML-DSA enumeration can never lend evidence to
// an SLH row.
func tokenMechanismFor(set string) string {
	switch {
	case strings.HasPrefix(set, "SLH-DSA"):
		return "CKM_SLH_DSA"
	case set == "ML-KEM-512", set == "ML-KEM-768", set == "ML-KEM-1024":
		return "CKM_ML_KEM"
	default:
		return "CKM_ML_DSA"
	}
}

// tokenKATReason renders the binding's own evidence line into the cell reason.
// A version-qualified binding (upstream issue #1002, master-only fix) carries
// its qualification in b.Reason, and that text must reach the operator: the
// counts alone would present the KAT conclusion as unqualified.
func tokenKATReason(b PKCS11KATBinding) string {
	var r string
	if b.Reason != "" {
		r = b.Reason
	} else {
		// A decoded recording (rather than a fresh BindPKCS11KAT result) can carry
		// BackendVersion with an empty Reason; derive the qualification from the
		// recorded version so a stored binding never loses it in the view.
		if v := strings.TrimSpace(b.BackendVersion); v != "" {
			r = backendVersionQualification(v)
		} else {
			r = "official testcase runner: executed=" + itoa(b.Executed)
			if b.Passed > 0 {
				r += ", passed=" + itoa(b.Passed)
			}
		}
	}
	// The kat_pass conclusion describes a specific runtime: openCryptoki's
	// Soft token ML-KEM/ML-DSA requires OpenSSL 3.5+ or the OQS provider, so
	// a binding that recorded its runtime carries the prerequisite line and a
	// binding without a recorded version stays as its evidence states.
	if v := strings.TrimSpace(b.RuntimeOpenSSL); v != "" {
		r += "; runtime openssl " + v + ": Soft token ML-KEM/ML-DSA requires OpenSSL 3.5+ or the OQS provider"
	}
	return r
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
