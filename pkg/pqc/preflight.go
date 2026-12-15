package pqc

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

	for _, set := range pqcParameterSetOrder {
		row := PreflightRow{ParameterSet: set}

		row.ProviderPath = providerCell(set, inv, usable, katProvider)

		if tokenAdvertised[tokenMechanismFor(set)] {
			if b, ok := tokenKATBound[tokenMechanismFor(set)]; ok && b.State == KATPassed {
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
				Reason: "mechanism not enumerated on any token",
			}
		}

		// z/Architecture defines no ML-KEM/ML-DSA instruction, so the view can
		// never report hardware_bound PQC. If the evidence section carries a
		// hardware_bound verdict for a PQC parameter set, that is a
		// misprojection upstream of this view; the view overrides it with
		// software_only semantics (hardware_bound=false) instead of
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
			if a.Name == set {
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

// tokenMechanismFor maps a parameter set to its PKCS#11 v3.2 mechanism.
func tokenMechanismFor(set string) string {
	switch {
	case set == "ML-KEM-512", set == "ML-KEM-768", set == "ML-KEM-1024":
		return "CKM_ML_KEM"
	default:
		return "CKM_ML_DSA"
	}
}

// tokenKATReason renders the binding's own evidence line into the cell reason.
func tokenKATReason(b PKCS11KATBinding) string {
	r := "official testcase runner: executed=" + itoa(b.Executed)
	if b.Passed > 0 {
		r += ", passed=" + itoa(b.Passed)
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
