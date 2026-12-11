package pqc

import (
	"strings"
	"testing"
)

func testProvider(name, kind, version string, active bool, state State) []Provider {
	return []Provider{{
		Name:    "default",
		Version: version,
		Active:  active,
		Algorithms: []Algorithm{{
			Name:          name,
			CanonicalName: name,
			Kind:          kind,
			Provider:      "default",
			ProviderID:    "default",
			State:         state,
		}},
	}}
}

func officialAttestation(set, kind string) KATAttestation {
	return KATAttestation{
		ParameterSet:   set,
		Kind:           kind,
		Backend:        KATBackendOpenSSLEvpTest,
		BackendVersion: "3.5.10",
		Provider:       "default",
		Fixture:        "/src/test/recipes/30-test_evp_data/evppkey_ml_kem_encap_decap.txt",
		FixtureSHA256:  strings.Repeat("a", 64),
		Executed:       105,
		Failed:         0,
		Vectors:        105,
		SourceVerified: true,
	}
}

func TestBindKATPromotesUsableOnlyOnOfficialVectors(t *testing.T) {
	providers := testProvider("ML-KEM-768", "kem", "3.5.10", true, Usable)
	bindings := BindKAT(providers, []KATAttestation{officialAttestation("ML-KEM-768", "kem")})

	if got := providers[0].Algorithms[0].State; got != KATPassed {
		t.Fatalf("state = %q, want %q", got, KATPassed)
	}
	if len(bindings) != 1 || bindings[0].State != KATPassed {
		t.Fatalf("bindings = %+v, want one kat_pass", bindings)
	}
	if bindings[0].Vectors != 105 || bindings[0].Executed != 105 {
		t.Fatalf("counts = %+v, want 105/105", bindings[0])
	}
	ev := strings.Join(providers[0].Algorithms[0].Evidence, ",")
	if !strings.Contains(ev, KATBackendOpenSSLEvpTest) || !strings.Contains(ev, "evppkey_ml_kem_encap_decap.txt") || !strings.Contains(ev, "kat-vectors:105") {
		t.Fatalf("evidence = %q, want backend, fixture and vector count", ev)
	}
}

func TestBindKATIgnoresSoftwareBackend(t *testing.T) {
	providers := testProvider("ML-KEM-768", "kem", "3.5.10", true, Usable)
	att := officialAttestation("ML-KEM-768", "kem")
	att.Backend = "circl-v1.6.5-acvp"

	bindings := BindKAT(providers, []KATAttestation{att})

	if got := providers[0].Algorithms[0].State; got != Usable {
		t.Fatalf("state = %q, want unchanged %q", got, Usable)
	}
	if len(bindings) != 1 || bindings[0].State != KATIgnored {
		t.Fatalf("bindings = %+v, want kat_ignored", bindings)
	}
	if !strings.Contains(bindings[0].Reason, "circl-v1.6.5-acvp") {
		t.Fatalf("reason = %q, want the offending backend named", bindings[0].Reason)
	}
}

func TestBindKATFailsClosedOnBadEvidence(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*KATAttestation)
		reason string
	}{
		{"zero executed", func(a *KATAttestation) { a.Executed = 0 }, "no executed"},
		{"failed vectors", func(a *KATAttestation) { a.Failed = 3 }, "3 official vector failures"},
		{"zero vectors", func(a *KATAttestation) { a.Vectors = 0 }, "no official vectors"},
		{"unverified input", func(a *KATAttestation) { a.SourceVerified = false }, "checksums"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			providers := testProvider("ML-DSA-65", "signature", "3.5.10", true, Usable)
			att := officialAttestation("ML-DSA-65", "signature")
			tc.mutate(&att)

			bindings := BindKAT(providers, []KATAttestation{att})

			if got := providers[0].Algorithms[0].State; got != KATFailed {
				t.Fatalf("state = %q, want %q", got, KATFailed)
			}
			if len(bindings) != 1 || bindings[0].State != KATFailed {
				t.Fatalf("bindings = %+v, want kat_fail", bindings)
			}
			if !strings.Contains(bindings[0].Reason, tc.reason) {
				t.Fatalf("reason = %q, want substring %q", bindings[0].Reason, tc.reason)
			}
		})
	}
}

func TestBindKATRequiresUsableStateBeforePromotion(t *testing.T) {
	providers := testProvider("ML-KEM-512", "kem", "3.5.10", true, Advertised)

	bindings := BindKAT(providers, []KATAttestation{officialAttestation("ML-KEM-512", "kem")})

	if got := providers[0].Algorithms[0].State; got != Advertised {
		t.Fatalf("state = %q, want unchanged %q", got, Advertised)
	}
	if len(bindings) != 1 || bindings[0].State != KATIgnored {
		t.Fatalf("bindings = %+v, want kat_ignored", bindings)
	}
	if !strings.Contains(bindings[0].Reason, "usable") {
		t.Fatalf("reason = %q, want the missing precondition named", bindings[0].Reason)
	}
}

func TestBindKATVersionMismatchIsIgnored(t *testing.T) {
	providers := testProvider("ML-KEM-1024", "kem", "3.5.10", true, Usable)
	att := officialAttestation("ML-KEM-1024", "kem")
	att.BackendVersion = "3.4.0"

	bindings := BindKAT(providers, []KATAttestation{att})

	if got := providers[0].Algorithms[0].State; got != Usable {
		t.Fatalf("state = %q, want unchanged %q", got, Usable)
	}
	if bindings[0].State != KATIgnored || !strings.Contains(bindings[0].Reason, "3.4.0") {
		t.Fatalf("binding = %+v, want ignored with both versions named", bindings[0])
	}
}

func TestBindKATDoesNotCrossParameterSets(t *testing.T) {
	providers := []Provider{{
		Name: "default", Version: "3.5.10", Active: true,
		Algorithms: []Algorithm{
			{Name: "ML-KEM-512", CanonicalName: "ML-KEM-512", Kind: "kem", Provider: "default", State: Usable},
			{Name: "ML-KEM-768", CanonicalName: "ML-KEM-768", Kind: "kem", Provider: "default", State: Usable},
		},
	}}

	bindings := BindKAT(providers, []KATAttestation{officialAttestation("ML-KEM-512", "kem")})

	if providers[0].Algorithms[0].State != KATPassed {
		t.Fatalf("ML-KEM-512 = %q, want kat_pass", providers[0].Algorithms[0].State)
	}
	if providers[0].Algorithms[1].State != Usable {
		t.Fatalf("ML-KEM-768 = %q, want untouched usable", providers[0].Algorithms[1].State)
	}
	if len(bindings) != 1 || bindings[0].ParameterSet != "ML-KEM-512" {
		t.Fatalf("bindings = %+v, want only ML-KEM-512", bindings)
	}
}

func TestBindKATFailureDominatesPass(t *testing.T) {
	providers := testProvider("ML-DSA-87", "signature", "3.5.10", true, Usable)
	pass := officialAttestation("ML-DSA-87", "signature")
	fail := officialAttestation("ML-DSA-87", "signature")
	fail.Fixture = "/src/test/recipes/30-test_evp_data/evppkey_ml_dsa_sigver.txt"
	fail.Failed = 1

	bindings := BindKAT(providers, []KATAttestation{pass, fail})

	if got := providers[0].Algorithms[0].State; got != KATFailed {
		t.Fatalf("state = %q, want %q because a failing official job dominates", got, KATFailed)
	}
	if len(bindings) != 1 || bindings[0].State != KATFailed {
		t.Fatalf("bindings = %+v, want single kat_fail", bindings)
	}
}

func TestBindKATNeverDowngradesExistingPass(t *testing.T) {
	providers := testProvider("ML-KEM-768", "kem", "3.5.10", true, KATPassed)
	att := officialAttestation("ML-KEM-768", "kem")
	att.Backend = "circl-v1.6.5-acvp"

	bindings := BindKAT(providers, []KATAttestation{att})

	if got := providers[0].Algorithms[0].State; got != KATPassed {
		t.Fatalf("state = %q, want preserved %q", got, KATPassed)
	}
	if bindings[0].State != KATIgnored {
		t.Fatalf("binding = %+v, want kat_ignored", bindings[0])
	}
}

func TestBindKATIgnoresInactiveProvider(t *testing.T) {
	providers := testProvider("ML-KEM-768", "kem", "3.5.10", false, Usable)

	bindings := BindKAT(providers, []KATAttestation{officialAttestation("ML-KEM-768", "kem")})

	if got := providers[0].Algorithms[0].State; got != Usable {
		t.Fatalf("state = %q, want unchanged %q", got, Usable)
	}
	if len(bindings) != 1 || bindings[0].State != KATIgnored || !strings.Contains(bindings[0].Reason, "active provider") {
		t.Fatalf("bindings = %+v, want ignored for lacking an active provider", bindings)
	}
}

func TestBindKATRejectsKindMismatch(t *testing.T) {
	providers := testProvider("ML-DSA-44", "signature", "3.5.10", true, Usable)
	att := officialAttestation("ML-DSA-44", "kem")

	bindings := BindKAT(providers, []KATAttestation{att})

	if got := providers[0].Algorithms[0].State; got != Usable {
		t.Fatalf("state = %q, want unchanged %q", got, Usable)
	}
	if bindings[0].State != KATIgnored || !strings.Contains(bindings[0].Reason, "does not match") {
		t.Fatalf("binding = %+v, want kind mismatch ignored", bindings[0])
	}
}

func TestBindKATRejectsUnregisteredParameterSet(t *testing.T) {
	providers := testProvider("Kyber768", "kem", "3.5.10", true, Usable)
	att := officialAttestation("Kyber768", "kem")

	bindings := BindKAT(providers, []KATAttestation{att})

	if bindings[0].State != KATIgnored || !strings.Contains(bindings[0].Reason, "registered") {
		t.Fatalf("binding = %+v, want unregistered name ignored", bindings[0])
	}
}

func TestBindKATSortsBindingsDeterministically(t *testing.T) {
	providers := []Provider{{
		Name: "default", Version: "3.5.10", Active: true,
		Algorithms: []Algorithm{
			{Name: "ML-KEM-768", CanonicalName: "ML-KEM-768", Kind: "kem", Provider: "default", State: Usable},
			{Name: "ML-DSA-44", CanonicalName: "ML-DSA-44", Kind: "signature", Provider: "default", State: Usable},
		},
	}}
	atts := []KATAttestation{
		officialAttestation("ML-KEM-768", "kem"),
		officialAttestation("ML-DSA-44", "signature"),
	}

	bindings := BindKAT(providers, atts)

	if len(bindings) != 2 || bindings[0].ParameterSet != "ML-DSA-44" || bindings[1].ParameterSet != "ML-KEM-768" {
		t.Fatalf("bindings = %+v, want sorted by parameter set", bindings)
	}
}

func TestCoverageFromFixtureText(t *testing.T) {
	text := "# ML-KEM-512 and ML-KEM-768 vectors\n- ML-DSA-44, Kyber768 ignored\n  MLKEM1024 alias ignored\n"
	got := CoverageFromFixtureText(text)
	want := []string{"ML-DSA-44", "ML-KEM-512", "ML-KEM-768"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("coverage = %v, want %v", got, want)
	}
}

func TestCoverageFromFixtureTextIgnoresAliases(t *testing.T) {
	for _, text := range []string{"", "MLKEM768 Kyber768 dilithium5", "no pqc names here"} {
		if got := CoverageFromFixtureText(text); len(got) != 0 {
			t.Fatalf("coverage(%q) = %v, want none", text, got)
		}
	}
}

func TestBindKATFailsOnNonPassedRunnerStatus(t *testing.T) {
	providers := testProvider("ML-KEM-768", "kem", "3.5.10", true, Usable)
	att := officialAttestation("ML-KEM-768", "kem")
	att.RunnerStatus = "timed_out"

	bindings := BindKAT(providers, []KATAttestation{att})

	if got := providers[0].Algorithms[0].State; got != KATFailed {
		t.Fatalf("state = %q, want %q for a runner that did not complete", got, KATFailed)
	}
	if bindings[0].State != KATFailed || !strings.Contains(bindings[0].Reason, "timed_out") {
		t.Fatalf("binding = %+v, want kat_fail naming the runner status", bindings[0])
	}
}

func TestBindKATAcceptsExplicitPassedStatus(t *testing.T) {
	providers := testProvider("ML-DSA-65", "signature", "3.5.10", true, Usable)
	att := officialAttestation("ML-DSA-65", "signature")
	att.RunnerStatus = "passed"

	bindings := BindKAT(providers, []KATAttestation{att})

	if bindings[0].State != KATPassed {
		t.Fatalf("binding = %+v, want kat_pass", bindings[0])
	}
}
