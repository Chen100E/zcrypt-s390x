package pqc

import (
	"strings"
	"testing"
)

// The preflight view's token-path reason must carry the binding's backend
// version qualification: the binding already knows the KAT conclusion is
// version-qualified (upstream #1002 is master-only), so a view that prints
// only the executed/passed counts hides the qualification the binding earned.
func TestPreflightTokenReasonCarriesVersionQualification(t *testing.T) {
	kat := []PKCS11KATBinding{
		{
			Mechanism: "CKM_ML_DSA", State: KATPassed,
			Backend:        KATBackendOpenCryptokiTestcases,
			BackendVersion: "opencryptoki-3.27.0",
			Executed:       177, Passed: 177,
		},
	}
	v := BuildPreflightView(preflightProviderFixture(), preflightTokenFixture(), kat)
	var found bool
	for _, r := range v.Rows {
		if r.ParameterSet == "ML-DSA-44" {
			found = true
			if !strings.Contains(r.TokenPath.Reason, "opencryptoki-3.27.0") {
				t.Errorf("ML-DSA-44 token reason %q lacks the backend version the binding carries", r.TokenPath.Reason)
			}
			if !strings.Contains(r.TokenPath.Reason, "#1002") {
				t.Errorf("ML-DSA-44 token reason %q lacks the upstream #1002 qualification", r.TokenPath.Reason)
			}
		}
	}
	if !found {
		t.Fatal("no ML-DSA-44 row in the view")
	}
}

// A binding without a version qualification keeps the count-only reason: the
// view never invents a version the evidence does not name.
func TestPreflightTokenReasonWithoutVersionStaysCountOnly(t *testing.T) {
	v := BuildPreflightView(preflightProviderFixture(), preflightTokenFixture(), preflightTokenKAT())
	for _, r := range v.Rows {
		switch r.ParameterSet {
		case "ML-DSA-44", "ML-KEM-512":
			if !strings.Contains(r.TokenPath.Reason, "executed=") {
				t.Errorf("%s token reason %q lost the executed counts", r.ParameterSet, r.TokenPath.Reason)
			}
			if strings.Contains(r.TokenPath.Reason, "#1002") || strings.Contains(r.TokenPath.Reason, "3.27") {
				t.Errorf("%s token reason %q invents a version qualification the binding does not carry", r.ParameterSet, r.TokenPath.Reason)
			}
		}
	}
}

// The decision-table token cell must carry the runtime prerequisite of the
// kat_pass conclusion, not only the library-version qualification: the
// recorded runtime is part of the condition under which the KAT conclusion
// holds on an operator'\”s host.
func TestPreflightTokenReasonCarriesRuntimePrerequisite(t *testing.T) {
	kat := []PKCS11KATBinding{
		{
			Mechanism: "CKM_ML_DSA", State: KATPassed,
			Backend: KATBackendOpenCryptokiTestcases, BackendVersion: "opencryptoki-3.27.0",
			RuntimeOpenSSL: "3.5.10", Executed: 177, Passed: 177,
		},
	}
	v := BuildPreflightView(preflightProviderFixture(), preflightTokenFixture(), kat)
	found := false
	for _, r := range v.Rows {
		if r.ParameterSet == "ML-DSA-44" {
			found = true
			if !strings.Contains(r.TokenPath.Reason, "3.5.10") ||
				!strings.Contains(r.TokenPath.Reason, "OpenSSL 3.5+") {
				t.Errorf("ML-DSA-44 token reason %q lacks the recorded runtime prerequisite", r.TokenPath.Reason)
			}
		}
	}
	if !found {
		t.Fatal("no ML-DSA-44 row in the view")
	}
}
