package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Chen100E/zcrypt-s390x/pkg/pqc"
)

// runPreflight executes the preflight subcommand entry point and returns
// stdout, stderr and the exit code the os.Exit path produced.
func runPreflight(t *testing.T, args []string) (string, string, int) {
	t.Helper()
	var stdout, stderr strings.Builder
	code := runPreflightCommand(args, &stdout, &stderr)
	return stdout.String(), stderr.String(), code
}

func evidencePath(t *testing.T, rel string) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	abs := filepath.Join(root, rel)
	if _, err := os.Stat(abs); err != nil {
		t.Fatalf("committed evidence missing: %v", err)
	}
	return abs
}

func decodeInventory(t *testing.T, path string) pqc.Inventory {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read evidence: %v", err)
	}
	var inv pqc.Inventory
	if err := json.Unmarshal(data, &inv); err != nil {
		t.Fatalf("decode evidence: %v", err)
	}
	return inv
}

// RED acceptance 1: the 4.1.1 evidence projects a full 18-row decision table
// with the recorded strongest states per path, entirely from the file.
func TestPreflightCommandRealEvidence411(t *testing.T) {
	path := evidencePath(t, filepath.Join("docs", "evidence", "native-provider", "kat-binding-openssl-4.1.1.json"))

	out, errOut, code := runPreflight(t, []string{"-inventory", path, "-json"})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, errOut)
	}
	var view pqc.PreflightView
	if err := json.Unmarshal([]byte(out), &view); err != nil {
		t.Fatalf("stdout is not a PreflightView: %v", err)
	}
	if len(view.Rows) != 18 {
		t.Fatalf("rows = %d, want 18 (6 ML + 12 SLH)", len(view.Rows))
	}
	ml, slh := 0, 0
	for _, row := range view.Rows {
		if row.ProviderPath == nil || row.TokenPath == nil {
			t.Fatalf("row %s: nil path cell", row.ParameterSet)
		}
		if strings.HasPrefix(row.ParameterSet, "ML-") {
			ml++
			if row.ProviderPath.State != pqc.KATPassed {
				t.Errorf("%s provider state = %s, want kat_pass", row.ParameterSet, row.ProviderPath.State)
			}
		} else if strings.HasPrefix(row.ParameterSet, "SLH-") {
			slh++
			if row.ProviderPath.State != pqc.Advertised {
				t.Errorf("%s provider state = %s, want advertised", row.ParameterSet, row.ProviderPath.State)
			}
		}
		if row.TokenPath.State != pqc.Unavailable {
			t.Errorf("%s token state = %s, want unavailable (evidence records not_enumerated)", row.ParameterSet, row.TokenPath.State)
		}
		if row.HardwareBound {
			t.Errorf("%s hardware_bound = true, want false", row.ParameterSet)
		}
	}
	if ml != 6 || slh != 12 {
		t.Fatalf("ml=%d slh=%d, want 6/12", ml, slh)
	}
}

// RED acceptance 2: the negative-control evidence fails closed everywhere.
func TestPreflightCommandNegativeControl302(t *testing.T) {
	path := evidencePath(t, filepath.Join("docs", "evidence", "native-provider", "system-openssl-3.0.2.json"))

	out, _, code := runPreflight(t, []string{"-inventory", path, "-json"})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	var view pqc.PreflightView
	if err := json.Unmarshal([]byte(out), &view); err != nil {
		t.Fatalf("stdout is not a PreflightView: %v", err)
	}
	if len(view.Rows) != 18 {
		t.Fatalf("rows = %d, want 18", len(view.Rows))
	}
	for _, row := range view.Rows {
		if row.ProviderPath.State != pqc.Unavailable {
			t.Errorf("%s provider state = %s, want unavailable", row.ParameterSet, row.ProviderPath.State)
		}
	}
}

// RED acceptance 3: usage error contract.
func TestPreflightCommandUsageErrors(t *testing.T) {
	_, _, code := runPreflight(t, nil)
	if code != 2 {
		t.Errorf("no-args exit = %d, want 2", code)
	}
	_, _, code = runPreflight(t, []string{"-inventory", "/nonexistent.json"})
	if code != 2 {
		t.Errorf("missing-file exit = %d, want 2", code)
	}
	_, _, code = runPreflight(t, []string{"-inventory", evidencePath(t, filepath.Join("docs", "evidence", "native-provider", "kat-binding-openssl-4.1.1.json")), "-probe"})
	if code != 2 {
		t.Errorf("mutually-exclusive exit = %d, want 2", code)
	}
}

// RED acceptance 4: exit codes are stable regardless of the migration
// conclusion: an all-unavailable table is still exit 0 (already covered by
// acceptance 2), and exit code 1 is reserved for undecodable inventory JSON.
func TestPreflightCommandBadJSON(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(p, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, code := runPreflight(t, []string{"-inventory", p})
	if code != 2 {
		t.Errorf("bad-json exit = %d, want 2", code)
	}
}

// The command must reuse the exact committed library semantics, so a unit
// call path and the CLI output must agree row-for-row.
func TestPreflightCommandMatchesLibraryView(t *testing.T) {
	path := evidencePath(t, filepath.Join("docs", "evidence", "native-provider", "kat-binding-openssl-4.1.1.json"))
	inv := decodeInventory(t, path)

	out, _, code := runPreflight(t, []string{"-inventory", path, "-json"})
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	var cli pqc.PreflightView
	if err := json.Unmarshal([]byte(out), &cli); err != nil {
		t.Fatal(err)
	}
	lib := pqc.BuildPreflightView(inv, pqc.PKCS11Capability{}, nil)
	if len(lib.Rows) != len(cli.Rows) {
		t.Fatalf("row count mismatch: lib=%d cli=%d", len(lib.Rows), len(cli.Rows))
	}
	for i := range lib.Rows {
		if lib.Rows[i].ParameterSet != cli.Rows[i].ParameterSet ||
			lib.Rows[i].ProviderPath.State != cli.Rows[i].ProviderPath.State ||
			lib.Rows[i].TokenPath.State != cli.Rows[i].TokenPath.State {
			t.Errorf("row %d disagrees with library view", i)
		}
	}
}

// RED acceptance 5: text mode renders the operator-readable decision table.
func TestPreflightCommandTextTable(t *testing.T) {
	path := evidencePath(t, filepath.Join("docs", "evidence", "native-provider", "kat-binding-openssl-4.1.1.json"))
	out, _, code := runPreflight(t, []string{"-inventory", path})
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(out, "ML-KEM-512") || !strings.Contains(out, "SLH-DSA-SHA2-128s") {
		t.Fatalf("text table missing parameter sets:\n%s", out)
	}
	if strings.Count(out, "kat_pass") < 6 {
		t.Errorf("text table kat_pass rows < 6:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "SLH-DSA-SHA2-128s") {
			if !strings.Contains(line, "advertised") || !strings.Contains(line, "unavailable") {
				t.Errorf("SLH row not advertised/unavailable: %q", line)
			}
		}
		if strings.HasPrefix(line, "ML-KEM-768") {
			if !strings.Contains(line, "kat_pass") || !strings.Contains(line, "unavailable") {
				t.Errorf("ML-KEM-768 row not kat_pass/unavailable: %q", line)
			}
		}
	}
}

// The -probe path must reuse the existing collection entry point, so the
// collected inventory shape is identical to what `pqc-capability` emits.
func TestPreflightProbeUsesExistingCollector(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "pqc-capability", "main.go"))
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	if !strings.Contains(string(src), "func collectInventory(") {
		t.Fatalf("main.go must expose collectInventory() for the -probe path")
	}
}

// The -token-kat flag must accept the repository's real recorded evidence:
// the openCryptoki binding envelope captured on 2026-12-14. These tests read
// the committed files directly, so a fixture that drifts from real evidence
// fails here rather than in production.
func TestPreflightTokenKATAcceptsRecordedEnvelope(t *testing.T) {
	invPath := evidencePath(t, filepath.Join("docs", "evidence", "native-provider", "pkcs11-softtoken-enumeration-20261213.json"))
	katPath := evidencePath(t, filepath.Join("pkg", "pqc", "testdata", "ci17-pkcs11-kat-2026-12-14.json"))

	out, errOut, code := runPreflight(t, []string{"-inventory", invPath, "-token-kat", katPath, "-json"})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, errOut)
	}
	var view pqc.PreflightView
	if err := json.Unmarshal([]byte(out), &view); err != nil {
		t.Fatalf("stdout is not a PreflightView: %v", err)
	}
	if len(view.Rows) != 18 {
		t.Fatalf("rows = %d, want 18", len(view.Rows))
	}
	kem, dsa := 0, 0
	for _, row := range view.Rows {
		if row.TokenPath == nil {
			t.Fatalf("row %s: nil token path", row.ParameterSet)
		}
		switch row.ParameterSet {
		case "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024":
			kem++
			if row.TokenPath.State != pqc.KATPassed {
				t.Errorf("%s token state = %s, want kat_pass from the recorded envelope (reason %q)",
					row.ParameterSet, row.TokenPath.State, row.TokenPath.Reason)
			}
		case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
			dsa++
			if row.TokenPath.State != pqc.KATPassed {
				t.Errorf("%s token state = %s, want kat_pass from the recorded envelope", row.ParameterSet, row.TokenPath.State)
			}
		default:
			// SLH-DSA rows: CKM_SLH_DSA is not enumerated on this token.
			if row.TokenPath.State != pqc.Unavailable {
				t.Errorf("%s token state = %s, want unavailable (CKM_SLH_DSA not enumerated)", row.ParameterSet, row.TokenPath.State)
			}
		}
	}
	if kem != 3 || dsa != 3 {
		t.Fatalf("kem=%d dsa=%d, want 3/3", kem, dsa)
	}
}

// The binding must be evaluated against the PKCS#11 capability of the same
// inventory run: an inventory whose token layer was not enumerated cannot
// borrow the envelope's kat_pass.
func TestPreflightTokenKATRequiresSameRunEnumeration(t *testing.T) {
	invPath := evidencePath(t, filepath.Join("docs", "evidence", "native-provider", "kat-binding-openssl-4.1.1.json"))
	katPath := evidencePath(t, filepath.Join("pkg", "pqc", "testdata", "ci17-pkcs11-kat-2026-12-14.json"))

	out, _, code := runPreflight(t, []string{"-inventory", invPath, "-token-kat", katPath, "-json"})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	var view pqc.PreflightView
	if err := json.Unmarshal([]byte(out), &view); err != nil {
		t.Fatal(err)
	}
	for _, row := range view.Rows {
		if row.TokenPath.State != pqc.Unavailable {
			t.Errorf("%s token state = %s, want unavailable: the 4.1.1 inventory records pkcs11 not_enumerated and must not borrow another run's KAT",
				row.ParameterSet, row.TokenPath.State)
		}
	}
}

// The bare-array form stays decodable for backward compatibility.
func TestPreflightTokenKATAcceptsBareBindingArray(t *testing.T) {
	dir := t.TempDir()
	arr := []pqc.PKCS11KATBinding{{
		Mechanism: "CKM_ML_KEM",
		State:     pqc.KATPassed,
		Backend:   pqc.KATBackendOpenCryptokiTestcases,
		Executed:  90,
		Passed:    90,
	}}
	data, err := json.Marshal(arr)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "bare.json")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	invPath := evidencePath(t, filepath.Join("docs", "evidence", "native-provider", "pkcs11-softtoken-enumeration-20261213.json"))
	out, errOut, code := runPreflight(t, []string{"-inventory", invPath, "-token-kat", p, "-json"})
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stderr=%s", code, errOut)
	}
	var view pqc.PreflightView
	if err := json.Unmarshal([]byte(out), &view); err != nil {
		t.Fatal(err)
	}
	for _, row := range view.Rows {
		if row.ParameterSet == "ML-KEM-512" && row.TokenPath.State != pqc.KATPassed {
			t.Errorf("ML-KEM-512 token state = %s, want kat_pass via bare-array compatibility", row.TokenPath.State)
		}
	}
}

// Malformed token-KAT input fails closed with the usage exit code.
func TestPreflightTokenKATBadJSONFailsClosed(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(p, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	invPath := evidencePath(t, filepath.Join("docs", "evidence", "native-provider", "pkcs11-softtoken-enumeration-20261213.json"))
	_, _, code := runPreflight(t, []string{"-inventory", invPath, "-token-kat", p})
	if code != 2 {
		t.Errorf("bad token-kat JSON exit = %d, want 2", code)
	}
}

// The recorded envelope names its runtime at the top level (token.openssl_version);
// the preflight view must carry it into every ML token kat_pass reason, so the
// migration decision shows the OpenSSL 3.5+/OQS prerequisite the conclusion
// has instead of presenting kat_pass as unconditional.
func TestPreflightTokenKATEnvelopeCarriesRuntimePrerequisite(t *testing.T) {
	invPath := evidencePath(t, filepath.Join("docs", "evidence", "native-provider", "pkcs11-softtoken-enumeration-20261213.json"))
	katPath := evidencePath(t, filepath.Join("pkg", "pqc", "testdata", "ci17-pkcs11-kat-2026-12-14.json"))

	out, errOut, code := runPreflight(t, []string{"-inventory", invPath, "-token-kat", katPath, "-json"})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, errOut)
	}
	var view pqc.PreflightView
	if err := json.Unmarshal([]byte(out), &view); err != nil {
		t.Fatalf("stdout is not a PreflightView: %v", err)
	}
	ml := 0
	for _, row := range view.Rows {
		if !strings.HasPrefix(row.ParameterSet, "ML-") {
			continue
		}
		ml++
		if row.TokenPath.State != pqc.KATPassed {
			t.Errorf("%s token state = %s, want kat_pass (reason %q)", row.ParameterSet, row.TokenPath.State, row.TokenPath.Reason)
		}
		if !strings.Contains(row.TokenPath.Reason, "3.5.10") {
			t.Errorf("%s token reason %q lacks the recorded runtime openssl 3.5.10", row.ParameterSet, row.TokenPath.Reason)
		}
		if !strings.Contains(row.TokenPath.Reason, "OpenSSL 3.5+") {
			t.Errorf("%s token reason %q lacks the Soft-token OpenSSL 3.5+/OQS runtime prerequisite", row.ParameterSet, row.TokenPath.Reason)
		}
	}
	if ml != 6 {
		t.Fatalf("ML rows = %d, want 6", ml)
	}
}
