package pqc

import (
	"encoding/json"
	"os"
	"testing"
)

func loadCI17Recording(t *testing.T) PKCS11EP11Evidence {
	t.Helper()
	data, err := os.ReadFile("testdata/ci17-pkcs11-ep11-2026-12-10.json")
	if err != nil {
		t.Fatal(err)
	}
	var got PKCS11EP11Evidence
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	ParsePKCS11EP11(&got)
	return got
}

func TestParseCI17RecordingIsUnavailable(t *testing.T) {
	got := loadCI17Recording(t)
	if got.Host != "linuxone" || got.Arch != "s390x" {
		t.Fatalf("recording identity = %s/%s", got.Host, got.Arch)
	}
	if got.PKCS11.EnumerationState != NotEnumerated {
		t.Fatalf("enumeration state = %q, want %q", got.PKCS11.EnumerationState, NotEnumerated)
	}
	if len(got.PKCS11.Mechanisms) != 0 || got.PKCS11.SlotCount != nil || got.PKCS11.UnavailableReason == "" {
		t.Fatalf("PKCS#11 capability = %#v", got.PKCS11)
	}
	if got.EP11.EP11Available || len(got.EP11.Cards) != 0 {
		t.Fatalf("EP11 capability = %#v", got.EP11)
	}
	if got.EP11.DeviceMajor == nil || *got.EP11.DeviceMajor != 10 || got.EP11.DeviceMinor == nil || *got.EP11.DeviceMinor != 120 {
		t.Fatalf("z90crypt numbers = %v/%v, want 10/120", got.EP11.DeviceMajor, got.EP11.DeviceMinor)
	}
}

func TestParseEnumerationThreeStates(t *testing.T) {
	for _, tc := range []struct {
		name         string
		observations []CommandObservation
		want         EnumerationState
		mechanisms   int
	}{
		{"not-enumerated", nil, NotEnumerated, 0},
		{"failed-enumeration", []CommandObservation{{Name: "mechanisms", Command: "pkcs11-tool -M", ExitCode: 1, Output: "No slots.\n"}}, NotEnumerated, 0},
		{"enumerated-empty", []CommandObservation{{Name: "mechanisms", Command: "pkcs11-tool -M", ExitCode: 0, Output: "No mechanisms found\n"}}, EnumeratedEmpty, 0},
		{"enumerated-list", []CommandObservation{{Name: "mechanisms", Command: "pkcs11-tool -M", ExitCode: 0, Output: "CKM_AES_GCM\nCKM_ML_KEM\n"}}, EnumeratedList, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := PKCS11EP11Evidence{Observations: tc.observations}
			ParsePKCS11EP11(&e)
			if e.PKCS11.EnumerationState != tc.want || len(e.PKCS11.Mechanisms) != tc.mechanisms {
				t.Fatalf("capability = %#v", e.PKCS11)
			}
		})
	}
}

func TestParseSlotCount(t *testing.T) {
	if got := parseSlotCount("pkcs11-tool -L", "Available slots:\nSlot 0 (0x1): token\nSlot 1 (0x2): token\n"); got != 2 {
		t.Fatalf("slot count = %d, want 2", got)
	}
}

func TestParseSlotCountPKCSConfTokenFormat(t *testing.T) {
	// pkcsconf -t prints one "Token #N Info:" block per token; the pkcsconf
	// branch must count those blocks instead of expecting "Slot #N".
	out := "Token #0 Info:\n\tDescription: Linux\nToken #3 Info:\n\tLabel: softtok\n"
	if got := parseSlotCount("pkcsconf -t", out); got != 2 {
		t.Fatalf("pkcsconf slot count = %d, want 2", got)
	}
}

func TestRequirePKCS11PQCFailClosed(t *testing.T) {
	for _, cap := range []PKCS11Capability{
		{EnumerationState: NotEnumerated, UnavailableReason: "tool unavailable"},
		{EnumerationState: EnumeratedEmpty, Mechanisms: []string{}},
		{EnumerationState: EnumeratedList, Mechanisms: []string{"CKM_AES_GCM"}},
	} {
		if err := RequirePKCS11PQC(cap, "CKM_ML_KEM"); err == nil {
			t.Fatalf("capability %#v accepted absent PQC mechanism", cap)
		}
	}
}

func TestRequirePKCS11PQCAcceptsExactEnumeratedMechanism(t *testing.T) {
	cap := PKCS11Capability{EnumerationState: EnumeratedList, Mechanisms: []string{"CKM_ML_KEM"}}
	if err := RequirePKCS11PQC(cap, "CKM_ML_KEM"); err != nil {
		t.Fatal(err)
	}
}
