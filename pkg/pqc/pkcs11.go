package pqc

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// EnumerationState distinguishes an unattempted/failed query from a successful
// query returning zero mechanisms and a successful non-empty query.
type EnumerationState string

const (
	NotEnumerated   EnumerationState = "not_enumerated"
	EnumeratedEmpty EnumerationState = "enumerated_empty"
	EnumeratedList  EnumerationState = "enumerated_list"
)

type CommandObservation struct {
	Name     string `json:"name"`
	Command  string `json:"command"`
	Output   string `json:"output"`
	ExitCode int    `json:"exit_code"`
}

type PKCS11Capability struct {
	ModulePaths       []string         `json:"module_paths"`
	TokenPaths        []string         `json:"token_paths"`
	SlotCount         *int             `json:"slot_count"`
	EnumerationState  EnumerationState `json:"enumeration_state"`
	Mechanisms        []string         `json:"mechanisms"`
	EnumerationTool   string           `json:"enumeration_tool,omitempty"`
	UnavailableReason string           `json:"unavailable_reason,omitempty"`
}

type CEXCard struct {
	ID           string  `json:"id"`
	Type         string  `json:"type,omitempty"`
	Online       *bool   `json:"online"`
	RequestCount *uint64 `json:"request_count"`
}

type EP11Capability struct {
	DevicePath    string    `json:"device_path,omitempty"`
	DeviceMajor   *uint64   `json:"device_major"`
	DeviceMinor   *uint64   `json:"device_minor"`
	Cards         []CEXCard `json:"cards"`
	EP11Available bool      `json:"ep11_available"`
	Reason        string    `json:"reason"`
}

type PKCS11EP11Evidence struct {
	SchemaVersion string               `json:"schema_version"`
	CapturedAt    string               `json:"captured_at"`
	Host          string               `json:"host"`
	Arch          string               `json:"arch"`
	ToolVersions  map[string]string    `json:"tool_versions"`
	Observations  []CommandObservation `json:"observations"`
	PKCS11        PKCS11Capability     `json:"pkcs11"`
	EP11          EP11Capability       `json:"ep11"`
}

type evidenceCommand struct {
	name, command string
}

var baseEvidenceCommands = []evidenceCommand{
	{"dpkg", "dpkg -l | grep -Ei 'opencryptoki|pkcs11|p11'"},
	{"ldconfig", "ldconfig -p | grep -Ei 'opencryptoki|pkcs11|opncrypt|ep11'"},
	{"module_find", "find /usr /lib /opt /etc \\( -name 'libopencryptoki*' -o -name '*ep11*' \\) 2>/dev/null"},
	{"etc_opencryptoki", "ls -la /etc/opencryptoki 2>&1"},
	{"pkcsslotd", "systemctl status pkcsslotd --no-pager 2>&1"},
	{"var_opencryptoki", "ls -la /var/lib/opencryptoki 2>&1"},
	{"pkcs11_tool_mechanisms_attempt", "pkcs11-tool -M 2>&1"},
	{"p11tool_mechanisms_attempt", "p11tool --list-mechanisms 2>&1"},
	{"pkcsconf_mechanisms_attempt", "pkcsconf -m 2>&1"},
	{"pkcs11_tool_slots_attempt", "pkcs11-tool -L 2>&1"},
	{"z90crypt_ls", "ls -l /dev/z90crypt 2>&1"},
	{"z90crypt_numbers", "stat -c 'major=%t minor=%T type=%F' /dev/z90crypt 2>&1"},
	{"ap_bus", "ls -la /sys/bus/ap 2>&1"},
	{"ap_devices", "ls -la /sys/bus/ap/devices 2>&1"},
	{"ap_functions", "cat /sys/bus/ap/ap_functions 2>&1"},
	{"ap_cards", "for d in /sys/bus/ap/devices/card*; do [ -d \"$d\" ] || continue; printf 'card=%s\\n' \"${d##*/}\"; for a in type online request_count; do printf '%s=' \"$a\"; cat \"$d/$a\" 2>&1; done; done"},
	{"kernel_modules", "lsmod | grep -Ei 'ap|zcrypt|cex'"},
	{"proc_crypto", "cat /proc/crypto"},
	{"cex_tools", "for x in lszcrypt chzcrypt zkey icainfo ap_scan lscex; do printf '%s=' \"$x\"; command -v \"$x\" || printf 'not found\\n'; done"},
	{"lszcrypt", "lszcrypt 2>&1"},
	{"lszcrypt_bus", "lszcrypt -b 2>&1"},
}

func runObservation(ctx context.Context, c evidenceCommand) CommandObservation {
	cmd := exec.CommandContext(ctx, "sh", "-c", c.command)
	out, err := cmd.CombinedOutput()
	exitCode := 0
	if err != nil {
		exitCode = -1
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		}
	}
	return CommandObservation{Name: c.name, Command: c.command, Output: string(out), ExitCode: exitCode}
}

// CollectPKCS11EP11 records commands and their unmodified combined output, then
// derives conservative capability fields from those observations.
func CollectPKCS11EP11(ctx context.Context) PKCS11EP11Evidence {
	host, _ := os.Hostname()
	e := PKCS11EP11Evidence{
		SchemaVersion: "pkcs11-ep11-capability/v1",
		CapturedAt:    time.Now().UTC().Format(time.RFC3339),
		Host:          host,
		Arch:          runtime.GOARCH,
		ToolVersions:  map[string]string{},
	}
	for _, c := range baseEvidenceCommands {
		e.Observations = append(e.Observations, runObservation(ctx, c))
	}
	for _, tool := range []string{"pkcs11-tool", "p11tool", "pkcsconf"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			e.Observations = append(e.Observations, CommandObservation{Name: tool + "_path", Command: "command -v " + tool, Output: "", ExitCode: 1})
			continue
		}
		e.Observations = append(e.Observations, CommandObservation{Name: tool + "_path", Command: "command -v " + tool, Output: path + "\n", ExitCode: 0})
		var mechanismCommand, slotCommand string
		switch tool {
		case "pkcs11-tool":
			mechanismCommand, slotCommand = "pkcs11-tool -M", "pkcs11-tool -L"
		case "p11tool":
			mechanismCommand, slotCommand = "p11tool --list-mechanisms", "p11tool --list-tokens"
		default:
			mechanismCommand, slotCommand = "pkcsconf -m", "pkcsconf -t"
		}
		e.Observations = append(e.Observations, runObservation(ctx, evidenceCommand{"slots", slotCommand}))
		e.Observations = append(e.Observations, runObservation(ctx, evidenceCommand{"mechanisms", mechanismCommand}))
		break
	}
	e.ToolVersions["go"] = runtime.Version()
	e.ToolVersions["openssl"] = strings.TrimSpace(runObservation(ctx, evidenceCommand{"openssl_version", "openssl version 2>&1"}).Output)
	ParsePKCS11EP11(&e)
	return e
}

func observation(e *PKCS11EP11Evidence, name string) (CommandObservation, bool) {
	for _, o := range e.Observations {
		if o.Name == name {
			return o, true
		}
	}
	return CommandObservation{}, false
}

// ParsePKCS11EP11 derives structured fields from recorded raw observations. It
// is exported so checked-in live recordings can be regression tested.
func ParsePKCS11EP11(e *PKCS11EP11Evidence) {
	e.PKCS11 = PKCS11Capability{ModulePaths: []string{}, TokenPaths: []string{}, Mechanisms: []string{}, EnumerationState: NotEnumerated}
	if o, ok := observation(e, "module_find"); ok {
		for _, line := range strings.Split(o.Output, "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				e.PKCS11.ModulePaths = append(e.PKCS11.ModulePaths, line)
			}
		}
	}
	if o, ok := observation(e, "var_opencryptoki"); ok && o.ExitCode == 0 {
		e.PKCS11.TokenPaths = append(e.PKCS11.TokenPaths, "/var/lib/opencryptoki")
	}
	if o, ok := observation(e, "slots"); ok && o.ExitCode == 0 {
		count := parseSlotCount(o.Command, o.Output)
		e.PKCS11.SlotCount = &count
	}
	if o, ok := observation(e, "mechanisms"); ok {
		e.PKCS11.EnumerationTool = strings.Fields(o.Command)[0]
		if o.ExitCode != 0 {
			e.PKCS11.UnavailableReason = fmt.Sprintf("mechanism enumeration failed with exit %d", o.ExitCode)
		} else {
			mechanisms := parseMechanisms(o.Output)
			e.PKCS11.Mechanisms = mechanisms
			if len(mechanisms) == 0 {
				e.PKCS11.EnumerationState = EnumeratedEmpty
			} else {
				e.PKCS11.EnumerationState = EnumeratedList
			}
		}
	} else {
		e.PKCS11.UnavailableReason = "no pkcs11-tool, p11tool, or pkcsconf executable; mechanisms unavailable"
	}

	e.EP11 = EP11Capability{Cards: []CEXCard{}, Reason: "no online EP11 CEX card and enumerated PQC mechanism evidence"}
	if o, ok := observation(e, "z90crypt_numbers"); ok && o.ExitCode == 0 {
		e.EP11.DevicePath = "/dev/z90crypt"
		var maj, min uint64
		if _, err := fmt.Sscanf(o.Output, "major=%x minor=%x", &maj, &min); err == nil {
			e.EP11.DeviceMajor, e.EP11.DeviceMinor = &maj, &min
		}
	}
	if o, ok := observation(e, "ap_cards"); ok {
		e.EP11.Cards = parseCards(o.Output)
	}
	for _, c := range e.EP11.Cards {
		if c.Online != nil && *c.Online && strings.Contains(strings.ToUpper(c.Type), "EP11") && e.PKCS11.EnumerationState == EnumeratedList && hasPQCMechanism(e.PKCS11.Mechanisms) {
			e.EP11.EP11Available = true
			e.EP11.Reason = "online EP11 card and enumerated PQC mechanism evidence"
			break
		}
	}
}

func parseSlotCount(command, output string) int {
	prefix := "Slot "
	if strings.HasPrefix(command, "p11tool") {
		prefix = "Token "
	} else if strings.HasPrefix(command, "pkcsconf") {
		// pkcsconf -t lists tokens as "Token #N Info:" blocks.
		prefix = "Token #"
	}
	count := 0
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			count++
		}
	}
	return count
}

func parseMechanisms(output string) []string {
	seen := map[string]bool{}
	var out []string
	s := bufio.NewScanner(strings.NewReader(output))
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		for _, field := range strings.FieldsFunc(line, func(r rune) bool { return !(r == '_' || r == '-' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') }) {
			if strings.HasPrefix(field, "CKM_") && !seen[field] {
				seen[field] = true
				out = append(out, field)
			}
		}
	}
	sort.Strings(out)
	return out
}

func parseCards(output string) []CEXCard {
	cards := []CEXCard{}
	var current *CEXCard
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "card":
			cards = append(cards, CEXCard{ID: strings.TrimSpace(value)})
			current = &cards[len(cards)-1]
		case "type":
			if current != nil {
				current.Type = strings.TrimSpace(value)
			}
		case "online":
			if current != nil {
				v := strings.TrimSpace(value) == "1"
				current.Online = &v
			}
		case "request_count":
			if current != nil {
				if v, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64); err == nil {
					current.RequestCount = &v
				}
			}
		}
	}
	return cards
}

func hasPQCMechanism(mechanisms []string) bool {
	for _, m := range mechanisms {
		u := strings.ToUpper(m)
		if strings.Contains(u, "ML_KEM") || strings.Contains(u, "ML-KEM") || strings.Contains(u, "KYBER") || strings.Contains(u, "ML_DSA") || strings.Contains(u, "ML-DSA") || strings.Contains(u, "DILITHIUM") {
			return true
		}
	}
	return false
}

// RequirePKCS11PQC refuses a PQC request unless mechanism enumeration completed
// and the requested mechanism was actually listed.
func RequirePKCS11PQC(cap PKCS11Capability, requested string) error {
	if cap.EnumerationState == NotEnumerated {
		return fmt.Errorf("PKCS#11 PQC request rejected: mechanisms not enumerated: %s", cap.UnavailableReason)
	}
	for _, m := range cap.Mechanisms {
		if strings.EqualFold(m, requested) {
			return nil
		}
	}
	return fmt.Errorf("PKCS#11 PQC request rejected: mechanism %s not enumerated", requested)
}
