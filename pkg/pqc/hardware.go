package pqc

import (
	"strconv"
	"strings"

	"github.com/Chen100E/zcrypt-s390x/pkg/cpacf"
)

// HardwareState is the hardware-binding verdict for one crypto layer. It is a
// separate vocabulary from the provider state because it answers a different
// question: not "is this algorithm available here" but "does this host execute
// it in silicon or in portable C".
type HardwareState string

const (
	// HardwareBound means a hardware-accelerator driver won kernel dispatch for
	// the layer, proven by the driver elected from /proc/crypto.
	HardwareBound HardwareState = "hardware_bound"
	// SoftwareOnly means the winning implementation is portable C.
	SoftwareOnly HardwareState = "software_only"
	// HardwareUnavailable means the hardware evidence could not be read at all
	// (no /proc/crypto, no matching registration). It is never a claim that the
	// host lacks hardware.
	HardwareUnavailable HardwareState = "unavailable"
)

// HardwareLayer records one measured layer and the evidence behind its verdict.
type HardwareLayer struct {
	Name          string        `json:"name"`
	Kind          string        `json:"kind,omitempty"`
	State         HardwareState `json:"state"`
	HardwareBound bool          `json:"hardware_bound"`
	// Accelerator names what won dispatch: "cpacf", "vector", or "software".
	Accelerator string `json:"accelerator,omitempty"`
	// Driver/Priority/Alternatives are the /proc/crypto election result, kept so
	// the claim can be re-read and re-checked without trusting this tool.
	Driver       string   `json:"kernel_driver,omitempty"`
	Priority     int      `json:"kernel_priority,omitempty"`
	Alternatives []string `json:"kernel_alternatives,omitempty"`
	Evidence     []string `json:"evidence,omitempty"`
	Reason       string   `json:"reason,omitempty"`
}

// HardwareEvidence is the inventory's hardware-binding section: the CPACF
// facility ladder, the kernel crypto dispatch election, and the per-layer
// verdicts for the primitives the tool measures and reports.
type HardwareEvidence struct {
	CPACF        cpacf.HardwareCapabilities `json:"cpacf"`
	KernelCrypto cpacf.KernelCryptoReport   `json:"kernel_crypto"`
	Classical    []HardwareLayer            `json:"classical"`
	PQC          []HardwareLayer            `json:"pqc"`
}

// pqcParameterSetOrder is the reporting order of the standard registry. It
// must stay identical to the names standardPQCKind accepts; a test enforces
// that so an alias (Kyber768, Dilithium3) can never enter the report.
var pqcParameterSetOrder = []string{
	"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
	"ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
}

// BuildHardwareEvidence projects the measured CPACF facilities and the kernel
// crypto dispatch election onto per-layer hardware verdicts.
//
// The classical verdict is taken from the winning driver only, never from the
// presence of a hardware driver somewhere in the alternatives list: a host can
// register aes-s390 and still dispatch to aes-generic. The input Hardware flag
// is deliberately ignored so a caller cannot hand-set the verdict.
//
// The PQC verdict is always software_only. z/Architecture defines no ML-KEM or
// ML-DSA instruction, so CPACF cannot accelerate these parameter sets and no
// amount of AES/SHA/ECC facility evidence may be read as PQC hardware support.
func BuildHardwareEvidence(caps cpacf.HardwareCapabilities, kernel cpacf.KernelCryptoReport) HardwareEvidence {
	hw := HardwareEvidence{CPACF: caps, KernelCrypto: kernel}

	for _, name := range cpacf.InterestingAlgorithms {
		layer := HardwareLayer{Name: name, State: HardwareUnavailable, Accelerator: "unavailable"}
		if !kernel.Available {
			layer.Reason = "kernel crypto dispatch unavailable: " + kernelError(kernel)
			layer.Evidence = []string{"/proc/crypto could not be read, so no hardware claim is made"}
			hw.Classical = append(hw.Classical, layer)
			continue
		}
		a, ok := kernel.Lookup(name)
		if !ok {
			layer.Reason = "algorithm is not registered in /proc/crypto on this kernel"
			layer.Evidence = []string{"/proc/crypto lists no entry for " + name}
			hw.Classical = append(hw.Classical, layer)
			continue
		}
		layer.Kind = a.Type
		layer.Driver = a.Driver
		layer.Priority = a.Priority
		layer.Alternatives = a.Alternatives
		layer.State, layer.Accelerator = classifyDriver(a.Driver)
		layer.HardwareBound = layer.State == HardwareBound
		layer.Evidence = []string{
			"/proc/crypto winning driver: " + a.Driver + " (priority " + strconv.Itoa(a.Priority) + ")",
		}
		if len(a.Alternatives) > 1 {
			layer.Evidence = append(layer.Evidence, "registered alternatives: "+joinDrivers(a.Alternatives))
		}
		if layer.HardwareBound {
			layer.Reason = layer.Accelerator + "-backed driver won dispatch"
		} else {
			layer.Reason = "winning driver " + a.Driver + " is not hardware-backed"
		}
		hw.Classical = append(hw.Classical, layer)
	}

	cpacfLine := "cpacf: max_msa_level=" + strconv.Itoa(caps.MaxMSALevel) +
		" has_aes=" + boolToken(caps.HasAES) +
		" has_sha3=" + boolToken(caps.HasSHA3) +
		" has_ecc=" + boolToken(caps.HasECC)
	kernelLine := "kernel_crypto: "
	if kernel.Available {
		kernelLine += strconv.Itoa(kernel.HardwareCount) + " hardware-dispatched of " +
			strconv.Itoa(kernel.TotalCount) + " registered algorithms"
	} else {
		kernelLine += "unavailable (" + kernelError(kernel) + ")"
	}

	const pqcReason = "CPACF implements AES, SHA-2/SHA-3, GHASH, PRNO and ECC (KDSA) only; " +
		"z/Architecture defines no ML-KEM or ML-DSA instruction, so provider and vector " +
		"evidence for this parameter set is software execution"
	for _, name := range pqcParameterSetOrder {
		kind, ok := standardPQCKind(name)
		if !ok {
			continue
		}
		hw.PQC = append(hw.PQC, HardwareLayer{
			Name:          name,
			Kind:          kind,
			State:         SoftwareOnly,
			HardwareBound: false,
			Accelerator:   "software",
			Evidence:      []string{cpacfLine, kernelLine},
			Reason:        pqcReason,
		})
	}
	return hw
}

// classifyDriver turns a kernel driver name into a hardware verdict. It mirrors
// the kernel's own naming convention: CPACF implementations carry "-s390",
// vector-facility helpers carry "-vx", everything else is portable C.
func classifyDriver(driver string) (HardwareState, string) {
	d := strings.ToLower(driver)
	if strings.Contains(d, "-s390") {
		return HardwareBound, "cpacf"
	}
	if strings.HasSuffix(d, "-vx") {
		return HardwareBound, "vector"
	}
	return SoftwareOnly, "software"
}

func joinDrivers(drivers []string) string {
	return strings.Join(drivers, ", ")
}

func boolToken(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func kernelError(kernel cpacf.KernelCryptoReport) string {
	if kernel.Error != "" {
		return kernel.Error
	}
	return "no kernel crypto report was produced"
}
