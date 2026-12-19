package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Chen100E/zcrypt-s390x/pkg/pqc"
)

// runPreflightCommand implements `zcrypt-preflight`/`pqc-capability preflight`:
// it turns a recorded capability Inventory into the per-parameter-set migration
// decision table (pkg/pqc.BuildPreflightView) without re-collecting anything.
//
// Input modes are mutually exclusive:
//   - -inventory <file>  audit an already-collected inventory JSON (the
//     default, evidence-only path: no openssl, no pkcs11, no new processes);
//   - -probe             collect a fresh inventory first (explicit opt-in).
//
// Exit codes: 0 on a produced table (the migration conclusion lives in the
// table, not the exit code), 2 on usage errors and unreadable/undecodable
// input, 1 on an internal write failure.
func runPreflightCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("preflight", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inventoryPath := fs.String("inventory", "", "audit this collected capability inventory JSON instead of probing")
	probe := fs.Bool("probe", false, "collect a fresh capability inventory first (explicit opt-in)")
	tokenKATPath := fs.String("token-kat", "", "optional JSON file with a PKCS#11 token KAT binding array")
	asJSON := fs.Bool("json", false, "emit the machine-readable PreflightView JSON instead of the text table")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "preflight: unexpected positional argument %q\n", fs.Arg(0))
		return 2
	}
	if *inventoryPath != "" && *probe {
		fmt.Fprintln(stderr, "preflight: -inventory and -probe are mutually exclusive")
		return 2
	}

	var inv pqc.Inventory
	switch {
	case *inventoryPath != "":
		data, err := os.ReadFile(*inventoryPath)
		if err != nil {
			fmt.Fprintf(stderr, "preflight: read inventory: %v\n", err)
			return 2
		}
		if err := json.Unmarshal(data, &inv); err != nil {
			fmt.Fprintf(stderr, "preflight: decode inventory: %v\n", err)
			return 2
		}
	case *probe:
		collected, err := collectInventory(true, 20*time.Second)
		if err != nil {
			fmt.Fprintf(stderr, "preflight: probe: %v\n", err)
			return 2
		}
		inv = *collected
	default:
		fs.Usage()
		return 2
	}

	var tokenKAT []pqc.PKCS11KATBinding
	if *tokenKATPath != "" {
		data, err := os.ReadFile(*tokenKATPath)
		if err != nil {
			fmt.Fprintf(stderr, "preflight: read token KAT: %v\n", err)
			return 2
		}
		if err := json.Unmarshal(data, &tokenKAT); err != nil {
			fmt.Fprintf(stderr, "preflight: decode token KAT: %v\n", err)
			return 2
		}
	}

	// The token capability must come from the same inventory run as the
	// provider evidence; an inventory without PKCS#11 evidence contributes an
	// empty capability, whose empty mechanism list reports every token row
	// honestly unavailable rather than inventing a mechanism.
	tokenCap := pqc.PKCS11Capability{}
	if inv.PKCS11 != nil {
		tokenCap = *inv.PKCS11
	}

	view := pqc.BuildPreflightView(inv, tokenCap, tokenKAT)

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(view); err != nil {
			fmt.Fprintf(stderr, "preflight: encode view: %v\n", err)
			return 1
		}
		return 0
	}
	printPreflightTable(view, stdout)
	return 0
}

// printPreflightTable renders the operator-readable decision table. Column
// order is parameter set, provider path, token path, hardware binding, so a
// row reads as the migration question it answers.
func printPreflightTable(view pqc.PreflightView, stdout io.Writer) {
	fmt.Fprintf(stdout, "PQC migration preflight: %s (%s)\n", view.Host, view.Arch)
	fmt.Fprintf(stdout, "%-20s %-14s %-14s %s\n", "PARAMETER SET", "OPENSSL PATH", "PKCS#11 PATH", "HW BOUND")
	for _, row := range view.Rows {
		hw := "false"
		if row.HardwareBound {
			hw = "true"
		}
		fmt.Fprintf(stdout, "%-20s %-14s %-14s %s\n",
			row.ParameterSet,
			strings.ToLower(string(row.ProviderPath.State)),
			strings.ToLower(string(row.TokenPath.State)),
			hw)
	}
}
