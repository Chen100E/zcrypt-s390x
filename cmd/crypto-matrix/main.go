package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/Chen100E/zcrypt-s390x/pkg/regression"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "run":
		run(os.Args[2:])
	case "verify":
		verify(os.Args[2:])
	default:
		usage()
	}
}

func run(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	planPath := fs.String("plan", "", "absolute path to JSON plan")
	_ = fs.Parse(args)
	if *planPath == "" {
		fatal("-plan is required")
	}
	plan, err := regression.LoadPlan(*planPath)
	if err != nil {
		fatal("load plan: %v", err)
	}
	result, runErr := regression.Run(context.Background(), plan)
	dir, writeErr := regression.WriteArtifacts(plan, result)
	if writeErr != nil {
		fatal("write artifacts: %v", writeErr)
	}
	summary := struct {
		RunID       string `json:"run_id"`
		ArtifactDir string `json:"artifact_dir"`
		Passed      bool   `json:"passed"`
	}{result.RunID, dir, runErr == nil}
	_ = json.NewEncoder(os.Stdout).Encode(summary)
	if runErr != nil {
		fmt.Fprintln(os.Stderr, runErr)
		os.Exit(1)
	}
}

func verify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	dir := fs.String("dir", "", "managed artifact directory")
	_ = fs.Parse(args)
	if *dir == "" {
		fatal("-dir is required")
	}
	if err := regression.VerifyArtifacts(*dir); err != nil {
		fatal("verification failed: %v", err)
	}
	fmt.Println("verified", *dir)
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(2)
}
func usage() {
	fmt.Fprintln(os.Stderr, "usage: crypto-matrix <run -plan FILE | verify -dir DIR>")
	os.Exit(2)
}
