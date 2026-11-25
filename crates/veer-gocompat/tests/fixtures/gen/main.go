// Command fixturegen writes the Go reference data that crates/veer-gocompat
// tests compare against byte for byte.
//
// Run it with the toolchain the daemon is built with (go.mod of the
// repository root), from this directory:
//
//	GOTOOLCHAIN=go1.26.11 go run . tables ../../../src/tables.rs
//	GOTOOLCHAIN=go1.26.11 go run . fixtures ..
//
// The fixtures are JSON-lines files; each line is one case with the Go
// output (or error text) for a given input, byte strings base64-encoded.
// Times use UTC, fixed zones and the tz_*.tzif zones copied from Go's
// zoneinfo.zip, so the host's local zone does not matter.
package main

import (
	"fmt"
	"os"
	"runtime"
)

func goVersion() string { return runtime.Version() }

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: fixturegen tables <out.rs> | fixtures <dir>")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "tables":
		err = writeTables(os.Args[2])
	case "fixtures":
		err = writeFixtures(os.Args[2])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
