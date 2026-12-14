// Command dn42ctl is the operator CLI for the dn42 autopeer control plane.
package main

import (
	"fmt"
	"os"

	"dn42-autopeer/internal/version"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "version", "-version", "--version":
		_, _ = fmt.Fprintln(os.Stdout, version.String())
	case "facts":
		os.Exit(runFacts(os.Args[2:], os.Stdout, os.Stderr))
	case "help", "-h", "--help":
		usage()
	default:
		_, _ = fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	_, _ = fmt.Fprint(os.Stderr, `usage: dn42ctl <command> [arguments]

commands:
  version         print version information (-version also works)
  facts dump      parse a registry snapshot and print facts as JSON
  help            show this text
`)
}
