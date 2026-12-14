// Command autopeer is the single binary for the dn42 autopeer system: one
// artifact runs the control plane or the router agent.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"dn42-autopeer/internal/cli"
	"dn42-autopeer/internal/version"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	args := os.Args[1:]
	command := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		command = args[0]
		args = args[1:]
	}

	var err error
	switch command {
	case "serve", "control":
		err = cli.RunControl(args, logger)
	case "agent":
		err = cli.RunAgent(args, logger)
	case "version", "-version", "--version":
		_, _ = fmt.Fprintln(os.Stdout, version.String())
	case "help", "-h", "--help":
		_, _ = fmt.Fprint(os.Stdout, cli.Usage())
	default:
		err = fmt.Errorf("unknown command %q\n\n%s", command, cli.Usage())
	}

	if err == nil || errors.Is(err, context.Canceled) {
		return
	}
	logger.Error("autopeer exited", "command", command, "err", err)
	os.Exit(1)
}
