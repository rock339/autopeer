// Command agent runs the router-side agent for the dn42 autopeer control
// plane.
//
// It is a thin alias for `autopeer agent`, kept so existing service units and
// scripts keep working.
package main

import (
	"context"
	"errors"
	"log/slog"
	"os"

	"dn42-autopeer/internal/cli"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := cli.RunAgent(os.Args[1:], logger); err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		logger.Error("agent exited", "err", err)
		os.Exit(1)
	}
}
