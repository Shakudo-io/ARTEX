package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// runCommand handles probes before backend construction. Credentials stay in the
// environment, never argv; diagnostics never include URLs or server responses.
func runCommand(ctx context.Context, args []string, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "drain" || args[0] == "resume") {
		return runLifecycle(ctx, args[0], stderr)
	}
	if len(args) != 1 || args[0] != "healthcheck" {
		fmt.Fprintln(stderr, "usage: artex-runner [healthcheck|drain|resume]")
		return 2
	}
	token := envOr(sandbox.EnvRunnerToken, "")
	if token == "" {
		token = envOr(sandbox.EnvResumeToken, "")
	}
	if token == "" {
		fmt.Fprintln(stderr, "runner healthcheck failed: a runner or resume token is required")
		return 1
	}
	// Default to this process's listener, rather than service discovery. Jobs can
	// set ARTEX_RUNNER_URL to the internal runner Service explicitly.
	baseURL := envOr(sandbox.EnvRunnerURL, "http://127.0.0.1:8789")
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	health, err := sandbox.NewClient(baseURL, token).Health(ctx)
	if err != nil || !health.OK || !health.Docker {
		fmt.Fprintln(stderr, "runner healthcheck failed: authenticated runner/backend not ready")
		return 1
	}
	return 0
}
