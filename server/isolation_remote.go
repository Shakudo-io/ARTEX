package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// CheckRemoteSandboxPosture checks required-mode startup without launching a
// local probe or relying on root. File tools use os.Root confinement; executable
// tools must use the runner, and unsupported local launches are refused at their
// shared boundaries. The task admission and lifecycle gates still run per task.
func CheckRemoteSandboxPosture(ctx context.Context, cfg sandbox.PanelConfig, client SandboxClient) (IsolationStatus, error) {
	fail := func(reason string) (IsolationStatus, error) {
		return IsolationStatus{}, fmt.Errorf("remote sandbox posture failed (fail-closed): %s", reason)
	}
	if cfg.Mode != sandbox.ModeRequired {
		return fail("ARTEX_SANDBOX=required is required")
	}
	if strings.TrimSpace(os.Getenv(AllowUnisolatedEnv)) != "" {
		return fail("unset ARTEX_ALLOW_UNISOLATED for remote sandbox mode")
	}
	if strings.TrimSpace(cfg.RunnerURL) == "" || strings.TrimSpace(cfg.RunnerToken) == "" || client == nil {
		return fail("ARTEX_RUNNER_URL, ARTEX_RUNNER_TOKEN and a runner client are required")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h, err := client.Health(ctx)
	if err != nil {
		// Health errors may contain a response body or malformed URL. Neither
		// belongs in startup logs, where it could disclose credentials.
		return fail("authenticated runner health check failed")
	}
	// Docker is the existing wire field for backend readiness, including Kubernetes.
	if !h.OK || !h.Docker {
		return fail("runner backend is not ready")
	}
	log.Print("[isolation] remote sandbox posture passed: executable tools require the runner; local file tools are confined to the run directory")
	return IsolationStatus{Mode: IsolationIsolated}, nil
}
