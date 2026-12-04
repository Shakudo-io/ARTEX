package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Autumn-27/artex/lifecycle"
	"github.com/Autumn-27/artex/lifecyclejob"
	"github.com/Autumn-27/artex/sandbox"
)

func runLifecycle(ctx context.Context, command string, stderr io.Writer) int {
	// Downward-API inputs identify this Job, not its retry Pod.
	name, uid := os.Getenv("ARTEX_JOB_NAME"), os.Getenv("ARTEX_JOB_UID")
	if name == "" || uid == "" {
		fmt.Fprintln(stderr, "lifecycle Job name and UID required")
		return 2
	}
	token := os.Getenv(sandbox.EnvDrainToken)
	takeover := os.Getenv("ARTEX_DRAIN_TAKEOVER") == "true"
	if command == "resume" {
		token = os.Getenv(sandbox.EnvResumeToken)
		takeover = os.Getenv("ARTEX_RESUME_TAKEOVER") == "true"
	}
	if token == "" {
		fmt.Fprintln(stderr, "lifecycle token required")
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	j := lifecyclejob.Job{Key: name + "/" + uid, Takeover: takeover, NoActiveJob: os.Getenv("ARTEX_NO_ACTIVE_JOBS") == "true", Panel: lifecycle.NewJobClient(envOr("ARTEX_PANEL_CONTROL_URL", "http://artex-panel-control:8790"), token), Runner: sandbox.NewClient(envOr(sandbox.EnvRunnerURL, sandbox.DefaultRunnerURL), token)}
	var err error
	if command == "resume" {
		err = j.Resume(ctx)
	} else {
		state := os.Getenv("ARTEX_PANEL_STATE")
		if state != "running" && state != "zero-deactivated" && state != "removed" {
			fmt.Fprintln(stderr, "ARTEX_PANEL_STATE must be running, zero-deactivated or removed")
			return 2
		}
		// A running panel MUST be contacted even when an old receipt says drained.
		if state != "running" {
			var receipt lifecycle.Receipt
			raw, e := os.ReadFile(filepath.Join(envOr("ARTEX_CONTROL_DIR", "/app/data/control"), "drain-receipt.json"))
			if e != nil || json.Unmarshal(raw, &receipt) != nil || receipt.Generation <= 0 || (receipt.State != lifecycle.Drained && !(receipt.State == lifecycle.Draining && receipt.Recovery && receipt.CleanupPending)) {
				fmt.Fprintln(stderr, "panel unavailable: committed drain receipt required; run panel recovery")
				return 1
			}
			if receipt.State == lifecycle.Drained && !receipt.CleanupPending {
				return 0
			}
			// Recovery owns completion. The read-only reaper can clean a committed
			// pending generation, but cannot turn its receipt into a clean drain.
			reaper, e := sandbox.NewReaperFromEnv()
			if e != nil {
				err = e
			} else {
				err = reaper.Cleanup(ctx, func() error {
					latest, e := os.ReadFile(filepath.Join(envOr("ARTEX_CONTROL_DIR", "/app/data/control"), "drain-receipt.json"))
					if e != nil || string(latest) != string(raw) {
						return lifecycle.ErrConflict
					}
					return nil
				})
				// A successful pending cleanup is the expected reaper result. The
				// installer runs recovery-complete next to commit drained.
			}
		} else {
			reaper, e := sandbox.NewReaperFromEnv()
			if e != nil {
				err = e
			} else {
				err = j.Drain(ctx, reaper.Cleanup)
			}
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "lifecycle Job failed; state remains gated or cleanup-pending")
		return 1
	}
	return 0
}
