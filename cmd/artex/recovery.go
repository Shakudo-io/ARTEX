package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/lifecycle"
)

// runPanelRecovery is the ARTEX_START_DRAINED entrypoint. The Job creator scales
// the panel to zero and waits for every panel Pod to terminate before attesting
// termination. This process has DB credentials and a writable control directory,
// but no Kubernetes RBAC, runner access, web listener or application startup.
// Preparation leaves cleanup-pending. After a reaper has awaited resource
// deletion, the creator invokes completion using the SAME recovery Job key.
func runPanelRecovery(ctx context.Context, dataDir string, stderr io.Writer) int {
	key := os.Getenv("ARTEX_JOB_NAME") + "/" + os.Getenv("ARTEX_JOB_UID")
	if os.Getenv("ARTEX_JOB_NAME") == "" || os.Getenv("ARTEX_JOB_UID") == "" || os.Getenv("ARTEX_PANEL_TERMINATED") != "true" || os.Getenv("ARTEX_NO_ACTIVE_JOBS") != "true" {
		fmt.Fprintln(stderr, "recovery requires Job identity, confirmed panel termination and no active resume/reaper Jobs")
		return 2
	}
	dsn, _, err := config.PostgresDSN()
	if err != nil {
		fmt.Fprintln(stderr, "recovery database configuration required")
		return 1
	}
	// sql.Open only: never db.Open, migrations, schema creation or seeders.
	pg, err := sql.Open("pgx", dsn)
	if err != nil {
		fmt.Fprintln(stderr, "recovery database unavailable")
		return 1
	}
	defer pg.Close()
	pg.SetMaxOpenConns(2)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	store := &lifecycle.Store{DB: pg, ReceiptPath: filepath.Join(dataDir, "control", "drain-receipt.json")}
	if err = store.RequireSchema(ctx); err != nil {
		fmt.Fprintln(stderr, "recovery requires existing lifecycle schema and record; migrations skipped")
		return 1
	}
	q := lifecycle.Request{Key: key, PanelTerminated: true, NoActiveJob: true, Takeover: os.Getenv("ARTEX_DRAIN_TAKEOVER") == "true"}
	op := lifecycle.Recover
	if os.Getenv("ARTEX_RECOVERY_CLEANUP_COMPLETE") == "true" {
		var receipt lifecycle.Receipt
		raw, e := os.ReadFile(store.ReceiptPath)
		if e != nil || json.Unmarshal(raw, &receipt) != nil || receipt.Key != key || !receipt.Recovery || (receipt.State != lifecycle.Draining && receipt.State != lifecycle.Drained) {
			fmt.Fprintln(stderr, "recovery completion requires its committed receipt")
			return 1
		}
		q.Generation = receipt.Generation
		q.Takeover = false
		q.CleanupComplete = true
		op = lifecycle.RecoverComplete
	}
	result, err := store.Apply(ctx, op, q, nil)
	if err != nil {
		fmt.Fprintln(stderr, "recovery failed closed; no cleanup authorized")
		return 1
	}
	if !recoveryStepSucceeded(result) {
		fmt.Fprintln(stderr, "recovery did not reach drained or cleanup-pending")
		return 1
	}
	return 0
}

func recoveryStepSucceeded(result lifecycle.Result) bool {
	if result.State == lifecycle.Drained {
		return true
	}
	// Recovery preparation has succeeded when it leaves cleanup-pending. The
	// reaper and recovery-complete steps finish the drain.
	return result.State == lifecycle.Draining && result.Result == "cleanup-pending"
}
