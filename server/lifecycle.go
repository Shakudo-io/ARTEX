package server

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"time"

	"github.com/Autumn-27/artex/lifecycle"
	"github.com/Autumn-27/artex/sandbox"
)

func (m *Manager) lifecycleStore() *lifecycle.Store {
	if m == nil || m.pg == nil {
		return nil
	}
	return &lifecycle.Store{DB: m.pg.DB}
}
func (m *Manager) withLifecycleActive(ctx context.Context, fn func() error) error {
	s := m.lifecycleStore()
	if s == nil {
		return fn()
	}
	// Lifecycle state is independent of request cancellation. A cancelled
	// request must not look like a drained panel.
	checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return s.WithActive(checkCtx, fn)
}
func (m *Manager) checkLifecycleActive(ctx context.Context) error {
	s := m.lifecycleStore()
	if s == nil {
		return nil
	}
	checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return s.CheckActive(checkCtx)
}

// NewLifecycleControlHandler is never mounted on Server.Handler (8787). Only
// reaper/resume Jobs may reach its separate internal listener on 8790.
func NewLifecycleControlHandler(m *Manager, dataDir, runnerURL, drainToken, resumeToken, execToken string) (http.Handler, error) {
	s := m.lifecycleStore()
	if s == nil {
		return nil, fmt.Errorf("lifecycle database required")
	}
	s.ReceiptPath = filepath.Join(dataDir, "control", "drain-receipt.json")
	return lifecycle.ControlHandler(s, drainToken, resumeToken, execToken, func(r *http.Request, op string, q lifecycle.Request, _ lifecycle.Record) error {
		drain := op == lifecycle.DrainComplete
		token := resumeToken
		if drain {
			token = drainToken
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		_, err := sandbox.NewClient(runnerURL, token).Gate(ctx, drain, sandbox.GateRequest{Key: q.Key, Generation: q.Generation, Check: true})
		return err
	})
}

// lifecycleSandboxClient checks the shared record even for execs from already
// running tasks after a restart. The runner has no PostgreSQL connection.
type lifecycleSandboxClient struct {
	SandboxClient
	m *Manager
}

func (c *lifecycleSandboxClient) Exec(ctx context.Context, id string, q sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	if err := c.m.checkLifecycleActive(ctx); err != nil {
		return sandbox.ExecResponse{}, fmt.Errorf("panel lifecycle blocks exec: %w", err)
	}
	return c.SandboxClient.Exec(ctx, id, q)
}
