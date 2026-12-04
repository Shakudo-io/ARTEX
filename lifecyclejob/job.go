// Package lifecyclejob is the in-cluster Job transport. Dashboard and installer
// integrations only create and watch Jobs; they never use these clients.
package lifecyclejob

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Autumn-27/artex/lifecycle"
	"github.com/Autumn-27/artex/sandbox"
)

type Panel interface {
	Call(context.Context, string, lifecycle.Request) (lifecycle.Result, error)
}
type Runner interface {
	Health(context.Context) (sandbox.HealthResponse, error)
	Gate(context.Context, bool, sandbox.GateRequest) (sandbox.GateResponse, error)
}

type Job struct {
	Panel                 Panel
	Runner                Runner
	Key                   string
	Takeover, NoActiveJob bool
}

func (j Job) Resume(ctx context.Context) error {
	q := lifecycle.Request{Key: j.Key, Takeover: j.Takeover, NoActiveJob: j.NoActiveJob}
	prepared, err := j.Panel.Call(ctx, lifecycle.Prepare, q)
	if err != nil {
		return err
	}
	if prepared.Result == "already-active" && prepared.State == lifecycle.Active {
		return nil
	}
	if prepared.State != lifecycle.Resuming || prepared.Generation <= 0 || prepared.Key != j.Key {
		return errors.New("unexpected resume preparation")
	}
	// Only an actual resume needs the runner. Already-active first enable and
	// routine installs succeed without a runner call.
	h, err := j.Runner.Health(ctx)
	if err != nil || !h.OK || !h.Docker {
		return errors.New("runner health preflight failed")
	}
	if _, err = j.Runner.Gate(ctx, false, sandbox.GateRequest{Key: j.Key, Generation: prepared.Generation, Takeover: j.Takeover, NoActiveJob: j.NoActiveJob}); err != nil {
		return err
	}
	_, err = j.Panel.Call(ctx, lifecycle.ResumeComplete, lifecycle.Request{Key: j.Key, Generation: prepared.Generation})
	return err
}

func (j Job) Drain(ctx context.Context, cleanup func(context.Context, func() error) error) error {
	q := lifecycle.Request{Key: j.Key, Takeover: j.Takeover, NoActiveJob: j.NoActiveJob}
	prepared, err := j.Panel.Call(ctx, lifecycle.Drain, q)
	if err != nil {
		return err
	}
	if prepared.Generation <= 0 || prepared.Key != j.Key || (prepared.State != lifecycle.Draining && prepared.State != lifecycle.Drained) {
		return errors.New("unexpected drain preparation")
	}
	checkpoint := lifecycle.Request{Key: j.Key, Generation: prepared.Generation, Check: true}
	current, err := j.Panel.Call(ctx, lifecycle.Drain, checkpoint)
	if err != nil {
		return err
	}
	// A retry after successful completion never deletes again. The recorded
	// prepare response alone cannot distinguish draining from drained.
	if current.State == lifecycle.Drained {
		return nil
	}
	if current.State != lifecycle.Draining {
		return lifecycle.ErrConflict
	}
	gate := sandbox.GateRequest{Key: j.Key, Generation: prepared.Generation}
	for {
		_, err = j.Runner.Gate(ctx, true, gate)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("runner drain gate: %w", ctx.Err())
		case <-time.After(250 * time.Millisecond):
		}
	}
	check := func() error {
		current, err := j.Panel.Call(ctx, lifecycle.Drain, checkpoint)
		if err != nil {
			return err
		}
		if current.Generation != prepared.Generation || current.Key != j.Key || current.State != lifecycle.Draining {
			return lifecycle.ErrConflict
		}
		gate.Check = true
		_, err = j.Runner.Gate(ctx, true, gate)
		return err
	}
	if err = check(); err != nil {
		return err
	}
	if err = cleanup(ctx, check); err != nil {
		return err
	}
	if err = check(); err != nil {
		return err
	}
	_, err = j.Panel.Call(ctx, lifecycle.DrainComplete, lifecycle.Request{Key: j.Key, Generation: prepared.Generation})
	return err
}
