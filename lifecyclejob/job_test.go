package lifecyclejob

import (
	"context"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/lifecycle"
	"github.com/Autumn-27/artex/sandbox"
)

type fakePanel struct {
	result lifecycle.Result
	err    error
	ops    []string
}

func (f *fakePanel) Call(_ context.Context, op string, _ lifecycle.Request) (lifecycle.Result, error) {
	f.ops = append(f.ops, op)
	return f.result, f.err
}

type fakeRunner struct {
	healthCalls int
	gateCalls   int
	healthErr   error
	gateErr     error
}

func (f *fakeRunner) Health(context.Context) (sandbox.HealthResponse, error) {
	f.healthCalls++
	return sandbox.HealthResponse{OK: true, Docker: true}, f.healthErr
}

func (f *fakeRunner) Gate(context.Context, bool, sandbox.GateRequest) (sandbox.GateResponse, error) {
	f.gateCalls++
	return sandbox.GateResponse{}, f.gateErr
}

func TestResumeAlreadyActiveSkipsRunner(t *testing.T) {
	panel := &fakePanel{result: lifecycle.Result{Record: lifecycle.Record{State: lifecycle.Active}, Result: "already-active"}}
	runner := &fakeRunner{healthErr: errors.New("runner unavailable")}
	job := Job{Panel: panel, Runner: runner, Key: "job-1"}
	if err := job.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runner.healthCalls != 0 || runner.gateCalls != 0 {
		t.Fatalf("already-active called runner: health=%d gate=%d", runner.healthCalls, runner.gateCalls)
	}
	if len(panel.ops) != 1 || panel.ops[0] != lifecycle.Prepare {
		t.Fatalf("operations = %v", panel.ops)
	}
}

func TestResumeChecksRunnerOnlyAfterPrepare(t *testing.T) {
	panel := &fakePanel{result: lifecycle.Result{Record: lifecycle.Record{State: lifecycle.Resuming, Generation: 7, Key: "job-1"}}}
	runner := &fakeRunner{}
	job := Job{Panel: panel, Runner: runner, Key: "job-1"}
	if err := job.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runner.healthCalls != 1 || runner.gateCalls != 1 {
		t.Fatalf("runner calls: health=%d gate=%d", runner.healthCalls, runner.gateCalls)
	}
	if len(panel.ops) != 2 || panel.ops[0] != lifecycle.Prepare || panel.ops[1] != lifecycle.ResumeComplete {
		t.Fatalf("operations = %v", panel.ops)
	}
}

func TestResumeRejectsPreparedKeyMismatch(t *testing.T) {
	panel := &fakePanel{result: lifecycle.Result{Record: lifecycle.Record{State: lifecycle.Resuming, Generation: 7, Key: "other-job"}}}
	runner := &fakeRunner{}
	job := Job{Panel: panel, Runner: runner, Key: "job-1"}
	if err := job.Resume(context.Background()); err == nil {
		t.Fatal("mismatched prepared key succeeded")
	}
	if runner.healthCalls != 0 || runner.gateCalls != 0 {
		t.Fatal("runner called after key mismatch")
	}
}
