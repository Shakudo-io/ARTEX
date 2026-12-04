package main

import (
	"testing"

	"github.com/Autumn-27/artex/lifecycle"
)

func TestRecoveryStepSucceeded(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result lifecycle.Result
		want   bool
	}{
		{"drained", lifecycle.Result{Record: lifecycle.Record{State: lifecycle.Drained}}, true},
		{"cleanup pending", lifecycle.Result{Record: lifecycle.Record{State: lifecycle.Draining}, Result: "cleanup-pending"}, true},
		{"draining without cleanup pending", lifecycle.Result{Record: lifecycle.Record{State: lifecycle.Draining}}, false},
		{"resuming", lifecycle.Result{Record: lifecycle.Record{State: lifecycle.Resuming}}, false},
		{"active", lifecycle.Result{Record: lifecycle.Record{State: lifecycle.Active}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := recoveryStepSucceeded(tc.result); got != tc.want {
				t.Fatalf("recoveryStepSucceeded() = %v, want %v", got, tc.want)
			}
		})
	}
}
