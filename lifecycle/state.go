// Package lifecycle implements the panel-owned drain protocol. Jobs carry keys
// derived from their Kubernetes Job name and UID; generations are assigned here.
package lifecycle

import (
	"errors"
	"math"
	"strings"
)

const (
	Active          = "active"
	Draining        = "draining"
	Drained         = "drained"
	Resuming        = "resuming"
	Drain           = "drain"
	DrainComplete   = "drain-complete"
	Prepare         = "resume-prepare"
	ResumeComplete  = "resume-complete"
	Recover         = "recover"
	RecoverComplete = "recover-complete"
)

var ErrConflict = errors.New("lifecycle conflict")
var ErrRequest = errors.New("invalid lifecycle request")

type Record struct {
	State      string `json:"state"`
	Generation int64  `json:"generation"`
	Key        string `json:"key"`
	Recovery   bool   `json:"recovery,omitempty"`
}

type Request struct {
	Check      bool   `json:"check,omitempty"`
	Key        string `json:"key"`
	Generation int64  `json:"generation,omitempty"`
	Takeover   bool   `json:"takeover,omitempty"`
	// NoActiveJob is an explicit attestation by the Job's creator, which checks
	// Kubernetes. The panel and recovery process deliberately have no Job RBAC.
	NoActiveJob     bool `json:"no_active_job,omitempty"`
	PanelTerminated bool `json:"panel_terminated,omitempty"`
	CleanupComplete bool `json:"cleanup_complete,omitempty"`
}

type Result struct {
	Record
	Result string `json:"result"`
}

func transition(s Record, op string, q Request) (Record, Result, error) {
	fail := func(err error) (Record, Result, error) { return s, Result{}, err }
	if strings.TrimSpace(q.Key) != q.Key || len(q.Key) > 253 || !strings.Contains(q.Key, "/") || strings.HasPrefix(q.Key, "/") || strings.HasSuffix(q.Key, "/") || strings.ContainsAny(q.Key, "\r\n\t ") || q.Generation < 0 {
		return fail(ErrRequest)
	}
	n := s
	next := func(state string) bool {
		if n.Generation == math.MaxInt64 {
			return false
		}
		n = Record{State: state, Generation: n.Generation + 1, Key: q.Key}
		return true
	}
	switch op {
	case Drain:
		if q.Generation != 0 || (s.State != Active && s.State != Drained && !(s.State == Resuming && q.Takeover && q.NoActiveJob)) || !next(Draining) {
			return fail(ErrConflict)
		}
	case Prepare:
		if q.Generation != 0 {
			return fail(ErrConflict)
		}
		if s.State == Active {
			return s, Result{Record: s, Result: "already-active"}, nil
		}
		if s.State == Resuming && q.Takeover && q.NoActiveJob {
			n.Key = q.Key
		} else if s.State != Drained || !next(Resuming) {
			return fail(ErrConflict)
		}
	case DrainComplete, ResumeComplete, RecoverComplete:
		expected, final := Draining, Drained
		if op == ResumeComplete {
			expected, final = Resuming, Active
		}
		if s.State != expected || q.Key != s.Key || q.Generation != s.Generation || s.Recovery != (op == RecoverComplete) {
			return fail(ErrConflict)
		}
		if op == RecoverComplete && !(q.PanelTerminated && q.NoActiveJob && q.CleanupComplete) {
			return fail(ErrConflict)
		}
		n.State = final
	case Recover:
		if !q.PanelTerminated || !q.NoActiveJob || q.Generation != 0 {
			return fail(ErrConflict)
		}
		switch s.State {
		case Resuming:
			if !q.Takeover || !next(Draining) {
				return fail(ErrConflict)
			}
		case Active:
			if !next(Draining) {
				return fail(ErrConflict)
			}
		case Draining, Drained:
			n.State = Draining
			n.Key = q.Key
		default:
			return fail(ErrConflict)
		}
		n.Recovery = true
	default:
		return fail(ErrRequest)
	}
	return n, Result{Record: n, Result: n.State}, nil
}
