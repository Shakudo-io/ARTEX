package lifecycle

import (
	"errors"
	"testing"
)

func TestTransitions(t *testing.T) {
	s := Record{State: Active}
	step := func(op string, q Request, state string, gen int64) {
		t.Helper()
		n, _, err := transition(s, op, q)
		if err != nil || n.State != state || n.Generation != gen {
			t.Fatalf("%s: %+v %v", op, n, err)
		}
		s = n
	}
	conflict := func(op string, q Request) {
		t.Helper()
		n, _, err := transition(s, op, q)
		if !errors.Is(err, ErrConflict) || n != s {
			t.Fatalf("conflict %s: %+v %v", op, n, err)
		}
	}
	_, r, err := transition(s, Prepare, Request{Key: "resume/first"})
	if err != nil || r.Result != "already-active" {
		t.Fatalf("first enable: %+v %v", r, err)
	}
	step(Drain, Request{Key: "reaper/1"}, Draining, 1)
	conflict(Prepare, Request{Key: "resume/1"})
	conflict(Drain, Request{Key: "reaper/2"})
	conflict(DrainComplete, Request{Key: "reaper/1", Generation: 2})
	conflict(DrainComplete, Request{Key: "reaper/2", Generation: 1})
	step(DrainComplete, Request{Key: "reaper/1", Generation: 1}, Drained, 1)
	step(Prepare, Request{Key: "resume/1"}, Resuming, 2)
	conflict(Drain, Request{Key: "reaper/3"})
	conflict(Prepare, Request{Key: "resume/2", Takeover: true})
	conflict(Prepare, Request{Key: "resume/2", NoActiveJob: true})
	step(Prepare, Request{Key: "resume/2", Takeover: true, NoActiveJob: true}, Resuming, 2)
	conflict(ResumeComplete, Request{Key: "resume/1", Generation: 2})
	step(ResumeComplete, Request{Key: "resume/2", Generation: 2}, Active, 2)
	step(Drain, Request{Key: "reaper/3"}, Draining, 3)
	step(DrainComplete, Request{Key: "reaper/3", Generation: 3}, Drained, 3)
	step(Prepare, Request{Key: "resume/3"}, Resuming, 4)
	step(Drain, Request{Key: "reaper/4", Takeover: true, NoActiveJob: true}, Draining, 5)
	conflict(ResumeComplete, Request{Key: "resume/3", Generation: 4})
}

func TestRecoveryOwnership(t *testing.T) {
	for _, state := range []string{Active, Draining, Drained, Resuming} {
		t.Run(state, func(t *testing.T) {
			s := Record{State: state, Generation: 9, Key: "old/uid"}
			q := Request{Key: "recovery/uid", PanelTerminated: true, NoActiveJob: true}
			n, _, err := transition(s, Recover, q)
			if state == Resuming {
				if !errors.Is(err, ErrConflict) {
					t.Fatal(err)
				}
				q.Takeover = true
				n, _, err = transition(s, Recover, q)
			}
			if err != nil {
				t.Fatal(err)
			}
			if n.State != Draining || !n.Recovery || n.Key != q.Key {
				t.Fatal(n)
			}
			want := int64(9)
			if state == Active || state == Resuming {
				want++
			}
			if n.Generation != want {
				t.Fatal(n)
			}
			if _, _, err = transition(n, DrainComplete, Request{Key: "reaper/uid", Generation: want}); !errors.Is(err, ErrConflict) {
				t.Fatal("reaper stole recovery completion", err)
			}
			if _, _, err = transition(n, RecoverComplete, Request{Key: q.Key, Generation: want}); !errors.Is(err, ErrConflict) {
				t.Fatal("completion without cleanup proof", err)
			}
			n, _, err = transition(n, RecoverComplete, Request{Key: q.Key, Generation: want, PanelTerminated: true, NoActiveJob: true, CleanupComplete: true})
			if err != nil || n.State != Drained {
				t.Fatal(n, err)
			}
		})
	}
	for _, q := range []Request{{Key: "recovery/uid"}, {Key: "recovery/uid", PanelTerminated: true}, {Key: "recovery/uid", NoActiveJob: true}} {
		if _, _, err := transition(Record{State: Active}, Recover, q); !errors.Is(err, ErrConflict) {
			t.Fatal("unconfirmed termination/activity", err)
		}
	}
}
