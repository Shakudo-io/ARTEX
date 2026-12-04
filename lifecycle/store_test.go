package lifecycle_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	. "github.com/Autumn-27/artex/lifecycle"
)

func TestMain(m *testing.M) { db.SuffixTestDatabase("lifecycle"); os.Exit(m.Run()) }
func store(t *testing.T) *Store {
	t.Helper()
	dsn, _, err := db.DSN()
	db.SkipPGUnavailable(t, err)
	pg, err := db.Open(dsn)
	db.SkipPGUnavailable(t, err)
	t.Cleanup(func() { pg.Close() })
	if _, err = pg.Exec(`TRUNCATE panel_lifecycle_results; UPDATE panel_lifecycle SET state='active',generation=0,job_key='',recovery=false`); err != nil {
		t.Fatal(err)
	}
	return &Store{DB: pg.DB, ReceiptPath: filepath.Join(t.TempDir(), "control", "drain-receipt.json")}
}
func apply(t *testing.T, s *Store, op string, q Request) Result {
	t.Helper()
	r, err := s.Apply(t.Context(), op, q, nil)
	if err != nil {
		t.Fatal(op, err)
	}
	return r
}
func conflict(t *testing.T, s *Store, op string, q Request) {
	t.Helper()
	before, _ := os.ReadFile(s.ReceiptPath)
	_, err := s.Apply(t.Context(), op, q, func(Record) error { t.Fatal("conflict reached final verifier"); return nil })
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("%s: %v", op, err)
	}
	after, _ := os.ReadFile(s.ReceiptPath)
	if string(before) != string(after) {
		t.Fatal("conflict changed receipt")
	}
}
func TestStoreJournalAndTakeover(t *testing.T) {
	s := store(t)
	d := Request{Key: "reaper/1"}
	first := apply(t, s, Drain, d)
	if again := apply(t, s, Drain, d); again != first {
		t.Fatal(again)
	}
	conflict(t, s, Prepare, Request{Key: "resume/conflict"})
	conflict(t, s, DrainComplete, Request{Key: d.Key, Generation: 2})
	complete := Request{Key: d.Key, Generation: 1}
	apply(t, s, DrainComplete, complete)
	_, err := s.Apply(t.Context(), DrainComplete, complete, func(Record) error { t.Fatal("replayed verifier"); return nil })
	if err != nil {
		t.Fatal(err)
	}
	r := Request{Key: "artex-resume/old"}
	apply(t, s, Prepare, r)
	conflict(t, s, Drain, d)
	conflict(t, s, Prepare, Request{Key: "artex-resume/new", Takeover: true})
	takeover := Request{Key: "artex-resume/new", Takeover: true, NoActiveJob: true}
	apply(t, s, Prepare, takeover)
	conflict(t, s, Prepare, r)
	conflict(t, s, ResumeComplete, Request{Key: r.Key, Generation: 2})
	apply(t, s, ResumeComplete, Request{Key: takeover.Key, Generation: 2})
	apply(t, s, Drain, Request{Key: "reaper/next"})
	conflict(t, s, ResumeComplete, Request{Key: takeover.Key, Generation: 2})
	conflict(t, s, DrainComplete, complete)
}
func TestAlreadyActiveRecorded(t *testing.T) {
	s := store(t)
	q := Request{Key: "artex-resume/first"}
	r := apply(t, s, Prepare, q)
	if r.Result != "already-active" || r.Generation != 0 {
		t.Fatal(r)
	}
	if again := apply(t, s, Prepare, q); again != r {
		t.Fatal(again)
	}
	apply(t, s, Drain, Request{Key: "reaper/1"})
	conflict(t, s, Prepare, q)
}
func TestAdmissionLockAndBothInterleavings(t *testing.T) {
	s := store(t)
	entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		finished <- s.WithActive(context.Background(), func() error { close(entered); <-release; return nil })
	}()
	<-entered
	drained := make(chan error, 1)
	go func() { _, err := s.Apply(context.Background(), Drain, Request{Key: "reaper/1"}, nil); drained <- err }()
	select {
	case err := <-drained:
		t.Fatal("drain passed admission lock", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if err := <-drained; err != nil {
		t.Fatal(err)
	}
	if err := s.WithActive(t.Context(), func() error { t.Fatal("admitted during drain"); return nil }); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	conflict(t, s, Prepare, Request{Key: "artex-resume/conflict"})
	apply(t, s, DrainComplete, Request{Key: "reaper/1", Generation: 1})
	apply(t, s, Prepare, Request{Key: "artex-resume/1"})
	conflict(t, s, Drain, Request{Key: "reaper/2"})
	// Two simultaneous replacement Jobs cannot take over without attestation.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Go(func() {
			_, err := s.Apply(t.Context(), Prepare, Request{Key: "artex-resume/2"}, nil)
			if !errors.Is(err, ErrConflict) {
				t.Errorf("%v", err)
			}
		})
	}
	wg.Wait()
}
func TestRecoveryAndCommitFailure(t *testing.T) {
	s := store(t)
	apply(t, s, Drain, Request{Key: "reaper/old"})
	q := Request{Key: "recovery/1", PanelTerminated: true, NoActiveJob: true}
	r := apply(t, s, Recover, q)
	if r.Generation != 1 || !r.Recovery {
		t.Fatal(r)
	}
	raw, err := os.ReadFile(s.ReceiptPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"cleanup_pending":true`) {
		t.Fatal(string(raw))
	}
	conflict(t, s, DrainComplete, Request{Key: "reaper/old", Generation: 1})
	conflict(t, s, RecoverComplete, Request{Key: q.Key, Generation: 1})
	apply(t, s, RecoverComplete, Request{Key: q.Key, Generation: 1, PanelTerminated: true, NoActiveJob: true, CleanupComplete: true})
	apply(t, s, Prepare, Request{Key: "artex-resume/failed"})
	conflict(t, s, Recover, Request{Key: "recovery/2", PanelTerminated: true, NoActiveJob: true})
	apply(t, s, Recover, Request{Key: "recovery/2", PanelTerminated: true, NoActiveJob: true, Takeover: true})
	conflict(t, s, ResumeComplete, Request{Key: "artex-resume/failed", Generation: 2})
	// A failed final runner check leaves the committed drain and receipt pending.
	before, _ := os.ReadFile(s.ReceiptPath)
	_, err = s.Apply(t.Context(), RecoverComplete, Request{Key: "recovery/2", Generation: 3, PanelTerminated: true, NoActiveJob: true, CleanupComplete: true}, func(Record) error { return errors.New("gate open") })
	if err == nil {
		t.Fatal("accepted failed verifier")
	}
	after, _ := os.ReadFile(s.ReceiptPath)
	if string(before) != string(after) {
		t.Fatal("failed verification changed receipt")
	}
}
