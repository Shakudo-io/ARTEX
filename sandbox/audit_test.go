package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func auditEntry() EgressLogEntry {
	return EgressLogEntry{TaskID: "task", TS: "2026-01-01T00:00:00Z", Host: "example.test", Port: 80, Protocol: "http", Decision: "deny"}
}
func auditLogger(t *testing.T, limit int64) (*EgressLogger, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "task", "egress.jsonl")
	l, err := NewEgressLogger("task", p, io.Discard, AuditConfig{limit, time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l, p
}
func TestAuditConfigValidation(t *testing.T) {
	t.Setenv(EnvAuditMaxBytes, "4096")
	t.Setenv(EnvAuditRetention, "24h")
	if c, err := AuditConfigFromEnv(); err != nil || c.MaxBytes != 4096 || c.Retention != 24*time.Hour {
		t.Fatalf("%+v %v", c, err)
	}
	for _, v := range []string{"", "0", "-1", "1", "garbage", "9223372036854775808"} {
		t.Setenv(EnvAuditMaxBytes, v)
		if _, err := AuditConfigFromEnv(); err == nil {
			t.Fatalf("accepted bytes %q", v)
		}
	}
	t.Setenv(EnvAuditMaxBytes, "4096")
	for _, v := range []string{"", "0", "-1h", "garbage"} {
		t.Setenv(EnvAuditRetention, v)
		if _, err := AuditConfigFromEnv(); err == nil {
			t.Fatalf("accepted retention %q", v)
		}
	}
}

func TestAuditBudgetBoundariesAndRestart(t *testing.T) {
	e := auditEntry()
	raw, _ := json.Marshal(e)
	size := int64(len(raw) + 1)
	for _, tc := range []struct {
		name  string
		limit int64
		ok    bool
	}{{"under", size + 2, true}, {"exact", size + 1, true}, {"over", size, false}} {
		t.Run(tc.name, func(t *testing.T) {
			l, p := auditLogger(t, tc.limit)
			err := l.Log(e)
			if (err == nil) != tc.ok {
				t.Fatalf("Log=%v", err)
			}
			if !tc.ok && !errors.Is(err, ErrAuditFull) {
				t.Fatal(err)
			}
			st, _ := os.Stat(p)
			if st.Size()+1 > tc.limit {
				t.Fatalf("unbounded bytes: %d", st.Size()+1)
			}
			before, _ := os.ReadFile(p)
			if err = l.Log(e); !errors.Is(err, ErrAuditFull) {
				t.Fatalf("next record=%v", err)
			}
			after, _ := os.ReadFile(p)
			if !bytes.Equal(before, after) {
				t.Fatal("failed write altered evidence")
			}
			if err = l.Close(); !errors.Is(err, ErrAuditFull) {
				t.Fatal(err)
			}
			if next, err := NewEgressLogger("task", p, io.Discard, AuditConfig{tc.limit * 10, time.Hour}); err == nil {
				_ = next.Close()
				t.Fatal("restart cleared latch")
			}
			u, err := readAuditUsage(filepath.Dir(filepath.Dir(p)), "task", AuditConfig{tc.limit, time.Hour})
			if err != nil || !u.Blocked || !u.Full {
				t.Fatalf("usage=%+v %v", u, err)
			}
		})
	}
}

func TestAuditReopenAccountsRetainedBytesAndLocksWriter(t *testing.T) {
	l, p := auditLogger(t, 4096)
	if other, err := NewEgressLogger("task", p, io.Discard, DefaultAuditConfig()); err == nil {
		_ = other.Close()
		t.Fatal("two active writers")
	}
	if err := l.Log(auditEntry()); err != nil {
		t.Fatal(err)
	}
	used := l.used
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := NewEgressLogger("task", p, io.Discard, AuditConfig{4096, time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if next.used != used {
		t.Fatalf("reopen used=%d want=%d", next.used, used)
	}
}

type failingAuditFile struct {
	auditFile
	writeErr, syncErr, closeErr error
	short                       bool
	writes                      int
}

func (f *failingAuditFile) Write(b []byte) (int, error) {
	f.writes++
	if f.short {
		return 0, nil
	}
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return f.auditFile.Write(b)
}
func (f *failingAuditFile) Sync() error  { return errors.Join(f.syncErr, f.auditFile.Sync()) }
func (f *failingAuditFile) Close() error { return errors.Join(f.closeErr, f.auditFile.Close()) }

type failingAuditOutput struct{}

func (failingAuditOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestAuditIOFailuresLatchAndReport(t *testing.T) {
	for _, kind := range []string{"write", "short", "sync", "close", "stdout", "state-write", "state-close"} {
		t.Run(kind, func(t *testing.T) {
			l, p := auditLogger(t, 4096)
			sentinel := errors.New("injected " + kind)
			f := &failingAuditFile{auditFile: l.file}
			l.file = f
			switch kind {
			case "write":
				f.writeErr = sentinel
			case "short":
				f.short = true
				sentinel = io.ErrShortWrite
			case "sync":
				f.syncErr = sentinel
			case "close":
				f.closeErr = sentinel
			case "stdout":
				l.stdout = failingAuditOutput{}
				sentinel = io.ErrClosedPipe
			case "state-write", "state-close":
				if err := l.state.Close(); err != nil {
					t.Fatal(err)
				}
				sentinel = os.ErrClosed
			}
			var err error
			if kind == "close" || kind == "state-close" {
				err = l.Close()
			} else {
				if kind == "state-write" {
					f.writeErr = io.ErrClosedPipe
				}
				err = l.Log(auditEntry())
			}
			if !errors.Is(err, sentinel) {
				t.Fatalf("lost error: %v want %v", err, sentinel)
			}
			select {
			case <-l.Failed():
			default:
				t.Fatal("failure not signaled")
			}
			n := f.writes
			if err = l.Log(auditEntry()); err == nil || n != f.writes {
				t.Fatal("wrote after failure")
			}
			if err = l.Close(); err == nil {
				t.Fatal("close hid failure")
			}
			if kind != "state-write" && kind != "state-close" {
				status, err := os.ReadFile(p + ".state")
				if err != nil || string(status) != "1" {
					t.Fatalf("failure not persisted: %q %v", status, err)
				}
			}
		})
	}
}

func TestAuditOpenAndIncompleteRecordFailClosed(t *testing.T) {
	root := t.TempDir()
	if _, err := NewEgressLogger("task", "", io.Discard, DefaultAuditConfig()); err == nil {
		t.Fatal("stdout-only logger accepted")
	}
	if _, err := NewEgressLogger("task", root, io.Discard, DefaultAuditConfig()); err == nil {
		t.Fatal("directory accepted as log")
	}
	p := filepath.Join(root, "log")
	if err := os.Symlink("/dev/null", p); err != nil {
		t.Fatal(err)
	}
	if _, err := NewEgressLogger("task", p, io.Discard, DefaultAuditConfig()); err == nil {
		t.Fatal("symlink accepted")
	}
	l, p := auditLogger(t, 4096)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewEgressLogger("task", p, io.Discard, DefaultAuditConfig()); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatal(err)
	}
}

func TestAuditReservationProtectsCompletionAndBlocksDial(t *testing.T) {
	l, p := auditLogger(t, 1000)
	pol, _ := NewEgressPolicy("task", nil, []string{"127.0.0.1/32"}, l)
	peerDone := make(chan struct{})
	var peers []net.Conn
	defer func() {
		for _, c := range peers {
			_ = c.Close()
		}
		close(peerDone)
	}()
	calls := 0
	pol.Dialer = func(context.Context, string, string) (net.Conn, error) {
		calls++
		a, b := net.Pipe()
		peers = append(peers, b)
		return a, nil
	}
	up, _, err := pol.DialPinned(t.Context(), "127.0.0.1", 80, "http")
	if err != nil {
		t.Fatal(err)
	}
	if l.reserved == 0 {
		t.Fatal("completion not reserved")
	}
	if err = up.Close(); err != nil {
		t.Fatal(err)
	}
	if l.reserved != 0 {
		t.Fatal("reservation leaked")
	}
	// Force a denial larger than the remaining space; already-open connections
	// must close, and further allowed destinations must not reach Dialer.
	up, _, err = pol.DialPinned(t.Context(), "127.0.0.1", 80, "http")
	if err != nil {
		t.Fatal(err)
	}
	if err = l.Log(EgressLogEntry{Host: strings.Repeat("x", 1000)}); !errors.Is(err, ErrAuditFull) {
		t.Fatal(err)
	}
	if _, _, err = pol.DialPinned(t.Context(), "127.0.0.1", 80, "http"); !errors.Is(err, ErrAuditFull) {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("dialed after full: %d", calls)
	}
	_ = peers[1].SetReadDeadline(time.Now().Add(time.Second))
	if _, err = peers[1].Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("tunnel survived audit-full: %v", err)
	}
	if st, _ := os.Stat(p); st.Size()+1 > 1000 {
		t.Fatal("budget exceeded")
	}
}

func TestAuditConcurrentReservationsStayBounded(t *testing.T) {
	l, p := auditLogger(t, 2048)
	var wg sync.WaitGroup
	for range 40 {
		wg.Go(func() {
			finish, err := l.reserve(auditEntry())
			if err == nil {
				_ = finish(auditEntry())
			}
		})
	}
	wg.Wait()
	st, err := os.Stat(p)
	if err != nil || st.Size()+1 > 2048 || l.reserved != 0 {
		t.Fatalf("stat=%v err=%v reserved=%d", st, err, l.reserved)
	}
}

func TestAuditRetentionSkipsActiveAndRecentThenRecovers(t *testing.T) {
	l, p := auditLogger(t, 4096)
	root := filepath.Dir(filepath.Dir(p))
	cfg := AuditConfig{4096, time.Hour}
	if err := l.Log(auditEntry()); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Hour)
	if n, err := RetainAudit(root, cfg, future); err != nil || n != 0 {
		t.Fatalf("active retained: %d %v", n, err)
	}
	if err := l.Log(EgressLogEntry{Host: strings.Repeat("x", 4096)}); !errors.Is(err, ErrAuditFull) {
		t.Fatal(err)
	}
	_ = l.Close()
	if n, err := RetainAudit(root, cfg, time.Now()); err != nil || n != 0 {
		t.Fatalf("recent removed: %d %v", n, err)
	}
	if n, err := RetainAudit(root, cfg, future); err != nil || n != 1 {
		t.Fatalf("expired not removed: %d %v", n, err)
	}
	u, err := readAuditUsage(root, "task", cfg)
	if err != nil || u.UsedBytes != 1 || u.Blocked {
		t.Fatalf("retained usage=%+v %v", u, err)
	}
	next, err := NewEgressLogger("task", p, io.Discard, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = next.Log(auditEntry()); err != nil {
		t.Fatal(err)
	}
	if err = next.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAuditMetricsAlertsAndRunnerGate(t *testing.T) {
	l, p := auditLogger(t, 512)
	root := filepath.Dir(filepath.Dir(p))
	fb := newFakeBackend()
	b, err := NewAuditBackend(fb, root, AuditConfig{512, time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	var alerts bytes.Buffer
	old := log.Writer()
	log.SetOutput(&alerts)
	defer log.SetOutput(old)
	// Reach the warning band without exhausting the log.
	if err = l.Log(EgressLogEntry{Host: strings.Repeat("x", 320), TS: "t"}); err != nil {
		t.Fatal(err)
	}
	m, err := b.AuditMetrics()
	if err != nil || len(m.Tasks) != 1 || m.Tasks[0].Blocked {
		t.Fatalf("metrics=%+v %v", m, err)
	}
	if !strings.Contains(alerts.String(), "level=warning") {
		t.Fatalf("missing warning: %s", alerts.String())
	}
	if _, err = b.Exec(t.Context(), "task", ExecRequest{Argv: []string{"true"}}); err != nil {
		t.Fatal(err)
	}
	if err = l.Log(auditEntry()); !errors.Is(err, ErrAuditFull) {
		t.Fatal(err)
	}
	rs, _ := NewRunnerServer("exec", "test", b, WithResumeToken("resume"))
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	client := NewClient(srv.URL, "exec")
	if _, err = client.Exec(t.Context(), "task", ExecRequest{Argv: []string{"false"}}); !errors.Is(err, ErrAuditUnavailable) || !IsUnavailable(err) {
		t.Fatalf("exec=%v", err)
	}
	fb.mu.Lock()
	killed := len(fb.killed)
	argv := fb.lastExecReq.Argv
	fb.mu.Unlock()
	if killed == 0 || argv[0] != "true" {
		t.Fatalf("kill=%d argv=%v", killed, argv)
	}
	m, err = client.AuditMetrics(t.Context())
	if err != nil || !m.Tasks[0].Full || !m.Tasks[0].Blocked || m.Exhaustions != 1 {
		t.Fatalf("full metrics=%+v %v", m, err)
	}
	if _, err = NewClient(srv.URL, "resume").AuditMetrics(t.Context()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("resume read metrics: %v", err)
	}
	if !strings.Contains(alerts.String(), "level=blocked") {
		t.Fatal("missing blocked alert")
	}
	// A retained failure does not affect another task.
	if _, err = b.Exec(t.Context(), "other", ExecRequest{Argv: []string{"true"}}); err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	if _, err = RetainAudit(root, b.cfg, time.Now().Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err = b.Exec(t.Context(), "task", ExecRequest{Argv: []string{"recovered"}}); err != nil {
		t.Fatal(err)
	}
}

type auditBlockingBackend struct {
	*fakeBackend
	started chan struct{}
}

func (b *auditBlockingBackend) Exec(ctx context.Context, _ string, _ ExecRequest) (ExecResponse, error) {
	close(b.started)
	<-ctx.Done()
	return ExecResponse{}, ctx.Err()
}
func TestAuditFullCancelsInflightExecAndKillsIdleWorker(t *testing.T) {
	l, p := auditLogger(t, 4096)
	root := filepath.Dir(filepath.Dir(p))
	fb := &auditBlockingBackend{newFakeBackend(), make(chan struct{})}
	fb.workers["task"] = true
	b, _ := NewAuditBackend(fb, root, AuditConfig{4096, time.Hour})
	result := make(chan error, 1)
	go func() { _, err := b.Exec(t.Context(), "task", ExecRequest{Argv: []string{"block"}}); result <- err }()
	<-fb.started
	if err := l.Log(EgressLogEntry{Host: strings.Repeat("x", 4096)}); !errors.Is(err, ErrAuditFull) {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, ErrAuditUnavailable) {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("inflight exec survived audit-full")
	}
	// A restarted monitor finds failures independently of active Exec calls.
	recovered, _ := NewAuditBackend(fb, root, b.cfg)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { recovered.Monitor(ctx); close(done) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		fb.mu.Lock()
		n := len(fb.killed)
		fb.mu.Unlock()
		if n >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("idle worker not killed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestAuditUsageCorruptionFailsClosed(t *testing.T) {
	for _, status := range []string{"", "bad", "00", "1"} {
		t.Run(status, func(t *testing.T) {
			l, p := auditLogger(t, 4096)
			_ = l.Close()
			if err := os.WriteFile(p+".state", []byte(status), 0600); err != nil {
				t.Fatal(err)
			}
			b, _ := NewAuditBackend(newFakeBackend(), filepath.Dir(filepath.Dir(p)), DefaultAuditConfig())
			m, err := b.AuditMetrics()
			if err != nil || !m.Tasks[0].Blocked || m.Failures != 1 {
				t.Fatalf("%+v %v", m, err)
			}
		})
	}
}

func TestAuditMetricsRequiresAuthentication(t *testing.T) {
	b, _ := NewAuditBackend(newFakeBackend(), t.TempDir(), DefaultAuditConfig())
	rs, _ := NewRunnerServer("exec", "test", b)
	req := httptest.NewRequest(http.MethodGet, "/v1/audit", nil)
	w := httptest.NewRecorder()
	rs.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatal(w.Code)
	}
}
