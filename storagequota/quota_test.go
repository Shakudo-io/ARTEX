//go:build linux && (amd64 || arm64)

package storagequota

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"syscall"
	"testing"
	"time"
)

var errInjected = errors.New("injected kernel failure")

type fakeExecutor struct {
	mu                                             sync.Mutex
	available                                      Limit
	checkErr, usageErr, projectErr                 error
	usages                                         map[uint32]Usage
	projects                                       map[uint64]uint32
	noInherit                                      bool
	setCalls, assignCalls, failSetAt, failAssignAt int
}

func (f *fakeExecutor) Check(ctx context.Context, _ Config) (Limit, error) {
	if err := ctx.Err(); err != nil {
		return Limit{}, err
	}
	return f.available, f.checkErr
}
func (f *fakeExecutor) SetLimit(_ context.Context, id uint32, l Limit) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setCalls++
	if f.setCalls == f.failSetAt {
		return errInjected
	}
	u := f.usages[id]
	u.Limit = l
	f.usages[id] = u
	return nil
}
func (f *fakeExecutor) Usage(_ context.Context, id uint32) (Usage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.usages[id], f.usageErr
}
func (f *fakeExecutor) Assign(_ context.Context, p string, id uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.assignCalls++
	if f.assignCalls == f.failAssignAt {
		return errInjected
	}
	ino, err := inode(p)
	if err != nil {
		return err
	}
	f.projects[ino] = id
	return nil
}
func (f *fakeExecutor) Project(_ context.Context, p string) (uint32, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ino, err := inode(p)
	if err != nil {
		return 0, false, err
	}
	return f.projects[ino], !f.noInherit, f.projectErr
}
func fixture(t *testing.T) (*Allocator, *fakeExecutor) {
	t.Helper()
	gid := os.Getgid()
	if gid == 0 {
		gid = 1
	}
	cfg := Config{StoreID: "store-test", Root: t.TempDir(), Device: "/dev/test-xfs",
		Workspace: Limit{8192, 20}, Audit: Limit{4096, 10}, Capacity: Limit{131072, 400}, Headroom: Limit{4096, 10},
		FirstProject: 100, LastProject: 110, WriterGID: gid, RetentionSeconds: 60}
	f := &fakeExecutor{available: cfg.Capacity, usages: map[uint32]Usage{}, projects: map[uint64]uint32{}}
	a, err := New(cfg, f)
	if err != nil {
		t.Fatal(err)
	}
	return a, f
}
func initialized(t *testing.T) (*Allocator, *fakeExecutor) {
	t.Helper()
	a, f := fixture(t)
	if err := a.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	return a, f
}
func ensure(t *testing.T, a *Allocator, task string) Allocation {
	t.Helper()
	v, err := a.Ensure(t.Context(), task)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func readLedger(t *testing.T, a *Allocator) ledger {
	t.Helper()
	raw, err := os.ReadFile(a.statePath())
	if err != nil {
		t.Fatal(err)
	}
	var l ledger
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatal(err)
	}
	return l
}

func TestConfiguration(t *testing.T) {
	for _, change := range []func(*Config){
		func(c *Config) { c.StoreID = "../store" }, func(c *Config) { c.Root = "/" }, func(c *Config) { c.Root += "/../bad" },
		func(c *Config) { c.Workspace.Bytes++ }, func(c *Config) { c.Audit.Inodes = 1 }, func(c *Config) { c.Headroom = c.Capacity },
		func(c *Config) { c.FirstProject = 0 }, func(c *Config) { c.LastProject = ^uint32(0) }, func(c *Config) { c.WriterGID = 0 },
		func(c *Config) { c.RetentionSeconds = 0 }, func(c *Config) { c.RetentionSeconds = 1 << 62 },
	} {
		a, f := fixture(t)
		cfg := a.cfg
		change(&cfg)
		if _, err := New(cfg, f); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("accepted %+v: %v", cfg, err)
		}
	}
	a, _ := fixture(t)
	if _, err := New(a.cfg, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestInitAndLostLedger(t *testing.T) {
	a, _ := fixture(t)
	if _, err := a.Ensure(t.Context(), "task"); err == nil {
		t.Fatal("silently initialized")
	}
	if err := a.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(a.statePath())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Init(t.Context()); !errors.Is(err, os.ErrExist) {
		t.Fatalf("reinit: %v", err)
	}
	after, _ := os.ReadFile(a.statePath())
	if string(before) != string(after) {
		t.Fatal("reinit changed ledger")
	}
	for _, dir := range []string{a.stateDir(), filepath.Join(a.cfg.Root, "tasks"), filepath.Join(a.cfg.Root, "egress-audit"), filepath.Join(a.cfg.Root, "retained")} {
		if err := trustedDir(dir, dir == a.stateDir()); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(a.statePath()); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Ensure(t.Context(), "task"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("lost ledger: %v", err)
	}
}

func TestInitRejectsUnsupportedOrUnsafeStorage(t *testing.T) {
	for _, name := range []string{"ext4", "nfs", "accounting-only", "wrong-device", "writable-root", "symlink-root"} {
		t.Run(name, func(t *testing.T) {
			a, f := fixture(t)
			switch name {
			case "writable-root":
				if err := os.Chmod(a.cfg.Root, 0777); err != nil {
					t.Fatal(err)
				}
			case "symlink-root":
				link := filepath.Join(t.TempDir(), "link")
				if err := os.Symlink(a.cfg.Root, link); err != nil {
					t.Fatal(err)
				}
				a.cfg.Root = link
			default:
				f.checkErr = errors.New(name)
			}
			if err := a.Init(t.Context()); err == nil {
				t.Fatal("unsafe init succeeded")
			}
			if _, err := os.Lstat(a.stateDir()); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("created state before verification")
			}
		})
	}
}

func TestEnsureReuseRestartAndUsage(t *testing.T) {
	a, f := initialized(t)
	v := ensure(t, a, "task")
	if v.State != "active" || !v.Enforced || len(v.Identity) != 48 || v.Workspace.Project != 100 || v.Audit.Project != 101 || v.Workspace.Inode == 0 || v.Audit.Inode == 0 {
		t.Fatalf("allocation: %+v", v)
	}
	for _, g := range []Group{v.Workspace, v.Audit} {
		p := filepath.Join(a.cfg.Root, g.Path)
		if err := verifyMarker(p, v.Identity); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0770 {
			t.Fatalf("mode = %v", st.Mode())
		}
	}
	f.usages[100] = Usage{Limit: a.cfg.Workspace, Used: Limit{1024, 3}}
	restarted, err := New(a.cfg, f)
	if err != nil {
		t.Fatal(err)
	}
	got := ensure(t, restarted, "task")
	if got.Identity != v.Identity || got.Workspace.Project != 100 || got.Workspace.Usage.Used != (Limit{1024, 3}) || f.setCalls != 2 || f.assignCalls != 2 {
		t.Fatalf("reuse repaired or reallocated: %+v", got)
	}
	report, err := restarted.Report(t.Context())
	if err != nil || len(report) != 1 || !reflect.DeepEqual(report[0], got) {
		t.Fatalf("report=%+v, %v", report, err)
	}
	next := ensure(t, restarted, "second")
	if next.Workspace.Project != 102 || next.Identity == v.Identity {
		t.Fatalf("second allocation: %+v", next)
	}
}

func TestEnsureCrashRecovery(t *testing.T) {
	for _, phase := range []string{"set-limit", "assign", "publishing"} {
		t.Run(phase, func(t *testing.T) {
			a, f := initialized(t)
			if phase == "set-limit" {
				f.failSetAt = 2
			} else if phase == "assign" {
				f.failAssignAt = 2
			}
			var identity string
			if phase == "publishing" {
				v := ensure(t, a, "task")
				identity = v.Identity
				l := readLedger(t, a)
				v.State = "publishing"
				l.Allocations["task"] = v
				if err := a.save(l); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := a.Ensure(t.Context(), "task"); !errors.Is(err, errInjected) {
					t.Fatal(err)
				}
				l := readLedger(t, a)
				identity = l.Allocations["task"].Identity
				if l.Next != 102 || l.Allocations["task"].State != "preparing" {
					t.Fatalf("lost reservation: %+v", l)
				}
				for _, rel := range []string{"tasks/task", "egress-audit/task"} {
					if st, e := os.Stat(filepath.Join(a.cfg.Root, rel)); e == nil && st.Mode().Perm() != 0700 {
						t.Fatal("published partial allocation")
					}
				}
			}
			restarted, err := New(a.cfg, f)
			if err != nil {
				t.Fatal(err)
			}
			v := ensure(t, restarted, "task")
			if v.Identity != identity || v.Workspace.Project != 100 || readLedger(t, a).Next != 102 {
				t.Fatal("recovery changed allocation")
			}
		})
	}
}

func TestEnsureCapacityAndOccupiedIDs(t *testing.T) {
	for _, kind := range []string{"bytes", "inodes", "free-bytes", "free-inodes", "ids", "occupied", "usage-error"} {
		t.Run(kind, func(t *testing.T) {
			a, f := initialized(t)
			// The configured envelope and actual free capacity are independent gates.
			switch kind {
			case "bytes":
				a.cfg.Capacity.Bytes = 16384
			case "inodes":
				a.cfg.Capacity.Inodes = 40
			case "ids":
				a.cfg.LastProject = 101
			}
			l := readLedger(t, a)
			l.Config = a.cfg
			if err := a.save(l); err != nil {
				t.Fatal(err)
			}
			ensure(t, a, "first")
			want := ErrCapacity
			switch kind {
			case "free-bytes":
				f.available.Bytes = 1
			case "free-inodes":
				f.available.Inodes = 1
			case "occupied":
				f.usages[102] = Usage{Used: Limit{512, 1}}
				want = ErrUnavailable
			case "usage-error":
				f.usageErr = errInjected
				want = errInjected
			}
			if _, err := a.Ensure(t.Context(), "second"); !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
			if readLedger(t, a).Next != 102 {
				t.Fatal("rejected admission reserved IDs")
			}
		})
	}
}

func TestEnsureRejectsUnregisteredAndDirtyPartial(t *testing.T) {
	a, f := initialized(t)
	for _, task := range []string{"../escape", "", "with/slash"} {
		if _, err := a.Ensure(t.Context(), task); !errors.Is(err, ErrUnavailable) {
			t.Fatal(err)
		}
	}
	p := filepath.Join(a.cfg.Root, "tasks/task")
	if err := os.Mkdir(p, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Ensure(t.Context(), "task"); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	f.failAssignAt = 1
	if _, err := a.Ensure(t.Context(), "task"); err == nil {
		t.Fatal("expected failure")
	}
	if err := os.WriteFile(filepath.Join(p, "stray"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Ensure(t.Context(), "task"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("dirty partial: %v", err)
	}
}

func TestReuseVerificationFailsWithoutRepair(t *testing.T) {
	for _, kind := range []string{"project", "inheritance", "quota", "marker", "marker-mode", "marker-symlink", "marker-fifo", "inode", "symlink", "check", "project-error", "usage-error", "config", "parent"} {
		t.Run(kind, func(t *testing.T) {
			a, f := initialized(t)
			v := ensure(t, a, "task")
			p := filepath.Join(a.cfg.Root, v.Workspace.Path)
			switch kind {
			case "project":
				f.projects[v.Workspace.Inode]++
			case "inheritance":
				f.noInherit = true
			case "quota":
				f.usages[100] = Usage{Limit: a.cfg.Audit}
			case "marker":
				if err := os.Remove(filepath.Join(p, Marker)); err != nil {
					t.Fatal(err)
				}
			case "marker-mode":
				if err := os.Chmod(filepath.Join(p, Marker), 0644); err != nil {
					t.Fatal(err)
				}
			case "marker-symlink", "marker-fifo":
				marker := filepath.Join(p, Marker)
				if err := os.Remove(marker); err != nil {
					t.Fatal(err)
				}
				var err error
				if kind == "marker-symlink" {
					target := filepath.Join(t.TempDir(), "target")
					err = os.WriteFile(target, []byte(v.Identity), 0444)
					if err == nil {
						err = os.Symlink(target, marker)
					}
				} else {
					err = syscall.Mkfifo(marker, 0444)
				}
				if err != nil {
					t.Fatal(err)
				}
			case "inode", "symlink":
				if err := os.Rename(p, p+"-old"); err != nil {
					t.Fatal(err)
				}
				var err error
				if kind == "symlink" {
					err = os.Symlink(p+"-old", p)
				} else {
					err = os.Mkdir(p, 0700)
				}
				if err != nil {
					t.Fatal(err)
				}
			case "check":
				f.checkErr = errInjected
			case "project-error":
				f.projectErr = errInjected
			case "usage-error":
				f.usageErr = errInjected
			case "config":
				a.cfg.Workspace.Bytes *= 2
			case "parent":
				if err := os.Chmod(filepath.Dir(p), 0777); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := a.Ensure(t.Context(), "task"); err == nil {
				t.Fatal("reuse succeeded")
			}
			if f.setCalls != 2 || f.assignCalls != 2 {
				t.Fatal("repaired active allocation")
			}
			if _, err := a.Report(t.Context()); err == nil {
				t.Fatal("report hid verification failure")
			}
		})
	}
}

func TestRetentionStageCleanupAndNoRecycle(t *testing.T) {
	a, f := initialized(t)
	v := ensure(t, a, "task")
	now := time.Now().UTC()
	if err := a.Stage(t.Context(), "task"); err == nil {
		t.Fatal("staged active task")
	}
	if err := a.Cleanup(t.Context(), "task", now); err == nil {
		t.Fatal("cleaned active task")
	}
	if err := a.Retain(t.Context(), "task", now); err != nil {
		t.Fatal(err)
	}
	if err := a.Retain(t.Context(), "task", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if readLedger(t, a).Allocations["task"].RetainedAt != now {
		t.Fatal("extended retention")
	}
	if _, err := a.Ensure(t.Context(), "task"); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if err := a.Cleanup(t.Context(), "task", now.Add(59*time.Second)); err == nil {
		t.Fatal("early cleanup")
	}
	// Simulate a crash after the first rename, before persisting new paths.
	target := filepath.Join(a.cfg.Root, "retained", v.Identity+"-100")
	if err := os.Rename(filepath.Join(a.cfg.Root, v.Workspace.Path), target); err != nil {
		t.Fatal(err)
	}
	if err := a.Stage(t.Context(), "task"); err != nil {
		t.Fatal(err)
	}
	if err := a.Stage(t.Context(), "task"); err != nil {
		t.Fatal(err)
	}
	staged := readLedger(t, a).Allocations["task"]
	if staged.Workspace.Inode != v.Workspace.Inode || staged.Audit.Project != v.Audit.Project {
		t.Fatal("stage lost identities")
	}
	f.usages[100] = Usage{Limit: a.cfg.Workspace, Used: Limit{512, 1}}
	if err := a.Cleanup(t.Context(), "task", now.Add(time.Minute)); err == nil {
		t.Fatal("released open-file charges")
	}
	if readLedger(t, a).Allocations["task"].State != "retained" {
		t.Fatal("lost reservation")
	}
	f.usages[100] = Usage{Limit: a.cfg.Workspace}
	if err := a.Cleanup(t.Context(), "task", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := a.Cleanup(t.Context(), "task", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	l := readLedger(t, a)
	if l.Allocations["task"].State != "released" || l.Allocations["task"].Enforced {
		t.Fatal("not released")
	}
	if _, err := a.Ensure(t.Context(), "task"); !errors.Is(err, ErrUnavailable) {
		t.Fatal("reused tombstone")
	}
	if got := ensure(t, a, "new"); got.Workspace.Project != 102 {
		t.Fatal("recycled project IDs")
	}
}

func TestCleanupRejectsReplacement(t *testing.T) {
	a, _ := initialized(t)
	v := ensure(t, a, "task")
	now := time.Now()
	if err := a.Retain(t.Context(), "task", now); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(a.cfg.Root, v.Workspace.Path)
	if err := os.Rename(p, p+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p, 0700); err != nil {
		t.Fatal(err)
	}
	if err := a.Cleanup(t.Context(), "task", now.Add(time.Minute)); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("deleted replacement")
	}
}

func TestConcurrentAllocatorsSerializeLedger(t *testing.T) {
	a, f := initialized(t)
	b, err := New(a.cfg, f)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan Allocation, 2)
	errs := make(chan error, 2)
	for _, alloc := range []*Allocator{a, b} {
		wg.Go(func() { v, e := alloc.Ensure(t.Context(), "task"); results <- v; errs <- e })
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var first Allocation
	for v := range results {
		if first.Identity != "" && v.Identity != first.Identity {
			t.Fatal("double allocation")
		}
		first = v
	}
	if readLedger(t, a).Next != 102 || f.setCalls != 2 {
		t.Fatal("duplicate reservations")
	}
}

func TestNativeRejectsNonXFSAndCancelledContext(t *testing.T) {
	a, _ := fixture(t)
	n := &Native{device: a.cfg.Device}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(a.cfg.Root, &fs); err != nil {
		t.Fatal(err)
	}
	if fs.Type != xfsMagic {
		if _, err := n.Check(t.Context(), a.cfg); !errors.Is(err, ErrUnavailable) {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := n.Check(ctx, a.cfg); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := n.SetLimit(ctx, 100, a.cfg.Workspace); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := n.Usage(ctx, 100); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := n.Assign(ctx, a.cfg.Root, 100); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, _, err := n.Project(ctx, a.cfg.Root); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
