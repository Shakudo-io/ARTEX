// Package storagequota owns the trusted storage-side XFS allocation contract.
// Workers must never receive its socket, state directory, device, or privileges.
package storagequota

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

var ErrUnavailable = errors.New("verified XFS storage allocation unavailable")
var ErrCapacity = errors.New("XFS allocation capacity exhausted")
var taskRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)

const Marker = ".artex-quota"

type Limit struct {
	Bytes  uint64 `json:"bytes"`
	Inodes uint64 `json:"inodes"`
}

func (l Limit) valid() bool {
	return l.Bytes > 0 && l.Bytes%512 == 0 && l.Bytes < 1<<60 && l.Inodes > 1 && l.Inodes < 1<<60
}

type Config struct {
	StoreID   string `json:"store_id"`
	Root      string `json:"root"`
	Device    string `json:"device"`
	Workspace Limit  `json:"workspace"`
	Audit     Limit  `json:"audit"`
	// Capacity is the allocator's total reservation envelope, including headroom.
	Capacity         Limit  `json:"capacity"`
	Headroom         Limit  `json:"headroom"`
	FirstProject     uint32 `json:"first_project"`
	LastProject      uint32 `json:"last_project"`
	WriterGID        int    `json:"writer_gid"`
	RetentionSeconds int64  `json:"retention_seconds"`
}

type Usage struct {
	Limit Limit `json:"limit"`
	Used  Limit `json:"used"`
}
type Group struct {
	Project uint32 `json:"project"`
	Path    string `json:"path"` // relative to the storage root; remains tagged on rename
	Inode   uint64 `json:"inode"`
	Usage   Usage  `json:"usage"`
}
type Allocation struct {
	Task       string    `json:"task"`
	Identity   string    `json:"identity"`
	State      string    `json:"state"`
	RetainedAt time.Time `json:"retained_at,omitempty"`
	Workspace  Group     `json:"workspace"`
	Audit      Group     `json:"audit"`
	Enforced   bool      `json:"enforced"`
}
type ledger struct {
	Config      Config                `json:"config"`
	Next        uint32                `json:"next"`
	Allocations map[string]Allocation `json:"allocations"`
}

// Executor is the kernel boundary. Production uses Native; tests use a fixture.
// Check must verify XFS, the correct device, accounting AND enforcement, and
// return usable capacity. Project must verify inheritance as well as project ID.
type Executor interface {
	Check(context.Context, Config) (Limit, error)
	SetLimit(context.Context, uint32, Limit) error
	Usage(context.Context, uint32) (Usage, error)
	Assign(context.Context, string, uint32) error
	Project(context.Context, string) (uint32, bool, error)
}

type Allocator struct {
	cfg  Config
	exec Executor
	mu   sync.Mutex
}

func New(cfg Config, exec Executor) (*Allocator, error) {
	if !taskRE.MatchString(cfg.StoreID) || !filepath.IsAbs(cfg.Root) || filepath.Clean(cfg.Root) != cfg.Root || cfg.Root == "/" || cfg.Device == "" ||
		!cfg.Workspace.valid() || !cfg.Audit.valid() || !cfg.Capacity.valid() || !cfg.Headroom.valid() || cfg.Headroom.Bytes >= cfg.Capacity.Bytes || cfg.Headroom.Inodes >= cfg.Capacity.Inodes ||
		cfg.FirstProject == 0 || cfg.LastProject <= cfg.FirstProject || cfg.LastProject == ^uint32(0) || cfg.WriterGID <= 0 || cfg.RetentionSeconds <= 0 || cfg.RetentionSeconds > int64((1<<63-1)/int64(time.Second)) || exec == nil {
		return nil, fmt.Errorf("%w: invalid explicit allocator configuration", ErrUnavailable)
	}
	return &Allocator{cfg: cfg, exec: exec}, nil
}

func (a *Allocator) stateDir() string  { return filepath.Join(a.cfg.Root, ".quota") }
func (a *Allocator) statePath() string { return filepath.Join(a.stateDir(), "allocations.json") }

// Init is deliberately separate: a lost ledger must never be silently recreated.
func (a *Allocator) Init(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := trustedDir(a.cfg.Root, false); err != nil {
		return err
	}
	if _, err := a.exec.Check(ctx, a.cfg); err != nil {
		return err
	}
	if err := os.Mkdir(a.stateDir(), 0700); err != nil {
		return err
	}
	for _, rel := range []string{"tasks", "egress-audit", "retained"} {
		if err := os.Mkdir(filepath.Join(a.cfg.Root, rel), 0755); err != nil {
			return err
		}
	}
	return a.save(ledger{Config: a.cfg, Next: a.cfg.FirstProject, Allocations: map[string]Allocation{}})
}

func (a *Allocator) save(l ledger) error {
	raw, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(a.stateDir(), ".ledger-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), a.statePath()); err != nil {
		return err
	}
	return syncDir(a.stateDir())
}

func (a *Allocator) transaction(ctx context.Context, fn func(*ledger) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := trustedDir(a.cfg.Root, false); err != nil {
		return err
	}
	for _, rel := range []string{"tasks", "egress-audit", "retained"} {
		if err := trustedDir(filepath.Join(a.cfg.Root, rel), false); err != nil {
			return err
		}
	}
	if err := trustedDir(a.stateDir(), true); err != nil {
		return err
	}
	unlock, err := lockLedger(a.stateDir())
	if err != nil {
		return err
	}
	defer unlock()
	raw, err := os.ReadFile(a.statePath())
	if err != nil {
		return fmt.Errorf("%w: ledger: %v", ErrUnavailable, err)
	}
	var l ledger
	if err = json.Unmarshal(raw, &l); err != nil {
		return err
	}
	if l.Config != a.cfg || l.Allocations == nil || l.Next < a.cfg.FirstProject || l.Next > a.cfg.LastProject+1 {
		return fmt.Errorf("%w: ledger/configuration mismatch", ErrUnavailable)
	}
	if _, err = a.exec.Check(ctx, a.cfg); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return fn(&l)
}

func (a *Allocator) capacity(ctx context.Context, l *ledger, extra Limit) error {
	available, err := a.exec.Check(ctx, a.cfg)
	if err != nil {
		return err
	}
	reserved := a.cfg.Headroom
	remaining := a.cfg.Headroom
	for _, v := range l.Allocations {
		if v.State == "released" {
			continue
		}
		for _, g := range []Group{v.Workspace, v.Audit} {
			reserved.Bytes += g.Usage.Limit.Bytes
			reserved.Inodes += g.Usage.Limit.Inodes
			u, err := a.exec.Usage(ctx, g.Project)
			if err != nil {
				return err
			}
			if u.Used.Bytes < g.Usage.Limit.Bytes {
				remaining.Bytes += g.Usage.Limit.Bytes - u.Used.Bytes
			}
			if u.Used.Inodes < g.Usage.Limit.Inodes {
				remaining.Inodes += g.Usage.Limit.Inodes - u.Used.Inodes
			}
		}
	}
	if reserved.Bytes > a.cfg.Capacity.Bytes || reserved.Inodes > a.cfg.Capacity.Inodes || extra.Bytes > a.cfg.Capacity.Bytes-reserved.Bytes || extra.Inodes > a.cfg.Capacity.Inodes-reserved.Inodes ||
		remaining.Bytes > available.Bytes || remaining.Inodes > available.Inodes || extra.Bytes > available.Bytes-remaining.Bytes || extra.Inodes > available.Inodes-remaining.Inodes {
		return ErrCapacity
	}
	return nil
}

// Ensure provisions two independent projects while both roots are inaccessible.
// Reuse verifies rather than repairing. Unknown existing directories are rejected.
func (a *Allocator) Ensure(ctx context.Context, task string) (Allocation, error) {
	var out Allocation
	if !taskRE.MatchString(task) {
		return out, fmt.Errorf("%w: invalid task ID", ErrUnavailable)
	}
	err := a.transaction(ctx, func(l *ledger) error {
		v, ok := l.Allocations[task]
		if !ok {
			if l.Next >= a.cfg.LastProject {
				return ErrCapacity
			}
			if err := a.capacity(ctx, l, Limit{a.cfg.Workspace.Bytes + a.cfg.Audit.Bytes, a.cfg.Workspace.Inodes + a.cfg.Audit.Inodes}); err != nil {
				return err
			}
			for _, rel := range []string{"tasks/" + task, "egress-audit/" + task} {
				if _, err := os.Lstat(filepath.Join(a.cfg.Root, rel)); !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("%w: unregistered directory %s", ErrUnavailable, rel)
				}
			}
			for _, id := range []uint32{l.Next, l.Next + 1} {
				u, err := a.exec.Usage(ctx, id)
				if err != nil {
					return err
				}
				if u != (Usage{}) {
					return fmt.Errorf("%w: project ID %d already in use", ErrUnavailable, id)
				}
			}
			nonce := make([]byte, 24)
			if _, err := rand.Read(nonce); err != nil {
				return err
			}
			v = Allocation{Task: task, Identity: hex.EncodeToString(nonce), State: "preparing", Workspace: Group{Project: l.Next, Path: "tasks/" + task, Usage: Usage{Limit: a.cfg.Workspace}}, Audit: Group{Project: l.Next + 1, Path: "egress-audit/" + task, Usage: Usage{Limit: a.cfg.Audit}}}
			l.Next += 2
			l.Allocations[task] = v
			if err := a.save(*l); err != nil {
				return err
			}
		}
		if v.State == "preparing" {
			for _, g := range []*Group{&v.Workspace, &v.Audit} {
				p := filepath.Join(a.cfg.Root, g.Path)
				if err := os.Mkdir(p, 0700); err != nil && !errors.Is(err, os.ErrExist) {
					return err
				}
				if err := trustedDir(p, true); err != nil {
					return err
				}
				entries, err := os.ReadDir(p)
				if err != nil {
					return err
				}
				// A partial prepare may contain only our identity marker.
				for _, e := range entries {
					if e.Name() != Marker {
						return fmt.Errorf("%w: dirty partial allocation", ErrUnavailable)
					}
				}
				if err = a.exec.SetLimit(ctx, g.Project, g.Usage.Limit); err != nil {
					return err
				}
				if err = a.exec.Assign(ctx, p, g.Project); err != nil {
					return err
				}
				f, err := os.OpenFile(filepath.Join(p, Marker), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0444)
				if errors.Is(err, os.ErrExist) {
					if e := verifyMarker(p, v.Identity); e != nil {
						return fmt.Errorf("%w: identity marker mismatch", ErrUnavailable)
					}
				} else {
					if err != nil {
						return err
					}
					_, err = f.WriteString(v.Identity)
					if err == nil {
						err = f.Sync()
					}
					err = errors.Join(err, f.Close())
					if err != nil {
						return err
					}
				}
				g.Inode, err = inode(p)
				if err != nil {
					return err
				}
				if err = syncDir(p); err != nil {
					return err
				}
			}
			// Verify the pair before publishing either root to the writer group.
			if err := a.verify(ctx, &v); err != nil {
				return err
			}
			v.State = "publishing"
			l.Allocations[task] = v
			if err := a.save(*l); err != nil {
				return err
			}
		}
		if v.State == "publishing" {
			if err := a.verify(ctx, &v); err != nil {
				return err
			}
			for _, g := range []Group{v.Workspace, v.Audit} {
				p := filepath.Join(a.cfg.Root, g.Path)
				if err := os.Chown(p, os.Geteuid(), a.cfg.WriterGID); err != nil {
					return err
				}
				if err := os.Chmod(p, 0770); err != nil {
					return err
				}
				if err := syncDir(p); err != nil {
					return err
				}
			}
			v.State = "active"
			l.Allocations[task] = v
			if err := a.save(*l); err != nil {
				return err
			}
		}
		if v.State != "active" {
			return fmt.Errorf("%w: allocation is %s", ErrUnavailable, v.State)
		}
		if err := a.verify(ctx, &v); err != nil {
			return err
		}
		if err := a.capacity(ctx, l, Limit{}); err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

func (a *Allocator) verify(ctx context.Context, v *Allocation) error {
	for _, g := range []*Group{&v.Workspace, &v.Audit} {
		p := filepath.Join(a.cfg.Root, g.Path)
		if err := cleanPath(a.cfg.Root, p); err != nil {
			return err
		}
		ino, err := inode(p)
		if err != nil || ino != g.Inode {
			return fmt.Errorf("%w: directory identity mismatch: %s", ErrUnavailable, p)
		}
		id, inherit, err := a.exec.Project(ctx, p)
		if err != nil || id != g.Project || !inherit {
			return fmt.Errorf("%w: project/inheritance mismatch: %s: %v", ErrUnavailable, p, err)
		}
		u, err := a.exec.Usage(ctx, g.Project)
		if err != nil || u.Limit != g.Usage.Limit {
			return fmt.Errorf("%w: quota limit mismatch: %v", ErrUnavailable, err)
		}
		g.Usage = u
		if err := verifyMarker(p, v.Identity); err != nil {
			return err
		}
	}
	v.Enforced = true
	return nil
}

// Retain is an administrative operation after all consumers have been stopped.
// It never releases reservations. Retained data stays on the original projects.
func (a *Allocator) Retain(ctx context.Context, task string, now time.Time) error {
	return a.transaction(ctx, func(l *ledger) error {
		v, ok := l.Allocations[task]
		if !ok {
			return os.ErrNotExist
		}
		if v.State == "retained" {
			return nil
		}
		if v.State != "active" {
			return fmt.Errorf("allocation is %s", v.State)
		}
		if err := a.verify(ctx, &v); err != nil {
			return err
		}
		v.State = "retained"
		v.RetainedAt = now.UTC()
		l.Allocations[task] = v
		return a.save(*l)
	})
}

// Stage renames a retained pair without copying or changing project identities.
// A crash between renames is recoverable by repeating Stage.
func (a *Allocator) Stage(ctx context.Context, task string) error {
	return a.transaction(ctx, func(l *ledger) error {
		v, ok := l.Allocations[task]
		if !ok || v.State != "retained" {
			return errors.New("retained allocation required")
		}
		for _, g := range []*Group{&v.Workspace, &v.Audit} {
			dst := fmt.Sprintf("retained/%s-%d", v.Identity, g.Project)
			src := filepath.Join(a.cfg.Root, g.Path)
			target := filepath.Join(a.cfg.Root, dst)
			if g.Path != dst {
				if _, err := os.Lstat(src); err == nil {
					if err = os.Rename(src, target); err != nil {
						return err
					}
				} else if !errors.Is(err, os.ErrNotExist) {
					return err
				}
				g.Path = dst
			}
		}
		if err := a.verify(ctx, &v); err != nil {
			return err
		}
		for _, rel := range []string{"tasks", "egress-audit", "retained"} {
			if err := syncDir(filepath.Join(a.cfg.Root, rel)); err != nil {
				return err
			}
		}
		l.Allocations[task] = v
		return a.save(*l)
	})
}

// Cleanup requires elapsed retention and quiesced consumers. An unlinked file
// held open still consumes its project: keep the reservation until usage is zero.
// Project IDs and task tombstones are never recycled.
func (a *Allocator) Cleanup(ctx context.Context, task string, now time.Time) error {
	return a.transaction(ctx, func(l *ledger) error {
		v, ok := l.Allocations[task]
		if !ok {
			return os.ErrNotExist
		}
		if v.State == "released" {
			return nil
		}
		if v.State != "retained" || now.Before(v.RetainedAt.Add(time.Duration(a.cfg.RetentionSeconds)*time.Second)) {
			return errors.New("retention has not elapsed")
		}
		for _, g := range []Group{v.Workspace, v.Audit} {
			p := filepath.Join(a.cfg.Root, g.Path)
			if _, err := os.Lstat(p); err == nil {
				ino, e := inode(p)
				if e != nil || ino != g.Inode {
					return fmt.Errorf("%w: cleanup identity mismatch", ErrUnavailable)
				}
				if err = cleanPath(a.cfg.Root, p); err != nil {
					return err
				}
				if err = os.RemoveAll(p); err != nil {
					return err
				}
				if err = syncDir(filepath.Dir(p)); err != nil {
					return err
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			u, err := a.exec.Usage(ctx, g.Project)
			if err != nil {
				return err
			}
			if u.Used != (Limit{}) {
				return errors.New("project still charged; consumers must be quiesced")
			}
		}
		v.State = "released"
		v.Enforced = false
		l.Allocations[task] = v
		return a.save(*l)
	})
}

func syncDir(p string) error {
	f, e := os.Open(p)
	if e != nil {
		return e
	}
	return errors.Join(f.Sync(), f.Close())
}
func cleanPath(root, p string) error {
	rel, err := filepath.Rel(root, p)
	if err != nil || rel == ".." || len(rel) > 3 && rel[:3] == "../" {
		return ErrUnavailable
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return err
	}
	if resolved != p {
		return fmt.Errorf("%w: symlink path", ErrUnavailable)
	}
	return nil
}
