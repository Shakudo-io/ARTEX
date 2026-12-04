//go:build linux && (amd64 || arm64)

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Autumn-27/artex/storagequota"
)

type fakeExecutor struct {
	usage    map[uint32]storagequota.Usage
	projects map[uint64]uint32
}

func (f *fakeExecutor) Check(context.Context, storagequota.Config) (storagequota.Limit, error) {
	return storagequota.Limit{Bytes: 1 << 20, Inodes: 1000}, nil
}
func (f *fakeExecutor) SetLimit(_ context.Context, id uint32, l storagequota.Limit) error {
	f.usage[id] = storagequota.Usage{Limit: l}
	return nil
}
func (f *fakeExecutor) Usage(_ context.Context, id uint32) (storagequota.Usage, error) {
	return f.usage[id], nil
}
func (f *fakeExecutor) Assign(_ context.Context, p string, id uint32) error {
	var st syscall.Stat_t
	if err := syscall.Stat(p, &st); err != nil {
		return err
	}
	f.projects[st.Ino] = id
	return nil
}
func (f *fakeExecutor) Project(_ context.Context, p string) (uint32, bool, error) {
	var st syscall.Stat_t
	err := syscall.Stat(p, &st)
	return f.projects[st.Ino], true, err
}

func commandFixture(t *testing.T) (string, func(string) (storagequota.Executor, error)) {
	t.Helper()
	gid := os.Getgid()
	if gid == 0 {
		gid = 1
	}
	cfg := storagequota.Config{StoreID: "test-store", Root: t.TempDir(), Device: "/dev/fake-xfs", Workspace: storagequota.Limit{Bytes: 8192, Inodes: 20}, Audit: storagequota.Limit{Bytes: 4096, Inodes: 10}, Capacity: storagequota.Limit{Bytes: 65536, Inodes: 200}, Headroom: storagequota.Limit{Bytes: 4096, Inodes: 10}, FirstProject: 100, LastProject: 110, WriterGID: gid, RetentionSeconds: 60}
	raw, _ := json.Marshal(cfg)
	file := filepath.Join(t.TempDir(), "storage.json")
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	f := &fakeExecutor{usage: map[uint32]storagequota.Usage{}, projects: map[uint64]uint32{}}
	return file, func(device string) (storagequota.Executor, error) {
		if device != "" && device != cfg.Device {
			t.Errorf("device=%s", device)
		}
		return f, nil
	}
}
func capture(t *testing.T, fn func() error) ([]byte, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = old; _ = r.Close(); _ = w.Close() }()
	err = fn()
	_ = w.Close()
	raw, e := io.ReadAll(r)
	if e != nil {
		t.Fatal(e)
	}
	return raw, err
}
func TestStorageCommands(t *testing.T) {
	file, factory := commandFixture(t)
	exec := func(args ...string) error {
		return runWithExecutor(t.Context(), append([]string{file}, args...), factory)
	}
	if err := exec("init"); err != nil {
		t.Fatal(err)
	}
	raw, err := capture(t, func() error { return exec("provision", "task") })
	if err != nil {
		t.Fatal(err)
	}
	var v storagequota.Allocation
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.Task != "task" || v.State != "active" || !v.Enforced {
		t.Fatalf("provision=%+v", v)
	}
	raw, err = capture(t, func() error { return exec("status") })
	if err != nil {
		t.Fatal(err)
	}
	var report []storagequota.Allocation
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if len(report) != 1 || report[0].Identity != v.Identity {
		t.Fatalf("status=%s", raw)
	}
	if err := exec("retain", "task"); err != nil {
		t.Fatal(err)
	}
	if err := exec("stage", "task"); err != nil {
		t.Fatal(err)
	}
	if err := exec("cleanup", "task"); err == nil {
		t.Fatal("cleanup bypassed retention")
	}
	if err := exec("provision", "task"); !errors.Is(err, storagequota.ErrUnavailable) {
		t.Fatal(err)
	}
	if err := exec("init"); !errors.Is(err, os.ErrExist) {
		t.Fatal("init overwrote ledger")
	}
}
func TestCommandInputAndFactoryErrors(t *testing.T) {
	file, factory := commandFixture(t)
	for _, args := range [][]string{nil, {file}, {file, "unknown"}, {file, "init", "extra"}, {file, "serve"}, {file, "provision"}, {file, "cleanup", "task", "extra"}, {"missing", "init"}} {
		if err := runWithExecutor(t.Context(), args, factory); err == nil {
			t.Fatalf("accepted %q", args)
		}
	}
	for _, raw := range []string{`{`, `{"unknown":true}`, `{}`} {
		path := filepath.Join(t.TempDir(), "invalid.json")
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if err := runWithExecutor(t.Context(), []string{path, "init"}, factory); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	injected := errors.New("no root or XFS")
	if err := runWithExecutor(t.Context(), []string{file, "init"}, func(string) (storagequota.Executor, error) { return nil, injected }); !errors.Is(err, injected) {
		t.Fatal(err)
	}
	for _, socket := range []string{"relative.sock", "/tmp/../socket", filepath.Join(t.TempDir(), "socket")} {
		if err := runWithExecutor(t.Context(), []string{file, "serve", socket}, factory); err == nil {
			t.Fatal("served an unprotected socket")
		}
	}
}

func TestSeccompCommandDoesNotRequireRootOrConfiguration(t *testing.T) {
	raw, err := capture(t, func() error { return run(t.Context(), []string{"seccomp"}) })
	if err != nil || string(raw) != storagequota.SeccompProfile()+"\n" {
		t.Fatalf("seccomp: %s, %v", raw, err)
	}
}
