//go:build linux && (amd64 || arm64)

package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/testpki"
	"github.com/Autumn-27/artex/storagequota"
)

type fakeExecutor struct {
	usage    map[uint32]storagequota.Usage
	projects map[uint64]uint32
}

func TestStorageServeTLSAdmissionAndShutdown(t *testing.T) {
	file, factory := commandFixture(t)
	if err := runWithExecutor(t.Context(), []string{file, "init"}, factory); err != nil {
		t.Fatal(err)
	}
	var cfg storagequota.Config
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	ca := testpki.New(t)
	server := ca.Issue(t, "storage.test", x509.ExtKeyUsageServerAuth, false)
	cert := ca.Issue(t, "runner.test", x509.ExtKeyUsageClientAuth, false)
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reservation.Addr().String()
	_ = reservation.Close()
	listenerFile := filepath.Join(t.TempDir(), "listener.json")
	raw, err = json.Marshal(storagequota.ListenerConfig{Address: address, TLSFiles: storagequota.TLSFiles{CAFile: ca.CAFile, CertFile: server.CertFile, KeyFile: server.KeyFile}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(listenerFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	startStorageService(t, file, factory, "serve-tls", listenerFile, "tcp", address)
	client, err := storagequota.NewClient(storagequota.Contract{StoreID: cfg.StoreID, Workspace: cfg.Workspace, Audit: cfg.Audit,
		Endpoint: "https://" + address, Timeout: "2s", TLS: &storagequota.ClientTLSConfig{ServerName: "storage.test", TLSFiles: storagequota.TLSFiles{CAFile: ca.CAFile, CertFile: cert.CertFile, KeyFile: cert.KeyFile}}})
	if err != nil {
		t.Fatal(err)
	}
	workspace, audit := filepath.Join(cfg.Root, "tasks/task"), filepath.Join(cfg.Root, "egress-audit/task")
	first, err := client.Admit(t.Context(), "task", workspace, audit)
	if err != nil || first.StoreID != cfg.StoreID {
		t.Fatalf("TLS admission: %+v, %v", first, err)
	}
	again, err := client.Admit(t.Context(), "task", workspace, audit)
	if err != nil || again.Allocation.Identity != first.Allocation.Identity {
		t.Fatalf("TLS reuse: %+v, %v", again, err)
	}
}

func startStorageService(t *testing.T, file string, factory func(string) (storagequota.Executor, error), command, argument, network, address string) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- runWithExecutor(ctx, []string{file, command, argument}, factory) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("shutdown: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("storage service did not stop")
		}
	})
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn, err := net.DialTimeout(network, address, 50*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("storage service did not start: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStorageServeUnixAdmissionAndSocketProtection(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected socket ancestry requires storage-host root")
	}
	// /tmp is deliberately rejected by protectedSocket, even for root.
	dir, err := os.MkdirTemp("/", "sq-cmd-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "storage.sock")
	file, factory := commandFixture(t)
	if err := runWithExecutor(t.Context(), []string{file, "init"}, factory); err != nil {
		t.Fatal(err)
	}
	var cfg storagequota.Config
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	startStorageService(t, file, factory, "serve", socket, "unix", socket)
	st, err := os.Stat(socket)
	if err != nil || st.Mode().Perm() != 0700 {
		t.Fatalf("socket permissions: %v, %v", st, err)
	}
	client, err := storagequota.NewClient(storagequota.Contract{Socket: socket, StoreID: cfg.StoreID, Workspace: cfg.Workspace, Audit: cfg.Audit})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Admit(t.Context(), "task", filepath.Join(cfg.Root, "tasks/task"), filepath.Join(cfg.Root, "egress-audit/task")); err != nil {
		t.Fatalf("Unix admission: %v", err)
	}
	// A second authority must never unlink or replace a live socket.
	if err := runWithExecutor(t.Context(), []string{file, "serve", socket}, factory); err == nil {
		t.Fatal("replaced live storage socket")
	}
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
