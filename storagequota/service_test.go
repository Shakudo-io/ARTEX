//go:build linux && (amd64 || arm64)

package storagequota

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func unixService(t *testing.T, handler http.Handler) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sq-service-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "storage.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })
	return socket
}
func contractFor(a *Allocator, socket string) Contract {
	return Contract{Socket: socket, StoreID: a.cfg.StoreID, Workspace: a.cfg.Workspace, Audit: a.cfg.Audit}
}
func clientFor(t *testing.T, c Contract) *Client {
	t.Helper()
	client, err := NewClient(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.http.CloseIdleConnections)
	return client
}
func admit(t *testing.T, client *Client, a *Allocator) (Admission, error) {
	t.Helper()
	return client.Admit(t.Context(), "task", filepath.Join(a.cfg.Root, "tasks/task"), filepath.Join(a.cfg.Root, "egress-audit/task"))
}

func TestServiceAdmissionEndToEnd(t *testing.T) {
	a, _ := initialized(t)
	socket := unixService(t, a.Handler())
	c := contractFor(a, socket)
	file := filepath.Join(t.TempDir(), "contract.json")
	raw, _ := json.Marshal(c)
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	client, err := LoadClient(file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.http.CloseIdleConnections)
	first, err := admit(t, client, a)
	if err != nil {
		t.Fatal(err)
	}
	again, err := admit(t, client, a)
	if err != nil || first.Allocation.Identity != again.Allocation.Identity {
		t.Fatalf("reuse: %+v, %v", again, err)
	}
	if first.StoreID != c.StoreID || first.HostWorkspace != filepath.Join(a.cfg.Root, "tasks/task") || first.HostAudit != filepath.Join(a.cfg.Root, "egress-audit/task") {
		t.Fatalf("reply: %+v", first)
	}
	// Mounting another directory is rejected even if its marker bytes are copied.
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, Marker), []byte(first.Allocation.Identity), 0444); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Admit(t.Context(), "task", other, first.HostAudit); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("wrong inode: %v", err)
	}
}

func TestServiceRejectsReplyContractMismatch(t *testing.T) {
	cases := map[string]func(*Admission){
		"store":             func(v *Admission) { v.StoreID = "other" },
		"task":              func(v *Admission) { v.Allocation.Task = "other" },
		"state":             func(v *Admission) { v.Allocation.State = "preparing" },
		"enforcement":       func(v *Admission) { v.Allocation.Enforced = false },
		"identity-length":   func(v *Admission) { v.Allocation.Identity = "short" },
		"identity-format":   func(v *Admission) { v.Allocation.Identity = strings.Repeat("z", 48) },
		"project-zero":      func(v *Admission) { v.Allocation.Workspace.Project = 0 },
		"project-collision": func(v *Admission) { v.Allocation.Audit.Project = v.Allocation.Workspace.Project },
		"workspace-bytes":   func(v *Admission) { v.Allocation.Workspace.Usage.Limit.Bytes += 512 },
		"workspace-inodes":  func(v *Admission) { v.Allocation.Workspace.Usage.Limit.Inodes++ },
		"audit-bytes":       func(v *Admission) { v.Allocation.Audit.Usage.Limit.Bytes += 512 },
		"audit-inodes":      func(v *Admission) { v.Allocation.Audit.Usage.Limit.Inodes++ },
		"workspace-path":    func(v *Admission) { v.Allocation.Workspace.Path = "tasks/other" },
		"audit-path":        func(v *Admission) { v.Allocation.Audit.Path = "tasks/task" },
		"host-relative":     func(v *Admission) { v.HostWorkspace = "relative" },
		"host-traversal":    func(v *Admission) { v.HostAudit = "/data/../other" },
		"host-collision":    func(v *Admission) { v.HostAudit = v.HostWorkspace },
		"workspace-inode":   func(v *Admission) { v.Allocation.Workspace.Inode++ },
		"audit-inode":       func(v *Admission) { v.Allocation.Audit.Inode++ },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			a, _ := initialized(t)
			v := ensure(t, a, "task")
			reply := Admission{Allocation: v, StoreID: a.cfg.StoreID, HostWorkspace: filepath.Join(a.cfg.Root, v.Workspace.Path), HostAudit: filepath.Join(a.cfg.Root, v.Audit.Path)}
			change(&reply)
			socket := unixService(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(reply) }))
			if got, err := admit(t, clientFor(t, contractFor(a, socket)), a); !errors.Is(err, ErrUnavailable) || got != (Admission{}) {
				t.Fatalf("admission = %+v, %v", got, err)
			}
		})
	}
}

func TestServiceRejectsMountedMarkerAndPathChanges(t *testing.T) {
	for _, group := range []string{"tasks", "egress-audit"} {
		for _, kind := range []string{"missing", "content", "permissions", "symlink", "directory", "path-symlink", "relative", "unclean"} {
			t.Run(group+"/"+kind, func(t *testing.T) {
				a, _ := initialized(t)
				v := ensure(t, a, "task")
				reply := Admission{Allocation: v, StoreID: a.cfg.StoreID, HostWorkspace: filepath.Join(a.cfg.Root, v.Workspace.Path), HostAudit: filepath.Join(a.cfg.Root, v.Audit.Path)}
				p := filepath.Join(a.cfg.Root, group, "task")
				marker := filepath.Join(p, Marker)
				if kind == "relative" {
					p = "relative"
				} else if kind == "unclean" {
					p += "/../task"
				} else if kind == "path-symlink" {
					link := filepath.Join(t.TempDir(), "link")
					if err := os.Symlink(p, link); err != nil {
						t.Fatal(err)
					}
					p = link
				} else {
					if err := os.Remove(marker); err != nil {
						t.Fatal(err)
					}
					switch kind {
					case "content":
						if err := os.WriteFile(marker, []byte(strings.Repeat("0", 48)), 0444); err != nil {
							t.Fatal(err)
						}
					case "permissions":
						if err := os.WriteFile(marker, []byte(v.Identity), 0644); err != nil {
							t.Fatal(err)
						}
					case "symlink":
						target := filepath.Join(t.TempDir(), "marker")
						if err := os.WriteFile(target, []byte(v.Identity), 0444); err != nil {
							t.Fatal(err)
						}
						if err := os.Symlink(target, marker); err != nil {
							t.Fatal(err)
						}
					case "directory":
						if err := os.Mkdir(marker, 0444); err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { _ = os.Chmod(marker, 0700) })
					}
				}
				socket := unixService(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(reply) }))
				client := clientFor(t, contractFor(a, socket))
				workspace, audit := reply.HostWorkspace, reply.HostAudit
				if group == "tasks" {
					workspace = p
				} else {
					audit = p
				}
				if _, err := client.Admit(t.Context(), "task", workspace, audit); !errors.Is(err, ErrUnavailable) {
					t.Fatalf("admit=%v", err)
				}
			})
		}
	}
}

func TestServiceErrorsAndContractValidation(t *testing.T) {
	a, f := initialized(t)
	for _, change := range []func(*Contract){
		func(c *Contract) { c.Socket = "relative" }, func(c *Contract) { c.Socket = "/tmp/../socket" }, func(c *Contract) { c.StoreID = "../escape" },
		func(c *Contract) { c.Workspace.Bytes = 0 }, func(c *Contract) { c.Audit.Inodes = 0 },
	} {
		c := contractFor(a, "/protected/socket")
		change(&c)
		if _, err := NewClient(c); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("client=%v", err)
		}
	}
	for _, raw := range []string{`{`, `{"unknown":true}`} {
		file := filepath.Join(t.TempDir(), "contract")
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadClient(file); err == nil {
			t.Fatal("accepted invalid contract")
		}
	}
	if _, err := LoadClient("missing"); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	socket := unixService(t, a.Handler())
	client := clientFor(t, contractFor(a, socket))
	if _, err := client.Admit(t.Context(), "../invalid", "/unused", "/unused"); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	mismatch := contractFor(a, socket)
	mismatch.Audit.Bytes += 512
	if _, err := admit(t, clientFor(t, mismatch), a); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	f.available = Limit{}
	if _, err := admit(t, client, a); !errors.Is(err, ErrCapacity) {
		t.Fatalf("capacity=%v", err)
	}
	for _, tc := range []struct {
		status int
		body   string
	}{{200, "{"}, {503, "unavailable"}, {307, "redirect"}} {
		socket := unixService(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "http://outside.invalid/")
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		if _, err := admit(t, clientFor(t, contractFor(a, socket)), a); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("HTTP %d: %v", tc.status, err)
		}
	}
	if _, err := admit(t, clientFor(t, contractFor(a, filepath.Join(t.TempDir(), "missing.sock"))), a); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestHandlerRejectsMalformedRequestsAndKernelFailures(t *testing.T) {
	a, f := initialized(t)
	for _, body := range []string{`{`, `{"unknown":true}`, `{}`} {
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/ensure/task", strings.NewReader(body)))
		if w.Code != http.StatusConflict {
			t.Fatalf("HTTP %d", w.Code)
		}
	}
	c := contractFor(a, "/socket")
	raw, _ := json.Marshal(c)
	f.checkErr = errInjected
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/ensure/task", strings.NewReader(string(raw))))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("kernel failure HTTP %d", w.Code)
	}
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, httptest.NewRequest(method, "/v1/ensure/task", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s HTTP %d", method, w.Code)
		}
	}
}
