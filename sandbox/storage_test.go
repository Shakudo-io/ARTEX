package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/storagequota"
)

type admitFunc func(context.Context, string, string, string) (storagequota.Admission, error)

func (f admitFunc) Admit(ctx context.Context, task, workspace, audit string) (storagequota.Admission, error) {
	return f(ctx, task, workspace, audit)
}

// Lifecycle fixtures exercise the engines, independently of root and XFS.
// Real quota enforcement is covered separately by the storage-host validation.
func fakeStorage() storagequota.Admitter {
	return admitFunc(func(ctx context.Context, task, workspace, audit string) (storagequota.Admission, error) {
		if err := ctx.Err(); err != nil {
			return storagequota.Admission{}, err
		}
		for _, p := range []string{workspace, audit} {
			if err := os.MkdirAll(p, 0777); err != nil {
				return storagequota.Admission{}, err
			}
			if err := os.Chmod(p, 0777); err != nil {
				return storagequota.Admission{}, err
			}
		}
		return storagequota.Admission{HostWorkspace: workspace, HostAudit: audit, Allocation: storagequota.Allocation{
			Task: task, State: "active", Enforced: true,
			Workspace: storagequota.Group{Path: "tasks/" + task}, Audit: storagequota.Group{Path: "egress-audit/" + task},
		}}, nil
	})
}

func TestStorageAdmissionFailsBeforeEngineMutation(t *testing.T) {
	for _, failure := range []error{nil, storagequota.ErrUnavailable, storagequota.ErrCapacity} {
		name := "missing"
		if failure != nil {
			name = failure.Error()
		}
		t.Run(name, func(t *testing.T) {
			f, srv := newFakeKubeAPI(t)
			kube := newTestKubeBackend(t, f, srv)
			docker := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Errorf("unexpected Docker call: %s", r.URL.Path) }))
			kube.cfg.Storage, docker.cfg.Storage = nil, nil
			if failure != nil {
				reject := admitFunc(func(context.Context, string, string, string) (storagequota.Admission, error) {
					return storagequota.Admission{}, failure
				})
				kube.cfg.Storage, docker.cfg.Storage = reject, reject
			}
			want := failure
			if want == nil {
				want = storagequota.ErrUnavailable
			}
			for _, b := range []Backend{kube, docker} {
				if _, err := b.Exec(t.Context(), "blocked", execReq("true")); !errors.Is(err, want) {
					t.Fatalf("Exec = %v, want %v", err, want)
				}
			}
			if len(f.opsSnapshot()) != 0 {
				t.Fatalf("Kubernetes touched before storage admission: %v", f.opsSnapshot())
			}
			w := httptest.NewRecorder()
			(&RunnerServer{}).writeBackendErr(w, want)
			if w.Code != http.StatusInsufficientStorage {
				t.Fatalf("HTTP %d", w.Code)
			}
		})
	}
}

func TestKubeStorageSubpathMismatch(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.TasksSubPath = "other" })
	if _, err := b.ensureTask(t.Context(), "task", nil, nil); !errors.Is(err, storagequota.ErrUnavailable) {
		t.Fatalf("ensure = %v", err)
	}
	if len(f.opsSnapshot()) != 0 {
		t.Fatal("created objects for mismatched subPath")
	}
}

func TestDockerStorageBindsAndSeccomp(t *testing.T) {
	var specs []map[string]any
	b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/networks/") && r.Method == http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == "/containers/create":
			var spec map[string]any
			if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
				t.Error(err)
			}
			specs = append(specs, spec)
			_, _ = w.Write([]byte(`{"Id":"created"}`))
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	b.cfg.Storage = admitFunc(func(context.Context, string, string, string) (storagequota.Admission, error) {
		return storagequota.Admission{HostWorkspace: "/authority/tasks/task", HostAudit: "/authority/egress-audit/task"}, nil
	})
	if _, err := b.ensureTask(t.Context(), "task", nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(specs) != 2 {
		t.Fatalf("got %d specs", len(specs))
	}
	for i, mount := range []string{"/authority/egress-audit/task:/audit:rw", "/authority/tasks/task:/workspace:rw"} {
		host := specs[i]["HostConfig"].(map[string]any)
		if got := host["Binds"].([]any)[0]; got != mount {
			t.Fatalf("bind = %v", got)
		}
		opts := host["SecurityOpt"].([]any)
		if len(opts) != 2 || opts[1] != "seccomp="+storagequota.SeccompProfile() {
			t.Fatal("quota seccomp profile missing")
		}
	}
}
