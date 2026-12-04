package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/server"
)

// This test also runs as UID/GID 10001 in the offline non-root verification.
// No local executor, Bash probe, database or insecure override is needed.
func TestRemotePanelStartup(t *testing.T) {
	if _, set := os.LookupEnv(server.AllowUnisolatedEnv); set {
		t.Fatal("ARTEX_ALLOW_UNISOLATED must be unset")
	}
	t.Setenv(sandbox.EnvSandboxMode, sandbox.ModeRequired)
	t.Setenv("TMPDIR", t.TempDir())
	for _, tc := range []struct {
		name, body string
		status     int
		wantOK     bool
	}{
		{"healthy docker", `{"ok":true,"docker":true}`, 200, true},
		// Kubernetes preserves the existing Docker wire field for readiness.
		{"healthy kubernetes", `{"ok":true,"docker":true,"version":"kube"}`, 200, true},
		{"backend down", `{"ok":false,"docker":false}`, 409, false},
		{"not ready", `{"ok":true,"docker":false}`, 200, false},
		{"false ok", `{"ok":false,"docker":true}`, 200, false},
		{"wrong token", "runner-secret", 401, false},
		{"malformed", "runner-secret", 200, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			runner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != "GET" || r.URL.Path != "/v1/health" || r.Header.Get("Authorization") != "Bearer runner-secret" {
					t.Errorf("unexpected health request: %s %s", r.Method, r.URL.Path)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer runner.Close()
			cfg := sandbox.PanelConfig{Mode: sandbox.ModeRequired, RunnerURL: runner.URL, RunnerToken: "runner-secret"}
			dir := t.TempDir()
			pathBefore := os.Getenv("PATH")
			priv, st, err := preparePanelIsolation(t.Context(), cfg, sandbox.NewClient(cfg.RunnerURL, cfg.RunnerToken), panelIsolationOptions{
				targets: server.IsolationTargets{DataDir: filepath.Join(dir, "data")},
			})
			if (err == nil) != tc.wantOK || calls.Load() != 1 {
				t.Fatalf("priv=%+v status=%+v err=%v health calls=%d", priv, st, err, calls.Load())
			}
			if tc.wantOK && st.Mode != server.IsolationIsolated {
				t.Fatalf("status=%+v", st)
			}
			if err != nil && (st.Mode != "" || strings.Contains(err.Error(), "runner-secret")) {
				t.Fatalf("failed posture leaked credentials or claimed isolation: %+v %v", st, err)
			}
			if os.Getenv("PATH") != pathBefore {
				t.Fatal("remote startup installed a local Bash shim")
			}
			if tc.wantOK && !priv.Enabled {
				if _, err := os.Stat(filepath.Join(dir, "data", "exec-home")); !os.IsNotExist(err) {
					t.Fatal("non-root remote startup prepared a local executor home")
				}
			}
		})
	}
}

func TestRemotePanelStartupRejectsUnsafeConfiguration(t *testing.T) {
	if _, set := os.LookupEnv(server.AllowUnisolatedEnv); set {
		t.Fatal("ARTEX_ALLOW_UNISOLATED must be unset")
	}
	t.Setenv(sandbox.EnvSandboxMode, sandbox.ModeRequired)
	cfg := sandbox.PanelConfig{Mode: sandbox.ModeRequired, RunnerURL: "http://127.0.0.1:1", RunnerToken: "runner-secret"}
	for _, opts := range []panelIsolationOptions{
		{allowUnisolated: true}, {execExplicit: true}, {sharedBrowser: true}, {},
	} {
		_, st, err := preparePanelIsolation(t.Context(), cfg, sandbox.NewClient(cfg.RunnerURL, cfg.RunnerToken), opts)
		if err == nil || st.Mode != "" {
			t.Fatalf("unsafe/unavailable startup accepted: %+v %+v %v", opts, st, err)
		}
	}
	for _, missing := range []string{"token", "url", "client", "mode"} {
		t.Run(missing, func(t *testing.T) {
			c := cfg
			var client server.SandboxClient = sandbox.NewClient(c.RunnerURL, c.RunnerToken)
			switch missing {
			case "token":
				c.RunnerToken = ""
			case "url":
				c.RunnerURL = ""
			case "client":
				client = nil
			case "mode":
				c.Mode = "invalid"
			}
			_, st, err := preparePanelIsolation(t.Context(), c, client, panelIsolationOptions{})
			if err == nil || st.Mode != "" {
				t.Fatalf("missing %s accepted: %+v %v", missing, st, err)
			}
		})
	}
}
