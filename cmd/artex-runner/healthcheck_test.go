package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

func TestHealthcheckCommand(t *testing.T) {
	for _, tc := range []struct {
		name, runnerToken, resumeToken, body string
		status, want                         int
	}{
		{"runner token", "exec-secret", "resume-secret", `{"ok":true,"docker":true}`, 200, 0},
		{"resume token", "", "resume-secret", `{"ok":true,"docker":true}`, 200, 0},
		{"missing tokens", "", "", `{"ok":true,"docker":true}`, 200, 1},
		{"unauthorized", "exec-secret", "", `exec-secret resume-secret`, 401, 1},
		{"backend unavailable", "exec-secret", "", `{"ok":false,"docker":false}`, 409, 1},
		{"false ok", "exec-secret", "", `{"ok":false,"docker":true}`, 200, 1},
		{"false backend", "exec-secret", "", `{"ok":true,"docker":false}`, 200, 1},
		{"empty response", "exec-secret", "", ``, 204, 1},
		{"invalid json", "exec-secret", "", `exec-secret resume-secret`, 200, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				token := tc.runnerToken
				if token == "" {
					token = tc.resumeToken
				}
				if r.Method != "GET" || r.URL.Path != "/v1/health" || r.Header.Get("Authorization") != "Bearer "+token {
					t.Errorf("unexpected health request: method=%s path=%s", r.Method, r.URL.Path)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			t.Setenv(sandbox.EnvRunnerURL, srv.URL)
			t.Setenv(sandbox.EnvRunnerToken, tc.runnerToken)
			t.Setenv(sandbox.EnvResumeToken, tc.resumeToken)
			// A health probe must not construct a backend or need Kubernetes credentials.
			t.Setenv(sandbox.EnvRunnerBackend, "invalid-backend")
			t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
			t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
			var stderr bytes.Buffer
			if code := runCommand(context.Background(), []string{"healthcheck"}, &stderr); code != tc.want {
				t.Fatalf("exit=%d want=%d stderr=%s", code, tc.want, &stderr)
			}
			if strings.Contains(stderr.String(), "secret") {
				t.Fatalf("healthcheck leaked credentials: %s", &stderr)
			}
			if tc.want == 0 && stderr.Len() != 0 {
				t.Fatalf("successful healthcheck wrote output: %s", &stderr)
			}
			if tc.runnerToken == "" && tc.resumeToken == "" && hits.Load() != 0 {
				t.Fatal("unauthenticated probe reached runner")
			}
		})
	}
}

func TestHealthcheckRefusesRedirects(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"ok":true,"docker":true}`))
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.RedirectHandler(target.URL+"/v1/health", http.StatusTemporaryRedirect))
	defer redirect.Close()
	t.Setenv(sandbox.EnvRunnerURL, redirect.URL)
	t.Setenv(sandbox.EnvRunnerToken, "exec-secret")
	var stderr bytes.Buffer
	if code := runCommand(context.Background(), []string{"healthcheck"}, &stderr); code != 1 || hits.Load() != 0 {
		t.Fatalf("redirect: exit=%d target requests=%d", code, hits.Load())
	}
}

func TestHealthcheckDeadline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()
	t.Setenv(sandbox.EnvRunnerURL, srv.URL)
	t.Setenv(sandbox.EnvRunnerToken, "exec-secret")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	var stderr bytes.Buffer
	started := time.Now()
	if code := runCommand(ctx, []string{"healthcheck"}, &stderr); code != 1 {
		t.Fatalf("deadline: exit=%d", code)
	}
	if time.Since(started) > time.Second {
		t.Fatal("healthcheck ignored deadline")
	}
}

func TestHealthcheckDoesNotPrintURLOrArguments(t *testing.T) {
	t.Setenv(sandbox.EnvRunnerToken, "exec-secret")
	t.Setenv(sandbox.EnvRunnerURL, "http://user:exec-secret@127.0.0.1:1?resume-secret")
	for _, args := range [][]string{{"healthcheck"}, {"healthcheck", "exec-secret"}, {"resume-secret"}} {
		var stderr bytes.Buffer
		if code := runCommand(context.Background(), args, &stderr); code == 0 {
			t.Fatal("invalid probe succeeded")
		}
		if stderr.Len() == 0 || strings.Contains(stderr.String(), "secret") {
			t.Fatalf("unsafe diagnostic: %s", &stderr)
		}
	}
}
