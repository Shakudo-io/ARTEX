package sandbox

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRunnerResumeTokenHealthOnly(t *testing.T) {
	backend := newFakeBackend()
	rs, err := NewRunnerServer("exec-token", "test", backend, WithResumeToken("resume-token"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	for _, token := range []string{"exec-token", "resume-token"} {
		health, err := NewClient(srv.URL, token).Health(context.Background())
		if err != nil || !health.OK || !health.Docker {
			t.Fatalf("health for %s: %+v, %v", token, health, err)
		}
	}
	for _, token := range []string{"", "wrong-token", "drain-token"} {
		if _, err := NewClient(srv.URL, token).Health(context.Background()); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("health for %q: %v, want unauthorized", token, err)
		}
	}
	// Even a valid task, already present in the backend, cannot be controlled
	// using the resume credential. The exec credential retains its usual access.
	if _, err := NewClient(srv.URL, "exec-token").Exec(context.Background(), "42", ExecRequest{Argv: []string{"authorized-exec"}}); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"resume-token", "drain-token", ""} {
		client := NewClient(srv.URL, token)
		if _, err := client.Exec(context.Background(), "42", ExecRequest{Argv: []string{"true"}}); !errors.Is(err, ErrUnauthorized) {
			t.Errorf("exec for %q: %v", token, err)
		}
		if _, err := client.Kill(context.Background(), "42"); !errors.Is(err, ErrUnauthorized) {
			t.Errorf("kill for %q: %v", token, err)
		}
		if _, err := client.Delete(context.Background(), "42"); !errors.Is(err, ErrUnauthorized) {
			t.Errorf("delete for %q: %v", token, err)
		}
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if strings.Join(backend.lastExecReq.Argv, " ") != "authorized-exec" || len(backend.killed) != 0 || len(backend.deleted) != 0 {
		t.Fatalf("unauthorized backend mutation: exec=%v kill=%v delete=%v", backend.lastExecReq.Argv, backend.killed, backend.deleted)
	}
}

func TestRunnerRejectsEqualExecAndResumeTokens(t *testing.T) {
	if _, err := NewRunnerServer("same-token", "test", newFakeBackend(), WithResumeToken(" same-token ")); err == nil || strings.Contains(err.Error(), "same-token") {
		t.Fatalf("equal tokens: %v", err)
	}
	// Leaving the optional token unset keeps existing runner deployments usable.
	if _, err := NewRunnerServer("exec-token", "test", newFakeBackend(), WithResumeToken("")); err != nil {
		t.Fatal(err)
	}
}

func TestKubeRunnerAuthenticatedHealth(t *testing.T) {
	api, apiServer := newFakeKubeAPI(t)
	backend := newTestKubeBackend(t, api, apiServer)
	rs, err := NewRunnerServer("exec-token", "test-kube", backend, WithResumeToken("resume-token"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	for _, token := range []string{"exec-token", "resume-token"} {
		client := NewClient(srv.URL, token)
		h, err := client.Health(context.Background())
		if err != nil || !h.OK || !h.Docker || h.Workers != 0 || h.Version != "test-kube" {
			t.Fatalf("Kubernetes health: %+v, %v", h, err)
		}
		api.failPing.Store(true)
		if _, err := client.Health(context.Background()); !IsUnavailable(err) {
			t.Fatalf("Kubernetes permission failure reported ready: %v", err)
		}
		api.failPing.Store(false)
	}
	if len(api.opsSnapshot()) != 0 || api.count("pods") != 0 || api.count("services") != 0 || api.count("networkpolicies") != 0 {
		t.Fatal("health probe mutated Kubernetes resources")
	}
	// A probe must authenticate before it tries even a read of the backend.
	r := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	w := httptest.NewRecorder()
	rs.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated health: %d", w.Code)
	}
}
