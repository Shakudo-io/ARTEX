package sandbox

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestClientRefusesRedirects(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		for _, method := range []string{"health", "exec"} {
			t.Run(http.StatusText(status)+"/"+method, func(t *testing.T) {
				var hits atomic.Int32
				// A same-origin redirect would forward the bearer token too.
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/redirected" {
						hits.Add(1)
						writeRunnerJSON(w, http.StatusOK, map[string]bool{"ok": true, "docker": true})
						return
					}
					http.Redirect(w, r, "/redirected", status)
				}))
				defer srv.Close()
				client := NewClient(srv.URL, "runner-token")
				var err error
				if method == "health" {
					_, err = client.Health(context.Background())
				} else {
					_, err = client.Exec(context.Background(), "42", ExecRequest{Argv: []string{"true"}})
				}
				if !errors.Is(err, ErrRunnerUnavailable) || hits.Load() != 0 {
					t.Fatalf("redirect: err=%v redirected requests=%d", err, hits.Load())
				}
			})
		}
	}
}

func TestClientRefusesCredentialBearingURLs(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		writeRunnerJSON(w, http.StatusOK, HealthResponse{OK: true, Docker: true})
	}))
	defer srv.Close()
	for _, raw := range []string{
		"http://user:secret@" + srv.Listener.Addr().String(),
		srv.URL + "?token=secret",
		srv.URL + "#secret",
	} {
		if _, err := NewClient(raw, "runner-token").Health(context.Background()); !errors.Is(err, ErrRunnerUnavailable) {
			t.Errorf("credential-bearing URL: err=%v", err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("sent %d requests to credential-bearing URLs", hits.Load())
	}
}
