package sandbox

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRunnerLifecycleTokensAndGenerations(t *testing.T) {
	b := newFakeBackend()
	rs, err := NewRunnerServer("exec", "test", b, WithDrainToken("drain"), WithResumeToken("resume"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	request := func(path, token, body string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		rs.Handler().ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d %s", path, token, w.Code, w.Body.String())
		}
	}
	for _, token := range []string{"exec", "resume", "bad", ""} {
		request("/v1/drain", token, `{"key":"reaper/1","generation":1}`, 401)
	}
	for _, token := range []string{"exec", "drain", "bad", ""} {
		request("/v1/resume", token, `{"key":"resume/1","generation":2}`, 401)
	}
	request("/v1/drain", "drain", `{"key":"reaper/1","generation":1}`, 200)
	request("/v1/drain", "drain", `{"key":"reaper/1","generation":1}`, 200)
	request("/v1/drain", "drain", `{"key":"reaper/1","generation":1,"check":true}`, 200)
	request("/v1/drain", "drain", `{"key":"reaper/other","generation":1}`, 409)
	if _, err := NewClient(srv.URL, "exec").Exec(t.Context(), "42", ExecRequest{Argv: []string{"true"}}); err == nil {
		t.Fatal("exec while drained")
	}
	request("/v1/resume", "resume", `{"key":"resume/1","generation":2}`, 200)
	request("/v1/resume", "resume", `{"key":"resume/1","generation":2}`, 200)
	request("/v1/resume", "resume", `{"key":"resume/2","generation":2}`, 409)
	request("/v1/resume", "resume", `{"key":"resume/2","generation":2,"takeover":true,"no_active_job":true}`, 200)
	request("/v1/resume", "resume", `{"key":"resume/1","generation":2}`, 409)
	request("/v1/drain", "drain", `{"key":"reaper/1","generation":1}`, 409)
	if _, err := NewClient(srv.URL, "exec").Exec(t.Context(), "42", ExecRequest{Argv: []string{"true"}}); err != nil {
		t.Fatal(err)
	}
	request("/v1/drain", "drain", `{"key":"reaper/2","generation":3}`, 200)
	request("/v1/resume", "resume", `{"key":"resume/2","generation":2}`, 409)
	for _, pair := range [][2]string{{"same", "exec"}, {"same", "same"}, {"exec", "resume"}} {
		if _, err := NewRunnerServer("exec", "", b, WithDrainToken(pair[0]), WithResumeToken(pair[1])); err == nil {
			t.Fatal("token collision accepted", pair)
		}
	}
}

type cancelExecBackend struct {
	*fakeBackend
	entered, done chan struct{}
}

func (b *cancelExecBackend) Exec(ctx context.Context, _ string, _ ExecRequest) (ExecResponse, error) {
	close(b.entered)
	<-ctx.Done()
	close(b.done)
	return ExecResponse{}, ctx.Err()
}
func TestRunnerDrainWaitsForInflightExec(t *testing.T) {
	b := &cancelExecBackend{fakeBackend: newFakeBackend(), entered: make(chan struct{}), done: make(chan struct{})}
	rs, err := NewRunnerServer("exec", "", b, WithDrainToken("drain"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = NewClient(srv.URL, "exec").Exec(context.Background(), "42", ExecRequest{Argv: []string{"true"}})
	}()
	<-b.entered
	q := GateRequest{Key: "reaper/1", Generation: 1}
	if _, err = NewClient(srv.URL, "drain").Gate(t.Context(), true, q); err == nil {
		t.Fatal("drain succeeded before exec exited")
	}
	<-done
	<-b.done
	if _, err = NewClient(srv.URL, "drain").Gate(t.Context(), true, q); err != nil {
		t.Fatal(err)
	}
}
