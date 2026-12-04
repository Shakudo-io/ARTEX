package sandbox

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/storagequota"
)

// Backend is the container lifecycle backend used by RunnerServer (DockerBackend in production,
// fake backend in unit tests).
type Backend interface {
	Ping(ctx context.Context) error
	Recover(ctx context.Context) (int, error)
	WorkerCount() int
	Exec(ctx context.Context, taskID string, req ExecRequest) (ExecResponse, error)
	Kill(ctx context.Context, taskID string) error
	Delete(ctx context.Context, taskID string) error
}

// RunnerServer implements the pinned HTTP API from CONTRACT.md §3.
type RunnerServer struct {
	token       string
	resumeToken string
	drainToken  string
	gate        execGate
	version     string
	backend     Backend
	mux         *http.ServeMux
}

// RunnerOption configures an optional runner capability.
type RunnerOption func(*RunnerServer)

// WithResumeToken permits a separate credential for runner health and resume. It never
// grants task execution, kill or delete access. Empty leaves this access disabled.
func WithResumeToken(token string) RunnerOption {
	return func(rs *RunnerServer) { rs.resumeToken = strings.TrimSpace(token) }
}

// NewRunnerServer builds an authenticated RunnerServer. Empty token is refused.
func NewRunnerServer(token, version string, backend Backend, opts ...RunnerOption) (*RunnerServer, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("ARTEX_RUNNER_TOKEN is required")
	}
	if version == "" {
		version = "dev"
	}
	rs := &RunnerServer{
		token:   token,
		version: version,
		backend: backend,
		mux:     http.NewServeMux(),
	}
	for _, opt := range opts {
		opt(rs)
	}
	if rs.drainToken != "" && (rs.drainToken == rs.token || rs.drainToken == rs.resumeToken) {
		return nil, errors.New("ARTEX_DRAIN_TOKEN must differ from exec and resume tokens")
	}
	if rs.resumeToken != "" && rs.resumeToken == rs.token {
		return nil, errors.New("ARTEX_RESUME_TOKEN must differ from ARTEX_RUNNER_TOKEN")
	}
	rs.mux.HandleFunc("POST /v1/drain", rs.withTokens(rs.handleGate(true), rs.drainToken))
	rs.mux.HandleFunc("POST /v1/resume", rs.withTokens(rs.handleGate(false), rs.resumeToken))
	rs.mux.HandleFunc("GET /v1/audit", rs.withAuth(func(w http.ResponseWriter, r *http.Request) {
		b, ok := rs.backend.(interface{ AuditMetrics() (AuditMetrics, error) })
		if !ok {
			writeRunnerErr(w, http.StatusServiceUnavailable, "audit accounting unavailable")
			return
		}
		m, err := b.AuditMetrics()
		if err != nil {
			rs.writeBackendErr(w, err)
			return
		}
		writeRunnerJSON(w, http.StatusOK, m)
	}))
	rs.mux.HandleFunc("GET /v1/health", rs.withTokens(rs.handleHealth, rs.token, rs.resumeToken))
	rs.mux.HandleFunc("POST /v1/tasks/{id}/exec", rs.withAuth(rs.handleExec))
	rs.mux.HandleFunc("POST /v1/tasks/{id}/kill", rs.withAuth(rs.handleKill))
	rs.mux.HandleFunc("DELETE /v1/tasks/{id}", rs.withAuth(rs.handleDelete))
	return rs, nil
}

// Handler returns the HTTP handler for artex-runner.
func (rs *RunnerServer) Handler() http.Handler { return rs.mux }

func (rs *RunnerServer) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return rs.withTokens(next, rs.token)
}

func (rs *RunnerServer) withTokens(next http.HandlerFunc, tokens ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			writeRunnerErr(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		got := strings.TrimPrefix(auth, "Bearer ")
		matched := 0
		for _, token := range tokens {
			if token != "" {
				matched |= subtle.ConstantTimeCompare([]byte(got), []byte(token))
			}
		}
		if matched != 1 {
			writeRunnerErr(w, http.StatusUnauthorized, "invalid bearer token")
			return
		}
		next(w, r)
	}
}

func (rs *RunnerServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	dockerOK := rs.backend != nil && rs.backend.Ping(r.Context()) == nil
	workers := 0
	if rs.backend != nil {
		workers = rs.backend.WorkerCount()
	}
	resp := HealthResponse{
		OK:      dockerOK,
		Docker:  dockerOK,
		Workers: workers,
		Version: rs.version,
	}
	if !dockerOK {
		writeRunnerJSON(w, http.StatusConflict, resp)
		return
	}
	writeRunnerJSON(w, http.StatusOK, resp)
}

func (rs *RunnerServer) handleExec(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req ExecRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if err := ValidateExecRequest(&req); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if d := req.droppedScope; len(d) > 0 {
		if len(d) > 20 {
			d = append(d[:20:20], fmt.Sprintf("... %d more", len(req.droppedScope)-20))
		}
		log.Printf("[runner] task %s: dropped %d invalid scope entries: %q", taskID, len(req.droppedScope), d)
	}
	ctx, done, ok := rs.gate.admit(r.Context())
	if !ok {
		writeRunnerErr(w, 409, "runner drained")
		return
	}
	defer done()
	res, err := rs.backend.Exec(ctx, taskID, req)
	if err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, res)
}

func (rs *RunnerServer) handleKill(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := rs.backend.Kill(r.Context(), taskID); err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, KillResponse{Killed: true})
}

func (rs *RunnerServer) handleDelete(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := rs.backend.Delete(r.Context(), taskID); err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, DeleteResponse{Deleted: true})
}

func (rs *RunnerServer) writeBackendErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, storagequota.ErrUnavailable), errors.Is(err, storagequota.ErrCapacity):
		writeRunnerErr(w, http.StatusInsufficientStorage, err.Error())
	case errors.Is(err, ErrAuditUnavailable):
		writeRunnerErr(w, http.StatusInsufficientStorage, err.Error())
	case errors.Is(err, ErrBadRequest):
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, ErrNotFound):
		writeRunnerErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrDockerUnavailable):
		writeRunnerErr(w, http.StatusConflict, err.Error())
	default:
		log.Printf("[runner] backend error: %v", err)
		writeRunnerErr(w, http.StatusInternalServerError, fmt.Sprintf("runner error: %v", err))
	}
}

func writeRunnerJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeRunnerErr(w http.ResponseWriter, code int, msg string) {
	writeRunnerJSON(w, code, map[string]string{"error": msg})
}
