package lifecycle

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

// ControlHandler belongs exclusively on the internal panel control listener.
// Tokens are given only to the reaper and resume Jobs, never user API callers.
// Deployment NetworkPolicies must restrict this port to those Jobs.
func ControlHandler(store *Store, drainToken, resumeToken, execToken string, verify func(*http.Request, string, Request, Record) error) (http.Handler, error) {
	drainToken = strings.TrimSpace(drainToken)
	resumeToken = strings.TrimSpace(resumeToken)
	execToken = strings.TrimSpace(execToken)
	if drainToken == "" || resumeToken == "" || drainToken == resumeToken || drainToken == execToken || resumeToken == execToken {
		return nil, errors.New("distinct drain and resume tokens required")
	}
	mux := http.NewServeMux()
	for path, op := range map[string]string{"/api/drain": Drain, "/api/drain/complete": DrainComplete, "/api/resume/prepare": Prepare, "/api/resume/complete": ResumeComplete} {
		token := drainToken
		if op == Prepare || op == ResumeComplete {
			token = resumeToken
		}
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
				http.Error(w, "unauthorized", 401)
				return
			}
			var q Request
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
			dec.DisallowUnknownFields()
			if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || q.PanelTerminated || q.CleanupComplete {
				http.Error(w, "invalid lifecycle request", 400)
				return
			}
			var check func(Record) error
			if op == DrainComplete || op == ResumeComplete {
				check = func(record Record) error {
					if verify == nil {
						return errors.New("runner gate verifier required")
					}
					return verify(r, op, q, record)
				}
			}
			out, err := store.Apply(r.Context(), op, q, check)
			if err != nil {
				code := 503
				if errors.Is(err, ErrConflict) {
					code = 409
				}
				if errors.Is(err, ErrRequest) {
					code = 400
				}
				http.Error(w, http.StatusText(code), code)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(out)
		})
	}
	return mux, nil
}
