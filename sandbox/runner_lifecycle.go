package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
)

const EnvDrainToken = "ARTEX_DRAIN_TOKEN"

type GateRequest struct {
	Key         string `json:"key"`
	Generation  int64  `json:"generation"`
	Check       bool   `json:"check,omitempty"`
	Takeover    bool   `json:"takeover,omitempty"`
	NoActiveJob bool   `json:"no_active_job,omitempty"`
}
type GateResponse struct {
	Generation int64  `json:"generation"`
	Key        string `json:"key"`
	Drained    bool   `json:"drained"`
}
type execGate struct {
	mu         sync.Mutex
	generation int64
	key        string
	drained    bool
	revoked    map[string]bool
	next       uint64
	running    map[uint64]context.CancelFunc
}

func WithDrainToken(token string) RunnerOption {
	return func(rs *RunnerServer) { rs.drainToken = strings.TrimSpace(token) }
}

// admit and drain share one mutex. Drain closes admission before cancelling all
// admitted execs; its success proves none can still create runner objects.
func (g *execGate) admit(parent context.Context) (context.Context, func(), bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.drained {
		return nil, nil, false
	}
	if g.running == nil {
		g.running = map[uint64]context.CancelFunc{}
	}
	g.next++
	id := g.next
	ctx, cancel := context.WithCancel(parent)
	g.running[id] = cancel
	return ctx, func() { cancel(); g.mu.Lock(); delete(g.running, id); g.mu.Unlock() }, true
}

func (rs *RunnerServer) handleGate(drain bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var q GateRequest
		dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
		dec.DisallowUnknownFields()
		if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || q.Generation <= 0 || q.Key == "" {
			writeRunnerErr(w, 400, "generation and Job key required")
			return
		}
		g := &rs.gate
		g.mu.Lock()
		defer g.mu.Unlock()
		fail := func() { writeRunnerErr(w, 409, "runner gate conflict or exec cleanup pending") }
		if q.Check {
			if g.generation != q.Generation || g.key != q.Key || g.drained != drain || (drain && len(g.running) != 0) {
				fail()
				return
			}
		} else {
			if g.revoked[q.Key] || q.Generation < g.generation {
				fail()
				return
			}
			if q.Generation == g.generation {
				if g.drained != drain {
					fail()
					return
				}
				if g.key != q.Key {
					if drain || !q.Takeover || !q.NoActiveJob {
						fail()
						return
					}
					if g.revoked == nil {
						g.revoked = map[string]bool{}
					}
					g.revoked[g.key] = true
				}
			}
			g.generation, g.key, g.drained = q.Generation, q.Key, drain
			if drain {
				for _, cancel := range g.running {
					cancel()
				}
				if len(g.running) != 0 {
					fail()
					return
				}
			}
		}
		writeRunnerJSON(w, 200, GateResponse{Generation: g.generation, Key: g.key, Drained: g.drained})
	}
}

func (c *Client) Gate(ctx context.Context, drain bool, q GateRequest) (GateResponse, error) {
	path := "/v1/resume"
	if drain {
		path = "/v1/drain"
	}
	var out GateResponse
	err := c.doJSON(ctx, http.MethodPost, path, q, &out)
	if err == nil && (out.Generation != q.Generation || out.Key != q.Key || out.Drained != drain) {
		err = errors.New("unexpected runner gate result")
	}
	return out, err
}
