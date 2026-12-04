package sandbox

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"time"
)

// AuditBackend gates commands and terminates even detached task processes when
// the proxy latches failure. The underlying backend remains responsible for kill.
type AuditBackend struct {
	Backend
	root        string
	cfg         AuditConfig
	mu          sync.Mutex
	alerted     map[string]string
	initialized map[string]bool
	exhaustions uint64
	failures    uint64
}

func NewAuditBackend(b Backend, root string, cfg AuditConfig) (*AuditBackend, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if root == "" {
		return nil, errors.New("audit root required")
	}
	return &AuditBackend{Backend: b, root: root, cfg: cfg, alerted: map[string]string{}, initialized: map[string]bool{}}, nil
}

type AuditMetrics struct {
	Tasks       []AuditUsage `json:"tasks"`
	Exhaustions uint64       `json:"exhaustions_total"`
	Failures    uint64       `json:"failures_total"`
}

func (b *AuditBackend) usage(id string) (AuditUsage, error) {
	u, err := readAuditUsage(b.root, id, b.cfg)
	if err != nil {
		u.Blocked = true
	}
	b.mu.Lock()
	if u.UsedBytes > 0 {
		b.initialized[id] = true
	} else if b.initialized[id] {
		u.Blocked = true
		err = errors.New("previously initialized audit log missing")
	}
	b.mu.Unlock()
	level := ""
	if u.Blocked {
		level = "blocked"
	} else if u.UsedBytes >= u.LimitBytes-u.LimitBytes/5 {
		level = "warning"
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if level != "" && b.alerted[id] != level {
		if level == "blocked" {
			if u.Full {
				b.exhaustions++
			} else {
				b.failures++
			}
		}
		log.Printf("[audit] ALERT task=%s level=%s used_bytes=%d limit_bytes=%d error=%v", id, level, u.UsedBytes, u.LimitBytes, err)
	}
	b.alerted[id] = level
	if u.Blocked {
		return u, fmt.Errorf("%w: task %s (full=%v): %v", ErrAuditUnavailable, id, u.Full, err)
	}
	return u, nil
}

func (b *AuditBackend) AuditMetrics() (AuditMetrics, error) {
	m := AuditMetrics{Tasks: []AuditUsage{}}
	entries, err := os.ReadDir(b.root)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		b.mu.Lock()
		for id := range b.initialized {
			m.Tasks = append(m.Tasks, AuditUsage{TaskID: id, LimitBytes: b.cfg.MaxBytes, Blocked: true})
		}
		b.mu.Unlock()
		return m, err
	}
	for _, e := range entries {
		if !e.IsDir() || ValidateTaskID(e.Name()) != nil {
			continue
		}
		u, _ := b.usage(e.Name()) // The blocked flag exposes per-task read errors.
		m.Tasks = append(m.Tasks, u)
	}
	b.mu.Lock()
	m.Exhaustions, m.Failures = b.exhaustions, b.failures
	b.mu.Unlock()
	return m, nil
}

func (b *AuditBackend) stop(ctx context.Context, id string) error {
	kctx, cancel := cleanupContext(ctx)
	defer cancel()
	err := b.Backend.Kill(kctx, id)
	if errors.Is(err, ErrNotFound) {
		err = nil
	}
	if err != nil {
		log.Printf("[audit] ALERT task=%s kill failed (will retry): %v", id, err)
	}
	return err
}

func (b *AuditBackend) Exec(ctx context.Context, id string, req ExecRequest) (ExecResponse, error) {
	if err := ValidateTaskID(id); err != nil {
		return ExecResponse{}, err
	}
	if _, err := b.usage(id); err != nil {
		return ExecResponse{}, errors.Join(err, b.stop(ctx, id))
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-run.Done():
				return
			case <-tick.C:
				if _, err := b.usage(id); err != nil {
					cancel()
					return
				}
			}
		}
	}()
	res, err := b.Backend.Exec(run, id, req)
	close(done)
	<-watched
	if _, aerr := b.usage(id); aerr != nil {
		return ExecResponse{}, errors.Join(aerr, err, b.stop(ctx, id))
	}
	return res, err
}

// Monitor also covers workers left running between commands and recovered
// workers after runner restart. Failed kills remain eligible for retry.
func (b *AuditBackend) Monitor(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		m, err := b.AuditMetrics()
		if err != nil {
			log.Printf("[audit] ALERT cannot inspect audit storage: %v", err)
		}
		for _, u := range m.Tasks {
			if u.Blocked {
				_ = b.stop(ctx, u.TaskID)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
