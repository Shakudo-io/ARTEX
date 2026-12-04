package lifecycle

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// JobClient is used by in-cluster reaper/resume Jobs, never the user-facing API,
// dashboard or installer. It has no database access and never follows redirects.
type JobClient struct {
	base, token string
	http        *http.Client
}

func NewJobClient(base, token string) *JobClient {
	return &JobClient{base: strings.TrimRight(base, "/"), token: token, http: &http.Client{Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 30 * time.Second}}
}
func (c *JobClient) Call(ctx context.Context, op string, q Request) (Result, error) {
	paths := map[string]string{Drain: "/api/drain", DrainComplete: "/api/drain/complete", Prepare: "/api/resume/prepare", ResumeComplete: "/api/resume/complete"}
	path, ok := paths[op]
	if !ok {
		return Result{}, ErrRequest
	}
	u, err := url.Parse(c.base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return Result{}, ErrRequest
	}
	raw, _ := json.Marshal(q)
	req, err := http.NewRequestWithContext(ctx, "POST", c.base+path, bytes.NewReader(raw))
	if err != nil {
		return Result{}, ErrRequest
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return Result{}, fmt.Errorf("panel control request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode == 409 {
		return Result{}, ErrConflict
	}
	if resp.StatusCode != 200 {
		return Result{}, fmt.Errorf("panel control HTTP %d", resp.StatusCode)
	}
	var out Result
	if err = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&out); err != nil {
		return Result{}, fmt.Errorf("invalid panel control result")
	}
	return out, nil
}
