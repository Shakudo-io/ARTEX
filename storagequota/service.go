package storagequota

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"
)

// Contract pins the storage authority and hard limits independently of its reply.
// Exactly one of Socket (local Docker) or Endpoint (mTLS) must be configured.
type Contract struct {
	Socket    string           `json:"socket,omitempty"`
	Endpoint  string           `json:"endpoint,omitempty"`
	TLS       *ClientTLSConfig `json:"tls,omitempty"`
	Timeout   string           `json:"timeout,omitempty"`
	StoreID   string           `json:"store_id"`
	Workspace Limit            `json:"workspace"`
	Audit     Limit            `json:"audit"`
}
type Admission struct {
	Allocation    Allocation `json:"allocation"`
	HostWorkspace string     `json:"host_workspace"`
	HostAudit     string     `json:"host_audit"`
	StoreID       string     `json:"store_id"`
}
type Admitter interface {
	Admit(context.Context, string, string, string) (Admission, error)
}
type Client struct {
	contract Contract
	http     *http.Client
	baseURL  string
}

func LoadClient(path string) (*Client, error) {
	var c Contract
	if err := decodeConfig(path, &c); err != nil {
		return nil, fmt.Errorf("%w: ARTEX_STORAGE_CONTRACT: %v", ErrUnavailable, err)
	}
	return NewClient(c)
}
func NewClient(c Contract) (*Client, error) {
	if !taskRE.MatchString(c.StoreID) || !c.Workspace.valid() || !c.Audit.valid() {
		return nil, fmt.Errorf("%w: explicit store ID and byte/inode limits required", ErrUnavailable)
	}
	timeout := 30 * time.Second // Preserve the local Unix-socket contract.
	if c.Timeout != "" {
		var err error
		timeout, err = time.ParseDuration(c.Timeout)
		if err != nil || timeout <= 0 {
			return nil, fmt.Errorf("%w: timeout must be a positive Go duration", ErrUnavailable)
		}
	}
	tr := &http.Transport{Proxy: nil, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout, IdleConnTimeout: 90 * time.Second}
	baseURL := "http://storage"
	switch {
	case c.Socket != "" && c.Endpoint == "" && c.TLS == nil:
		if !filepath.IsAbs(c.Socket) || filepath.Clean(c.Socket) != c.Socket {
			return nil, fmt.Errorf("%w: absolute Unix socket path required", ErrUnavailable)
		}
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, "unix", c.Socket)
		}
	case c.Socket == "" && c.Endpoint != "" && c.TLS != nil && c.Timeout != "":
		u, err := url.Parse(c.Endpoint)
		if err != nil || u.Scheme != "https" || u.User != nil || !validAddress(u.Host) || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(c.Endpoint, "#") || !validServerName(c.TLS.ServerName) {
			return nil, fmt.Errorf("%w: HTTPS origin with explicit port and TLS server name required", ErrUnavailable)
		}
		cfg, err := c.TLS.TLSFiles.load()
		if err != nil {
			return nil, fmt.Errorf("%w: storage client TLS credentials: %v", ErrUnavailable, err)
		}
		cfg.ServerName = c.TLS.ServerName
		tr.TLSClientConfig = cfg
		tr.DialContext = (&net.Dialer{Timeout: timeout}).DialContext
		baseURL = c.Endpoint
	default:
		return nil, fmt.Errorf("%w: configure either a local Unix socket or HTTPS with CA, client certificate/key, server name and timeout", ErrUnavailable)
	}
	return &Client{contract: c, baseURL: baseURL, http: &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// RequireTLS enforces the production Kubernetes runner transport policy.
func (c *Client) RequireTLS() error {
	if c == nil || c.contract.Endpoint == "" {
		return fmt.Errorf("%w: Kubernetes requires a TCP/TLS storage contract", ErrUnavailable)
	}
	return nil
}
func (c *Client) Admit(ctx context.Context, task, workspace, audit string) (Admission, error) {
	var out Admission
	if !taskRE.MatchString(task) {
		return out, ErrUnavailable
	}
	// Credential paths and transport settings are local configuration, not wire data.
	raw, _ := json.Marshal(Contract{StoreID: c.contract.StoreID, Workspace: c.contract.Workspace, Audit: c.contract.Audit})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/ensure/"+task, bytes.NewReader(raw))
	if err != nil {
		return out, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return out, fmt.Errorf("%w: storage authority: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		cause := ErrUnavailable
		if resp.StatusCode == http.StatusInsufficientStorage {
			cause = ErrCapacity
		}
		return out, fmt.Errorf("%w: storage authority HTTP %d: %s", cause, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return out, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	v := out.Allocation
	_, identityErr := hex.DecodeString(v.Identity)
	if out.StoreID != c.contract.StoreID || v.Task != task || v.State != "active" || !v.Enforced || len(v.Identity) != 48 || identityErr != nil || v.Workspace.Project == 0 || v.Audit.Project == 0 || v.Workspace.Project == v.Audit.Project ||
		v.Workspace.Usage.Limit != c.contract.Workspace || v.Audit.Usage.Limit != c.contract.Audit || v.Workspace.Path != "tasks/"+task || v.Audit.Path != "egress-audit/"+task ||
		!filepath.IsAbs(out.HostWorkspace) || filepath.Clean(out.HostWorkspace) != out.HostWorkspace || !filepath.IsAbs(out.HostAudit) || filepath.Clean(out.HostAudit) != out.HostAudit || out.HostWorkspace == out.HostAudit {
		return Admission{}, fmt.Errorf("%w: storage contract mismatch", ErrUnavailable)
	}
	for i, g := range []Group{v.Workspace, v.Audit} {
		p := []string{workspace, audit}[i]
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return Admission{}, fmt.Errorf("%w: absolute runner storage paths required", ErrUnavailable)
		}
		if err = cleanPath("/", p); err != nil {
			return Admission{}, fmt.Errorf("%w: mounted path: %v", ErrUnavailable, err)
		}
		ino, e := inode(p)
		if e != nil || ino != g.Inode {
			return Admission{}, fmt.Errorf("%w: mounted directory differs from storage allocation", ErrUnavailable)
		}
		if e := verifyMarker(p, v.Identity); e != nil {
			return Admission{}, e
		}
	}
	return out, nil
}

// Handler must be served via ListenTLS or a permission-restricted local Unix
// socket. No endpoint changes limits, moves data, expires retention, or frees IDs.
func (a *Allocator) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/ensure/{task}", func(w http.ResponseWriter, r *http.Request) {
		var c Contract
		dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil || c.StoreID != a.cfg.StoreID || c.Workspace != a.cfg.Workspace || c.Audit != a.cfg.Audit {
			http.Error(w, "storage contract mismatch", http.StatusConflict)
			return
		}
		v, err := a.Ensure(r.Context(), r.PathValue("task"))
		if err != nil {
			code := http.StatusServiceUnavailable
			if errors.Is(err, ErrCapacity) {
				code = http.StatusInsufficientStorage
			}
			http.Error(w, err.Error(), code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Admission{Allocation: v, StoreID: a.cfg.StoreID, HostWorkspace: filepath.Join(a.cfg.Root, v.Workspace.Path), HostAudit: filepath.Join(a.cfg.Root, v.Audit.Path)})
	})
	return mux
}

// Report includes active and retained reservations. A verification failure is
// returned to the caller; it must never be interpreted as zero usage.
func (a *Allocator) Report(ctx context.Context) ([]Allocation, error) {
	out := []Allocation{}
	err := a.transaction(ctx, func(l *ledger) error {
		for _, v := range l.Allocations {
			if v.State != "released" {
				if err := a.verify(ctx, &v); err != nil {
					return err
				}
			}
			out = append(out, v)
		}
		return nil
	})
	return out, err
}
