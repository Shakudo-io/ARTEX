//go:build linux && (amd64 || arm64)

package storagequota

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/testpki"
)

func jsonFile(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return file
}

func tlsService(t *testing.T, clientCA *testpki.Authority, server testpki.Pair, handler http.Handler) string {
	t.Helper()
	// Reserve an OS-selected port, then exercise the actual configured listener.
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reservation.Addr().String()
	_ = reservation.Close()
	ln, err := ListenTLS(jsonFile(t, ListenerConfig{Address: address, TLSFiles: TLSFiles{CAFile: clientCA.CAFile, CertFile: server.CertFile, KeyFile: server.KeyFile}}))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); <-done })
	return "https://" + address
}

func tlsContract(t *testing.T, a *Allocator, endpoint string, serverCA *testpki.Authority, client testpki.Pair) Contract {
	t.Helper()
	c := contractFor(a, "")
	c.Endpoint, c.Timeout = endpoint, "2s"
	c.TLS = &ClientTLSConfig{ServerName: "storage.test", TLSFiles: TLSFiles{CAFile: serverCA.CAFile, CertFile: client.CertFile, KeyFile: client.KeyFile}}
	return c
}

func TestMTLSAdmission(t *testing.T) {
	// Independent server and client CAs ensure neither side uses the wrong trust pool.
	serverCA, clientCA := testpki.New(t), testpki.New(t)
	server := serverCA.Issue(t, "storage.test", x509.ExtKeyUsageServerAuth, false)
	clientCert := clientCA.Issue(t, "runner.test", x509.ExtKeyUsageClientAuth, false)
	a, _ := initialized(t)
	wires := make(chan Contract, 2)
	endpoint := tlsService(t, clientCA, server, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.TLS.Version != tls.VersionTLS13 {
			t.Error("request lacked verified TLS 1.3 client identity")
		}
		raw, _ := io.ReadAll(r.Body)
		var wire Contract
		_ = json.Unmarshal(raw, &wire)
		wires <- wire
		r.Body = io.NopCloser(strings.NewReader(string(raw)))
		a.Handler().ServeHTTP(w, r)
	}))
	c, err := LoadClient(jsonFile(t, tlsContract(t, a, endpoint, serverCA, clientCert)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.http.CloseIdleConnections)
	if err := c.RequireTLS(); err != nil {
		t.Fatal(err)
	}
	first, err := admit(t, c, a)
	if err != nil {
		t.Fatal(err)
	}
	again, err := admit(t, c, a)
	if err != nil || again.Allocation.Identity != first.Allocation.Identity {
		t.Fatalf("reuse: %+v, %v", again, err)
	}
	for range 2 {
		wire := <-wires
		if wire.TLS != nil || wire.Endpoint != "" || wire.Socket != "" || wire.Timeout != "" {
			t.Fatalf("transport configuration leaked onto wire: %+v", wire)
		}
	}
}

func TestMTLSRejectsInvalidPeers(t *testing.T) {
	for _, failure := range []string{"wrong-ca", "untrusted-server", "expired-server", "wrong-server-name", "missing-client-certificate", "untrusted-client", "expired-client", "server-wrong-eku", "client-wrong-eku", "plaintext", "tls12"} {
		t.Run(failure, func(t *testing.T) {
			ca, rogue := testpki.New(t), testpki.New(t)
			serverIssuer := ca
			if failure == "untrusted-server" {
				serverIssuer = rogue
			}
			serverUsage := x509.ExtKeyUsageServerAuth
			if failure == "server-wrong-eku" {
				serverUsage = x509.ExtKeyUsageClientAuth
			}
			server := serverIssuer.Issue(t, "storage.test", serverUsage, failure == "expired-server")
			clientIssuer := ca
			if failure == "untrusted-client" {
				clientIssuer = rogue
			}
			clientUsage := x509.ExtKeyUsageClientAuth
			if failure == "client-wrong-eku" {
				clientUsage = x509.ExtKeyUsageServerAuth
			}
			cert := clientIssuer.Issue(t, "runner.test", clientUsage, failure == "expired-client")
			a, _ := initialized(t)
			var calls atomic.Int32
			endpoint := tlsService(t, ca, server, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				a.Handler().ServeHTTP(w, r)
			}))
			contract := tlsContract(t, a, endpoint, ca, cert)
			if failure == "wrong-ca" {
				contract.TLS.CAFile = rogue.CAFile
			}
			if failure == "wrong-server-name" {
				contract.TLS.ServerName = "other.test"
			}
			c := clientFor(t, contract)
			tr := c.http.Transport.(*http.Transport)
			switch failure {
			case "missing-client-certificate":
				// Bypass client-side configuration validation to test server enforcement.
				tr.TLSClientConfig.Certificates = nil
			case "tls12":
				tr.TLSClientConfig.MinVersion, tr.TLSClientConfig.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
			case "plaintext":
				c.baseURL = strings.Replace(endpoint, "https:", "http:", 1)
			}
			if _, err := admit(t, c, a); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("admission accepted invalid peer: %v", err)
			}
			if calls.Load() != 0 {
				t.Fatal("unauthenticated request reached allocator")
			}
		})
	}
}

func TestTLSAdmissionTimeoutAndCancellation(t *testing.T) {
	ca := testpki.New(t)
	server := ca.Issue(t, "storage.test", x509.ExtKeyUsageServerAuth, false)
	cert := ca.Issue(t, "runner.test", x509.ExtKeyUsageClientAuth, false)
	a, _ := initialized(t)
	endpoint := tlsService(t, ca, server, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	contract := tlsContract(t, a, endpoint, ca, cert)
	contract.Timeout = "100ms"
	c := clientFor(t, contract)
	start := time.Now()
	if _, err := admit(t, c, a); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "timeout") && !strings.Contains(err.Error(), "deadline exceeded") {
		t.Fatalf("timeout: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout took %s", elapsed)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Admit(ctx, "task", "/unused", "/unused"); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("cancellation: %v", err)
	}

	// A peer accepting TCP but never completing TLS is bounded too.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	contract.Endpoint = "https://" + ln.Addr().String()
	start = time.Now()
	if _, err := admit(t, clientFor(t, contract), a); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("TLS handshake timeout: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("TLS handshake timeout took %s", elapsed)
	}
}

func TestTLSRejectsRedirect(t *testing.T) {
	ca := testpki.New(t)
	a, _ := initialized(t)
	var calls atomic.Int32
	server := ca.Issue(t, "storage.test", x509.ExtKeyUsageServerAuth, false)
	cert := ca.Issue(t, "runner.test", x509.ExtKeyUsageClientAuth, false)
	endpoint := tlsService(t, ca, server, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Redirect(w, r, "http://127.0.0.1:1/", http.StatusTemporaryRedirect)
	}))
	_, err := admit(t, clientFor(t, tlsContract(t, a, endpoint, ca, cert)), a)
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "HTTP 307") || calls.Load() != 1 {
		t.Fatalf("redirect: %v; requests=%d", err, calls.Load())
	}
}

func TestTLSTransportConfiguration(t *testing.T) {
	ca := testpki.New(t)
	cert := ca.Issue(t, "runner.test", x509.ExtKeyUsageClientAuth, false)
	a, _ := initialized(t)
	for name, change := range map[string]func(*Contract){
		"no-transport":     func(c *Contract) { c.Endpoint, c.TLS, c.Timeout = "", nil, "" },
		"both-transports":  func(c *Contract) { c.Socket = "/protected/socket" },
		"no-tls":           func(c *Contract) { c.TLS = nil },
		"no-ca":            func(c *Contract) { c.TLS.CAFile = "" },
		"no-cert":          func(c *Contract) { c.TLS.CertFile = "" },
		"no-key":           func(c *Contract) { c.TLS.KeyFile = "" },
		"relative-ca":      func(c *Contract) { c.TLS.CAFile = "ca.pem" },
		"missing-file":     func(c *Contract) { c.TLS.KeyFile = "/nonexistent/test-key" },
		"bad-ca":           func(c *Contract) { c.TLS.CAFile = jsonFile(t, "not PEM") },
		"bad-cert":         func(c *Contract) { c.TLS.CertFile = ca.CAFile },
		"mismatched-key":   func(c *Contract) { c.TLS.KeyFile = ca.Issue(t, "other", x509.ExtKeyUsageClientAuth, false).KeyFile },
		"no-name":          func(c *Contract) { c.TLS.ServerName = "" },
		"wildcard-name":    func(c *Contract) { c.TLS.ServerName = "*.test" },
		"invalid-name":     func(c *Contract) { c.TLS.ServerName = "storage.test:443" },
		"no-timeout":       func(c *Contract) { c.Timeout = "" },
		"zero-timeout":     func(c *Contract) { c.Timeout = "0s" },
		"negative-timeout": func(c *Contract) { c.Timeout = "-1s" },
		"bad-timeout":      func(c *Contract) { c.Timeout = "30" },
		"overflow-timeout": func(c *Contract) { c.Timeout = "999999999999999999999h" },
	} {
		t.Run(name, func(t *testing.T) {
			c := tlsContract(t, a, "https://storage.test:443", ca, cert)
			change(&c)
			if _, err := NewClient(c); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("accepted invalid config: %v", err)
			}
		})
	}
	for _, endpoint := range []string{"http://storage.test:80", "tcp://storage.test:443", "https://storage.test", "https://storage.test:0", "https://:443", "https://storage.test:65536", "https://storage.test:443/path", "https://user@storage.test:443", "https://storage.test:443?q=1", "https://storage.test:443?", "https://storage.test:443#fragment", "https://storage.test:443#"} {
		c := tlsContract(t, a, endpoint, ca, cert)
		if _, err := NewClient(c); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("accepted endpoint %q: %v", endpoint, err)
		}
	}
	unix := contractFor(a, "/protected/socket")
	if err := clientFor(t, unix).RequireTLS(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Unix transport accepted for Kubernetes: %v", err)
	}
	unix.TLS = &ClientTLSConfig{}
	if _, err := NewClient(unix); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("ignored TLS settings on Unix transport: %v", err)
	}
	for _, raw := range []string{`null`, `{}`, `{"unknown":true}`, `{} {}`, `{} garbage`, `{"address":"127.0.0.1:443","insecure":true}`} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadClient(path); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("accepted client config %s: %v", raw, err)
		}
		if ln, err := ListenTLS(path); !errors.Is(err, ErrUnavailable) {
			if ln != nil {
				_ = ln.Close()
			}
			t.Fatalf("accepted listener config %s: %v", raw, err)
		}
	}
	for _, c := range []ListenerConfig{{Address: "127.0.0.1:443"}, {Address: ":443"}, {Address: "http://127.0.0.1:443"}, {Address: "127.0.0.1:0"}} {
		if ln, err := ListenTLS(jsonFile(t, c)); !errors.Is(err, ErrUnavailable) {
			if ln != nil {
				_ = ln.Close()
			}
			t.Fatalf("accepted invalid listener: %v", err)
		}
	}
}
