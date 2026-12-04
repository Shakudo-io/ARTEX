package storagequota

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// TLSFiles are local PEM files. Trust is restricted to CAFile; system roots are
// never used. Keys and CA signing keys must never be mounted into task pods.
type TLSFiles struct {
	CAFile   string `json:"ca_file"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

type ClientTLSConfig struct {
	TLSFiles
	ServerName string `json:"server_name"`
}

// ListenerConfig is separate from the allocator's persistent quota ledger.
// There is deliberately no plaintext TCP listener configuration.
type ListenerConfig struct {
	Address string `json:"address"`
	TLSFiles
}

func decodeConfig(path string, out any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("configuration must contain exactly one JSON value")
	}
	return nil
}

func (f TLSFiles) load() (*tls.Config, error) {
	for _, path := range []string{f.CAFile, f.CertFile, f.KeyFile} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return nil, fmt.Errorf("explicit absolute CA, certificate and key file paths required")
		}
	}
	raw, err := os.ReadFile(f.CAFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("CA file contains no usable certificates")
	}
	cert, err := tls.LoadX509KeyPair(f.CertFile, f.KeyFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    roots, Certificates: []tls.Certificate{cert},
		NextProtos: []string{"http/1.1"},
	}, nil
}

func validServerName(name string) bool {
	if net.ParseIP(name) != nil {
		return true
	}
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func validAddress(address string) bool {
	host, port, err := net.SplitHostPort(address)
	n, e := strconv.Atoi(port)
	return err == nil && e == nil && validServerName(host) && n > 0 && n <= 65535 && strconv.Itoa(n) == port
}

// ListenTLS validates all configuration and loads credentials before opening a
// port. Every accepted connection must verify a client certificate against the
// dedicated runner CA. Every certificate trusted by that CA can request admission.
func ListenTLS(path string) (net.Listener, error) {
	var c ListenerConfig
	if err := decodeConfig(path, &c); err != nil {
		return nil, fmt.Errorf("%w: TLS listener configuration: %v", ErrUnavailable, err)
	}
	if !validAddress(c.Address) {
		return nil, fmt.Errorf("%w: explicit TLS listen host:port required", ErrUnavailable)
	}
	cfg, err := c.TLSFiles.load()
	if err != nil {
		return nil, fmt.Errorf("%w: TLS listener credentials: %v", ErrUnavailable, err)
	}
	cfg.ClientCAs = cfg.RootCAs
	cfg.RootCAs = nil
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	return tls.Listen("tcp", c.Address, cfg)
}
