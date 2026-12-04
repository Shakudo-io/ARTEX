package main

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/testpki"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/storagequota"
)

func TestParseDNSList(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "comma separated",
			input: "10.21.232.232,10.22.232.232,1.1.1.1",
			want:  []string{"10.21.232.232", "10.22.232.232", "1.1.1.1"},
		},
		{
			name:  "space separated",
			input: "10.21.232.232 10.22.232.232",
			want:  []string{"10.21.232.232", "10.22.232.232"},
		},
		{
			name:  "mixed separators with surrounding whitespace",
			input: "  10.21.232.232 ,  10.22.232.232\t1.1.1.1 ",
			want:  []string{"10.21.232.232", "10.22.232.232", "1.1.1.1"},
		},
		{
			name:  "newline separated",
			input: "10.21.232.232\n10.22.232.232\n",
			want:  []string{"10.21.232.232", "10.22.232.232"},
		},
		{
			name:  "ipv6 addresses",
			input: "2001:db8::1,fd00::53",
			want:  []string{"2001:db8::1", "fd00::53"},
		},
		{
			name:  "empty input",
			input: "",
			want:  nil,
		},
		{
			name:  "only separators and whitespace",
			input: " ,  \t\n ,, ",
			want:  nil,
		},
		{
			name:  "invalid entries dropped with valid kept",
			input: "10.21.232.232,not-an-ip,10.22.232.232",
			want:  []string{"10.21.232.232", "10.22.232.232"},
		},
		{
			name:  "hostnames are not addresses and are dropped",
			input: "dns.corp.example,10.21.232.232",
			want:  []string{"10.21.232.232"},
		},
		{
			name:  "all invalid",
			input: "nope,,still-nope",
			want:  nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseDNSList(tc.input)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parseDNSList(%q) = %v, want %v", tc.input, got, tc.want)
			}
			// Every returned entry must be a parseable IP (the contract the
			// Docker daemon will enforce on HostConfig.Dns).
			for _, e := range got {
				if net.ParseIP(e) == nil {
					t.Fatalf("parseDNSList(%q) returned non-IP entry %q", tc.input, e)
				}
			}
		})
	}
}

func TestBackendStorageTransportPolicy(t *testing.T) {
	t.Setenv(sandbox.EnvAuditMaxBytes, "1024")
	t.Setenv(sandbox.EnvAuditRetention, "1h")
	c := storagequota.Contract{Socket: "/protected/storage.sock", StoreID: "test-store", Workspace: storagequota.Limit{Bytes: 8192, Inodes: 20}, Audit: storagequota.Limit{Bytes: 4096, Inodes: 10}}
	file := filepath.Join(t.TempDir(), "contract.json")
	t.Setenv("ARTEX_STORAGE_CONTRACT", file)
	write := func() {
		t.Helper()
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	t.Setenv(sandbox.EnvRunnerBackend, sandbox.BackendDocker)
	if _, err := buildBackend(); err != nil {
		t.Fatalf("local Docker rejected Unix contract: %v", err)
	}
	t.Setenv(sandbox.EnvRunnerBackend, "KUBERNETES")
	if _, err := buildBackend(); !errors.Is(err, storagequota.ErrUnavailable) || !strings.Contains(err.Error(), "Kubernetes requires a TCP/TLS") {
		t.Fatalf("Kubernetes accepted Unix contract: %v", err)
	}
	ca := testpki.New(t)
	cert := ca.Issue(t, "runner.test", x509.ExtKeyUsageClientAuth, false)
	c.Socket, c.Endpoint, c.Timeout = "", "https://storage.test:443", "5s"
	c.TLS = &storagequota.ClientTLSConfig{ServerName: "storage.test", TLSFiles: storagequota.TLSFiles{CAFile: ca.CAFile, CertFile: cert.CertFile, KeyFile: cert.KeyFile}}
	write()
	// Stop at a controlled later configuration check, without any Kubernetes access.
	t.Setenv("ARTEX_KUBE_IMAGE_PULL_POLICY", "invalid-test-policy")
	if _, err := buildBackend(); err == nil || !strings.Contains(err.Error(), "ARTEX_KUBE_IMAGE_PULL_POLICY") {
		t.Fatalf("valid mTLS contract did not pass transport policy: %v", err)
	}
}
