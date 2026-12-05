package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func newTestKubeBackend(t *testing.T, f *fakeKubeAPI, srv *httptest.Server, mods ...func(*KubeConfig)) *KubernetesBackend {
	t.Helper()
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte(f.token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := KubeConfig{
		Storage:         fakeStorage(),
		APIServer:       srv.URL,
		TokenPath:       tok,
		Namespace:       f.ns,
		DataClaim:       "artex-data",
		WorkerImage:     "artex-worker:test",
		ProxyImage:      "artex-egress-proxy:test",
		WorkspaceRoot:   filepath.Join(dir, "tasks"),
		AuditRoot:       filepath.Join(dir, "audit"),
		PodReadyTimeout: 3 * time.Second,
		allowPlainHTTP:  true,
	}
	for _, m := range mods {
		m(&cfg)
	}
	f.ns = cfg.Namespace
	b, err := NewKubernetesBackend(cfg)
	if err != nil {
		t.Fatalf("NewKubernetesBackend: %v", err)
	}
	return b
}

func execReq(argv ...string) ExecRequest {
	req := ExecRequest{Argv: argv}
	if err := ValidateExecRequest(&req); err != nil {
		panic(err)
	}
	return req
}

func TestKubeDeleteRemovesPoliciesOnlyAfterPodsAreGone(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	f.podLinger = 3 // a deleted pod stays visible (terminating) for 3 GETs
	for _, id := range []string{"t1", "t2"} {
		if _, err := b.Exec(ctx, id, execReq("true")); err != nil {
			t.Fatal(err)
		}
	}
	mark := len(f.opsSnapshot())
	if err := b.Delete(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	h := kubeTaskHash("t1")
	ops := f.opsSnapshot()[mark:]
	firstPol, gone := -1, 0
	for i, op := range ops {
		if strings.HasPrefix(op, "gone pods/") {
			gone++
		}
		if strings.HasPrefix(op, "delete networkpolicies/") && firstPol < 0 {
			firstPol = i
			if gone != 2 {
				t.Fatalf("policy deleted while a pod still ran: %v", ops)
			}
		}
	}
	if firstPol < 0 || f.obj("networkpolicies", "artex-p-"+h) != nil || f.count("pods") != 2 {
		t.Fatalf("delete incomplete: %v", ops)
	}

	// A pod that cannot be deleted keeps its policies, and the task stays tracked.
	h2 := kubeTaskHash("t2")
	f.failDelete[b.getTask("t2").workerPod] = true
	err := b.Delete(ctx, "t2")
	if err == nil || strings.Contains(err.Error(), "etcd") {
		t.Fatalf("failed pod delete = %v (want error without the API body)", err)
	}
	if f.obj("networkpolicies", "artex-w-"+h2) == nil || f.obj("networkpolicies", "artex-p-"+h2) == nil || b.WorkerCount() != 1 {
		t.Fatal("policies removed although the worker pod is still running")
	}
	f.failDelete = map[string]bool{}
	if err := b.Delete(ctx, "t2"); err != nil {
		t.Fatal(err)
	}
	if f.count("pods")+f.count("services")+f.count("networkpolicies") != 0 {
		t.Fatalf("objects left: %v", f.opsSnapshot())
	}
	if err := b.Delete(ctx, "t2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete of nothing = %v", err)
	}
	b.mu.Lock()
	locks := len(b.locks)
	b.mu.Unlock()
	if locks != 0 {
		t.Fatalf("%d task locks left after Delete", locks)
	}
}

func TestKubeApplyPolicyUpdatesWithResourceVersionOnlyOwnPolicy(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	h := kubeTaskHash("t1")
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	// The fake enforces the API server rule: an update without resourceVersion is 422.
	pol := b.workerPolicyObj("artex-w-"+h, &kubeTask{taskID: "t1", hash: h})
	if err := b.do(ctx, http.MethodPut, b.nsPath("networkpolicies")+"/artex-w-"+h, pol, nil); !isKubeStatus(err, http.StatusUnprocessableEntity) {
		t.Fatalf("PUT without resourceVersion = %v", err)
	}
	rv := dig(f.obj("networkpolicies", "artex-w-"+h), "metadata", "resourceVersion")
	if err := b.applyPolicy(ctx, pol); err != nil {
		t.Fatalf("409 -> PUT: %v", err)
	}
	if got := dig(f.obj("networkpolicies", "artex-w-"+h), "metadata", "resourceVersion"); got == rv {
		t.Fatal("policy not replaced")
	}

	// A same-named policy without the runner's labels is never overwritten, and the
	// failed setup leaves nothing of its own behind.
	h2 := kubeTaskHash("t2")
	f.mu.Lock()
	f.objs["networkpolicies"]["artex-p-"+h2] = map[string]any{
		"metadata": map[string]any{"name": "artex-p-" + h2, "labels": map[string]any{"app": "x"}, "resourceVersion": "1"},
		"spec":     map[string]any{"podSelector": map[string]any{"foreign": true}}}
	f.mu.Unlock()
	_, err := b.Exec(ctx, "t2", execReq("true"))
	if err == nil || !strings.Contains(err.Error(), "not managed by the runner") {
		t.Fatalf("foreign policy = %v", err)
	}
	if dig(f.obj("networkpolicies", "artex-p-"+h2), "spec", "podSelector", "foreign") != true || f.obj("networkpolicies", "artex-w-"+h2) != nil {
		t.Fatal("foreign policy replaced or own policy left behind")
	}
}

func TestKubeDeniedCIDRsExtendDefaults(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	cfg := newTestKubeBackend(t, f, srv).cfg
	cfg.ProxyDeniedCIDRs = []string{"198.51.100.7/24", "10.0.0.0/8"}
	nb, err := NewKubernetesBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join(append(slices.Clone(DefaultProxyDeniedCIDRs), "198.51.100.0/24"), ",")
	if got := strings.Join(nb.cfg.ProxyDeniedCIDRs, ","); got != want {
		t.Fatalf("denied CIDRs = %s\nwant %s", got, want)
	}
	cfg.ProxyDeniedCIDRs = []string{"fc00::/7"}
	if _, err := NewKubernetesBackend(cfg); err == nil {
		t.Fatal("IPv6 denied CIDR accepted")
	}
	// An empty label map must not select every pod in the DNS namespace.
	cfg.ProxyDeniedCIDRs, cfg.DNSPodLabels = nil, map[string]string{}
	if nb, err = NewKubernetesBackend(cfg); err != nil || nb.cfg.DNSPodLabels["k8s-app"] != "kube-dns" {
		t.Fatalf("empty DNS labels: %v", err)
	}
}

func setGhidraService(f *fakeKubeAPI, spec map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objs["services"][kubeGhidraService] = map[string]any{
		"metadata": map[string]any{"name": kubeGhidraService, "resourceVersion": "1"},
		"spec":     spec,
	}
}

func userExec(t *testing.T, f *fakeKubeAPI) string {
	t.Helper()
	argv := f.lastExec()
	if len(argv) == 0 || argv[0] != "/usr/bin/env" {
		t.Fatalf("last exec is not the user command: %q", argv)
	}
	return strings.Join(argv, " ")
}

func TestKubeGhidraAbsentKeepsTaskObjects(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	if b.ghidra.IsValid() {
		t.Fatalf("ghidra enabled without its service: %v", b.ghidra)
	}
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	kt := b.getTask("t1")
	w := f.obj("pods", kt.workerPod)
	if env := envOf(dig(w, "spec", "containers", 0)); len(env) != len(workerBaseEnv(kt.proxyIP)) || env["ARTEX_GHIDRA_URL"] != "" {
		t.Fatalf("worker env = %v", env)
	}
	if strings.Contains(userExec(t, f), "GHIDRA") {
		t.Fatalf("exec env mentions ghidra: %s", userExec(t, f))
	}
	if eg := dig(f.obj("networkpolicies", "artex-w-"+kt.hash), "spec", "egress").([]any); len(eg) != 1 || dig(eg, 0, "to", 0, "ipBlock") != nil {
		t.Fatalf("worker egress = %v", eg)
	}
}

func TestKubeGhidraServiceInjectsWorkerEnvAndEgress(t *testing.T) {
	f0, srv0 := newFakeKubeAPI(t)
	base := newTestKubeBackend(t, f0, srv0)
	f, srv := newFakeKubeAPI(t)
	setGhidraService(f, map[string]any{"type": "ClusterIP", "clusterIP": "10.43.7.7"})
	b := newTestKubeBackend(t, f, srv)
	req := execReq("true")
	req.Env = map[string]string{"FOO": "bar"}
	if _, err := b.Exec(context.Background(), "t1", req); err != nil {
		t.Fatal(err)
	}
	kt := b.getTask("t1")
	const url = "http://10.43.7.7:9090"

	w := f.obj("pods", kt.workerPod)
	env := envOf(dig(w, "spec", "containers", 0))
	if env["ARTEX_GHIDRA_URL"] != url || len(env) != len(workerBaseEnv(kt.proxyIP))+1 {
		t.Fatalf("worker env = %v", env)
	}
	for _, kv := range workerBaseEnv(kt.proxyIP) {
		if env[kv[0]] != kv[1] {
			t.Fatalf("worker env %s = %q, want %q", kv[0], env[kv[0]], kv[1])
		}
	}
	if dig(w, "spec", "dnsPolicy") != "None" || dig(w, "spec", "dnsConfig", "nameservers", 0) != "127.0.0.1" {
		t.Fatalf("worker DNS changed: %v", dig(w, "spec"))
	}
	if p := envOf(dig(f.obj("pods", kt.proxyPod), "spec", "containers", 0)); p["ARTEX_GHIDRA_URL"] != "" {
		t.Fatal("ghidra URL injected into the proxy")
	}
	cmd := userExec(t, f)
	if !strings.Contains(cmd, " FOO=bar ") || !strings.Contains(cmd, " ARTEX_GHIDRA_URL="+url+" /usr/local/bin/artex-exec-wrap ") ||
		strings.Contains(cmd, "ARTEX_GHIDRA_API_KEY") {
		t.Fatalf("exec argv = %s", cmd)
	}

	// The worker policy gains exactly one rule; the proxy policy and pod do not change.
	eg := dig(f.obj("networkpolicies", "artex-w-"+kt.hash), "spec", "egress").([]any)
	want := map[string]any{
		"to":    []any{map[string]any{"ipBlock": map[string]any{"cidr": "10.43.7.7/32"}}},
		"ports": []any{map[string]any{"protocol": "TCP", "port": float64(9090)}},
	}
	if len(eg) != 2 || !reflect.DeepEqual(eg[1], want) {
		t.Fatalf("worker egress = %v", eg)
	}
	asJSON := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if asJSON(eg[0]) != asJSON(dig(base.workerPolicyObj("artex-w-"+kt.hash, kt), "spec", "egress", 0)) {
		t.Fatalf("worker proxy rule changed: %v", eg[0])
	}
	if asJSON(b.proxyPolicyObj("p", kt, []string{"203.0.113.0/24"})) != asJSON(base.proxyPolicyObj("p", kt, []string{"203.0.113.0/24"})) ||
		asJSON(b.proxyPodObj("p", kt, nil, nil)) != asJSON(base.proxyPodObj("p", kt, nil, nil)) {
		t.Fatal("proxy objects changed by ghidra discovery")
	}
}

func TestKubeGhidraServiceIPv6(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	setGhidraService(f, map[string]any{"type": "ClusterIP", "clusterIP": "fd00:10:96::7"})
	b := newTestKubeBackend(t, f, srv)
	kt := &kubeTask{taskID: "t1", hash: kubeTaskHash("t1"), proxyIP: "fd00:10:96::a"}
	pod := asMap(t, b.workerPodObj("artex-w-"+kt.hash+"-abcdef", kt))
	if got := envOf(dig(pod, "spec", "containers", 0))["ARTEX_GHIDRA_URL"]; got != "http://[fd00:10:96::7]:9090" {
		t.Fatalf("ARTEX_GHIDRA_URL = %q", got)
	}
	pol := asMap(t, b.workerPolicyObj("artex-w-"+kt.hash, kt))
	if got := dig(pol, "spec", "egress", 1, "to", 0, "ipBlock", "cidr"); got != "fd00:10:96::7/128" {
		t.Fatalf("ghidra egress cidr = %v", got)
	}
}

// asMap round-trips a built object through JSON so dig can walk it.
func asMap(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestKubeGhidraInvalidServiceFails(t *testing.T) {
	for _, spec := range []map[string]any{
		{"type": "ClusterIP", "clusterIP": "None"},
		{"type": "ClusterIP", "clusterIP": ""},
		{"type": "ClusterIP"},
		{"type": "ClusterIP", "clusterIP": "not-an-ip"},
		{"type": "ClusterIP", "clusterIP": "0.0.0.0"},
		{"type": "ClusterIP", "clusterIP": "::ffff:10.43.7.7"},
		{"type": "NodePort", "clusterIP": "10.43.7.7"},
		{"type": "LoadBalancer", "clusterIP": "10.43.7.7"},
		{"type": "ExternalName", "externalName": "ghidra.example.com"},
		{"clusterIP": "10.43.7.7"},
	} {
		f, srv := newFakeKubeAPI(t)
		cfg := newTestKubeBackend(t, f, srv).cfg
		setGhidraService(f, spec)
		if b, err := NewKubernetesBackend(cfg); err == nil || !strings.Contains(err.Error(), kubeGhidraService) {
			t.Fatalf("service spec %v: backend = %v, err = %v", spec, b, err)
		}
	}
}

func TestKubeGhidraDiscoveryAPIErrorFails(t *testing.T) {
	for _, code := range []int{http.StatusForbidden, http.StatusInternalServerError, http.StatusServiceUnavailable} {
		f, srv := newFakeKubeAPI(t)
		cfg := newTestKubeBackend(t, f, srv).cfg
		errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/services/"+kubeGhidraService) {
				http.Error(w, `{"reason":"Boom"}`, code)
				return
			}
			f.serve(w, r)
		}))
		cfg.APIServer = errSrv.URL
		_, err := NewKubernetesBackend(cfg)
		errSrv.Close()
		if !isKubeStatus(err, code) || !strings.Contains(err.Error(), kubeGhidraService) {
			t.Fatalf("HTTP %d: err = %v", code, err)
		}
	}
	// An unreachable API server is not NotFound either.
	f, srv := newFakeKubeAPI(t)
	cfg := newTestKubeBackend(t, f, srv).cfg
	srv.Close()
	if _, err := NewKubernetesBackend(cfg); err == nil {
		t.Fatal("unreachable API server: discovery succeeded")
	}
}

func TestKubeCancelledExecKeepsTask(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	// A failed pod lookup (here a cancelled request) says nothing about the pods:
	// only this exec fails, and it is not reported as the runner being unavailable.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := b.Exec(ctx, "t1", execReq("true"))
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrDockerUnavailable) || f.count("pods")+f.count("networkpolicies") != 4 || b.WorkerCount() != 1 {
		t.Fatalf("cancelled exec = %v; %d pods, %d tasks", err, f.count("pods"), b.WorkerCount())
	}
}
