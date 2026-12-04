package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/storagequota"
)

var version = "dev"

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

// parseDNSList splits ARTEX_TASK_DNS (comma, space, tab or newline separated
// IPv4/IPv6 addresses) into the DockerConfig.TaskDNS slice. Invalid entries
// are dropped with a warning rather than failing the runner: DNS placement
// is a performance tuning knob, not a security control.
func parseDNSList(v string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if net.ParseIP(f) == nil {
			log.Printf("[runner] ARTEX_TASK_DNS: ignoring invalid address %q", f)
			continue
		}
		out = append(out, f)
	}
	return out
}

// buildBackend selects the container backend from ARTEX_RUNNER_BACKEND
// ("docker", the default, or "kubernetes").
func buildBackend() (sandbox.Backend, error) {
	storage, err := storagequota.LoadClient(os.Getenv("ARTEX_STORAGE_CONTRACT"))
	if err != nil {
		return nil, err
	}
	kind := strings.ToLower(envOr(sandbox.EnvRunnerBackend, sandbox.BackendDocker))
	if kind == sandbox.BackendKubernetes {
		if err := storage.RequireTLS(); err != nil {
			return nil, err
		}
	}
	auditCfg, err := sandbox.AuditConfigFromEnv()
	if err != nil {
		return nil, err
	}
	wsRoot := envOr(sandbox.EnvWorkspaceRoot, sandbox.DefaultWorkspaceRoot)
	auditRoot := envOr(sandbox.EnvAuditRoot, sandbox.DefaultAuditRoot)
	workerImage := envOr(sandbox.EnvWorkerImage, sandbox.DefaultWorkerImage)
	proxyImage := envOr(sandbox.EnvProxyImage, sandbox.DefaultProxyImage)

	switch kind {
	case sandbox.BackendDocker:
		sock := envOr("DOCKER_SOCK", "/var/run/docker.sock")
		if dh := strings.TrimSpace(os.Getenv("DOCKER_HOST")); strings.HasPrefix(dh, "unix://") {
			sock = strings.TrimPrefix(dh, "unix://")
		}
		log.Printf("[runner] backend=docker socket=%s", sock)
		return sandbox.NewDockerBackend(sandbox.DockerConfig{
			Storage:           storage,
			SocketPath:        sock,
			Audit:             auditCfg,
			WorkerImage:       workerImage,
			ProxyImage:        proxyImage,
			WorkspaceRoot:     wsRoot,
			HostWorkspaceRoot: envOr("ARTEX_HOST_WORKSPACE_ROOT", wsRoot),
			AuditRoot:         auditRoot,
			HostAuditRoot:     envOr("ARTEX_HOST_AUDIT_ROOT", auditRoot),
			TaskNetPrefix:     envOr(sandbox.EnvTaskNetPrefix, sandbox.DefaultTaskNetPrefix),
			EgressNet:         envOr(sandbox.EnvEgressNet, sandbox.DefaultEgressNet),
			TaskDNS:           parseDNSList(os.Getenv("ARTEX_TASK_DNS")),
		}), nil
	case sandbox.BackendKubernetes:
		cfg, err := sandbox.KubeConfigFromEnv()
		if err != nil {
			return nil, err
		}
		cfg.Storage = storage
		cfg.Audit = auditCfg
		cfg.WorkerImage, cfg.ProxyImage = workerImage, proxyImage
		cfg.WorkspaceRoot, cfg.AuditRoot = wsRoot, auditRoot
		b, err := sandbox.NewKubernetesBackend(cfg)
		if err != nil {
			return nil, err
		}
		log.Printf("[runner] backend=kubernetes namespace=%s claim=%s", b.Namespace(), cfg.DataClaim)
		return b, nil
	default:
		return nil, fmt.Errorf("invalid %s=%q (want %q or %q)", sandbox.EnvRunnerBackend, kind, sandbox.BackendDocker, sandbox.BackendKubernetes)
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "audit-retain" {
		cfg, err := sandbox.AuditConfigFromEnv()
		if err == nil {
			var n int
			n, err = sandbox.RetainAudit(envOr(sandbox.EnvAuditRoot, sandbox.DefaultAuditRoot), cfg, time.Now())
			log.Printf("[audit] expired logs=%d", n)
		}
		if err != nil {
			log.Printf("[audit] retention failed: %v", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 {
		os.Exit(runCommand(context.Background(), os.Args[1:], os.Stderr))
	}
	token := strings.TrimSpace(os.Getenv(sandbox.EnvRunnerToken))
	if token == "" {
		log.Fatalf("[runner] %s is required (refusing to start unauthenticated)", sandbox.EnvRunnerToken)
	}
	addr := envOr("ARTEX_RUNNER_ADDR", sandbox.DefaultRunnerAddr)
	backend, err := buildBackend()
	if err != nil {
		log.Fatalf("[runner] %v", err)
	}
	auditCfg, err := sandbox.AuditConfigFromEnv()
	if err != nil {
		log.Fatal(err)
	}
	audited, err := sandbox.NewAuditBackend(backend, envOr(sandbox.EnvAuditRoot, sandbox.DefaultAuditRoot), auditCfg)
	if err != nil {
		log.Fatal(err)
	}
	backend = audited
	rs, err := sandbox.NewRunnerServer(token, version, backend, sandbox.WithResumeToken(os.Getenv(sandbox.EnvResumeToken)), sandbox.WithDrainToken(os.Getenv(sandbox.EnvDrainToken)))
	if err != nil {
		log.Fatalf("[runner] init failed: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if n, err := backend.Recover(ctx); err != nil {
		log.Printf("[runner] startup container recovery warning: %v", err)
	} else {
		log.Printf("[runner] recovered %d managed task container(s) by label", n)
	}

	go audited.Monitor(ctx)

	srv := &http.Server{
		Addr:              addr,
		Handler:           rs.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Printf("[runner] listening on %s (version=%s)", addr, version)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[runner] serve failed: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("[runner] shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
}
