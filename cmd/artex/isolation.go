package main

import (
	"context"
	"fmt"
	"runtime"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/server"
)

type panelIsolationOptions struct {
	execUID, execGID int
	execExplicit     bool
	allowUnisolated  bool
	sharedBrowser    bool
	targets          server.IsolationTargets
}

// preparePanelIsolation runs before stores, listeners or agent sessions exist.
// Only explicit local mode uses the legacy executor and its root-oriented probe.
func preparePanelIsolation(ctx context.Context, cfg sandbox.PanelConfig, client server.SandboxClient, opts panelIsolationOptions) (server.ExecPrivilege, server.IsolationStatus, error) {
	if cfg.Mode == sandbox.ModeRequired {
		if opts.allowUnisolated || opts.execExplicit || opts.sharedBrowser {
			return server.ExecPrivilege{}, server.IsolationStatus{}, fmt.Errorf("ARTEX_SANDBOX=required forbids local executor flags, shared-browser and insecure isolation overrides")
		}
		status, err := server.CheckRemoteSandboxPosture(ctx, cfg, client)
		if err != nil {
			return server.ExecPrivilege{}, server.IsolationStatus{}, err
		}
		// Preserve existing shared-workspace ownership and confined file-tool
		// identity on Docker panels that can drop privileges. Non-root panels
		// need no drop; their volumes must already be writable by the worker.
		priv, err := server.ResolveExecPrivilege(server.DefaultExecUID, server.DefaultExecGID, false)
		if err == nil {
			err = server.PrepareExecPrivilege(&priv, opts.targets.DataDir, opts.targets.KeyDir, opts.targets.ConfigPath)
		}
		if err != nil {
			return priv, server.IsolationStatus{}, err
		}
		return priv, status, nil
	}
	if cfg.Mode != sandbox.ModeOff {
		return server.ExecPrivilege{}, server.IsolationStatus{}, fmt.Errorf("invalid sandbox mode")
	}
	priv, err := server.ResolveExecPrivilege(opts.execUID, opts.execGID, opts.execExplicit)
	if err != nil {
		return priv, server.IsolationStatus{}, err
	}
	if err := server.PrepareExecPrivilege(&priv, opts.targets.DataDir, opts.targets.KeyDir, opts.targets.ConfigPath); err != nil {
		return priv, server.IsolationStatus{}, err
	}
	if err := server.InstallBashShim(priv); err != nil {
		return priv, server.IsolationStatus{}, err
	}
	status, err := server.EnforceIsolation(runtime.GOOS, priv, server.IsolationSelfTest(priv, opts.targets), server.AllowUnisolatedFromEnv() || opts.allowUnisolated)
	server.LogSandboxOffBanner()
	return priv, status, err
}
