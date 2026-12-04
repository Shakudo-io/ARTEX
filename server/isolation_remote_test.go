package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

func TestRemotePanelLaunchBoundaries(t *testing.T) {
	if _, set := os.LookupEnv(AllowUnisolatedEnv); set {
		t.Fatal("ARTEX_ALLOW_UNISOLATED must be unset")
	}
	t.Setenv(sandbox.EnvSandboxMode, sandbox.ModeRequired)
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	// Exercise startup before executor installation and a misconfigured local
	// executor. Neither may weaken explicit required mode.
	for _, ex := range []*agent.SandboxExecutor{nil, {Mode: sandbox.ModeOff}, {Mode: sandbox.ModeRequired}} {
		agent.SetSandboxExecutor(ex)
		dir := t.TempDir()
		canary := filepath.Join(dir, "local-launch")
		args, _ := json.Marshal([]string{"-c", `echo bypass > "$1"`, "sh", canary})
		for _, transport := range []string{"", "stdio"} {
			cl, err := connectMCP(t.Context(), &db.MCPServer{Name: "canary", Transport: transport, Command: "sh", Args: args}, ExecPrivilege{})
			if cl != nil || err == nil || !strings.Contains(err.Error(), "ARTEX_SANDBOX=required") {
				t.Fatalf("MCP transport %q: client=%v err=%v", transport, cl, err)
			}
		}
		if _, err := execPython(t.Context(), "sh", "canary", `echo bypass > "$1"`, nil, dir, nil, time.Second, ExecPrivilege{}); err == nil || !strings.Contains(err.Error(), "ARTEX_SANDBOX=required") {
			t.Fatalf("local Python: %v", err)
		}
		browser := &sharedBrowser{cfg: sharedBrowserConfig{Executable: "sh", ProfileDir: filepath.Join(dir, "browser")}}
		if err := browser.launch(t.Context(), "canary", "", ""); err == nil || !strings.Contains(err.Error(), "ARTEX_SANDBOX=required") {
			t.Fatalf("local shared browser: %v", err)
		}
		s := &Server{m: &Manager{dir: dir}}
		for _, taskCtx := range []bool{false, true} {
			ctx := t.Context()
			if taskCtx {
				ctx = agent.WithSandboxRunInfo(ctx, agent.SandboxRunInfo{TaskID: "77", TaskDir: dir})
			}
			command, _ := json.Marshal(commandExec{Command: "echo bypass > " + canary})
			res, err := s.runCommandTool(ctx, "canary", command, nil, &actool.ToolContext{WorkingDir: dir})
			if err != nil || !res.IsError {
				t.Fatalf("custom command allowed local fallback: %+v %v", res, err)
			}
			script, _ := json.Marshal(scriptExec{Code: "open('local-launch', 'w').write('bypass')"})
			res, err = s.runScriptTool(ctx, "canary", script, nil, &actool.ToolContext{WorkingDir: dir})
			if err != nil || !res.IsError {
				t.Fatalf("custom script allowed local fallback: %+v %v", res, err)
			}
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatalf("refused launch created local files: %v %v", entries, err)
		}
	}
}

func TestRemoteTaskAdmissionUnavailable(t *testing.T) {
	if _, set := os.LookupEnv(AllowUnisolatedEnv); set {
		t.Fatal("ARTEX_ALLOW_UNISOLATED must be unset")
	}
	t.Setenv(sandbox.EnvSandboxMode, sandbox.ModeRequired)
	for _, client := range []SandboxClient{nil, &stubSandboxClient{healthEr: sandbox.ErrRunnerUnavailable}, &stubSandboxClient{health: sandbox.HealthResponse{OK: true}}} {
		s := &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: client}
		if err := s.checkSandboxReady(t.Context()); err == nil {
			t.Fatal("task admitted without healthy sandbox")
		}
		e := NewEngine(nil)
		e.SetSandbox(client, sandbox.ModeRequired, t.TempDir())
		task := &Task{ID: "77"}
		e.Run(t.Context(), task)
		if paused, ok := e.paused.Load(task.ID); !ok || paused != true {
			t.Fatalf("task not paused: %v %v", paused, ok)
		}
		if _, started := e.started.Load(task.ID); started {
			t.Fatal("task routines started without sandbox")
		}
	}
}

func TestRemoteCustomToolsUseRunner(t *testing.T) {
	withSandboxRequired(t)
	t.Setenv(sandbox.EnvSandboxMode, sandbox.ModeRequired)
	// A remote Python tool must work even when the panel has no interpreter or
	// database setting to consult; only the worker needs python3.
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	stub := &stubSandboxClient{execResp: sandbox.ExecResponse{Stdout: "remote output"}}
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: stub})
	s := &Server{m: &Manager{dir: dir}}
	ctx := agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{TaskID: "77", TaskDir: dir})
	command, _ := json.Marshal(commandExec{Command: "echo remote"})
	script, _ := json.Marshal(scriptExec{Code: "print('remote')"})
	for _, unavailable := range []bool{false, true} {
		if unavailable {
			stub.execErr = sandbox.ErrRunnerUnavailable
		}
		res, err := s.runCommandTool(ctx, "command", command, nil, &actool.ToolContext{WorkingDir: dir})
		if err != nil || res.IsError != unavailable {
			t.Fatalf("command result=%+v err=%v", res, err)
		}
		res, err = s.runScriptTool(ctx, "script", script, nil, &actool.ToolContext{WorkingDir: dir})
		if err != nil || res.IsError != unavailable {
			t.Fatalf("script result=%+v err=%v", res, err)
		}
	}
	if len(stub.execs) != 4 || stub.execs[0].Argv[0] != "bash" || stub.execs[1].Argv[0] != "python3" {
		t.Fatalf("custom tools did not reach runner: %+v", stub.execs)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("staged script files left behind: %v %v", entries, err)
	}
}
