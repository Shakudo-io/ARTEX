package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/agentcore"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type postureRunner struct{ calls atomic.Int32 }

func (r *postureRunner) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.calls.Add(1)
	return sandbox.ExecResponse{Stdout: "remote output"}, nil
}

func TestRemoteSandboxMissingExecutor(t *testing.T) {
	if _, set := os.LookupEnv("ARTEX_ALLOW_UNISOLATED"); set {
		t.Fatal("ARTEX_ALLOW_UNISOLATED must be unset")
	}
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })
	for _, mode := range []string{"", sandbox.ModeRequired, "invalid"} {
		t.Setenv(sandbox.EnvSandboxMode, mode)
		SetSandboxExecutor(nil)
		if !SandboxRequired() {
			t.Fatalf("mode %q allowed local execution without an executor", mode)
		}
	}
	t.Setenv(sandbox.EnvSandboxMode, sandbox.ModeRequired)
	for _, ex := range []*SandboxExecutor{nil, {Mode: sandbox.ModeOff}, {Mode: sandbox.ModeRequired}} {
		SetSandboxExecutor(ex)
		dir := t.TempDir()
		canary := filepath.Join(dir, "local-command")
		in, _ := json.Marshal(map[string]string{"command": "echo bypass > " + canary})
		var bash actool.CoreTool
		for _, tool := range defaultTools(dir) {
			if tool.Name() == "Bash" {
				bash = tool
			}
		}
		ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "77", TaskDir: dir})
		for _, callCtx := range []context.Context{t.Context(), ctx} {
			res, err := bash.Call(callCtx, in, &actool.ToolContext{WorkingDir: dir})
			if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "sandbox") {
				t.Fatalf("Bash did not fail closed: %+v %v", res, err)
			}
		}
		if _, err := os.Stat(canary); !os.IsNotExist(err) {
			t.Fatal("Bash ran locally without a sandbox")
		}
	}
}

func TestRemoteSessionRejectsLocalSDKTools(t *testing.T) {
	requireSandboxForTest(t)
	// Even augmentation that supplies SDK tools directly cannot add local
	// execution. Check the final model request, after Norma builds the session.
	prov := &captureToolNamesProvider{}
	tools := append([]actool.CoreTool{actool.NewBash(), dummyTool("Monitor")}, actool.ShellSessionTools()...)
	s := newSession(agentcore.Options{Provider: prov, Tools: tools, WorkingDir: t.TempDir(), NonStreaming: true})
	defer s.Close()
	for _, err := range s.Prompt(t.Context(), "hello") {
		if err != nil {
			t.Fatal(err)
		}
	}
	assertNoBackgroundTaskTools(t, prov)
	for name := range offeredTools(t, prov) {
		if strings.HasPrefix(name, "shell_") {
			t.Fatalf("local shell tool offered: %s", name)
		}
	}

	// A raw SDK Bash supplied to newSession must route remotely too.
	dir := t.TempDir()
	canary := filepath.Join(dir, "local-sdk-bash")
	in, _ := json.Marshal(map[string]string{"command": "echo bypass > " + canary})
	model := toolCallThenStop("Bash", string(in))
	rawSession := newSession(agentcore.Options{Provider: model, Tools: []actool.CoreTool{actool.NewBash()}, WorkingDir: dir, MaxTurns: 2, PermissionMode: acperm.ModeBypass})
	defer rawSession.Close()
	for _, err := range rawSession.Prompt(t.Context(), "run command") {
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(canary); !os.IsNotExist(err) {
		t.Fatal("raw SDK Bash executed on the panel")
	}
	runner := &postureRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	model = toolCallThenStop("Bash", string(in))
	remoteSession := newSession(agentcore.Options{Provider: model, Tools: []actool.CoreTool{actool.NewBash()}, WorkingDir: dir, MaxTurns: 2, PermissionMode: acperm.ModeBypass})
	defer remoteSession.Close()
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "77", TaskDir: dir})
	for _, err := range remoteSession.Prompt(ctx, "run command") {
		if err != nil {
			t.Fatal(err)
		}
	}
	if runner.calls.Load() != 1 {
		t.Fatalf("session Bash runner calls=%d", runner.calls.Load())
	}
	if _, err := os.Stat(canary); !os.IsNotExist(err) {
		t.Fatal("session Bash also ran locally")
	}
}

func TestRemoteFileToolsConfinedWithoutPrivilegeDrop(t *testing.T) {
	requireSandboxForTest(t)
	prev := fileToolIdentity.Load()
	SetFileToolIdentity(nil)
	t.Cleanup(func() { SetFileToolIdentity(prev) })
	f := newConfinedFixture(t)
	// The key is owned by this same user and is readable through normal os APIs.
	// Confinement must hold independently of root or a separate local identity.
	if _, err := os.ReadFile(f.secret); err != nil {
		t.Fatal(err)
	}
	if res := f.call(t, "Read", map[string]any{"file_path": "in.txt"}); res.IsError || !strings.Contains(res.Flatten(), "hello") {
		t.Fatalf("workspace read failed: %s", res.Flatten())
	}
	for _, path := range f.outsidePaths() {
		for _, tc := range []struct {
			name string
			in   map[string]any
		}{
			{"Read", map[string]any{"file_path": path}},
			{"Write", map[string]any{"file_path": path, "content": "changed"}},
			{"Edit", map[string]any{"file_path": path, "old_string": confinedSecret, "new_string": "changed"}},
			{"MultiEdit", map[string]any{"file_path": path, "edits": []map[string]any{{"old_string": confinedSecret, "new_string": "changed"}}}},
			{"LS", map[string]any{"path": path}},
			{"Glob", map[string]any{"path": path, "pattern": "**/*"}},
			{"Grep", map[string]any{"path": path, "pattern": confinedSecret, "output_mode": "content"}},
		} {
			res := f.call(t, tc.name, tc.in)
			if strings.Contains(res.Flatten(), confinedSecret) {
				t.Fatalf("%s exposed key via %s: %s", tc.name, path, res.Flatten())
			}
		}
	}
	f.secretUnchanged(t)
}
