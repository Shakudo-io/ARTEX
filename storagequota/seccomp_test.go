package storagequota

import (
	"encoding/json"
	"testing"
)

func TestSeccompDeniesQuotaAndProjectMutation(t *testing.T) {
	var p struct {
		DefaultAction   string   `json:"defaultAction"`
		DefaultErrnoRet int      `json:"defaultErrnoRet"`
		Architectures   []string `json:"architectures"`
		Syscalls        []struct {
			Names    []string `json:"names"`
			Action   string   `json:"action"`
			ErrnoRet int      `json:"errnoRet"`
			Args     []struct {
				Index    int    `json:"index"`
				Value    uint64 `json:"value"`
				ValueTwo uint64 `json:"valueTwo"`
				Op       string `json:"op"`
			} `json:"args"`
		} `json:"syscalls"`
	}
	if err := json.Unmarshal([]byte(SeccompProfile()), &p); err != nil {
		t.Fatal(err)
	}
	if p.DefaultAction != "SCMP_ACT_ERRNO" || p.DefaultErrnoRet != 1 {
		t.Fatal("profile must deny unknown and future syscalls")
	}
	if len(p.Architectures) != 2 || p.Architectures[0] != "SCMP_ARCH_X86_64" || p.Architectures[1] != "SCMP_ARCH_AARCH64" {
		t.Fatalf("unexpected ABI: %v", p.Architectures)
	}
	denied := map[string]bool{}
	for _, name := range []string{"ioctl", "quotactl", "quotactl_fd", "io_uring_setup", "io_uring_enter", "io_uring_register", "mount", "umount2", "fsopen", "fsconfig", "fsmount", "move_mount", "open_tree", "mount_setattr", "setns", "unshare", "bpf", "ptrace", "process_vm_writev", "file_setattr", "open_by_handle_at"} {
		denied[name] = true
	}
	allowed := map[string]bool{}
	for _, rule := range p.Syscalls {
		for _, name := range rule.Names {
			if denied[name] && rule.Action == "SCMP_ACT_ALLOW" {
				t.Errorf("mutation escape syscall %s allowed", name)
			}
			if rule.Action == "SCMP_ACT_ALLOW" {
				allowed[name] = true
			}
			if name == "clone" {
				if rule.Action != "SCMP_ACT_ALLOW" || len(rule.Args) != 1 {
					t.Fatal("unfiltered clone")
				}
				arg := rule.Args[0]
				// CLONE_NEW{TIME,NS,CGROUP,UTS,IPC,USER,PID,NET} must all be zero.
				if arg.Index != 0 || arg.Op != "SCMP_CMP_MASKED_EQ" || arg.ValueTwo != 0 || arg.Value&0x7e020080 != 0x7e020080 {
					t.Fatal("clone permits namespace creation")
				}
			}
			if name == "clone3" && (rule.Action != "SCMP_ACT_ERRNO" || rule.ErrnoRet != 38) {
				t.Fatal("clone3 must fall back to filtered clone")
			}
		}
	}
	for _, name := range []string{"execve", "read", "write", "openat", "fsync", "socket", "clone"} {
		if !allowed[name] {
			t.Errorf("worker syscall %s missing", name)
		}
	}
}
