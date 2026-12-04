//go:build unix

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func sysUmask() func() { old := syscall.Umask(0077); return func() { syscall.Umask(old) } }

func protectedSocket(path string) error {
	for p := filepath.Dir(path); ; p = filepath.Dir(p) {
		var st syscall.Stat_t
		if err := syscall.Lstat(p, &st); err != nil {
			return err
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFDIR || int(st.Uid) != os.Geteuid() || st.Mode&0022 != 0 {
			return fmt.Errorf("untrusted socket directory %s", p)
		}
		if p == "/" {
			return nil
		}
	}
}
