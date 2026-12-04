//go:build windows

package sandbox

import (
	"errors"
	"os"
)

func openAuditFile(path string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flag, perm)
}

func auditLock(*os.File) error {
	return errors.New("audit retention file locking is unsupported on Windows")
}

func auditUnlock(*os.File) error { return nil }

func isAuditWouldBlock(error) bool { return false }
