package sandbox

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	EnvAuditMaxBytes            = "ARTEX_AUDIT_MAX_BYTES"
	EnvAuditRetention           = "ARTEX_AUDIT_RETENTION"
	DefaultAuditMaxBytes  int64 = 64 << 20
	DefaultAuditRetention       = 7 * 24 * time.Hour
)

var ErrAuditFull = errors.New("task audit budget exhausted")
var ErrAuditUnavailable = errors.New("task audit unavailable")

// AuditConfig bounds retained logical bytes of egress.jsonl plus its one-byte
// failure latch. It is not a filesystem or workspace quota.
type AuditConfig struct {
	MaxBytes  int64
	Retention time.Duration
}

func DefaultAuditConfig() AuditConfig {
	return AuditConfig{DefaultAuditMaxBytes, DefaultAuditRetention}
}

func (c AuditConfig) Validate() error {
	if c.MaxBytes < 2 {
		return fmt.Errorf("%s must be at least 2 (includes one status byte)", EnvAuditMaxBytes)
	}
	if c.Retention <= 0 {
		return fmt.Errorf("%s must be a positive duration", EnvAuditRetention)
	}
	return nil
}

func AuditConfigFromEnv() (AuditConfig, error) {
	c := DefaultAuditConfig()
	if v, ok := os.LookupEnv(EnvAuditMaxBytes); ok {
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			return c, fmt.Errorf("%s: expected integer bytes: %w", EnvAuditMaxBytes, err)
		}
		c.MaxBytes = n
	}
	if v, ok := os.LookupEnv(EnvAuditRetention); ok {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			return c, fmt.Errorf("%s: %w", EnvAuditRetention, err)
		}
		c.Retention = d
	}
	return c, c.Validate()
}

// AuditUsage is available through the authenticated runner API. Exhaustions and
// failures are process-lifetime transition counters; bytes and blocked survive restart.
type AuditUsage struct {
	TaskID     string `json:"task_id"`
	UsedBytes  int64  `json:"used_bytes"`
	LimitBytes int64  `json:"limit_bytes"`
	Full       bool   `json:"full"`
	Blocked    bool   `json:"blocked"`
}

func readAuditUsage(root, taskID string, c AuditConfig) (AuditUsage, error) {
	u := AuditUsage{TaskID: taskID, LimitBytes: c.MaxBytes}
	p := filepath.Join(root, taskID, "egress.jsonl")
	st, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return u, nil
	}
	if err != nil {
		return u, err
	}
	if !st.Mode().IsRegular() {
		return u, errors.New("audit log is not a regular file")
	}
	u.UsedBytes = st.Size() + 1
	if st.Size() == int64(^uint64(0)>>1) {
		u.UsedBytes = st.Size()
	}
	u.Full = u.UsedBytes >= u.LimitBytes
	// Read a bounded latch: malformed/missing status alongside a log fails closed.
	f, err := os.OpenFile(p+".state", os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return u, err
	}
	raw, rerr := io.ReadAll(io.LimitReader(f, 2))
	err = errors.Join(rerr, f.Close())
	if err != nil {
		return u, err
	}
	if string(raw) != "0" && string(raw) != "1" && string(raw) != "2" {
		return u, errors.New("invalid audit failure latch")
	}
	u.Full = u.Full || string(raw) == "2"
	u.Blocked = u.Full || string(raw) == "1"
	return u, nil
}

// RetainAudit expires an entire inactive log after Retention. It never unlinks
// the locked inode: a concurrent proxy cannot open an old inode and evade accounting.
// Active proxy files are skipped. Call only while expired tasks are stopped.
func RetainAudit(root string, c AuditConfig, now time.Time) (removed int, err error) {
	if err = c.Validate(); err != nil {
		return
	}
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	for _, e := range entries {
		if !e.IsDir() || ValidateTaskID(e.Name()) != nil {
			continue
		}
		p := filepath.Join(root, e.Name(), "egress.jsonl")
		n, eerr := retainAuditFile(p, c.Retention, now)
		removed += n
		err = errors.Join(err, eerr)
	}
	return
}

func retainAuditFile(p string, age time.Duration, now time.Time) (n int, err error) {
	f, err := os.OpenFile(p, os.O_RDWR|unix.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return 0, nil
		}
		return 0, err
	}
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if !st.Mode().IsRegular() {
		return 0, errors.New("audit log is not regular")
	}
	ss, err := os.Lstat(p + ".state")
	if err != nil {
		return 0, err
	}
	if !ss.Mode().IsRegular() {
		return 0, errors.New("audit status is not regular")
	}
	if now.Sub(st.ModTime()) < age || now.Sub(ss.ModTime()) < age {
		return 0, nil
	}
	if err = f.Truncate(0); err != nil {
		return 0, err
	}
	if err = f.Sync(); err != nil {
		return 0, err
	}
	s, err := os.OpenFile(p+".state", os.O_WRONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return 0, err
	}
	_, werr := s.WriteAt([]byte("0"), 0)
	return 1, errors.Join(werr, s.Sync(), s.Close())
}
