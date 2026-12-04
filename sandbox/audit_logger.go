package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type auditFile interface {
	io.Writer
	Sync() error
	Close() error
}

// EgressLogger serializes all writes and reservations for one task. Any failure
// latches permanently for this writer; retries cannot silently discard evidence.
type EgressLogger struct {
	mu                    sync.Mutex
	stdout                io.Writer
	file                  auditFile
	state                 *os.File
	taskID                string
	used, reserved, limit int64
	err                   error
	closed, closing       bool
	closeOnce             sync.Once
	active                map[*auditedConn]struct{}
	failed                chan struct{}
}

func NewEgressLogger(taskID, logPath string, stdout io.Writer, cfg AuditConfig) (_ *EgressLogger, err error) {
	if err = cfg.Validate(); err != nil {
		return nil, err
	}
	if logPath == "" {
		return nil, errors.New("persistent audit log path is required")
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	if err = os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_RDWR|unix.O_NOFOLLOW, 0o644)
	if err != nil {
		return nil, err
	}
	var state *os.File
	defer func() {
		if err != nil {
			err = errors.Join(err, f.Close())
			if state != nil {
				err = errors.Join(err, state.Close())
			}
		}
	}()
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, fmt.Errorf("audit writer already active: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("audit log is not regular")
	}
	state, err = os.OpenFile(logPath+".state", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o644)
	if err != nil {
		return nil, err
	}
	ss, err := state.Stat()
	if err != nil {
		return nil, err
	}
	if !ss.Mode().IsRegular() {
		return nil, errors.New("audit status is not regular")
	}
	if ss.Size() == 0 && st.Size() == 0 {
		if _, err = state.WriteAt([]byte("0"), 0); err != nil {
			return nil, err
		}
		if err = state.Sync(); err != nil {
			return nil, err
		}
	}
	b := make([]byte, 2)
	n, rerr := state.ReadAt(b, 0)
	if rerr != nil && rerr != io.EOF {
		return nil, rerr
	}
	if n != 1 || b[0] != '0' {
		return nil, fmt.Errorf("%w: retained failure latch requires operator recovery", ErrAuditUnavailable)
	}
	if st.Size() > 0 {
		var tail [1]byte
		if _, err = f.ReadAt(tail[:], st.Size()-1); err != nil {
			return nil, err
		}
		if tail[0] != '\n' {
			return nil, fmt.Errorf("%w: incomplete retained audit record", ErrAuditUnavailable)
		}
	}
	// Persist the directory entries as well as the records.
	d, err := os.Open(filepath.Dir(logPath))
	if err != nil {
		return nil, err
	}
	if err = errors.Join(d.Sync(), d.Close()); err != nil {
		return nil, err
	}
	l := &EgressLogger{stdout: stdout, file: f, state: state, taskID: taskID, used: st.Size() + 1, limit: cfg.MaxBytes, failed: make(chan struct{}), active: map[*auditedConn]struct{}{}}
	if l.used >= l.limit {
		return nil, ErrAuditFull
	}
	return l, nil
}

func (l *EgressLogger) failLocked(err error) error {
	if l.err == nil {
		l.err = err
		if l.state != nil {
			state := byte('1')
			if errors.Is(err, ErrAuditFull) {
				state = '2'
			}
			_, werr := l.state.WriteAt([]byte{state}, 0)
			l.err = errors.Join(l.err, werr, l.state.Sync())
		}
		close(l.failed)
		log.Printf("[audit] ALERT task=%s used_bytes=%d limit_bytes=%d error=%v; task audit blocked", l.taskID, l.used, l.limit, l.err)
	}
	return l.err
}

func (l *EgressLogger) Failed() <-chan struct{} { return l.failed }
func (l *EgressLogger) Err() error              { l.mu.Lock(); defer l.mu.Unlock(); return l.err }

func (l *EgressLogger) encode(e EgressLogEntry) ([]byte, error) {
	if e.TaskID == "" {
		e.TaskID = l.taskID
	}
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	b, err := json.Marshal(e)
	return append(b, '\n'), err
}

func writeAudit(w io.Writer, b []byte) (int, error) {
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	return n, err
}

func (l *EgressLogger) appendLocked(raw []byte) error {
	if l.err != nil {
		return l.err
	}
	if l.closed {
		return l.failLocked(errors.New("audit logger closed"))
	}
	if int64(len(raw)) > l.limit-l.used-l.reserved {
		return l.failLocked(ErrAuditFull)
	}
	n, err := writeAudit(l.file, raw)
	l.used += int64(n)
	if err == nil {
		err = l.file.Sync()
	}
	if err == nil {
		_, err = writeAudit(l.stdout, raw)
	}
	if err != nil {
		return l.failLocked(fmt.Errorf("%w: %w", ErrAuditUnavailable, err))
	}
	return nil
}

func (l *EgressLogger) Log(e EgressLogEntry) error {
	raw, err := l.encode(e)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.appendLocked(raw)
}

// reserve writes the attempt only when there is also room for its maximum-sized
// completion. Reservations are in memory; a crash leaves the durable attempt.
func (l *EgressLogger) reserve(e EgressLogEntry) (func(EgressLogEntry) error, error) {
	attempt, err := l.encode(e)
	if err != nil {
		return nil, err
	}
	end := e
	end.Decision = "allow"
	end.Bytes = 1<<63 - 1
	end.TS = "2006-01-02T15:04:05.999999999Z"
	raw, err := l.encode(end)
	if err != nil {
		return nil, err
	}
	size := int64(len(raw))
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return nil, l.err
	}
	if l.closing {
		return nil, errors.New("audit logger closing")
	}
	if int64(len(attempt))+size > l.limit-l.used-l.reserved {
		return nil, l.failLocked(ErrAuditFull)
	}
	l.reserved += size
	if err = l.appendLocked(attempt); err != nil {
		l.reserved -= size
		return nil, err
	}
	var once sync.Once
	return func(done EgressLogEntry) (err error) {
		once.Do(func() {
			b, eerr := l.encode(done)
			l.mu.Lock()
			defer l.mu.Unlock()
			l.reserved -= size
			if eerr != nil {
				err = l.failLocked(eerr)
			} else {
				err = l.appendLocked(b)
			}
		})
		return
	}, nil
}

func (l *EgressLogger) Close() error {
	l.closeOnce.Do(func() {
		l.mu.Lock()
		l.closing = true
		conns := make([]*auditedConn, 0, len(l.active))
		for c := range l.active {
			conns = append(conns, c)
		}
		l.mu.Unlock()
		for _, c := range conns {
			closeAuditConn(c)
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		l.closed = true
		err := errors.Join(l.file.Sync(), l.file.Close())
		if err != nil {
			if l.err != nil {
				l.err = errors.Join(l.err, err)
			} else {
				l.failLocked(fmt.Errorf("%w: %w", ErrAuditUnavailable, err))
			}
		}
		if l.state != nil {
			if err = l.state.Close(); err != nil {
				// Close errors must remain visible even if an earlier operation failed.
				if l.err == nil {
					l.err = fmt.Errorf("%w: %w", ErrAuditUnavailable, err)
					close(l.failed)
				} else {
					l.err = errors.Join(l.err, err)
				}
				log.Printf("[audit] ALERT task=%s status close: %v", l.taskID, err)
			}
		}
	})
	return l.Err()
}
