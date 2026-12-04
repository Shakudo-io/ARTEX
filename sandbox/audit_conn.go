package sandbox

import (
	"errors"
	"log"
	"net"
	"sync"
	"sync/atomic"
)

type auditedConn struct {
	net.Conn
	bytes  atomic.Int64
	once   sync.Once
	done   chan struct{}
	entry  EgressLogEntry
	finish func(EgressLogEntry) error
	err    error
	logger *EgressLogger
}

func newAuditedConn(c net.Conn, l *EgressLogger, e EgressLogEntry, finish func(EgressLogEntry) error) net.Conn {
	a := &auditedConn{Conn: c, entry: e, finish: finish, done: make(chan struct{}), logger: l}
	l.mu.Lock()
	l.active[a] = struct{}{}
	closing := l.closing
	l.mu.Unlock()
	if closing {
		closeAuditConn(a)
		return a
	}
	go func() {
		select {
		case <-l.Failed():
			closeAuditConn(a)
		case <-a.done:
		}
	}()
	return a
}
func (a *auditedConn) Read(p []byte) (int, error) {
	n, err := a.Conn.Read(p)
	a.bytes.Add(int64(n))
	return n, err
}
func (a *auditedConn) Write(p []byte) (int, error) {
	n, err := a.Conn.Write(p)
	a.bytes.Add(int64(n))
	return n, err
}
func (a *auditedConn) Close() error {
	a.once.Do(func() {
		cerr := a.Conn.Close()
		a.entry.Decision = "allow"
		a.entry.Bytes = a.bytes.Load()
		a.err = errors.Join(cerr, a.finish(a.entry))
		a.logger.mu.Lock()
		delete(a.logger.active, a)
		a.logger.mu.Unlock()
		close(a.done)
	})
	return a.err
}
func closeAuditConn(c net.Conn) {
	if err := c.Close(); err != nil {
		log.Printf("[audit] connection close: %v", err)
	}
}

func (a *auditedConn) CloseWrite() error {
	if c, ok := a.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return nil
}
