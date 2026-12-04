package lifecycle

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// LockKey is shared by transitions, recovery and task admission. The session
// lock stays held through commit AND receipt publication to prevent stale writes.
const LockKey int64 = 7337741092

type Store struct {
	DB          *sql.DB
	ReceiptPath string
}

func (s *Store) lock(ctx context.Context, shared bool) (*sql.Conn, func(), error) {
	c, err := s.DB.Conn(ctx)
	if err != nil {
		return nil, nil, err
	}
	lock, unlock := "pg_advisory_lock", "pg_advisory_unlock"
	if shared {
		lock, unlock = "pg_advisory_lock_shared", "pg_advisory_unlock_shared"
	}
	if _, err = c.ExecContext(ctx, "SELECT "+lock+"($1)", LockKey); err != nil {
		c.Close()
		return nil, nil, err
	}
	return c, func() {
		// A failed unlock must never return a locked session to the pool.
		if _, e := c.ExecContext(context.Background(), "SELECT "+unlock+"($1)", LockKey); e != nil {
			_ = c.Raw(func(any) error { return driver.ErrBadConn })
		}
		c.Close()
	}, nil
}

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func read(ctx context.Context, c rowQuerier) (Record, error) {
	var r Record
	err := c.QueryRowContext(ctx, `SELECT state,generation,job_key,recovery FROM panel_lifecycle WHERE singleton=true`).Scan(&r.State, &r.Generation, &r.Key, &r.Recovery)
	return r, err
}

// RequireSchema performs no migrations, initialization, seeding or CREATE DATABASE.
// Recovery must fail closed on an old or absent schema.
func (s *Store) RequireSchema(ctx context.Context) error {
	c, done, err := s.lock(ctx, false)
	if err != nil {
		return err
	}
	defer done()
	if _, err = read(ctx, c); err != nil {
		return fmt.Errorf("lifecycle schema/record required: %w", err)
	}
	_, err = c.ExecContext(ctx, `SELECT job_key,operation,request,result,revoked FROM panel_lifecycle_results LIMIT 0`)
	return err
}

// CheckActive reads the shared state for background execution gates. Admission
// itself uses WithActive; this read must not recursively acquire a session lock.
func (s *Store) CheckActive(ctx context.Context) error {
	r, err := read(ctx, s.DB)
	if err != nil {
		return err
	}
	if r.State != Active {
		return ErrConflict
	}
	return nil
}

// WithActive serializes admission against drain. Keep fn limited to admission;
// running work is stopped by the runner gate before any reaper deletion.
func (s *Store) WithActive(ctx context.Context, fn func() error) error {
	c, done, err := s.lock(ctx, true)
	if err != nil {
		return err
	}
	defer done()
	r, err := read(ctx, c)
	if err != nil {
		return err
	}
	if r.State != Active {
		return ErrConflict
	}
	return fn()
}

// Apply validates and journals a transition under the one lifecycle lock.
// verify is a final, non-mutating runner-gate check for completion. Conflicts
// never call verify, remove a receipt, mutate state or authorize deletion.
func (s *Store) Apply(ctx context.Context, op string, q Request, verify func(Record) error) (Result, error) {
	c, done, err := s.lock(ctx, false)
	if err != nil {
		return Result{}, err
	}
	defer done()
	tx, err := c.BeginTx(ctx, nil)
	if err != nil {
		return Result{}, err
	}
	defer tx.Rollback()
	current, err := read(ctx, tx)
	if err != nil {
		return Result{}, err
	}
	if q.Check {
		if op != Drain || q.Generation <= 0 || q.Generation != current.Generation || q.Key != current.Key || current.Recovery || (current.State != Draining && current.State != Drained) {
			return Result{}, ErrConflict
		}
		return Result{Record: current, Result: current.State}, nil
	}
	raw, _ := json.Marshal(q)
	var recordedRequest, recordedResult []byte
	var revoked bool
	err = tx.QueryRowContext(ctx, `SELECT request,result,revoked FROM panel_lifecycle_results WHERE job_key=$1 AND operation=$2`, q.Key, op).Scan(&recordedRequest, &recordedResult, &revoked)
	if err == nil {
		var old Request
		var result Result
		if json.Unmarshal(recordedRequest, &old) != nil || json.Unmarshal(recordedResult, &result) != nil {
			return Result{}, errors.New("invalid lifecycle journal")
		}
		if revoked || old != q || result.Generation != current.Generation {
			return Result{}, ErrConflict
		}
		// A completion replay returns its recorded response without touching the runner.
		if err = tx.Commit(); err != nil {
			return Result{}, err
		}
		return result, s.writeReceipt(current)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Result{}, err
	}
	next, result, err := transition(current, op, q)
	if err != nil {
		return Result{}, err
	}
	// A Job key cannot be reused for a new generation or after ownership takeover.
	var used bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM panel_lifecycle_results WHERE job_key=$1 AND (revoked OR (result->>'generation')::bigint <> $2))`, q.Key, current.Generation).Scan(&used); err != nil {
		return Result{}, err
	}
	if used {
		return Result{}, ErrConflict
	}
	if verify != nil {
		if err = verify(next); err != nil {
			return Result{}, err
		}
	}
	if next != current {
		// Remove an old drained receipt before committing a non-drained state. Only
		// committed state is published. A crash in between leaves no skip permission.
		if s.ReceiptPath != "" {
			if err = os.Remove(s.ReceiptPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return Result{}, err
			}
		}
		if _, err = tx.ExecContext(ctx, `UPDATE panel_lifecycle SET state=$1,generation=$2,job_key=$3,recovery=$4 WHERE singleton=true`, next.State, next.Generation, next.Key, next.Recovery); err != nil {
			return Result{}, err
		}
		if next.Generation != current.Generation || next.Key != current.Key {
			if _, err = tx.ExecContext(ctx, `UPDATE panel_lifecycle_results SET revoked=true WHERE job_key<>$1`, q.Key); err != nil {
				return Result{}, err
			}
		}
	}
	out, _ := json.Marshal(result)
	if _, err = tx.ExecContext(ctx, `INSERT INTO panel_lifecycle_results(job_key,operation,request,result) VALUES($1,$2,$3,$4)`, q.Key, op, string(raw), string(out)); err != nil {
		return Result{}, err
	}
	if err = tx.Commit(); err != nil {
		return Result{}, err
	}
	return result, s.writeReceipt(next)
}

// Receipt is also used by the offline reaper. Draining recovery receipts remain
// cleanup-pending; only recovery, after external cleanup, may publish drained.
type Receipt struct {
	Record
	CleanupPending bool `json:"cleanup_pending"`
}

func (s *Store) writeReceipt(r Record) error {
	if s.ReceiptPath == "" {
		return nil
	}
	dir := filepath.Dir(s.ReceiptPath)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	raw, err := json.Marshal(Receipt{Record: r, CleanupPending: r.State == Draining})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".drain-receipt-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(append(raw, '\n')); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), s.ReceiptPath); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
