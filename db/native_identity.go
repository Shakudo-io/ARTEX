package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"time"
)

// IdentityDigest keeps reusable session credentials out of database rows.
func IdentityDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func (d *DB) IdentityRole(id int64) (string, error) {
	var role string
	err := d.QueryRow(`SELECT auth_role FROM users WHERE id=$1 AND disabled_at IS NULL`, id).Scan(&role)
	return role, err
}

// ResolveOIDCUser creates a distinct account for (issuer, subject), never by
// matching an email or a preferred username. A transaction serializes concurrent
// callbacks for the same identity, including the first login.
func (d *DB) ResolveOIDCUser(issuer, subject, name, role string) (*User, error) {
	if issuer == "" || subject == "" || role == "none" {
		return nil, ErrUserInvalid
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, fmt.Sprintf("%d:%s%s", len(issuer), issuer, subject)); err != nil {
		return nil, err
	}
	var id int64
	err = tx.QueryRow(`SELECT user_id FROM user_identities WHERE provider_id=$1 AND subject=$2`, issuer, subject).Scan(&id)
	if err == sql.ErrNoRows {
		// The generated username is display-independent and cannot collide with a
		// local username selected by a provider account.
		username := "oidc-" + IdentityDigest(fmt.Sprintf("%d:%s%s", len(issuer), issuer, subject))
		err = tx.QueryRow(`INSERT INTO users(username, display_name, source, auth_role) VALUES($1,$2,'oidc',$3) RETURNING id`, username, cutUTF8(name, 512), role).Scan(&id)
		if err == nil {
			_, err = tx.Exec(`INSERT INTO user_identities(user_id,provider_id,subject) VALUES($1,$2,$3)`, id, issuer, subject)
		}
	}
	if err != nil {
		return nil, err
	}
	var source string
	var disabled bool
	if err = tx.QueryRow(`SELECT source, disabled_at IS NOT NULL FROM users WHERE id=$1 FOR UPDATE`, id).Scan(&source, &disabled); err != nil {
		return nil, err
	}
	if disabled || source != UserSourceOIDC {
		return nil, ErrUserDisabled
	}
	if _, err = tx.Exec(`UPDATE users SET auth_role=$2, last_login_at=now(), updated_at=now() WHERE id=$1`, id, role); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return d.GetUserByID(id)
}

func (d *DB) IdentityAudit(userID *int64, action, resource string, breakGlass bool, ip string) error {
	_, err := d.Exec(`INSERT INTO identity_audit(user_id, action, resource, break_glass, client_ip) VALUES($1,$2,$3,$4,$5)`, userID, action, resource, breakGlass, cutUTF8(ip, 64))
	return err
}

func (d *DB) HasTaskAccess(userID, taskID int64) (bool, error) {
	var ok bool
	err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM user_task_access WHERE user_id=$1 AND task_id=$2)`, userID, taskID).Scan(&ok)
	return ok, err
}

func (d *DB) IdentityTaskIDs(userID int64) (map[int64]bool, error) {
	rows, err := d.Query(`SELECT task_id FROM user_task_access WHERE user_id=$1`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// GrantTaskAccess records both the change and its actor atomically. Even an
// administrator needs an explicit grant before reading or operating a task.
func (d *DB) GrantTaskAccess(actor int64, breakGlass bool, userID, taskID int64, grant bool, ip string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	action := "task_access.revoke"
	if grant {
		action = "task_access.grant"
		_, err = tx.Exec(`INSERT INTO user_task_access(user_id,task_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, userID, taskID)
	} else {
		_, err = tx.Exec(`DELETE FROM user_task_access WHERE user_id=$1 AND task_id=$2`, userID, taskID)
	}
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO identity_audit(user_id,action,resource,break_glass,client_ip) VALUES($1,$2,$3,$4,$5)`, actor, action, fmt.Sprintf("user:%d/task:%d", userID, taskID), breakGlass, cutUTF8(ip, 64))
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) StoreOIDCLogin(state, browser, nonce, verifier string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`DELETE FROM oidc_login_requests WHERE expires_at<=now()`); err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO oidc_login_requests(state_hash,browser_hash,nonce,verifier,expires_at) VALUES($1,$2,$3,$4,now()+interval '5 minutes')`, IdentityDigest(state), IdentityDigest(browser), nonce, verifier)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) ConsumeOIDCLogin(state, browser string) (nonce, verifier string, err error) {
	err = d.QueryRow(`DELETE FROM oidc_login_requests WHERE state_hash=$1 AND browser_hash=$2 AND expires_at>now() RETURNING nonce,verifier`, IdentityDigest(state), IdentityDigest(browser)).Scan(&nonce, &verifier)
	return
}

// ChangeBreakGlassPassword compares the old hash under the update lock. Setup
// and rotation revoke sessions and commit their audit record with the password.
// The settings mirror keeps the existing offline reset tool compatible.
func (d *DB) ChangeBreakGlassPassword(id int64, oldHash, newHash, ip string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE users SET password_hash=$3,updated_at=now() WHERE id=$1 AND COALESCE(password_hash,'')=$2 AND is_break_glass AND disabled_at IS NULL`, id, oldHash, newHash)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrUserInvalid
	}
	if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES('auth.password_hash',$1) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()`, newHash); err != nil {
		return err
	}
	if _, err = tx.Exec(`UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, id); err != nil {
		return err
	}
	if _, err = tx.Exec(`INSERT INTO identity_audit(user_id,action,break_glass,client_ip) VALUES($1,'break_glass.password',true,$2)`, id, cutUTF8(ip, 64)); err != nil {
		return err
	}
	return tx.Commit()
}

// NativeSession creates a server-side session and its login event together.
func (d *DB) NativeSession(token string, u *User, expires time.Time, agent, ip string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO user_sessions(id,user_id,expires_at,user_agent,client_ip) SELECT $1,id,$3,$4,$5 FROM users WHERE id=$2 AND disabled_at IS NULL`, IdentityDigest(token), u.ID, expires, cutUTF8(agent, 512), cutUTF8(ip, 64))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrUserDisabled
	}
	action := "oidc.login"
	if u.IsBreakGlass {
		action = "break_glass.login"
	}
	if _, err = tx.Exec(`INSERT INTO identity_audit(user_id,action,break_glass,client_ip) VALUES($1,$2,$3,$4)`, u.ID, action, u.IsBreakGlass, cutUTF8(ip, 64)); err != nil {
		return err
	}
	return tx.Commit()
}
