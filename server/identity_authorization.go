package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Identity authorization is deliberately conservative for the older APIs that
// operate on a global active task or accept batches of mixed resource IDs.
// They require an administrator with grants on EVERY persisted task. Narrow
// task routes check just that task. New routes inherit this closed default.
func (s *Server) authorizeIdentity(w http.ResponseWriter, r *http.Request, pattern string) bool {
	u, role, err := s.identity.user(s.requestToken(r))
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return false
	}
	if u == nil {
		writeErr(w, 401, "Unauthorized")
		return false
	}
	allowed := false
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	taskID := ""
	if strings.Contains(pattern, "/api/tasks/{id}") {
		taskID = r.PathValue("id")
	}
	if strings.Contains(pattern, "/api/intercept/task/{taskID}") {
		taskID = r.PathValue("taskID")
	}
	if taskID != "" {
		id, e := strconv.ParseInt(taskID, 10, 64)
		if e == nil && id > 0 {
			allowed, err = s.identity.pg.HasTaskAccess(u.ID, id)
		}
		if allowed && !read {
			approval := strings.Contains(pattern, "/scope") || strings.Contains(pattern, "/target-pins") || strings.Contains(pattern, "/intercept-rules")
			if approval {
				allowed = role == "reviewer" || role == "admin"
			} else {
				allowed = role == "operator" || role == "admin"
			}
		}
		// A viewer/reviewer may inspect task results, but never retrieve secrets.
		if strings.Contains(pattern, "/credentials") {
			allowed = allowed && (role == "operator" || role == "admin")
		}
	} else if pattern == "GET /api/auth/session" || pattern == "POST /api/auth/logout" {
		allowed = true
	} else if strings.Contains(pattern, "/api/identity/") {
		allowed = role == "admin"
	} else if pattern == "GET /api/tasks" {
		allowed = true // The list is filtered by grants in listTasks.
	} else if pattern == "POST /api/tasks" {
		allowed = role == "operator" || role == "admin" // Creator receives the new task's grant before launch.
	} else {
		// Global findings, approvals, credentials, workspaces, conversations, batch
		// controls and admin APIs cannot use an alternate ID to evade task grants.
		allowed = role == "admin"
		if strings.HasPrefix(pattern, "GET /api/intercept/") || pattern == "POST /api/intercept/pending/{id}/decide" {
			allowed = role == "admin" || role == "reviewer"
		}
		if allowed {
			var missing bool
			err = s.identity.pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks t WHERE NOT EXISTS(SELECT 1 FROM user_task_access a WHERE a.task_id=t.id AND a.user_id=$1))`, u.ID).Scan(&missing)
			allowed = !missing && err == nil
		}
	}
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return false
	}
	action := "request"
	if !allowed {
		action = "authorization.denied"
	}
	// Audit every mutation and every break-glass request, including denials.
	if !allowed || !read || u.IsBreakGlass {
		if s.identityAudit(r, u, action, r.Method+" "+r.URL.Path) != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return false
		}
	}
	if !allowed {
		writeErr(w, 403, "Role or task access denied")
		return false
	}
	return true
}

func (s *Server) identityTaskAccess(w http.ResponseWriter, r *http.Request) {
	if s.identity == nil {
		writeErr(w, 404, "Native identity is not configured")
		return
	}
	userID, e1 := strconv.ParseInt(r.PathValue("uid"), 10, 64)
	taskID, e2 := strconv.ParseInt(r.PathValue("taskID"), 10, 64)
	if e1 != nil || e2 != nil || userID <= 0 || taskID <= 0 {
		writeErr(w, 400, "Invalid user or task id")
		return
	}
	actor, _, err := s.identity.user(s.requestToken(r))
	if err != nil || actor == nil {
		writeErr(w, 401, "Unauthorized")
		return
	}
	if err = s.identity.pg.GrantTaskAccess(actor.ID, actor.IsBreakGlass, userID, taskID, r.Method == http.MethodPut, clientIP(r, s.trustedProxies)); err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) identityUsers(w http.ResponseWriter, r *http.Request) {
	if s.identity == nil {
		writeErr(w, 404, "Native identity is not configured")
		return
	}
	rows, err := s.identity.pg.Query(`SELECT id,username,display_name,source,auth_role,is_break_glass,disabled_at IS NOT NULL FROM users ORDER BY id`)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	defer rows.Close()
	users := []map[string]any{}
	for rows.Next() {
		var id int64
		var username, name, source, role string
		var bg, disabled bool
		if rows.Scan(&id, &username, &name, &source, &role, &bg, &disabled) != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		users = append(users, map[string]any{"id": id, "username": username, "display_name": name, "source": source, "role": role, "break_glass": bg, "disabled": disabled})
	}
	if rows.Err() != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"users": users})
}

func identityActor(u *db.User) string { return fmt.Sprintf("user:%d", u.ID) }
