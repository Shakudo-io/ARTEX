package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/oauth2"
)

func TestIdentityConfiguration(t *testing.T) {
	keys := []string{"ARTEX_ENV", "ARTEX_AUTH_MODE", "ARTEX_PUBLIC_URL", "ARTEX_OIDC_ISSUER", "ARTEX_OIDC_CLIENT_ID", "ARTEX_OIDC_CLIENT_SECRET", "ARTEX_OIDC_GROUP_ROLES", "ARTEX_OIDC_ALLOW_HTTP_LOOPBACK"}
	valid := map[string]string{"ARTEX_ENV": "production", "ARTEX_AUTH_MODE": "oidc", "ARTEX_PUBLIC_URL": "https://artex.example.test", "ARTEX_OIDC_ISSUER": "https://keycloak.example.test/realms/team", "ARTEX_OIDC_CLIENT_ID": "artex", "ARTEX_OIDC_CLIENT_SECRET": "synthetic-secret", "ARTEX_OIDC_GROUP_ROLES": `{"/team":"operator","/admins":"admin"}`}
	for _, key := range keys {
		t.Setenv(key, valid[key])
	}
	if _, err := identityConfigFromEnv(); err != nil {
		t.Fatal(err)
	}
	for _, key := range keys[:7] {
		t.Run("missing_"+key, func(t *testing.T) {
			t.Setenv(key, "")
			_, err := identityConfigFromEnv()
			if key == "ARTEX_ENV" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("missing production setting accepted")
			}
		})
	}
	for _, tc := range []struct{ key, value string }{
		{"ARTEX_ENV", "prod"}, {"ARTEX_AUTH_MODE", "local"}, {"ARTEX_AUTH_MODE", "legacy"}, {"ARTEX_OIDC_ISSUER", "http://provider.test/realm"},
		{"ARTEX_OIDC_ISSUER", "https://user:secret@provider.test/realm"}, {"ARTEX_OIDC_ISSUER", "https://provider.test/realm?x=1"},
		{"ARTEX_PUBLIC_URL", "https://artex.example.test/"}, {"ARTEX_PUBLIC_URL", "https://artex.example.test/path"},
		{"ARTEX_OIDC_GROUP_ROLES", `{}`}, {"ARTEX_OIDC_GROUP_ROLES", `{"/team":"superuser"}`}, {"ARTEX_OIDC_CLIENT_SECRET", " "}, {"ARTEX_OIDC_ALLOW_HTTP_LOOPBACK", "true"},
	} {
		t.Run(tc.key+"_"+tc.value, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			if _, err := identityConfigFromEnv(); err == nil {
				t.Fatal("invalid config accepted")
			}
		})
	}
	t.Run("loopback_development", func(t *testing.T) {
		t.Setenv("ARTEX_ENV", "development")
		t.Setenv("ARTEX_OIDC_ALLOW_HTTP_LOOPBACK", "true")
		t.Setenv("ARTEX_OIDC_ISSUER", "http://127.0.0.1:9000/realm")
		t.Setenv("ARTEX_PUBLIC_URL", "http://localhost:8787")
		if _, err := identityConfigFromEnv(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("partial_settings_never_fall_back", func(t *testing.T) {
		t.Setenv("ARTEX_ENV", "development")
		t.Setenv("ARTEX_AUTH_MODE", "")
		if _, err := identityConfigFromEnv(); err == nil {
			t.Fatal("partial OIDC fell back to legacy")
		}
	})
}

type fakeOIDC struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	mu     sync.Mutex
	codes  map[string]fakeOIDCCode
}
type fakeOIDCCode struct {
	nonce, challenge string
	claims           jwt.MapClaims
	wrongKey         bool
}

func newFakeOIDC(t *testing.T) *fakeOIDC {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeOIDC{key: key, codes: map[string]fakeOIDCCode{}}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{"issuer": f.server.URL, "authorization_endpoint": f.server.URL + "/authorize", "token_endpoint": f.server.URL + "/token", "jwks_uri": f.server.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "test-key", "use": "sig", "alg": "RS256", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}}})
		case "/token":
			if r.ParseForm() != nil {
				http.Error(w, "bad form", 400)
				return
			}
			client, secret, ok := r.BasicAuth()
			if !ok || client != "artex" || secret != "synthetic-secret" || r.Form.Get("redirect_uri") != "https://artex.example.test/api/auth/oidc/callback" || r.Form.Get("grant_type") != "authorization_code" {
				http.Error(w, "bad client", 401)
				return
			}
			f.mu.Lock()
			code, ok := f.codes[r.Form.Get("code")]
			delete(f.codes, r.Form.Get("code"))
			f.mu.Unlock()
			if !ok || oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) != code.challenge {
				http.Error(w, "bad code or PKCE", 400)
				return
			}
			claims := jwt.MapClaims{"iss": f.server.URL, "aud": "artex", "sub": "alice-subject", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "nonce": code.nonce, "groups": []string{"/team"}, "name": "Alice", "email": "ARTEX@example.test", "preferred_username": "ARTEX"}
			for k, v := range code.claims {
				claims[k] = v
			}
			signingKey := key
			if code.wrongKey {
				signingKey, _ = rsa.GenerateKey(rand.Reader, 2048)
			}
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
			token.Header["kid"] = "test-key"
			raw, err := token.SignedString(signingKey)
			if err != nil {
				http.Error(w, "sign", 500)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": "unused", "token_type": "Bearer", "expires_in": 3600, "id_token": raw})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.server.Close)
	return f
}

func nativeFixture(t *testing.T) (*Server, *fakeOIDC) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	f := newFakeOIDC(t)
	cfg := &identityConfig{Issuer: f.server.URL, ClientID: "artex", ClientSecret: "synthetic-secret", PublicURL: "https://artex.example.test", Groups: map[string]string{"/team": "operator", "/reviewers": "reviewer", "/readers": "viewer", "/admins": "admin"}}
	s := &Server{m: m, engine: NewEngine(m), ctx: context.Background(), loginLimit: newLoginLimiter(time.Now), pwdLimit: newLoginLimiter(time.Now), identity: newNativeIdentity(cfg, m.pg)}
	s.identity.client = f.server.Client()
	s.identity.client.Timeout = 2 * time.Second
	s.identity.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	t.Cleanup(func() {
		// Audit rows retain actor IDs, so delete only this fixture's new OIDC accounts
		// after their own ledger rows; the shared seeded break-glass user is preserved.
		m.pg.Exec(`DELETE FROM identity_audit WHERE user_id IN (SELECT user_id FROM user_identities WHERE provider_id=$1)`, f.server.URL)
		m.pg.Exec(`DELETE FROM users WHERE id IN (SELECT user_id FROM user_identities WHERE provider_id=$1)`, f.server.URL)
	})
	return s, f
}

func nativeRequest(s *Server, method, path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://artex.example.test"+path, strings.NewReader(body))
	r.Header.Set("Origin", "https://artex.example.test")
	r.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}
func beginNativeLogin(t *testing.T, s *Server) (*url.URL, *http.Cookie) {
	t.Helper()
	w := nativeRequest(s, "GET", "/api/auth/oidc/login", "")
	if w.Code != 302 {
		t.Fatalf("login %d: %s", w.Code, w.Body.String())
	}
	location, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if location.Query().Get("response_type") != "code" || location.Query().Get("code_challenge_method") != "S256" || location.Query().Get("nonce") == "" || location.Query().Get("state") == "" {
		t.Fatal("missing OIDC safeguards", location)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal(cookies)
	}
	if !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != "/" || cookies[0].Domain != "" {
		t.Fatal("insecure login cookie", cookies[0])
	}
	return location, cookies[0]
}
func finishNativeLogin(t *testing.T, s *Server, f *fakeOIDC, claims jwt.MapClaims, wrongKey bool) *httptest.ResponseRecorder {
	t.Helper()
	location, browser := beginNativeLogin(t, s)
	code := oauth2.GenerateVerifier()
	f.mu.Lock()
	f.codes[code] = fakeOIDCCode{nonce: location.Query().Get("nonce"), challenge: location.Query().Get("code_challenge"), claims: claims, wrongKey: wrongKey}
	f.mu.Unlock()
	return nativeRequest(s, "GET", "/api/auth/oidc/callback?state="+location.Query().Get("state")+"&code="+code, "", browser)
}
func nativeCookie(t *testing.T, s *Server, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	if w.Code != 303 {
		t.Fatalf("callback %d: %s", w.Code, w.Body.String())
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == s.identity.cookieName() {
			if !c.HttpOnly || !c.Secure || c.Path != "/" || c.Domain != "" || c.MaxAge <= 0 {
				t.Fatal("insecure session", c)
			}
			return c
		}
	}
	t.Fatal("no session cookie")
	return nil
}

func TestNativeOIDCSessionAndLogout(t *testing.T) {
	s, f := nativeFixture(t)
	cookie := nativeCookie(t, s, finishNativeLogin(t, s, f, nil, false))
	w := nativeRequest(s, "GET", "/api/auth/session", "", cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"role":"operator"`) {
		t.Fatalf("session %d %s", w.Code, w.Body.String())
	}
	u, _, err := s.identity.user(cookie.Value)
	if err != nil || u == nil || u.Username == "ARTEX" || u.IsBreakGlass {
		t.Fatalf("provider username/email linked local account: %+v %v", u, err)
	}
	stored, err := s.m.pg.GetSession(db.IdentityDigest(cookie.Value))
	if err != nil || stored == nil {
		t.Fatal("missing server-side session", err)
	}
	if raw, _ := s.m.pg.GetSession(cookie.Value); raw != nil {
		t.Fatal("database stored reusable session secret")
	}
	// Headers claiming to be an administrator cannot change the authenticated role.
	r := httptest.NewRequest("GET", "https://artex.example.test/api/identity/users", nil)
	r.AddCookie(cookie)
	r.Header.Set("X-Auth-Request-Groups", "/admins")
	r.Header.Set("X-Forwarded-User", "ARTEX")
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 403 || r.Header.Get("X-Auth-Request-Groups") != "" || r.Header.Get("X-Forwarded-User") != "" {
		t.Fatalf("identity headers trusted or retained: %d", w.Code)
	}
	w = nativeRequest(s, "POST", "/api/auth/logout", "", cookie)
	if w.Code != 200 {
		t.Fatalf("logout %d %s", w.Code, w.Body.String())
	}
	if len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].MaxAge != -1 {
		t.Fatal("logout did not expire cookie")
	}
	if w = nativeRequest(s, "GET", "/api/auth/session", "", cookie); w.Code != 401 {
		t.Fatal("logout session remains valid", w.Code)
	}
	// Same subject signs in as the same account, never as a duplicate.
	again := nativeCookie(t, s, finishNativeLogin(t, s, f, nil, false))
	next, _, _ := s.identity.user(again.Value)
	if next.ID != u.ID {
		t.Fatal("identity was not stable")
	}
	if _, err = s.m.pg.DisableUser(next.ID); err != nil {
		t.Fatal(err)
	}
	if w = nativeRequest(s, "GET", "/api/auth/session", "", again); w.Code != 401 {
		t.Fatal("disabled user retained session", w.Code)
	}
	if w = finishNativeLogin(t, s, f, nil, false); w.Code != 401 {
		t.Fatal("disabled user could log in", w.Code)
	}
}

func TestNativeOIDCRejectsInvalidTokens(t *testing.T) {
	s, f := nativeFixture(t)
	for _, tc := range []struct {
		name     string
		claims   jwt.MapClaims
		wrongKey bool
	}{
		{"issuer", jwt.MapClaims{"iss": "https://other.example.test"}, false},
		{"audience", jwt.MapClaims{"aud": "other-client"}, false},
		{"expired", jwt.MapClaims{"exp": time.Now().Add(-time.Hour).Unix()}, false},
		{"missing_expiry", jwt.MapClaims{"exp": nil}, false},
		{"nonce", jwt.MapClaims{"nonce": "wrong"}, false},
		{"missing_subject", jwt.MapClaims{"sub": ""}, false},
		{"signature", nil, true},
		{"unmapped", jwt.MapClaims{"groups": []string{"/unmapped"}}, false},
		{"missing_groups", jwt.MapClaims{"groups": nil}, false},
		{"authorized_party", jwt.MapClaims{"aud": []string{"artex", "other"}, "azp": "other"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.loginLimit = newLoginLimiter(time.Now)
			w := finishNativeLogin(t, s, f, tc.claims, tc.wrongKey)
			if w.Code != 401 {
				t.Fatalf("got %d %s", w.Code, w.Body.String())
			}
			for _, c := range w.Result().Cookies() {
				if c.Name == s.identity.cookieName() && c.Value != "" {
					t.Fatal("invalid identity got a session")
				}
			}
		})
	}
}

func TestNativeOIDCStateAndPKCE(t *testing.T) {
	s, f := nativeFixture(t)
	location, browser := beginNativeLogin(t, s)
	state := location.Query().Get("state")
	path := "/api/auth/oidc/callback?state=" + state + "&code=unregistered"
	if w := nativeRequest(s, "GET", path, ""); w.Code != 400 {
		t.Fatal("unbound callback accepted", w.Code)
	}
	wrong := *browser
	wrong.Value = "wrong-browser"
	if w := nativeRequest(s, "GET", path, "", &wrong); w.Code != 400 {
		t.Fatal("wrong browser accepted", w.Code)
	}
	f.mu.Lock()
	f.codes["wrong-pkce"] = fakeOIDCCode{nonce: location.Query().Get("nonce"), challenge: "wrong-challenge"}
	f.mu.Unlock()
	if w := nativeRequest(s, "GET", strings.ReplaceAll(path, "unregistered", "wrong-pkce"), "", browser); w.Code != 401 {
		t.Fatal("bad PKCE accepted", w.Code)
	}
	if w := nativeRequest(s, "GET", path, "", browser); w.Code != 400 {
		t.Fatal("state replay accepted", w.Code)
	}
	location, browser = beginNativeLogin(t, s)
	if _, err := s.m.pg.Exec(`UPDATE oidc_login_requests SET expires_at=now()-interval '1 second' WHERE state_hash=$1`, db.IdentityDigest(location.Query().Get("state"))); err != nil {
		t.Fatal(err)
	}
	if w := nativeRequest(s, "GET", "/api/auth/oidc/callback?state="+location.Query().Get("state")+"&code=x", "", browser); w.Code != 400 {
		t.Fatal("expired state accepted", w.Code)
	}
}

func TestNativeCookiesCSRFAndSpoofedCredentials(t *testing.T) {
	s, f := nativeFixture(t)
	cookie := nativeCookie(t, s, finishNativeLogin(t, s, f, nil, false))
	for _, tc := range []struct {
		origin, site, csrf string
		want               int
	}{
		{"https://evil.test", "", "", 403}, {"null", "", "", 403}, {"", "cross-site", "1", 403}, {"", "", "", 403}, {"https://artex.example.test", "same-origin", "", 200}, {"", "", "1", 200},
	} {
		r := httptest.NewRequest("POST", "https://artex.example.test/api/auth/logout", nil)
		r.AddCookie(cookie)
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Sec-Fetch-Site", tc.site)
		r.Header.Set("X-ARTEX-CSRF", tc.csrf)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("csrf %+v: %d %s", tc, w.Code, w.Body.String())
		}
		// Re-issue after successful logout.
		if tc.want == 200 {
			cookie = nativeCookie(t, s, finishNativeLogin(t, s, f, nil, false))
		}
	}
	legacy, _ := signJWT([]byte("0123456789abcdef0123456789abcdef"))
	for _, headers := range []map[string]string{
		{"X-Auth-Request-User": "ARTEX", "X-Auth-Request-Groups": "/admins"},
		{"Authorization": "Bearer " + legacy},
		{"Cookie": "artex_token=1"},
	} {
		r := httptest.NewRequest("GET", "https://artex.example.test/api/auth/session?token="+cookie.Value, nil)
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != 401 {
			t.Fatalf("spoofed credential accepted %v: %d", headers, w.Code)
		}
	}
	r := httptest.NewRequest("GET", "https://artex.example.test/api/auth/session", nil)
	r.AddCookie(cookie)
	r.Header.Set("Authorization", "Basic garbage")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("invalid explicit credential fell back to cookie")
	}
}

func TestNativeRoleTaskAndBreakGlass(t *testing.T) {
	s, f := nativeFixture(t)
	admin, err := s.m.pg.GetUserByUsername("ARTEX")
	if err != nil || admin == nil {
		t.Fatal(err)
	}
	oldHash := admin.PasswordHash
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct-horse-break-glass"), bcrypt.MinCost)
	if _, err = s.m.pg.SetUserPassword(admin.ID, string(hash)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.SetUserPassword(admin.ID, oldHash) })
	task, err := s.m.CreateTask("native identity authorization fixture", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.DeleteTask(mustTaskID(t, task.ID)) })
	viewer := nativeCookie(t, s, finishNativeLogin(t, s, f, jwt.MapClaims{"sub": "viewer", "groups": []string{"/readers"}}, false))
	operator := nativeCookie(t, s, finishNativeLogin(t, s, f, jwt.MapClaims{"sub": "operator"}, false))
	reviewer := nativeCookie(t, s, finishNativeLogin(t, s, f, jwt.MapClaims{"sub": "reviewer", "groups": []string{"/reviewers"}}, false))
	for _, c := range []*http.Cookie{viewer, operator, reviewer} {
		u, _, _ := s.identity.user(c.Value)
		if err = s.m.pg.GrantTaskAccess(admin.ID, true, u.ID, mustTaskID(t, task.ID), true, ""); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		cookie             *http.Cookie
		method, path, body string
		want               int
	}{
		{viewer, "GET", "/api/tasks/" + task.ID, "", 200},
		{viewer, "POST", "/api/tasks/" + task.ID + "/control", `{"action":"pause"}`, 403},
		{viewer, "GET", "/api/tasks/" + task.ID + "/credentials", "", 403},
		{operator, "GET", "/api/tasks/" + task.ID + "/credentials", "", 200},
		{operator, "POST", "/api/tasks/" + task.ID + "/scope", `{}`, 403},
		{reviewer, "POST", "/api/tasks/" + task.ID + "/control", `{"action":"pause"}`, 403},
		{operator, "GET", "/api/identity/users", "", 403},
		{operator, "GET", "/api/settings", "", 403},
	} {
		w := nativeRequest(s, tc.method, tc.path, tc.body, tc.cookie)
		if w.Code != tc.want {
			t.Errorf("%s %s: %d want %d body=%s", tc.method, tc.path, w.Code, tc.want, w.Body.String())
		}
	}
	// No OIDC fetch is involved in local login, even when the provider is down.
	f.server.Close()
	s.identity.provider = nil
	w := nativeRequest(s, "POST", "/api/auth/login", `{"username":"ARTEX","password":"correct-horse-break-glass"}`)
	if w.Code != 200 {
		t.Fatalf("break-glass during provider outage: %d %s", w.Code, w.Body.String())
	}
	var bg *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == s.identity.cookieName() {
			bg = c
		}
	}
	if bg == nil {
		t.Fatal("no break-glass session")
	}
	if w = nativeRequest(s, "GET", "/api/tasks/"+task.ID, "", bg); w.Code != 403 {
		t.Fatal("break-glass bypassed task grant", w.Code)
	}
	grantPath := fmt.Sprintf("/api/identity/tasks/%s/members/%d", task.ID, admin.ID)
	if w = nativeRequest(s, "PUT", grantPath, "", bg); w.Code != 200 {
		t.Fatal("grant failed", w.Code, w.Body.String())
	}
	if w = nativeRequest(s, "GET", "/api/tasks/"+task.ID, "", bg); w.Code != 200 {
		t.Fatal("explicit grant failed", w.Code)
	}
	req := httptest.NewRequest("GET", "/api/tasks/"+task.ID, nil)
	req.AddCookie(bg)
	if actor := s.approver(req); actor != fmt.Sprintf("user:%d", admin.ID) {
		t.Fatal("approval actor lost", actor)
	}
	var audits int
	if err = s.m.pg.QueryRow(`SELECT count(*) FROM identity_audit WHERE user_id=$1 AND break_glass AND action IN ('break_glass.login','task_access.grant','authorization.denied')`, admin.ID).Scan(&audits); err != nil || audits < 3 {
		t.Fatalf("break-glass audit missing: %d %v", audits, err)
	}
	if w = nativeRequest(s, "GET", "/api/auth/oidc/login", ""); w.Code != 503 {
		t.Fatal("provider outage did not fail closed", w.Code)
	}
	// Grant removal is effective on the next request, with the session intact.
	if w = nativeRequest(s, "DELETE", grantPath, "", bg); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w = nativeRequest(s, "GET", "/api/tasks/"+task.ID, "", bg); w.Code != 403 {
		t.Fatal("revoked task grant still worked", w.Code)
	}
}
