package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/oauth2"
)

type identityConfig struct {
	Issuer, ClientID, ClientSecret, PublicURL string
	Groups                                    map[string]string
	AllowHTTP                                 bool
}

// Identity mode is explicit so existing development installations retain their
// login contract. Production cannot start in legacy mode or with partial OIDC.
func identityConfigFromEnv() (*identityConfig, error) {
	mode := os.Getenv("ARTEX_AUTH_MODE")
	prod := os.Getenv("ARTEX_ENV") == "production"
	if env := os.Getenv("ARTEX_ENV"); env != "" && env != "production" && env != "development" {
		return nil, fmt.Errorf("ARTEX_ENV must be production or development")
	}
	if mode != "" && mode != "legacy" && mode != "oidc" {
		return nil, fmt.Errorf("ARTEX_AUTH_MODE must be oidc or legacy")
	}
	if mode != "oidc" {
		if prod {
			return nil, fmt.Errorf("production requires ARTEX_AUTH_MODE=oidc")
		}
		for _, key := range []string{"ARTEX_OIDC_ISSUER", "ARTEX_OIDC_CLIENT_ID", "ARTEX_OIDC_CLIENT_SECRET", "ARTEX_OIDC_GROUP_ROLES", "ARTEX_PUBLIC_URL", "ARTEX_OIDC_ALLOW_HTTP_LOOPBACK"} {
			if os.Getenv(key) != "" {
				return nil, fmt.Errorf("%s requires ARTEX_AUTH_MODE=oidc", key)
			}
		}
		return nil, nil
	}
	c := &identityConfig{Issuer: os.Getenv("ARTEX_OIDC_ISSUER"), ClientID: os.Getenv("ARTEX_OIDC_CLIENT_ID"), ClientSecret: os.Getenv("ARTEX_OIDC_CLIENT_SECRET"), PublicURL: os.Getenv("ARTEX_PUBLIC_URL")}
	rawHTTP := os.Getenv("ARTEX_OIDC_ALLOW_HTTP_LOOPBACK")
	if rawHTTP != "" && rawHTTP != "true" && rawHTTP != "false" {
		return nil, fmt.Errorf("ARTEX_OIDC_ALLOW_HTTP_LOOPBACK must be true or false")
	}
	c.AllowHTTP = rawHTTP == "true" && !prod
	if prod && rawHTTP == "true" {
		return nil, fmt.Errorf("production forbids HTTP OIDC")
	}
	for key, value := range map[string]string{"ARTEX_OIDC_ISSUER": c.Issuer, "ARTEX_PUBLIC_URL": c.PublicURL, "ARTEX_OIDC_CLIENT_ID": c.ClientID, "ARTEX_OIDC_CLIENT_SECRET": c.ClientSecret} {
		if strings.TrimSpace(value) == "" || strings.TrimSpace(value) != value {
			return nil, fmt.Errorf("%s is required and must have no surrounding whitespace", key)
		}
	}
	if !c.validURL(c.Issuer) {
		return nil, fmt.Errorf("ARTEX_OIDC_ISSUER must be an absolute HTTPS URL without credentials, query or fragment")
	}
	u, _ := url.Parse(c.PublicURL)
	if !c.validURL(c.PublicURL) || u.Path != "" {
		return nil, fmt.Errorf("ARTEX_PUBLIC_URL must be an HTTPS origin without a trailing slash")
	}
	if err := json.Unmarshal([]byte(os.Getenv("ARTEX_OIDC_GROUP_ROLES")), &c.Groups); err != nil || len(c.Groups) == 0 {
		return nil, fmt.Errorf("ARTEX_OIDC_GROUP_ROLES must be a nonempty JSON object mapping groups to roles")
	}
	for group, role := range c.Groups {
		if strings.TrimSpace(group) == "" || roleRank(role) == 0 {
			return nil, fmt.Errorf("ARTEX_OIDC_GROUP_ROLES contains an invalid group or role")
		}
	}
	return c, nil
}

func (c *identityConfig) validURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Host != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && (u.Scheme == "https" || c.AllowHTTP && u.Scheme == "http" && isLoopbackHost(u.Hostname()))
}

// Choose the highest explicit grant; an unmapped group confers no access.
func roleRank(role string) int {
	return map[string]int{"viewer": 1, "operator": 2, "reviewer": 3, "admin": 4}[role]
}
func (c *identityConfig) role(groups []string) string {
	role := "none"
	for _, g := range groups {
		if roleRank(c.Groups[g]) > roleRank(role) {
			role = c.Groups[g]
		}
	}
	return role
}

type nativeIdentity struct {
	cfg      *identityConfig
	pg       *db.DB
	client   *http.Client
	mu       sync.Mutex
	provider *oidc.Provider
}

func newNativeIdentity(c *identityConfig, pg *db.DB) *nativeIdentity {
	return &nativeIdentity{cfg: c, pg: pg, client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (n *nativeIdentity) oidcProvider(ctx context.Context) (*oidc.Provider, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.provider != nil {
		return n.provider, nil
	}
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, n.client), n.cfg.Issuer)
	if err != nil {
		return nil, err
	}
	var meta struct {
		JWKS string `json:"jwks_uri"`
	}
	if err = p.Claims(&meta); err != nil {
		return nil, err
	}
	ep := p.Endpoint()
	for _, raw := range []string{ep.AuthURL, ep.TokenURL, meta.JWKS} {
		if !n.cfg.validURL(raw) {
			return nil, fmt.Errorf("provider advertised an insecure endpoint")
		}
	}
	n.provider = p
	return p, nil
}
func (n *nativeIdentity) oauth(p *oidc.Provider) oauth2.Config {
	ep := p.Endpoint()
	ep.AuthStyle = oauth2.AuthStyleInHeader
	return oauth2.Config{ClientID: n.cfg.ClientID, ClientSecret: n.cfg.ClientSecret, Endpoint: ep, RedirectURL: n.cfg.PublicURL + "/api/auth/oidc/callback", Scopes: []string{oidc.ScopeOpenID, "profile", "email"}}
}
func (n *nativeIdentity) cookieName() string {
	if strings.HasPrefix(n.cfg.PublicURL, "https:") {
		return "__Host-artex_session"
	}
	return "artex_session"
}
func (n *nativeIdentity) cookie(w http.ResponseWriter, name, value string, ttl int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: strings.HasPrefix(n.cfg.PublicURL, "https:"), SameSite: http.SameSiteLaxMode, MaxAge: ttl})
}
func (s *Server) requestToken(r *http.Request) string {
	if s.identity == nil {
		return extractToken(r)
	}
	// A supplied header always takes precedence, even if malformed. Never fall
	// back to an ambient cookie when an explicit credential was rejected.
	if _, ok := r.Header["Authorization"]; ok {
		return extractToken(r)
	}
	c, err := r.Cookie(s.identity.cookieName())
	if err != nil {
		return ""
	}
	return c.Value
}
func (n *nativeIdentity) user(token string) (*db.User, string, error) {
	if token == "" {
		return nil, "", nil
	}
	session, err := n.pg.GetSession(db.IdentityDigest(token))
	if err != nil || session == nil || !session.Active(time.Now()) {
		return nil, "", err
	}
	u, err := n.pg.GetUserByID(session.UserID)
	if err != nil || u == nil || u.DisabledAt != nil {
		return nil, "", err
	}
	role, err := n.pg.IdentityRole(u.ID)
	if err != nil || roleRank(role) == 0 {
		return nil, "", err
	}
	return u, role, nil
}
func (s *Server) identityAudit(r *http.Request, u *db.User, action, resource string) error {
	var id *int64
	bg := false
	if u != nil {
		id = &u.ID
		bg = u.IsBreakGlass
	}
	return s.identity.pg.IdentityAudit(id, action, resource, bg, clientIP(r, s.trustedProxies))
}

// Cookies require either the configured same Origin or an explicit custom
// header for non-browser clients. Foreign origins and fetch sites always fail.
func (s *Server) identityCSRF(r *http.Request) bool {
	if r.Method == "GET" || r.Method == "HEAD" || r.Method == "OPTIONS" {
		return true
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		return origin == s.identity.cfg.PublicURL
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	return r.Header.Get("X-ARTEX-CSRF") == "1"
}

func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if s.identity == nil {
		writeErr(w, 404, "OIDC is not configured")
		return
	}
	n := s.identity
	w.Header().Set("Cache-Control", "no-store")
	if wait := s.loginLimit.allow(clientIP(r, s.trustedProxies)); wait > 0 {
		writeErr(w, 429, "Too many login attempts")
		return
	}
	p, err := n.oidcProvider(r.Context())
	if err != nil {
		writeErr(w, 503, "OIDC provider unavailable; local break-glass login remains available")
		return
	}
	state, browser, nonce, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	if err = n.pg.StoreOIDCLogin(state, browser, nonce, verifier); err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	n.cookie(w, n.cookieName()+"_login", browser, 300)
	cfg := n.oauth(p)
	http.Redirect(w, r, cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if s.identity == nil {
		writeErr(w, 404, "OIDC is not configured")
		return
	}
	n := s.identity
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	cookie, err := r.Cookie(n.cookieName() + "_login")
	if err != nil || r.URL.Query().Get("state") == "" {
		writeErr(w, 400, "Invalid OIDC login state")
		return
	}
	nonce, verifier, err := n.pg.ConsumeOIDCLogin(r.URL.Query().Get("state"), cookie.Value)
	n.cookie(w, n.cookieName()+"_login", "", -1)
	if err != nil {
		writeErr(w, 400, "Invalid or expired OIDC login state")
		return
	}
	deny := func() {
		if s.identityAudit(r, nil, "oidc.rejected", "") != nil {
			writeErr(w, 503, errDataSourceUnavailable)
		} else {
			writeErr(w, 401, "OIDC login rejected")
		}
	}
	if r.URL.Query().Get("error") != "" || r.URL.Query().Get("code") == "" {
		deny()
		return
	}
	p, err := n.oidcProvider(r.Context())
	if err != nil {
		writeErr(w, 503, "OIDC provider unavailable")
		return
	}
	cfg := n.oauth(p)
	tok, err := cfg.Exchange(oidc.ClientContext(r.Context(), n.client), r.URL.Query().Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		deny()
		return
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok {
		deny()
		return
	}
	// A fresh verification context keeps the cached JWKS usable after this
	// callback request ends. Every fetch still has the client's short timeout.
	verifierCtx := oidc.ClientContext(context.Background(), n.client)
	id, err := p.VerifierContext(verifierCtx, &oidc.Config{ClientID: n.cfg.ClientID, SupportedSigningAlgs: []string{"RS256"}}).Verify(r.Context(), raw)
	if err != nil || id.Subject == "" || subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(nonce)) != 1 {
		deny()
		return
	}
	var claims struct {
		Groups []string `json:"groups"`
		Name   string   `json:"name"`
		AZP    string   `json:"azp"`
	}
	if id.Claims(&claims) != nil || len(id.Audience) > 1 && claims.AZP != n.cfg.ClientID || claims.AZP != "" && claims.AZP != n.cfg.ClientID {
		deny()
		return
	}
	role := n.cfg.role(claims.Groups)
	if role == "none" {
		// Group removal also invalidates this identity's existing sessions.
		if u, e := n.pg.GetUserByIdentity(n.cfg.Issuer, id.Subject); e != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		} else if u != nil {
			if _, e = n.pg.RevokeUserSessions(u.ID); e != nil {
				writeErr(w, 503, errDataSourceUnavailable)
				return
			}
		}
		deny()
		return
	}
	u, err := n.pg.ResolveOIDCUser(n.cfg.Issuer, id.Subject, claims.Name, role)
	if err != nil {
		deny()
		return
	}
	if !s.issueNativeSession(w, r, u, min(time.Now().Add(8*time.Hour).Unix(), id.Expiry.Unix())) {
		return
	}
	http.Redirect(w, r, "/function/tasks", http.StatusSeeOther)
}

func (s *Server) issueNativeSession(w http.ResponseWriter, r *http.Request, u *db.User, expiry int64) bool {
	token := oauth2.GenerateVerifier()
	if err := s.identity.pg.NativeSession(token, u, time.Unix(expiry, 0), r.UserAgent(), clientIP(r, s.trustedProxies)); err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return false
	}
	s.identity.cookie(w, s.identity.cookieName(), token, int(time.Until(time.Unix(expiry, 0)).Seconds()))
	return true
}

func (s *Server) nativeLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r, s.trustedProxies)
	if wait := s.loginLimit.allow(ip); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeErr(w, 429, "Too many login attempts")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if decode(w, r, &req) != nil {
		writeErr(w, 400, "Invalid request")
		return
	}
	u, err := s.identity.pg.GetUserByUsername(req.Username)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if u == nil || !u.IsBreakGlass || u.Source != db.UserSourceLocal || u.DisabledAt != nil || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Password)) != nil {
		if s.identityAudit(r, nil, "break_glass.rejected", "") != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		writeErr(w, 401, "Incorrect username or password")
		return
	}
	if !s.issueNativeSession(w, r, u, time.Now().Add(time.Hour).Unix()) {
		return
	}
	s.loginLimit.reset(ip)
	writeJSON(w, 200, map[string]any{"ok": true, "break_glass": true})
}

func (s *Server) identitySession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.identity == nil {
		if s.sessionOK(extractToken(r)) {
			writeJSON(w, 200, map[string]any{"user": map[string]any{"username": "ARTEX"}, "role": "admin"})
		} else {
			writeErr(w, 401, "Unauthorized")
		}
		return
	}
	u, role, err := s.identity.user(s.requestToken(r))
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if u == nil {
		writeErr(w, 401, "Unauthorized")
		return
	}
	writeJSON(w, 200, map[string]any{"user": u, "role": role})
}
func (s *Server) identityLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.identity != nil {
		u, _, err := s.identity.user(s.requestToken(r))
		if err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		if u != nil {
			if s.identityAudit(r, u, "logout", "") != nil {
				writeErr(w, 503, errDataSourceUnavailable)
				return
			}
		}
		if _, err = s.identity.pg.RevokeSession(db.IdentityDigest(s.requestToken(r))); err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		s.identity.cookie(w, s.identity.cookieName(), "", -1)
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) nativePassword(w http.ResponseWriter, r *http.Request, setup bool) {
	var req struct {
		Password    string `json:"password"`
		SetupToken  string `json:"setup_token"`
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if decode(w, r, &req) != nil {
		writeErr(w, 400, "Invalid request")
		return
	}
	var u *db.User
	var err error
	if setup {
		if !s.checkSetupToken(req.SetupToken) {
			writeErr(w, 403, "Invalid setup token")
			return
		}
		u, err = s.identity.pg.GetUserByUsername("ARTEX")
		req.NewPassword = req.Password
	} else {
		u, _, err = s.identity.user(s.requestToken(r))
		if err == nil && (u == nil || !u.IsBreakGlass) {
			writeErr(w, 403, "Local break-glass account required")
			return
		}
		if wait := s.passwordChangeWait(r); wait > 0 {
			writeErr(w, 429, "Too many password change attempts")
			return
		}
	}
	if err != nil || u == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if setup && u.PasswordHash != "" {
		writeErr(w, 403, "Password is already set")
		return
	}
	if !setup && bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.OldPassword)) != nil {
		writeErr(w, 403, "Current password is wrong")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	if err = s.identity.pg.ChangeBreakGlassPassword(u.ID, u.PasswordHash, string(hash), clientIP(r, s.trustedProxies)); err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if setup {
		s.setupMu.Lock()
		s.setupToken = ""
		s.setupMu.Unlock()
		if !s.issueNativeSession(w, r, u, time.Now().Add(time.Hour).Unix()) {
			return
		}
	} else {
		s.identity.cookie(w, s.identity.cookieName(), "", -1)
		s.passwordChangeReset(r)
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
