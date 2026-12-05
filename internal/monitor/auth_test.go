package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"easy_proxies/internal/config"
	"easy_proxies/internal/importer"
)

func newTestAuthServer(t *testing.T, cfg Config) (*Server, *config.Config, func(time.Duration)) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("mode: multi-port\nmanagement:\n  enabled: true\n  listen: 127.0.0.1:9091\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	fileCfg.Management.Username = cfg.Username
	fileCfg.Management.Password = cfg.Password
	fileCfg.Management.PasswordHash = cfg.PasswordHash
	if _, _, err := fileCfg.Management.NormalizeAuth(); err != nil {
		t.Fatal(err)
	}
	if err := fileCfg.SaveSettings(); err != nil {
		t.Fatal(err)
	}

	mgr, err := NewManager(Config{ProbeTarget: "https://www.gstatic.com/generate_204"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Stop)

	cfg.Enabled = true
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:9091"
	}
	s := NewServer(cfg, mgr, log.New(io.Discard, "", 0))
	s.disableLoginDelay = true
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	s.nowFn = func() time.Time { return now }
	s.SetConfig(fileCfg)
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })

	advance := func(d time.Duration) {
		now = now.Add(d)
	}
	return s, fileCfg, advance
}

func doJSONRequest(handler http.Handler, method, target string, body any, remoteAddr string, headers map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, target, reader)
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func decodeBodyMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode JSON response %q: %v", rec.Body.String(), err)
	}
	return payload
}

func TestAuthUninitializedSetupAndMandatoryEnforcement(t *testing.T) {
	s, fileCfg, _ := newTestAuthServer(t, Config{})
	h := s.srv.Handler

	// Status reports uninitialized & unauthenticated.
	rec := doJSONRequest(h, http.MethodGet, "/api/auth/status", nil, "198.51.100.10:1234", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status code = %d, want 200", rec.Code)
	}
	status := decodeBodyMap(t, rec)
	if status["initialized"] != false || status["authenticated"] != false {
		t.Fatalf("unexpected auth status: %+v", status)
	}

	// Protected routes are strictly blocked with setup_required.
	for _, path := range []string{"/api/nodes", "/api/settings", "/api/export"} {
		rec = doJSONRequest(h, http.MethodGet, path, nil, "198.51.100.10:1234", nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s status = %d, want 401", path, rec.Code)
		}
		body := decodeBodyMap(t, rec)
		if body["setup_required"] != true {
			t.Fatalf("%s expected setup_required=true, got %+v", path, body)
		}
	}

	// Login fails with 403 before setup.
	rec = doJSONRequest(h, http.MethodPost, "/api/auth", map[string]any{"username": "admin", "password": "secret123"}, "198.51.100.10:1234", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("login before setup status = %d, want 403", rec.Code)
	}

	// Setup rejects short password and mismatched confirm password.
	rec = doJSONRequest(h, http.MethodPost, "/api/auth/setup", map[string]any{"username": "admin", "password": "123", "confirm_password": "123"}, "198.51.100.10:1234", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("short password setup status = %d, want 400", rec.Code)
	}
	rec = doJSONRequest(h, http.MethodPost, "/api/auth/setup", map[string]any{"username": "admin", "password": "secret123", "confirm_password": "different"}, "198.51.100.10:1234", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("mismatch setup status = %d, want 400", rec.Code)
	}

	// Valid setup initializes credentials, persists bcrypt hash to config.yaml, and logs in.
	rec = doJSONRequest(h, http.MethodPost, "/api/auth/setup", map[string]any{"username": "boss", "password": "secret123", "confirm_password": "secret123"}, "198.51.100.10:1234", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup status = %d body=%s", rec.Code, rec.Body.String())
	}
	setupBody := decodeBodyMap(t, rec)
	token, _ := setupBody["token"].(string)
	if token == "" || setupBody["username"] != "boss" {
		t.Fatalf("unexpected setup response: %+v", setupBody)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != sessionCookieName || !cookies[0].HttpOnly {
		t.Fatalf("expected HttpOnly session cookie, got %+v", cookies)
	}

	// Verify config.yaml persisted username + hash and NO plaintext password.
	rawCfg, err := os.ReadFile(fileCfg.FilePath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawCfg), "secret123") {
		t.Fatalf("config.yaml contains plaintext password:\n%s", rawCfg)
	}
	reloaded, err := config.Load(fileCfg.FilePath())
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Management.Username != "boss" || !config.VerifyManagementPassword(reloaded.Management.PasswordHash, "secret123") {
		t.Fatalf("persisted credentials invalid: %+v", reloaded.Management)
	}

	// Re-running setup is forbidden with 409.
	rec = doJSONRequest(h, http.MethodPost, "/api/auth/setup", map[string]any{"username": "hacker", "password": "secret123", "confirm_password": "secret123"}, "198.51.100.10:1234", nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate setup status = %d, want 409", rec.Code)
	}

	// Authenticated requests succeed with either cookie or bearer token.
	rec = doJSONRequest(h, http.MethodGet, "/api/nodes", nil, "198.51.100.10:1234", nil, cookies[0])
	if rec.Code != http.StatusOK {
		t.Fatalf("cookie auth /api/nodes status = %d, want 200", rec.Code)
	}
	rec = doJSONRequest(h, http.MethodGet, "/api/nodes", nil, "198.51.100.10:1234", map[string]string{"Authorization": "Bearer " + token})
	if rec.Code != http.StatusOK {
		t.Fatalf("bearer auth /api/nodes status = %d, want 200", rec.Code)
	}
}

func TestAuthLoginLockoutRememberTTLAndLogout(t *testing.T) {
	s, _, advance := newTestAuthServer(t, Config{Username: "admin", Password: "secret123"})
	h := s.srv.Handler

	// Unauthenticated status never leaks username.
	rec := doJSONRequest(h, http.MethodGet, "/api/auth/status", nil, "203.0.113.5:5000", nil)
	status := decodeBodyMap(t, rec)
	if status["initialized"] != true || status["authenticated"] != false {
		t.Fatalf("unexpected status: %+v", status)
	}
	if _, leaked := status["username"]; leaked {
		t.Fatalf("unauthenticated status leaked username: %+v", status)
	}

	// 4 failures return 401; spoofed X-Forwarded-For on non-loopback peer cannot bypass lockout.
	for i := 1; i <= 4; i++ {
		rec = doJSONRequest(h, http.MethodPost, "/api/auth",
			map[string]any{"username": "admin", "password": "wrong"},
			"203.0.113.5:5000",
			map[string]string{"X-Forwarded-For": "198.51.100." + string(rune('0'+i))},
		)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i, rec.Code)
		}
	}

	// 5th failure locks the IP with 429.
	rec = doJSONRequest(h, http.MethodPost, "/api/auth", map[string]any{"username": "admin", "password": "wrong"}, "203.0.113.5:5000", nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("5th failure status = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on lockout")
	}

	// Even valid credentials from the locked IP are rejected during lockout.
	rec = doJSONRequest(h, http.MethodPost, "/api/auth", map[string]any{"username": "admin", "password": "secret123"}, "203.0.113.5:5000", nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("valid login during lockout status = %d, want 429", rec.Code)
	}

	// Another IP is NOT locked and can log in with remember=true (7 days).
	rec = doJSONRequest(h, http.MethodPost, "/api/auth", map[string]any{"username": "admin", "password": "secret123", "remember": true}, "203.0.113.99:5000", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("other IP login status = %d, want 200", rec.Code)
	}
	rememberCookie := rec.Result().Cookies()[0]
	if rememberCookie.MaxAge != int(rememberSessionTTL.Seconds()) {
		t.Fatalf("remember cookie MaxAge = %d, want %d", rememberCookie.MaxAge, int(rememberSessionTTL.Seconds()))
	}

	// After 15 minutes, locked IP can log in again (standard 24h session).
	advance(loginLockoutDuration + time.Second)
	rec = doJSONRequest(h, http.MethodPost, "/api/auth", map[string]any{"username": "admin", "password": "secret123"}, "203.0.113.5:5000", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login after lockout expiry status = %d, want 200", rec.Code)
	}
	shortCookie := rec.Result().Cookies()[0]
	if shortCookie.MaxAge != int(defaultSessionTTL.Seconds()) {
		t.Fatalf("default cookie MaxAge = %d, want %d", shortCookie.MaxAge, int(defaultSessionTTL.Seconds()))
	}

	// Logout revokes token server-side and clears cookie.
	logoutRec := doJSONRequest(h, http.MethodPost, "/api/auth/logout", nil, "203.0.113.5:5000", nil, shortCookie)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout status = %d, want 200", logoutRec.Code)
	}
	cleared := logoutRec.Result().Cookies()
	if len(cleared) == 0 || cleared[0].MaxAge >= 0 {
		t.Fatalf("expected cleared cookie with MaxAge<0, got %+v", cleared)
	}
	rec = doJSONRequest(h, http.MethodGet, "/api/nodes", nil, "203.0.113.5:5000", nil, shortCookie)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked cookie should return 401, got %d", rec.Code)
	}

	// Remember cookie still valid after 25 hours, expired after 7 days + 1s.
	advance(25 * time.Hour)
	rec = doJSONRequest(h, http.MethodGet, "/api/nodes", nil, "203.0.113.99:5000", nil, rememberCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("remember cookie at 25h status = %d, want 200", rec.Code)
	}
	advance(6 * 24 * time.Hour)
	rec = doJSONRequest(h, http.MethodGet, "/api/nodes", nil, "203.0.113.99:5000", nil, rememberCookie)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired remember cookie status = %d, want 401", rec.Code)
	}
}

func TestAuthCredentialsUpdateAndSettingsIsolation(t *testing.T) {
	s, fileCfg, _ := newTestAuthServer(t, Config{Username: "admin", Password: "secret123"})
	h := s.srv.Handler

	// Create two sessions.
	login1 := doJSONRequest(h, http.MethodPost, "/api/auth", map[string]any{"username": "admin", "password": "secret123"}, "127.0.0.1:4001", nil)
	token1 := decodeBodyMap(t, login1)["token"].(string)
	login2 := doJSONRequest(h, http.MethodPost, "/api/auth", map[string]any{"username": "admin", "password": "secret123"}, "127.0.0.1:4002", nil)
	token2 := decodeBodyMap(t, login2)["token"].(string)

	// GET /api/settings exposes username only, never password/hash.
	rec := doJSONRequest(h, http.MethodGet, "/api/settings", nil, "127.0.0.1:4001", map[string]string{"Authorization": "Bearer " + token1})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/settings status = %d", rec.Code)
	}
	settingsBody := decodeBodyMap(t, rec)
	mgmt := settingsBody["management"].(map[string]any)
	if mgmt["username"] != "admin" {
		t.Fatalf("expected management.username=admin, got %+v", mgmt)
	}
	if _, hasPass := mgmt["password"]; hasPass {
		t.Fatalf("GET /api/settings leaked password: %+v", mgmt)
	}
	if _, hasHash := mgmt["password_hash"]; hasHash {
		t.Fatalf("GET /api/settings leaked password_hash: %+v", mgmt)
	}

	// PUT /api/settings preserves management credentials.
	rec = doJSONRequest(h, http.MethodPut, "/api/settings", map[string]any{
		"probe_target": "https://www.gstatic.com/generate_204",
		"management":   map[string]any{"listen": "127.0.0.1:9091"},
	}, "127.0.0.1:4001", map[string]string{"Authorization": "Bearer " + token1})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings status = %d body=%s", rec.Code, rec.Body.String())
	}

	// Wrong current password returns 400 (keeps session alive).
	rec = doJSONRequest(h, http.MethodPut, "/api/auth/credentials", map[string]any{
		"current_password": "wrongpassword",
		"new_username":     "rootadmin",
		"new_password":     "newpass456",
		"confirm_password": "newpass456",
	}, "127.0.0.1:4001", map[string]string{"Authorization": "Bearer " + token1})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong current password status = %d, want 400", rec.Code)
	}

	// Update username + password takes effect immediately and revokes all sessions.
	rec = doJSONRequest(h, http.MethodPut, "/api/auth/credentials", map[string]any{
		"current_password": "secret123",
		"new_username":     "rootadmin",
		"new_password":     "newpass456",
		"confirm_password": "newpass456",
	}, "127.0.0.1:4001", map[string]string{"Authorization": "Bearer " + token1})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/auth/credentials status = %d body=%s", rec.Code, rec.Body.String())
	}

	// Both old sessions must be invalidated.
	for idx, tok := range []string{token1, token2} {
		check := doJSONRequest(h, http.MethodGet, "/api/nodes", nil, "127.0.0.1:4001", map[string]string{"Authorization": "Bearer " + tok})
		if check.Code != http.StatusUnauthorized {
			t.Fatalf("old session %d still accepted: status=%d", idx+1, check.Code)
		}
	}

	// Old credentials fail; new credentials succeed immediately without restart.
	oldLogin := doJSONRequest(h, http.MethodPost, "/api/auth", map[string]any{"username": "admin", "password": "secret123"}, "127.0.0.1:4001", nil)
	if oldLogin.Code != http.StatusUnauthorized {
		t.Fatalf("old credentials status = %d, want 401", oldLogin.Code)
	}
	newLogin := doJSONRequest(h, http.MethodPost, "/api/auth", map[string]any{"username": "rootadmin", "password": "newpass456"}, "127.0.0.1:4001", nil)
	if newLogin.Code != http.StatusOK {
		t.Fatalf("new credentials status = %d body=%s", newLogin.Code, newLogin.Body.String())
	}

	// Persisted config.yaml has updated username and bcrypt hash, no plaintext.
	rawCfg, err := os.ReadFile(fileCfg.FilePath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawCfg), "newpass456") {
		t.Fatalf("config.yaml contains plaintext new password:\n%s", rawCfg)
	}
	reloaded, err := config.Load(fileCfg.FilePath())
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Management.Username != "rootadmin" || !config.VerifyManagementPassword(reloaded.Management.PasswordHash, "newpass456") {
		t.Fatalf("reloaded credentials mismatch: %+v", reloaded.Management)
	}
}

func TestWebUIAuthGateAndSettingsSecurityMarkers(t *testing.T) {
	source := webUISource(t)
	for _, marker := range []string{
		`class="auth-locked"`,
		`id="authScreen"`,
		`id="setupForm"`,
		`id="loginForm"`,
		`/api/auth/status`,
		`/api/auth/setup`,
		`/api/auth/logout`,
		`/api/auth/credentials`,
		`记住登录状态（7 天）`,
		`管理账号安全`,
		`saveManagementCredentials`,
	} {
		if !strings.Contains(source, marker) {
			t.Fatalf("WebUI missing auth marker %q", marker)
		}
	}
}

type publicPoolImportStub struct {
	ImportService
	lastQuery importer.UINodeListQuery
}

func (s *publicPoolImportStub) ListUINodes(query importer.UINodeListQuery) (importer.UINodeListResponse, error) {
	s.lastQuery = query
	return importer.UINodeListResponse{
		Items: []importer.UINodeListItem{
			{ID: "node-1", Name: "JP-01", Port: 24000, State: importer.StateInPool, InPool: true},
		},
		Total:    1,
		Page:     1,
		PageSize: 100,
	}, nil
}

func TestPublicPoolUINodesWhitelist(t *testing.T) {
	// 1. Accessible even before admin initialization for GET /api/ui/nodes?scope=pool.
	uninitServer, _, _ := newTestAuthServer(t, Config{})
	uninitStub := &publicPoolImportStub{}
	uninitServer.SetImportService(uninitStub)
	rec := doJSONRequest(uninitServer.srv.Handler, http.MethodGet, "/api/ui/nodes?scope=pool&page=1&page_size=50&sort=port&order=asc", nil, "198.51.100.10:1234", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("uninitialized public pool query status = %d body=%s", rec.Code, rec.Body.String())
	}
	if uninitStub.lastQuery.Scope != "pool" || uninitStub.lastQuery.Page != 1 || uninitStub.lastQuery.PageSize != 50 {
		t.Fatalf("unexpected query forwarded to ListUINodes: %+v", uninitStub.lastQuery)
	}

	// 2. When initialized, unauthenticated requests can ONLY query GET /api/ui/nodes?scope=pool.
	s, _, _ := newTestAuthServer(t, Config{Username: "admin", Password: "secret123"})
	stub := &publicPoolImportStub{}
	s.SetImportService(stub)
	h := s.srv.Handler

	rec = doJSONRequest(h, http.MethodGet, "/api/ui/nodes?scope=pool", nil, "198.51.100.20:1234", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("public GET /api/ui/nodes?scope=pool status = %d body=%s", rec.Code, rec.Body.String())
	}
	body := decodeBodyMap(t, rec)
	if body["total"] != float64(1) {
		t.Fatalf("unexpected response body: %+v", body)
	}

	// Other scopes, missing scope, duplicate scope params, non-GET methods, and other endpoints remain 401.
	blocked := []struct {
		method string
		target string
	}{
		{http.MethodGet, "/api/ui/nodes"},
		{http.MethodGet, "/api/ui/nodes?scope=candidate"},
		{http.MethodGet, "/api/ui/nodes?scope=failed"},
		{http.MethodGet, "/api/ui/nodes?scope=all"},
		{http.MethodGet, "/api/ui/nodes?scope=pool&scope=all"},
		{http.MethodGet, "/api/ui/nodes?scope=candidate&scope=pool"},
		{http.MethodPost, "/api/ui/nodes?scope=pool"},
		{http.MethodGet, "/api/ui/ports"},
		{http.MethodGet, "/api/nodes/pool"},
		{http.MethodGet, "/api/ports/status"},
		{http.MethodGet, "/api/export"},
	}
	for _, tc := range blocked {
		resp := doJSONRequest(h, tc.method, tc.target, nil, "198.51.100.20:1234", nil)
		if resp.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s should require auth (401), got %d body=%s", tc.method, tc.target, resp.Code, resp.Body.String())
		}
	}

	// Authenticated admin can still query non-pool scopes normally.
	login := doJSONRequest(h, http.MethodPost, "/api/auth", map[string]any{"username": "admin", "password": "secret123"}, "198.51.100.20:1234", nil)
	token := decodeBodyMap(t, login)["token"].(string)
	rec = doJSONRequest(h, http.MethodGet, "/api/ui/nodes?scope=candidate", nil, "198.51.100.20:1234", map[string]string{"Authorization": "Bearer " + token})
	if rec.Code != http.StatusOK || stub.lastQuery.Scope != "candidate" {
		t.Fatalf("authenticated candidate query status=%d scope=%q", rec.Code, stub.lastQuery.Scope)
	}
}
