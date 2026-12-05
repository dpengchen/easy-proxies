package monitor

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	mathrand "math/rand"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"easy_proxies/internal/config"
)

const (
	defaultSessionTTL    = 24 * time.Hour
	rememberSessionTTL   = 7 * 24 * time.Hour
	loginMaxFailures     = 5
	loginLockoutDuration = 15 * time.Minute
	loginFailureWindow   = 15 * time.Minute
	sessionCookieName    = "session_token"
)

type loginAttemptState struct {
	Failures    int
	LastFailure time.Time
	LockedUntil time.Time
}

func (s *Server) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func normalizeMonitorAuthConfig(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	mgmt := config.ManagementConfig{
		Username:     cfg.Username,
		Password:     cfg.Password,
		PasswordHash: cfg.PasswordHash,
	}
	if _, _, err := mgmt.NormalizeAuth(); err != nil {
		return err
	}
	cfg.Username = mgmt.Username
	cfg.Password = ""
	cfg.PasswordHash = mgmt.PasswordHash
	return nil
}

func (s *Server) authCredentials() (username, passwordHash string, initialized bool) {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	username = strings.TrimSpace(s.cfg.Username)
	passwordHash = strings.TrimSpace(s.cfg.PasswordHash)
	return username, passwordHash, username != "" && passwordHash != ""
}

func (s *Server) isInitialized() bool {
	_, _, ok := s.authCredentials()
	return ok
}

// isPublicAPIRequest reports whether r matches the unauthenticated API whitelist.
// Only read-only Available Ports queries (GET /api/ui/nodes?scope=pool) bypass auth;
// other scopes, parameter-polluted queries, and non-GET methods remain protected.
func isPublicAPIRequest(r *http.Request) bool {
	if r == nil || r.Method != http.MethodGet {
		return false
	}
	if r.URL.Path == "/api/ui/nodes" {
		scopes := r.URL.Query()["scope"]
		return len(scopes) == 1 && strings.TrimSpace(scopes[0]) == "pool"
	}
	return false
}

// withAuth enforces mandatory management authentication on all protected routes.
func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if isPublicAPIRequest(r) {
			next(w, r)
			return
		}

		if !s.isInitialized() {
			w.WriteHeader(http.StatusUnauthorized)
			writeJSON(w, map[string]any{
				"error":          "尚未初始化管理员账号，请先完成初始化",
				"setup_required": true,
			})
			return
		}

		if _, ok := s.authenticatedSession(r); ok {
			next(w, r)
			return
		}

		w.WriteHeader(http.StatusUnauthorized)
		writeJSON(w, map[string]any{"error": "未授权，请先登录"})
	}
}

func (s *Server) authenticatedSession(r *http.Request) (*Session, bool) {
	if r == nil {
		return nil, false
	}
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		if session, ok := s.validateSession(cookie.Value); ok {
			return session, true
		}
	}
	if token := bearerTokenFromRequest(r); token != "" {
		if session, ok := s.validateSession(token); ok {
			return session, true
		}
	}
	return nil, false
}

func bearerTokenFromRequest(r *http.Request) string {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authHeader) < len("Bearer ") {
		return ""
	}
	if !strings.EqualFold(authHeader[:len("Bearer ")], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(authHeader[len("Bearer "):])
}

// handleAuthStatus reports whether management auth is initialized and whether the caller is authenticated.
func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	username, _, initialized := s.authCredentials()
	if !initialized {
		writeJSON(w, map[string]any{
			"initialized":   false,
			"authenticated": false,
		})
		return
	}
	if session, ok := s.authenticatedSession(r); ok {
		writeJSON(w, map[string]any{
			"initialized":   true,
			"authenticated": true,
			"username":      username,
			"expires_at":    session.ExpiresAt,
		})
		return
	}
	writeJSON(w, map[string]any{
		"initialized":   true,
		"authenticated": false,
	})
}

// handleAuthSetup creates the initial administrator credentials on a fresh/uninitialized instance.
func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")

	var req struct {
		Username        string `json:"username"`
		Password        string `json:"password"`
		ConfirmPassword string `json:"confirm_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]any{"error": "请求格式错误"})
		return
	}

	username, err := config.ValidateManagementUsername(req.Username)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]any{"error": err.Error()})
		return
	}
	if err := config.ValidateManagementPassword(req.Password); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]any{"error": err.Error()})
		return
	}
	if req.ConfirmPassword != "" && req.ConfirmPassword != req.Password {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]any{"error": "两次输入的密码不一致"})
		return
	}

	hash, err := config.HashManagementPassword(req.Password)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]any{"error": err.Error()})
		return
	}

	s.cfgMu.Lock()
	if strings.TrimSpace(s.cfg.Username) != "" && strings.TrimSpace(s.cfg.PasswordHash) != "" {
		s.cfgMu.Unlock()
		w.WriteHeader(http.StatusConflict)
		writeJSON(w, map[string]any{"error": "管理员账号已初始化，请直接登录"})
		return
	}
	if err := s.persistManagementCredentialsLocked(username, hash); err != nil {
		s.cfgMu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]any{"error": fmt.Sprintf("保存管理员账号失败: %v", err)})
		return
	}
	s.cfg.Username = username
	s.cfg.Password = ""
	s.cfg.PasswordHash = hash
	s.cfgMu.Unlock()

	s.clearAllLoginAttempts()

	session, err := s.createSession(username, s.defaultSessionDuration())
	if err != nil {
		s.logger.Printf("Failed to create session after setup: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]any{"error": "创建登录会话失败"})
		return
	}
	s.setSessionCookie(w, r, session)

	writeJSON(w, map[string]any{
		"message":    "管理员账号创建成功",
		"username":   username,
		"token":      session.Token,
		"expires_at": session.ExpiresAt,
	})
}

// handleAuth verifies username + password and issues a session cookie and token.
func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")

	expectedUser, expectedHash, initialized := s.authCredentials()
	if !initialized {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]any{
			"error":          "尚未初始化管理员账号，请先完成初始化",
			"setup_required": true,
		})
		return
	}

	clientIP := clientIPFromRequest(r)
	if remaining, lockedUntil, locked := s.checkLoginLockout(clientIP); locked {
		retrySeconds := max(1, int(math.Ceil(remaining.Seconds())))
		w.Header().Set("Retry-After", strconv.Itoa(retrySeconds))
		w.WriteHeader(http.StatusTooManyRequests)
		writeJSON(w, map[string]any{
			"error":               formatLockoutMessage(remaining),
			"locked_until":        lockedUntil,
			"retry_after_seconds": retrySeconds,
		})
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Remember bool   `json:"remember"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]any{"error": "请求格式错误"})
		return
	}

	// Always verify bcrypt hash even when username mismatches to avoid timing side-channels.
	userOK := secureCompareStrings(strings.TrimSpace(req.Username), expectedUser)
	passOK := config.VerifyManagementPassword(expectedHash, req.Password)
	if !userOK || !passOK {
		remainingAttempts, lockedUntil, locked := s.recordLoginFailure(clientIP)
		if !s.disableLoginDelay {
			time.Sleep(time.Duration(100+mathrand.Intn(150)) * time.Millisecond)
		}
		if locked {
			remaining := lockedUntil.Sub(s.now())
			retrySeconds := max(1, int(math.Ceil(remaining.Seconds())))
			w.Header().Set("Retry-After", strconv.Itoa(retrySeconds))
			w.WriteHeader(http.StatusTooManyRequests)
			writeJSON(w, map[string]any{
				"error":               fmt.Sprintf("连续登录失败 %d 次，已锁定 %d 分钟", loginMaxFailures, int(loginLockoutDuration/time.Minute)),
				"locked_until":        lockedUntil,
				"retry_after_seconds": retrySeconds,
			})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		writeJSON(w, map[string]any{
			"error":              fmt.Sprintf("账号或密码错误（还可尝试 %d 次）", remainingAttempts),
			"remaining_attempts": remainingAttempts,
		})
		return
	}

	s.resetLoginFailures(clientIP)

	ttl := s.defaultSessionDuration()
	if req.Remember {
		ttl = rememberSessionTTL
	}
	session, err := s.createSession(expectedUser, ttl)
	if err != nil {
		s.logger.Printf("Failed to create session: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]any{"error": "服务器错误"})
		return
	}
	s.setSessionCookie(w, r, session)

	writeJSON(w, map[string]any{
		"message":    "登录成功",
		"username":   expectedUser,
		"token":      session.Token,
		"expires_at": session.ExpiresAt,
	})
}

// handleAuthLogout revokes the caller's session token(s) and clears the HttpOnly cookie.
func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		s.revokeSession(cookie.Value)
	}
	if token := bearerTokenFromRequest(r); token != "" {
		s.revokeSession(token)
	}
	s.clearSessionCookie(w, r)
	writeJSON(w, map[string]any{"message": "已退出登录"})
}

// handleAuthCredentials updates the admin username and/or password after verifying current_password.
func (s *Server) handleAuthCredentials(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")

	var req struct {
		CurrentPassword string `json:"current_password"`
		NewUsername     string `json:"new_username"`
		NewPassword     string `json:"new_password"`
		ConfirmPassword string `json:"confirm_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]any{"error": "请求格式错误"})
		return
	}
	if req.CurrentPassword == "" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]any{"error": "请输入当前密码"})
		return
	}

	currentUsername, currentHash, initialized := s.authCredentials()
	if !initialized {
		w.WriteHeader(http.StatusUnauthorized)
		writeJSON(w, map[string]any{
			"error":          "尚未初始化管理员账号，请先完成初始化",
			"setup_required": true,
		})
		return
	}
	if !config.VerifyManagementPassword(currentHash, req.CurrentPassword) {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]any{"error": "当前密码错误"})
		return
	}

	targetUsername := currentUsername
	if strings.TrimSpace(req.NewUsername) != "" {
		validated, err := config.ValidateManagementUsername(req.NewUsername)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]any{"error": err.Error()})
			return
		}
		targetUsername = validated
	}

	changingPassword := req.NewPassword != ""
	if !changingPassword && targetUsername == currentUsername {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]any{"error": "未检测到账号或密码变更"})
		return
	}

	targetHash := currentHash
	if changingPassword {
		if err := config.ValidateManagementPassword(req.NewPassword); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]any{"error": err.Error()})
			return
		}
		if req.ConfirmPassword != "" && req.ConfirmPassword != req.NewPassword {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]any{"error": "两次输入的新密码不一致"})
			return
		}
		hashed, err := config.HashManagementPassword(req.NewPassword)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]any{"error": err.Error()})
			return
		}
		targetHash = hashed
	}

	s.cfgMu.Lock()
	if s.cfg.PasswordHash != currentHash || s.cfg.Username != currentUsername {
		s.cfgMu.Unlock()
		w.WriteHeader(http.StatusConflict)
		writeJSON(w, map[string]any{"error": "管理员凭证已被更新，请重试"})
		return
	}
	if err := s.persistManagementCredentialsLocked(targetUsername, targetHash); err != nil {
		s.cfgMu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]any{"error": fmt.Sprintf("保存配置失败: %v", err)})
		return
	}
	s.cfg.Username = targetUsername
	s.cfg.Password = ""
	s.cfg.PasswordHash = targetHash
	s.cfgMu.Unlock()

	s.revokeAllSessions()
	s.clearAllLoginAttempts()
	s.clearSessionCookie(w, r)

	writeJSON(w, map[string]any{
		"message":          "管理员账号密码已更新，请使用新凭证重新登录",
		"username":         targetUsername,
		"relogin_required": true,
	})
}

func (s *Server) persistManagementCredentialsLocked(username, passwordHash string) error {
	if s.cfgSrc == nil {
		return nil
	}
	prevUser := s.cfgSrc.Management.Username
	prevPass := s.cfgSrc.Management.Password
	prevHash := s.cfgSrc.Management.PasswordHash
	s.cfgSrc.Management.Username = username
	s.cfgSrc.Management.Password = ""
	s.cfgSrc.Management.PasswordHash = passwordHash
	if s.cfgSrc.FilePath() == "" {
		return nil
	}
	if err := s.cfgSrc.SaveSettings(); err != nil {
		s.cfgSrc.Management.Username = prevUser
		s.cfgSrc.Management.Password = prevPass
		s.cfgSrc.Management.PasswordHash = prevHash
		return err
	}
	return nil
}

func (s *Server) defaultSessionDuration() time.Duration {
	if s.sessionTTL > 0 {
		return s.sessionTTL
	}
	return defaultSessionTTL
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, session *Session) {
	maxAge := int(session.ExpiresAt.Sub(session.CreatedAt).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    session.Token,
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecureRequest(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   maxAge,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecureRequest(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	})
}

func isSecureRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if isLoopbackRemote(r.RemoteAddr) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		return true
	}
	return false
}

func isLoopbackRemote(remoteAddr string) bool {
	host := extractHost(remoteAddr)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func extractHost(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(addr, "[]")
}

// clientIPFromRequest resolves the client IP for login rate limiting.
// Proxy headers are only trusted when the direct peer is loopback to prevent header spoofing.
func clientIPFromRequest(r *http.Request) string {
	if r == nil {
		return "unknown"
	}
	remoteHost := extractHost(r.RemoteAddr)
	if isLoopbackRemote(r.RemoteAddr) {
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if addr, err := netip.ParseAddr(extractHost(xri)); err == nil {
				return addr.String()
			}
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			if len(parts) > 0 {
				if addr, err := netip.ParseAddr(extractHost(parts[0])); err == nil {
					return addr.String()
				}
			}
		}
	}
	if addr, err := netip.ParseAddr(remoteHost); err == nil {
		return addr.String()
	}
	if remoteHost != "" {
		return remoteHost
	}
	return "unknown"
}

func (s *Server) checkLoginLockout(clientIP string) (remaining time.Duration, lockedUntil time.Time, locked bool) {
	now := s.now()
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.loginAttempts == nil {
		return 0, time.Time{}, false
	}
	state, ok := s.loginAttempts[clientIP]
	if !ok {
		return 0, time.Time{}, false
	}
	if !state.LockedUntil.IsZero() {
		if now.Before(state.LockedUntil) {
			return state.LockedUntil.Sub(now), state.LockedUntil, true
		}
		delete(s.loginAttempts, clientIP)
		return 0, time.Time{}, false
	}
	if !state.LastFailure.IsZero() && now.Sub(state.LastFailure) > loginFailureWindow {
		delete(s.loginAttempts, clientIP)
	}
	return 0, time.Time{}, false
}

func (s *Server) recordLoginFailure(clientIP string) (remainingAttempts int, lockedUntil time.Time, locked bool) {
	now := s.now()
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.loginAttempts == nil {
		s.loginAttempts = make(map[string]*loginAttemptState)
	}
	state, ok := s.loginAttempts[clientIP]
	if !ok || (!state.LastFailure.IsZero() && now.Sub(state.LastFailure) > loginFailureWindow) || (!state.LockedUntil.IsZero() && !now.Before(state.LockedUntil)) {
		state = &loginAttemptState{}
		s.loginAttempts[clientIP] = state
	}
	state.Failures++
	state.LastFailure = now
	if state.Failures >= loginMaxFailures {
		state.LockedUntil = now.Add(loginLockoutDuration)
		return 0, state.LockedUntil, true
	}
	return loginMaxFailures - state.Failures, time.Time{}, false
}

func (s *Server) resetLoginFailures(clientIP string) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.loginAttempts != nil {
		delete(s.loginAttempts, clientIP)
	}
}

func (s *Server) clearAllLoginAttempts() {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	s.loginAttempts = make(map[string]*loginAttemptState)
}

func (s *Server) pruneExpiredLoginAttempts(now time.Time) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	for ip, state := range s.loginAttempts {
		if !state.LockedUntil.IsZero() {
			if !now.Before(state.LockedUntil) {
				delete(s.loginAttempts, ip)
			}
			continue
		}
		if now.Sub(state.LastFailure) > loginFailureWindow {
			delete(s.loginAttempts, ip)
		}
	}
}

func formatLockoutMessage(remaining time.Duration) string {
	minutes := int(math.Ceil(remaining.Minutes()))
	if minutes < 1 {
		minutes = 1
	}
	return fmt.Sprintf("登录失败次数过多，请 %d 分钟后再试", minutes)
}

// Session management functions

func (s *Server) generateSessionToken() (string, error) {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", fmt.Errorf("failed to generate session token: %w", err)
	}
	return hex.EncodeToString(tokenBytes), nil
}

func (s *Server) createSession(username string, ttl time.Duration) (*Session, error) {
	token, err := s.generateSessionToken()
	if err != nil {
		return nil, err
	}
	if ttl <= 0 {
		ttl = s.defaultSessionDuration()
	}

	now := s.now()
	session := &Session{
		Token:     token,
		Username:  username,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}

	s.sessionMu.Lock()
	if s.sessions == nil {
		s.sessions = make(map[string]*Session)
	}
	s.sessions[token] = session
	s.sessionMu.Unlock()

	return session, nil
}

func (s *Server) validateSession(token string) (*Session, bool) {
	if token == "" {
		return nil, false
	}
	s.sessionMu.RLock()
	session, exists := s.sessions[token]
	s.sessionMu.RUnlock()

	if !exists || session == nil {
		return nil, false
	}

	if s.now().After(session.ExpiresAt) {
		s.sessionMu.Lock()
		delete(s.sessions, token)
		s.sessionMu.Unlock()
		return nil, false
	}

	return session, true
}

func (s *Server) revokeSession(token string) {
	if token == "" {
		return
	}
	s.sessionMu.Lock()
	delete(s.sessions, token)
	s.sessionMu.Unlock()
}

func (s *Server) revokeAllSessions() {
	s.sessionMu.Lock()
	s.sessions = make(map[string]*Session)
	s.sessionMu.Unlock()
}

func (s *Server) cleanupExpiredSessions(ctx context.Context) {
	defer close(s.cleanupDone)
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := s.now()
		s.sessionMu.Lock()
		for token, session := range s.sessions {
			if session == nil || now.After(session.ExpiresAt) {
				delete(s.sessions, token)
			}
		}
		s.sessionMu.Unlock()
		s.pruneExpiredLoginAttempts(now)
	}
}

func secureCompareStrings(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
