package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/ChengJiuSu/vantaprobe/internal/config"
)

const sessionCookieName = "vp_session"

type sessionPayload struct {
	User string `json:"u"`
	Exp  int64  `json:"exp"`
}

type loginAttemptWindow struct {
	count   int
	resetAt time.Time
}

type authManager struct {
	mode          string // "none", "password", "proxy", "hybrid"
	username      string
	password      string
	adminToken    string
	proxyHeader   string
	sessionTTL    time.Duration
	sessionSecret []byte
	cookieSecure  *bool

	rateMu sync.Mutex
	fails  map[string]loginAttemptWindow
}

func newAuthManager(cfg *config.ServerConfig) *authManager {
	if cfg == nil {
		cfg = config.DefaultServerConfig()
	}
	ac := cfg.Auth
	rawMode := strings.ToLower(strings.TrimSpace(ac.Mode))
	if rawMode == "" {
		rawMode = "auto"
	}

	username := strings.TrimSpace(ac.Username)
	if username == "" {
		username = "admin"
	}
	password := ac.Password
	adminToken := strings.TrimSpace(cfg.AdminToken)
	proxyHeader := strings.TrimSpace(ac.ProxyHeader)
	if rawMode == "proxy" && proxyHeader == "" {
		proxyHeader = "X-Forwarded-User"
	}

	effectiveMode := "none"
	switch rawMode {
	case "none":
		effectiveMode = "none"
	case "proxy":
		effectiveMode = "proxy"
	case "password":
		if password != "" || adminToken != "" {
			if proxyHeader != "" {
				effectiveMode = "hybrid"
			} else {
				effectiveMode = "password"
			}
		} else {
			effectiveMode = "none"
		}
	default: // "auto"
		hasCred := password != "" || adminToken != ""
		hasProxy := proxyHeader != ""
		switch {
		case hasCred && hasProxy:
			effectiveMode = "hybrid"
		case hasCred:
			effectiveMode = "password"
		case hasProxy:
			effectiveMode = "proxy"
		default:
			effectiveMode = "none"
		}
	}

	secret := deriveSessionSecret(ac.SessionSecret, password, adminToken)
	ttl := config.ParseDurationOr(ac.SessionTTL, 7*24*time.Hour)

	return &authManager{
		mode:          effectiveMode,
		username:      username,
		password:      password,
		adminToken:    adminToken,
		proxyHeader:   proxyHeader,
		sessionTTL:    ttl,
		sessionSecret: secret,
		cookieSecure:  ac.CookieSecure,
		fails:         make(map[string]loginAttemptWindow),
	}
}

func deriveSessionSecret(explicit, password, adminToken string) []byte {
	if strings.TrimSpace(explicit) != "" {
		sum := sha256.Sum256([]byte("vp-session-explicit:" + explicit))
		return sum[:]
	}
	if password != "" || adminToken != "" {
		// Deterministic across restarts for the same configured credential so sessions survive restarts.
		sum := sha256.Sum256([]byte("vp-session-derived:" + password + "|" + adminToken))
		return sum[:]
	}
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	return buf
}

func (a *authManager) enabled() bool {
	return a != nil && a.mode != "none"
}

func (a *authManager) loginFormEnabled() bool {
	return a != nil && (a.mode == "password" || a.mode == "hybrid")
}

func (a *authManager) requiresUsername() bool {
	return a != nil && a.password != ""
}

// authenticate checks (1) trusted reverse-proxy SSO header, (2) signed HttpOnly session cookie,
// and (3) Authorization: Bearer / ?token= admin_token for scripts and automation.
func (s *Server) authenticateAdmin(r *http.Request) (user string, method string, ok bool) {
	a := s.auth
	if !a.enabled() {
		return "anonymous", "none", true
	}

	// 1. Trusted Reverse-Proxy SSO header (strictly gated by trusted_proxies CIDR allowlist).
	if a.proxyHeader != "" {
		remoteIP := r.RemoteAddr
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			remoteIP = host
		}
		if s.isTrustedProxy(remoteIP) {
			if pUser := strings.TrimSpace(r.Header.Get(a.proxyHeader)); pUser != "" {
				return pUser, "proxy", true
			}
		}
	}

	// 2. Signed HttpOnly session cookie (when built-in login is enabled).
	if a.loginFormEnabled() {
		if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
			if u, valid := a.verifySessionToken(c.Value, time.Now().UTC()); valid {
				return u, "cookie", true
			}
		}
	}

	// 3. Programmatic API Bearer / query admin_token (always supported when admin_token is configured).
	if a.adminToken != "" && checkBearerOrQueryToken(r, a.adminToken) {
		return a.username, "bearer", true
	}

	return "", "", false
}

func (a *authManager) verifyCredentials(username, password string) (string, bool) {
	pw := strings.TrimSpace(password)
	if pw == "" {
		return "", false
	}

	// Password mode (supports plaintext or bcrypt hash $2a$/$2b$/$2y$).
	if a.password != "" {
		u := strings.TrimSpace(username)
		if u == "" {
			u = a.username
		}
		userOK := subtle.ConstantTimeCompare([]byte(u), []byte(a.username)) == 1
		passOK := false
		if strings.HasPrefix(a.password, "$2a$") || strings.HasPrefix(a.password, "$2b$") || strings.HasPrefix(a.password, "$2y$") {
			passOK = bcrypt.CompareHashAndPassword([]byte(a.password), []byte(pw)) == nil
		} else {
			passOK = subtle.ConstantTimeCompare([]byte(pw), []byte(a.password)) == 1
		}
		if userOK && passOK {
			return a.username, true
		}
	}

	// Allow admin_token login directly via the login page as well (zero friction for token-only configs).
	if a.adminToken != "" && subtle.ConstantTimeCompare([]byte(pw), []byte(a.adminToken)) == 1 {
		return a.username, true
	}
	return "", false
}

func (a *authManager) signSessionToken(user string, now time.Time) (string, error) {
	payload := sessionPayload{
		User: user,
		Exp:  now.Add(a.sessionTTL).Unix(),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, a.sessionSecret)
	mac.Write(raw)
	sig := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (a *authManager) verifySessionToken(tok string, now time.Time) (string, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 2 {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", false
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	mac := hmac.New(sha256.New, a.sessionSecret)
	mac.Write(raw)
	wantSig := mac.Sum(nil)
	if !hmac.Equal(gotSig, wantSig) {
		return "", false
	}
	var payload sessionPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", false
	}
	if payload.User == "" || now.Unix() > payload.Exp {
		return "", false
	}
	return payload.User, true
}

func (a *authManager) isRateLimited(clientIP string) bool {
	now := time.Now()
	a.rateMu.Lock()
	defer a.rateMu.Unlock()
	w, ok := a.fails[clientIP]
	if !ok || now.After(w.resetAt) {
		return false
	}
	return w.count >= 10
}

func (a *authManager) recordFailedLogin(clientIP string) {
	now := time.Now()
	a.rateMu.Lock()
	defer a.rateMu.Unlock()
	if len(a.fails) > 1024 {
		for k, v := range a.fails {
			if now.After(v.resetAt) {
				delete(a.fails, k)
			}
		}
	}
	w, ok := a.fails[clientIP]
	if !ok || now.After(w.resetAt) {
		w = loginAttemptWindow{count: 0, resetAt: now.Add(1 * time.Minute)}
	}
	w.count++
	a.fails[clientIP] = w
}

func (a *authManager) clearFailedLogin(clientIP string) {
	a.rateMu.Lock()
	delete(a.fails, clientIP)
	a.rateMu.Unlock()
}

func (s *Server) shouldSetSecureCookie(r *http.Request) bool {
	if s.auth.cookieSecure != nil {
		return *s.auth.cookieSecure
	}
	if r.TLS != nil {
		return true
	}
	remoteIP := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		remoteIP = host
	}
	if s.isTrustedProxy(remoteIP) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		return true
	}
	return false
}

// AuthStatusResponse is returned by GET /api/v1/auth/status (always accessible to drive Web UI login state).
type AuthStatusResponse struct {
	AuthEnabled      bool   `json:"auth_enabled"`
	Mode             string `json:"mode"`
	Authenticated    bool   `json:"authenticated"`
	User             string `json:"user,omitempty"`
	Method           string `json:"method,omitempty"`
	LoginFormEnabled bool   `json:"login_form_enabled"`
	RequiresUsername bool   `json:"requires_username"`
	ProxyHeader      string `json:"proxy_header,omitempty"`
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	user, method, ok := s.authenticateAdmin(r)
	resp := AuthStatusResponse{
		AuthEnabled:      s.auth.enabled(),
		Mode:             s.auth.mode,
		Authenticated:    ok,
		LoginFormEnabled: s.auth.loginFormEnabled(),
		RequiresUsername: s.auth.requiresUsername(),
	}
	if ok && s.auth.enabled() {
		resp.User = user
		resp.Method = method
	}
	if s.auth.mode == "proxy" {
		resp.ProxyHeader = s.auth.proxyHeader
	}
	writeJSON(w, http.StatusOK, resp)
}

type loginRequest struct {
	Username string `json:"username,omitempty"`
	Password string `json:"password"`
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if !s.auth.enabled() {
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "user": "anonymous", "mode": "none"})
		return
	}
	if !s.auth.loginFormEnabled() {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "password login is disabled; authenticate via reverse-proxy SSO"})
		return
	}

	clientIP := s.extractClientIP(r)
	if s.auth.isRateLimited(clientIP) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed login attempts, please wait 1 minute"})
		return
	}

	var req loginRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid login payload"})
		return
	}

	user, ok := s.auth.verifyCredentials(req.Username, req.Password)
	if !ok {
		s.auth.recordFailedLogin(clientIP)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	s.auth.clearFailedLogin(clientIP)

	tok, err := s.auth.signSessionToken(user, time.Now().UTC())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create session"})
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    tok,
		Path:     "/",
		MaxAge:   int(s.auth.sessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.shouldSetSecureCookie(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"user":          user,
		"method":        "cookie",
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.shouldSetSecureCookie(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
}
