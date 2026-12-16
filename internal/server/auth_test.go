package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/ChengJiuSu/vantaprobe/internal/config"
	"github.com/ChengJiuSu/vantaprobe/internal/server"
	"github.com/ChengJiuSu/vantaprobe/internal/storage"
)

func TestAuth_OpenIntranetMode(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	cfg := config.DefaultServerConfig()
	cfg.AdminToken = ""
	cfg.Auth.Password = ""
	srv := server.New(cfg, store, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/v1/auth/status")
	if err != nil {
		t.Fatalf("GET auth/status failed: %v", err)
	}
	defer resp.Body.Close()
	var st server.AuthStatusResponse
	_ = json.NewDecoder(resp.Body).Decode(&st)
	if st.AuthEnabled || !st.Authenticated || st.Mode != "none" {
		t.Fatalf("expected open intranet mode, got %+v", st)
	}

	sResp, err := http.Get(ts.URL + "/api/v1/summary")
	if err != nil {
		t.Fatalf("GET summary failed: %v", err)
	}
	_ = sResp.Body.Close()
	if sResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 in open mode, got %d", sResp.StatusCode)
	}
}

func TestAuth_PasswordBcryptCookieLoginLogoutAndTamperReject(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	hash, err := bcrypt.GenerateFromPassword([]byte("super-secret-pass"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt hash: %v", err)
	}

	cfg := config.DefaultServerConfig()
	cfg.Auth.Mode = "password"
	cfg.Auth.Username = "opsadmin"
	cfg.Auth.Password = string(hash)
	cfg.AdminToken = "script-bearer-token"

	srv := server.New(cfg, store, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Unauthenticated summary -> 401
	unauthResp, _ := http.Get(ts.URL + "/api/v1/summary")
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 before login, got %d", unauthResp.StatusCode)
	}

	// 2. Wrong password -> 401
	badBody, _ := json.Marshal(map[string]string{"username": "opsadmin", "password": "wrong"})
	badResp, _ := http.Post(ts.URL+"/api/v1/auth/login", "application/json", bytes.NewReader(badBody))
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong password, got %d", badResp.StatusCode)
	}

	// 3. Valid login -> 200 + HttpOnly signed cookie
	okBody, _ := json.Marshal(map[string]string{"username": "opsadmin", "password": "super-secret-pass"})
	loginResp, err := http.Post(ts.URL+"/api/v1/auth/login", "application/json", bytes.NewReader(okBody))
	if err != nil {
		t.Fatalf("POST login failed: %v", err)
	}
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid login, got %d", loginResp.StatusCode)
	}

	var sessionCookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == "vp_session" {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected HttpOnly SameSite=Lax vp_session cookie, got %+v", sessionCookie)
	}

	// 4. Authenticated summary with cookie -> 200
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/summary", nil)
	req.AddCookie(sessionCookie)
	okResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET summary with cookie failed: %v", err)
	}
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid session cookie, got %d", okResp.StatusCode)
	}

	// 5. Tampered session cookie -> 401
	tampered := &http.Cookie{Name: "vp_session", Value: sessionCookie.Value + "x"}
	tReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/summary", nil)
	tReq.AddCookie(tampered)
	tResp, _ := http.DefaultClient.Do(tReq)
	_ = tResp.Body.Close()
	if tResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for tampered cookie, got %d", tResp.StatusCode)
	}

	// 6. Bearer admin_token still works alongside cookie auth for scripts/CI
	bReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/summary", nil)
	bReq.Header.Set("Authorization", "Bearer script-bearer-token")
	bResp, _ := http.DefaultClient.Do(bReq)
	_ = bResp.Body.Close()
	if bResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with Bearer admin_token, got %d", bResp.StatusCode)
	}

	// 7. Logout clears cookie
	outResp, _ := http.Post(ts.URL+"/api/v1/auth/logout", "application/json", nil)
	_ = outResp.Body.Close()
	foundClear := false
	for _, c := range outResp.Cookies() {
		if c.Name == "vp_session" && c.MaxAge < 0 {
			foundClear = true
		}
	}
	if !foundClear {
		t.Fatalf("expected logout to clear vp_session cookie")
	}
}

func TestAuth_ReverseProxySSO_TrustedVsUntrusted(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	// Case A: Loopback is trusted -> X-Forwarded-User authenticates seamlessly
	cfgTrusted := config.DefaultServerConfig()
	cfgTrusted.Auth.Mode = "proxy"
	cfgTrusted.Auth.ProxyHeader = "X-Forwarded-User"
	cfgTrusted.TrustedProxies = []string{"127.0.0.1/8", "::1/128"}
	srvTrusted := server.New(cfgTrusted, store, nil, nil)
	tsTrusted := httptest.NewServer(srvTrusted.Handler())
	defer tsTrusted.Close()

	req, _ := http.NewRequest(http.MethodGet, tsTrusted.URL+"/api/v1/auth/status", nil)
	req.Header.Set("X-Forwarded-User", "alice@company.com")
	stResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET auth/status via trusted proxy failed: %v", err)
	}
	var st server.AuthStatusResponse
	_ = json.NewDecoder(stResp.Body).Decode(&st)
	_ = stResp.Body.Close()
	if !st.AuthEnabled || !st.Authenticated || st.User != "alice@company.com" || st.Method != "proxy" {
		t.Fatalf("expected trusted proxy SSO authentication, got %+v", st)
	}

	sReq, _ := http.NewRequest(http.MethodGet, tsTrusted.URL+"/api/v1/summary", nil)
	sReq.Header.Set("X-Forwarded-User", "alice@company.com")
	sResp, _ := http.DefaultClient.Do(sReq)
	_ = sResp.Body.Close()
	if sResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for trusted proxy SSO summary, got %d", sResp.StatusCode)
	}

	// Case B: Untrusted remote IP spoofing X-Forwarded-User -> MUST reject with 401
	cfgUntrusted := config.DefaultServerConfig()
	cfgUntrusted.Auth.Mode = "proxy"
	cfgUntrusted.Auth.ProxyHeader = "X-Forwarded-User"
	cfgUntrusted.TrustedProxies = []string{"10.0.0.0/8"} // excludes 127.0.0.1
	srvUntrusted := server.New(cfgUntrusted, store, nil, nil)
	tsUntrusted := httptest.NewServer(srvUntrusted.Handler())
	defer tsUntrusted.Close()

	spoofReq, _ := http.NewRequest(http.MethodGet, tsUntrusted.URL+"/api/v1/summary", nil)
	spoofReq.Header.Set("X-Forwarded-User", "admin")
	spoofResp, _ := http.DefaultClient.Do(spoofReq)
	_ = spoofResp.Body.Close()
	if spoofResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("security failure: spoofed X-Forwarded-User from untrusted IP was accepted (status=%d)", spoofResp.StatusCode)
	}
}

func TestAuth_LoginRateLimit(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	cfg := config.DefaultServerConfig()
	cfg.Auth.Mode = "password"
	cfg.Auth.Password = "correct-pass"
	srv := server.New(cfg, store, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	badPayload := strings.NewReader(`{"username":"admin","password":"bad"}`)
	for i := 0; i < 10; i++ {
		_, _ = badPayload.Seek(0, 0)
		resp, _ := http.Post(ts.URL+"/api/v1/auth/login", "application/json", badPayload)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, resp.StatusCode)
		}
	}
	_, _ = badPayload.Seek(0, 0)
	resp, _ := http.Post(ts.URL+"/api/v1/auth/login", "application/json", badPayload)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests after 10 failed logins, got %d", resp.StatusCode)
	}
}
