package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func generateCombinedPEM(t *testing.T, cn string, serial int64) []byte {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}

	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	keyBytes, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}

	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes}); err != nil {
		t.Fatalf("encode cert pem: %v", err)
	}
	if err := pem.Encode(&buf, &pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes}); err != nil {
		t.Fatalf("encode key pem: %v", err)
	}
	return buf.Bytes()
}

func TestConfigDefaultsAndLoading(t *testing.T) {
	def := DefaultConfig()
	if def.Listen != "" {
		t.Fatalf("expected web UI disabled by default (empty listen), got %q", def.Listen)
	}

	missingPath := filepath.Join(t.TempDir(), "missing.json")
	cfg, err := LoadConfig(missingPath, false)
	if err != nil {
		t.Fatalf("expected non-explicit missing config to succeed, got %v", err)
	}
	if cfg.Listen != "" || cfg.Auth.Username != "admin" {
		t.Fatalf("unexpected default config values: %+v", cfg)
	}

	if _, err := LoadConfig(missingPath, true); err == nil {
		t.Fatalf("expected explicit missing config to fail")
	}

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	raw := `{
		"listen": "127.0.0.1:8443",
		"tls_cert": "/tmp/cert.pem",
		"auth": {
			"username": "routeradmin",
			"password_hash": "$pbkdf2-sha256$i=310000$c2FsdA$aGFzaA"
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	loaded, err := LoadConfig(cfgPath, true)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if loaded.Listen != "127.0.0.1:8443" || loaded.Auth.Username != "routeradmin" || loaded.Interval != "5s" {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}
}

func TestConfigRejectsUnknownFields(t *testing.T) {
	// A misspelled key must stop startup instead of being silently dropped
	// (here "tls_certs" would otherwise leave the login page on plain HTTP).
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	raw := `{"listen": "127.0.0.1:8443", "tls_certs": "/etc/conntrack-dashboard/server.pem"}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := LoadConfig(cfgPath, true); err == nil || !strings.Contains(err.Error(), "tls_certs") {
		t.Fatalf("expected unknown field error naming tls_certs, got %v", err)
	}

	// The shipped example must keep loading.
	if _, err := LoadConfig("config.example.json", true); err != nil {
		t.Fatalf("config.example.json failed to load: %v", err)
	}
}

func TestSessionSecretMinimumLength(t *testing.T) {
	base := AuthConfig{Username: "admin", Password: "pw", SessionTTL: "1h"}

	short := base
	short.SessionSecret = "hunter2"
	if _, err := NewAuthManager(short, false, []byte("login")); err == nil {
		t.Fatalf("expected short session_secret to be rejected")
	}

	long := base
	long.SessionSecret = strings.Repeat("k", minSessionSecret)
	if _, err := NewAuthManager(long, false, []byte("login")); err != nil {
		t.Fatalf("expected %d-char session_secret to be accepted: %v", minSessionSecret, err)
	}
}

func TestLoginRateLimiterIsAtomicUnderConcurrency(t *testing.T) {
	// Concurrent attempts must not all slip through before any is counted.
	l := newLoginRateLimiter()
	const attempts = 200
	var wg sync.WaitGroup
	var allowed atomic.Int32
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if l.allow("203.0.113.7") {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != loginMaxFailures {
		t.Fatalf("expected exactly %d of %d concurrent attempts allowed, got %d", loginMaxFailures, attempts, got)
	}
	if !l.allow("203.0.113.8") {
		t.Fatalf("expected a different client IP to be unaffected")
	}

	// The window slides: once it has passed, the client may try again.
	base := time.Now()
	l.now = func() time.Time { return base.Add(loginFailureWindow + time.Second) }
	if !l.allow("203.0.113.7") {
		t.Fatalf("expected attempts to be allowed again after the window elapsed")
	}
}

func TestPasswordHashAndAuthFailClosed(t *testing.T) {
	hash, err := HashPassword("s3cr3t-pass!")
	if err != nil {
		t.Fatalf("HashPassword error: %v", err)
	}
	if !strings.HasPrefix(hash, "$pbkdf2-sha256$i=310000$") {
		t.Fatalf("unexpected hash format: %s", hash)
	}

	ok, err := VerifyPasswordHash("s3cr3t-pass!", hash)
	if err != nil || !ok {
		t.Fatalf("expected password verification to succeed, ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPasswordHash("wrong-pass", hash)
	if err != nil || ok {
		t.Fatalf("expected wrong password to fail, ok=%v err=%v", ok, err)
	}

	// Fail closed when neither password_hash nor password is configured.
	if _, err := NewAuthManager(AuthConfig{Username: "admin", SessionTTL: "1h"}, false, []byte("login")); err == nil {
		t.Fatalf("expected NewAuthManager to fail closed when no password is set")
	}

	// Explicit allow_insecure_no_auth permits unauthenticated mode.
	noAuth, err := NewAuthManager(AuthConfig{AllowInsecureNoAuth: true}, false, []byte("login"))
	if err != nil {
		t.Fatalf("expected allow_insecure_no_auth to succeed: %v", err)
	}
	if noAuth.enabled {
		t.Fatalf("expected auth to be disabled when allow_insecure_no_auth=true")
	}
}

func TestAuthHTTPFlowAndRateLimiting(t *testing.T) {
	hash, err := HashPassword("correct-horse-battery")
	if err != nil {
		t.Fatalf("HashPassword error: %v", err)
	}

	loginHTML, err := staticFS.ReadFile("static/login.html")
	if err != nil {
		t.Fatalf("read login.html: %v", err)
	}
	subFS, err := fs.Sub(staticFS, "static")
	if err != nil {
		t.Fatalf("sub staticFS: %v", err)
	}

	authMgr, err := NewAuthManager(AuthConfig{
		Username:     "admin",
		PasswordHash: hash,
		SessionTTL:   "1h",
	}, true, loginHTML)
	if err != nil {
		t.Fatalf("NewAuthManager error: %v", err)
	}

	srv := NewServer("127.0.0.1:0", "/nonexistent", "", false)
	srv.mu.Lock()
	srv.lastStats = StatsSummary{TotalFlows: 42, ParsedAt: time.Now()}
	srv.lastFlows = []Flow{{Protocol: "tcp", SrcIP: "192.168.1.10", DstIP: "1.1.1.1"}}
	srv.mu.Unlock()

	ts := httptest.NewTLSServer(buildHTTPHandler(srv, authMgr, subFS))
	defer ts.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	client := ts.Client()
	client.Jar = jar
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// 1. Unauthenticated /healthz returns 200 ok (and 503 when collector errored)
	resp, err := client.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for /healthz, got %d", resp.StatusCode)
	}

	// 1b. Unauthenticated / redirects to /login
	resp, err = client.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/login" {
		t.Fatalf("expected 302 -> /login, got %d (%s)", resp.StatusCode, resp.Header.Get("Location"))
	}

	// 2. Unauthenticated /api/stats returns 401
	resp, err = client.Get(ts.URL + "/api/stats")
	if err != nil {
		t.Fatalf("GET /api/stats: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/stats, got %d", resp.StatusCode)
	}

	// 3. GET /login returns 200
	resp, err = client.Get(ts.URL + "/login")
	if err != nil {
		t.Fatalf("GET /login: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for /login, got %d", resp.StatusCode)
	}

	// 4. Invalid login returns 401
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "wrong"})
	resp, err = client.Post(ts.URL+"/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatalf("POST /login invalid: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad password, got %d", resp.StatusCode)
	}

	// 5. Valid login sets HttpOnly + Secure cookie
	loginBody, _ = json.Marshal(map[string]string{"username": "admin", "password": "correct-horse-battery"})
	resp, err = client.Post(ts.URL+"/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatalf("POST /login valid: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid login, got %d", resp.StatusCode)
	}
	var sessionCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly || !sessionCookie.Secure {
		t.Fatalf("expected HttpOnly+Secure session cookie, got %+v", sessionCookie)
	}

	// 6. Authenticated /api/stats succeeds
	resp, err = client.Get(ts.URL + "/api/stats")
	if err != nil {
		t.Fatalf("GET /api/stats authed: %v", err)
	}
	var stats StatsSummary
	if err := json.NewDecoder(resp.Body).Decode(&stats); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || stats.TotalFlows != 42 {
		t.Fatalf("expected 200 and TotalFlows=42, got %d and %+v", resp.StatusCode, stats)
	}

	// 6b. Non-GET requests to the JSON API are rejected (not silently served).
	methReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/stats", nil)
	resp, err = client.Do(methReq)
	if err != nil {
		t.Fatalf("POST /api/stats: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /api/stats, got %d", resp.StatusCode)
	}

	// 7. Tampered cookie is rejected
	tamperReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/flows", nil)
	tamperReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionCookie.Value + "x"})
	noJarClient := ts.Client()
	resp, err = noJarClient.Do(tamperReq)
	if err != nil {
		t.Fatalf("tampered request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected tampered cookie to return 401, got %d", resp.StatusCode)
	}

	// 8. Logout clears session
	logoutReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/logout", nil)
	logoutReq.Header.Set("Accept", "application/json")
	resp, err = client.Do(logoutReq)
	if err != nil {
		t.Fatalf("POST /logout: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on logout, got %d", resp.StatusCode)
	}
	resp, err = client.Get(ts.URL + "/api/stats")
	if err != nil {
		t.Fatalf("GET /api/stats post-logout: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", resp.StatusCode)
	}

	// 8b. Unauthenticated /healthz reports 503 unavailable if lastErr is set
	srv.mu.Lock()
	srv.lastErr = fs.ErrNotExist
	srv.mu.Unlock()
	resp, err = client.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz unhealthy: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for unhealthy /healthz, got %d", resp.StatusCode)
	}

	// 9. Rate limiter triggers 429 after loginMaxFailures
	for i := 0; i < loginMaxFailures; i++ {
		badBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "nope"})
		resp, err = noJarClient.Post(ts.URL+"/login", "application/json", bytes.NewReader(badBody))
		if err != nil {
			t.Fatalf("rate limit attempt %d: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 on attempt %d, got %d", i, resp.StatusCode)
		}
	}
	badBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "nope"})
	resp, err = noJarClient.Post(ts.URL+"/login", "application/json", bytes.NewReader(badBody))
	if err != nil {
		t.Fatalf("rate limit excess attempt: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after %d failed attempts, got %d", loginMaxFailures, resp.StatusCode)
	}
}

func TestCombinedPEMCertAutoReload(t *testing.T) {
	dir := t.TempDir()
	pemPath := filepath.Join(dir, "server.pem")

	if err := os.WriteFile(pemPath, generateCombinedPEM(t, "cert-v1", 101), 0o600); err != nil {
		t.Fatalf("write initial pem: %v", err)
	}

	reloader, err := NewCertReloader(pemPath)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}
	reloader.StartWatcher(25 * time.Millisecond)
	defer reloader.Stop()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
		TLSConfig: reloader.TLSConfig(),
	}
	go func() {
		_ = srv.ServeTLS(ln, "", "")
	}()
	defer srv.Close()

	fetchSerial := func() *big.Int {
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatalf("tls.Dial: %v", err)
		}
		defer conn.Close()
		certs := conn.ConnectionState().PeerCertificates
		if len(certs) == 0 {
			t.Fatalf("no peer certificates returned")
		}
		return certs[0].SerialNumber
	}

	if got := fetchSerial(); got.Int64() != 101 {
		t.Fatalf("expected initial cert serial 101, got %d", got.Int64())
	}

	// Atomically replace the combined PEM file with serial 202 (ensure distinct mtime)
	tmpPath := filepath.Join(dir, "server.pem.tmp")
	if err := os.WriteFile(tmpPath, generateCombinedPEM(t, "cert-v2", 202), 0o600); err != nil {
		t.Fatalf("write new pem: %v", err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(tmpPath, future, future)
	if err := os.Rename(tmpPath, pemPath); err != nil {
		t.Fatalf("rename pem: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	var gotSerial int64
	for time.Now().Before(deadline) {
		gotSerial = fetchSerial().Int64()
		if gotSerial == 202 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if gotSerial != 202 {
		t.Fatalf("expected auto-reloaded cert serial 202, got %d", gotSerial)
	}

	// Corrupt the file on disk and ensure reload fails gracefully while keeping cert 202 active.
	if err := os.WriteFile(pemPath, []byte("not-a-valid-pem"), 0o600); err != nil {
		t.Fatalf("write corrupt pem: %v", err)
	}
	_ = os.Chtimes(pemPath, future.Add(2*time.Second), future.Add(2*time.Second))
	if _, err := reloader.ReloadIfChanged(); err == nil {
		t.Fatalf("expected error reloading corrupt pem")
	}
	if got := fetchSerial(); got.Int64() != 202 {
		t.Fatalf("expected last valid cert 202 to stay active on reload failure, got %d", got.Int64())
	}
}

func TestTrustProxyHeaders(t *testing.T) {
	base := AuthConfig{Username: "admin", Password: "pw", SessionTTL: "1h"}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.0.2.10:5555"
	req.Header.Set("X-Forwarded-For", "203.0.113.99, 192.0.2.1")
	req.Header.Set("X-Forwarded-Proto", "https")

	// Default: proxy headers are ignored; only RemoteAddr and TLS decide.
	def, err := NewAuthManager(base, false, []byte("login"))
	if err != nil {
		t.Fatalf("NewAuthManager default: %v", err)
	}
	if got := def.clientIP(req); got != "192.0.2.10" {
		t.Errorf("expected RemoteAddr IP when trust disabled, got %q", got)
	}
	if def.secureCookieFor(req) {
		t.Errorf("expected non-Secure cookie when trust disabled and no TLS")
	}

	// Enabled: honor the left-most X-Forwarded-For and X-Forwarded-Proto.
	trusted := base
	trusted.TrustProxyHeaders = true
	mgr, err := NewAuthManager(trusted, false, []byte("login"))
	if err != nil {
		t.Fatalf("NewAuthManager trusted: %v", err)
	}
	if got := mgr.clientIP(req); got != "203.0.113.99" {
		t.Errorf("expected left-most XFF IP, got %q", got)
	}
	if !mgr.secureCookieFor(req) {
		t.Errorf("expected Secure cookie for X-Forwarded-Proto: https")
	}
}
