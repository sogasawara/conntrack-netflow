package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookieName  = "conntrack_session"
	minSessionSecret   = 32
	loginMaxBodyBytes  = 8192
	pbkdf2Iterations   = 310000
	pbkdf2SaltBytes    = 16
	pbkdf2KeyBytes     = 32
	loginMaxFailures   = 10
	loginFailureWindow = time.Minute
)

// HashPassword hashes a plaintext password with PBKDF2-HMAC-SHA256 using a random salt.
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("password cannot be empty")
	}
	salt := make([]byte, pbkdf2SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	dk, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iterations, pbkdf2KeyBytes)
	if err != nil {
		return "", fmt.Errorf("derive key: %w", err)
	}
	return fmt.Sprintf("$pbkdf2-sha256$i=%d$%s$%s",
		pbkdf2Iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// VerifyPasswordHash verifies password against a PHC-formatted PBKDF2-SHA256 hash string.
func VerifyPasswordHash(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	// Expected: ["", "pbkdf2-sha256", "i=<iters>", "<salt>", "<hash>"]
	if len(parts) != 5 || parts[1] != "pbkdf2-sha256" || !strings.HasPrefix(parts[2], "i=") {
		return false, errors.New("unsupported password hash format")
	}
	iters, err := strconv.Atoi(strings.TrimPrefix(parts[2], "i="))
	if err != nil || iters < 10000 {
		return false, errors.New("invalid pbkdf2 iteration count")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) == 0 {
		return false, errors.New("invalid pbkdf2 salt")
	}
	expectedDK, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(expectedDK) == 0 {
		return false, errors.New("invalid pbkdf2 digest")
	}

	actualDK, err := pbkdf2.Key(sha256.New, password, salt, iters, len(expectedDK))
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(actualDK, expectedDK) == 1, nil
}

// ReadPasswordFromInput reads a password from stdin. When stdin is a TTY,
// terminal echo is disabled via stty and confirmation is requested.
func ReadPasswordFromInput(in *os.File, out io.Writer) (string, error) {
	info, err := in.Stat()
	if err != nil {
		return "", err
	}
	isTTY := (info.Mode() & os.ModeCharDevice) != 0
	reader := bufio.NewReader(in)

	if !isTTY {
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		pw := strings.TrimRight(line, "\r\n")
		if pw == "" {
			return "", errors.New("password cannot be empty")
		}
		return pw, nil
	}

	readHidden := func(prompt string) (string, error) {
		fmt.Fprint(out, prompt)
		sttyOff := exec.Command("stty", "-echo")
		sttyOff.Stdin = in
		_ = sttyOff.Run()
		defer func() {
			sttyOn := exec.Command("stty", "echo")
			sttyOn.Stdin = in
			_ = sttyOn.Run()
			fmt.Fprintln(out)
		}()
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}

	pw1, err := readHidden("Enter password: ")
	if err != nil {
		return "", err
	}
	if pw1 == "" {
		return "", errors.New("password cannot be empty")
	}
	pw2, err := readHidden("Confirm password: ")
	if err != nil {
		return "", err
	}
	if pw1 != pw2 {
		return "", errors.New("passwords do not match")
	}
	return pw1, nil
}

type loginRateLimiter struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
	now      func() time.Time
}

func newLoginRateLimiter() *loginRateLimiter {
	return &loginRateLimiter{
		attempts: make(map[string][]time.Time),
		now:      time.Now,
	}
}

// allow reports whether ip may make another login attempt and, if so, counts
// that attempt against its window. The attempt is charged up front, under the
// lock, so a burst of concurrent requests cannot all pass the check before any
// of them has been recorded as a failure; a successful login calls reset.
func (l *loginRateLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	cutoff := now.Add(-loginFailureWindow)

	// Prune stale entries periodically to bound memory.
	if len(l.attempts) > 1024 {
		for k, timestamps := range l.attempts {
			kept := timestamps[:0]
			for _, ts := range timestamps {
				if ts.After(cutoff) {
					kept = append(kept, ts)
				}
			}
			if len(kept) == 0 {
				delete(l.attempts, k)
			} else {
				l.attempts[k] = kept
			}
		}
	}

	recent := l.attempts[ip][:0]
	for _, ts := range l.attempts[ip] {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	if len(recent) >= loginMaxFailures {
		l.attempts[ip] = recent
		return false
	}
	l.attempts[ip] = append(recent, now)
	return true
}

func (l *loginRateLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, ip)
}

// AuthManager handles credential verification, OIDC SSO, and signed HttpOnly session cookies.
type AuthManager struct {
	enabled           bool
	localEnabled      bool
	username          string
	passwordHash      string
	plainPassword     string
	sessionSecret     []byte
	sessionTTL        time.Duration
	secureCookie      bool
	trustProxyHeaders bool
	loginHTML         []byte
	limiter           *loginRateLimiter
	oidc              *OIDCProvider
	now               func() time.Time
}

// NewAuthManager initializes authentication for the web UI.
func NewAuthManager(cfg AuthConfig, tlsEnabled bool, loginHTML []byte) (*AuthManager, error) {
	localEnabled := cfg.PasswordHash != "" || cfg.Password != ""
	oidcEnabled := cfg.OIDC.Enabled

	if !localEnabled && !oidcEnabled {
		if !cfg.AllowInsecureNoAuth {
			return nil, errors.New("web UI authentication is required: set auth.password_hash (generate with -hash-password) or enable auth.oidc in config, or set auth.allow_insecure_no_auth=true to explicitly disable auth")
		}
		log.Printf("[WARN] Web UI authentication is DISABLED (allow_insecure_no_auth=true)")
		return &AuthManager{enabled: false, loginHTML: loginHTML}, nil
	}

	ttl, err := ParseDurationField("auth.session_ttl", cfg.SessionTTL)
	if err != nil {
		return nil, err
	}

	if cfg.PasswordHash != "" {
		if _, err := VerifyPasswordHash("probe", cfg.PasswordHash); err != nil {
			return nil, fmt.Errorf("invalid auth.password_hash: %w", err)
		}
		if cfg.Password != "" {
			log.Printf("[WARN] Both auth.password_hash and auth.password are set; using auth.password_hash")
		}
	} else if cfg.Password != "" {
		log.Printf("[WARN] Plaintext auth.password is configured; prefer auth.password_hash generated with -hash-password")
	}

	var secret []byte
	if cfg.SessionSecret != "" {
		// Signed cookies (including the pre-login OIDC transaction cookie) are
		// handed to unauthenticated clients, so a guessable secret can be
		// brute-forced offline and used to forge sessions.
		if len(cfg.SessionSecret) < minSessionSecret {
			return nil, fmt.Errorf("auth.session_secret must be at least %d characters (or omit it to generate a random one at startup)", minSessionSecret)
		}
		secret = []byte(cfg.SessionSecret)
	} else {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, fmt.Errorf("generate session secret: %w", err)
		}
	}

	mgr := &AuthManager{
		enabled:           true,
		localEnabled:      localEnabled,
		username:          cfg.Username,
		passwordHash:      cfg.PasswordHash,
		plainPassword:     cfg.Password,
		sessionSecret:     secret,
		sessionTTL:        ttl,
		secureCookie:      tlsEnabled,
		trustProxyHeaders: cfg.TrustProxyHeaders,
		loginHTML:         loginHTML,
		limiter:           newLoginRateLimiter(),
		now:               time.Now,
	}

	if oidcEnabled {
		oidcProv, err := NewOIDCProvider(cfg.OIDC, mgr)
		if err != nil {
			return nil, err
		}
		mgr.oidc = oidcProv
		log.Printf("[INFO] OIDC SSO enabled (provider=%s, issuer=%s)", oidcProv.cfg.Provider, oidcProv.cfg.IssuerURL)
	}

	return mgr, nil
}

func (a *AuthManager) verifyCredentials(username, password string) bool {
	if !a.localEnabled {
		return false
	}
	// Always run the password check, even for an unknown username, so response
	// time does not reveal whether the username was correct.
	userOK := subtle.ConstantTimeCompare([]byte(username), []byte(a.username)) == 1
	var passOK bool
	if a.passwordHash != "" {
		ok, err := VerifyPasswordHash(password, a.passwordHash)
		passOK = err == nil && ok
	} else {
		passOK = subtle.ConstantTimeCompare([]byte(password), []byte(a.plainPassword)) == 1
	}
	return userOK && passOK
}

func (a *AuthManager) signBlob(raw []byte) string {
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, a.sessionSecret)
	mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payload + "." + sig
}

func (a *AuthManager) verifyBlob(token string) ([]byte, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, false
	}
	payload, sigStr := parts[0], parts[1]

	mac := hmac.New(sha256.New, a.sessionSecret)
	mac.Write([]byte(payload))
	expectedSig := mac.Sum(nil)

	sig, err := base64.RawURLEncoding.DecodeString(sigStr)
	if err != nil || !hmac.Equal(sig, expectedSig) {
		return nil, false
	}

	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, false
	}
	return raw, true
}

func (a *AuthManager) signToken(username string, expiresAt time.Time) string {
	return a.signBlob([]byte(fmt.Sprintf("%s|%d", username, expiresAt.UnixNano())))
}

func (a *AuthManager) verifyToken(token string) bool {
	raw, ok := a.verifyBlob(token)
	if !ok {
		return false
	}
	sep := strings.LastIndexByte(string(raw), '|')
	if sep <= 0 {
		return false
	}
	user := string(raw[:sep])
	if user == "" {
		return false
	}
	expNano, err := strconv.ParseInt(string(raw[sep+1:]), 10, 64)
	if err != nil {
		return false
	}
	return a.now().Before(time.Unix(0, expNano))
}

func (a *AuthManager) isAuthenticated(r *http.Request) bool {
	if !a.enabled {
		return true
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false
	}
	return a.verifyToken(c.Value)
}

func (a *AuthManager) setSessionCookie(w http.ResponseWriter, r *http.Request) {
	a.setSessionCookieForUser(w, r, a.username)
}

func (a *AuthManager) setSessionCookieForUser(w http.ResponseWriter, r *http.Request, user string) {
	expires := a.now().Add(a.sessionTTL)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    a.signToken(user, expires),
		Path:     "/",
		Expires:  expires,
		MaxAge:   int(a.sessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   a.secureCookieFor(r),
	})
}

func (a *AuthManager) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   a.secureCookieFor(r),
	})
}

// clientIP returns the client address used for rate limiting. When
// trust_proxy_headers is enabled, the left-most X-Forwarded-For (or X-Real-IP)
// entry set by the fronting proxy is used; otherwise only RemoteAddr is trusted.
func (a *AuthManager) clientIP(r *http.Request) string {
	if a.trustProxyHeaders {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if first := strings.TrimSpace(strings.Split(xff, ",")[0]); first != "" {
				if ip := net.ParseIP(first); ip != nil {
					return ip.String()
				}
				return first
			}
		}
		if xr := strings.TrimSpace(r.Header.Get("X-Real-IP")); xr != "" {
			if ip := net.ParseIP(xr); ip != nil {
				return ip.String()
			}
			return xr
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// secureCookieFor reports whether session cookies should carry the Secure flag
// for this request. When trust_proxy_headers is enabled, an https
// X-Forwarded-Proto from the fronting proxy is honored.
func (a *AuthManager) secureCookieFor(r *http.Request) bool {
	if a.secureCookie || r.TLS != nil {
		return true
	}
	return a.trustProxyHeaders && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "same-origin")
}

// Middleware protects routes when authentication is enabled.
func (a *AuthManager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if !a.enabled {
			w.Header().Set("X-Auth-Enabled", "false")
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("X-Auth-Enabled", "true")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		if a.isAuthenticated(r) {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	})
}

// HandleLogin serves GET /login and authenticates POST /login.
func (a *AuthManager) HandleLogin(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if !a.enabled {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if a.isAuthenticated(r) {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(a.loginHTML)
	case http.MethodPost:
		if !a.localEnabled {
			writeLoginError(w, r, http.StatusForbidden, "Local password login is disabled; sign in with SSO.")
			return
		}
		ip := a.clientIP(r)
		if !a.limiter.allow(ip) {
			writeLoginError(w, r, http.StatusTooManyRequests, "Too many failed login attempts. Please wait a minute and try again.")
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, loginMaxBodyBytes)
		username, password, isJSON, err := parseLoginCredentials(r)
		if err != nil {
			writeLoginError(w, r, http.StatusBadRequest, "Invalid login request.")
			return
		}

		if !a.verifyCredentials(username, password) {
			log.Printf("[WARN] Failed login attempt for user %q from %s", username, ip)
			writeLoginError(w, r, http.StatusUnauthorized, "Invalid username or password.")
			return
		}

		a.limiter.reset(ip)
		a.setSessionCookie(w, r)
		if isJSON {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// HandleAuthConfig returns public login method metadata for the login UI.
func (a *AuthManager) HandleAuthConfig(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	resp := struct {
		LocalEnabled    bool   `json:"local_enabled"`
		OIDCEnabled     bool   `json:"oidc_enabled"`
		OIDCProvider    string `json:"oidc_provider,omitempty"`
		OIDCDisplayName string `json:"oidc_display_name,omitempty"`
	}{
		LocalEnabled: a.localEnabled,
		OIDCEnabled:  a.oidc != nil,
	}
	if a.oidc != nil {
		resp.OIDCProvider = a.oidc.cfg.Provider
		resp.OIDCDisplayName = a.oidc.cfg.DisplayName
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(resp)
}

// HandleLogout clears the session cookie on POST /logout.
func (a *AuthManager) HandleLogout(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.clearSessionCookie(w, r)
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func parseLoginCredentials(r *http.Request) (username, password string, isJSON bool, err error) {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			return "", "", true, err
		}
		return body.Username, body.Password, true, nil
	}
	if err := r.ParseForm(); err != nil {
		return "", "", false, err
	}
	return r.FormValue("username"), r.FormValue("password"), false, nil
}

func writeLoginError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") ||
		strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
		return
	}
	http.Error(w, msg, status)
}
