package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func makeTestJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	clmBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal jwt claims: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(clmBytes) + ".fakesig"
}

func TestOIDCConfigValidation(t *testing.T) {
	base := OIDCConfig{
		Enabled:      true,
		Provider:     "google",
		ClientID:     "cid",
		ClientSecret: "csec",
		RedirectURL:  "https://router.example.com:8443/auth/oidc/callback",
	}

	// Fails closed without any allowlist.
	if _, err := NewOIDCProvider(base, &AuthManager{}); err == nil {
		t.Fatalf("expected error when no allowlist is configured")
	}

	// Fails on insecure http:// non-localhost redirect URL.
	badRedirect := base
	badRedirect.RedirectURL = "http://router.example.com:8443/auth/oidc/callback"
	badRedirect.AllowedEmails = []string{"user@example.com"}
	if _, err := NewOIDCProvider(badRedirect, &AuthManager{}); err == nil {
		t.Fatalf("expected error for non-localhost http redirect_url")
	}

	// OIDC-only AuthManager (no local password) succeeds when allowlist is set.
	validOIDC := base
	validOIDC.AllowedDomains = []string{"example.com"}
	mgr, err := NewAuthManager(AuthConfig{
		Username:   "admin",
		SessionTTL: "1h",
		OIDC:       validOIDC,
	}, true, []byte("login"))
	if err != nil {
		t.Fatalf("expected OIDC-only AuthManager to succeed, got: %v", err)
	}
	if !mgr.enabled || mgr.localEnabled || mgr.oidc == nil {
		t.Fatalf("unexpected AuthManager state: enabled=%v local=%v oidc=%v", mgr.enabled, mgr.localEnabled, mgr.oidc != nil)
	}
	if mgr.oidc.cfg.IssuerURL != "https://accounts.google.com" {
		t.Fatalf("expected google default issuer URL, got %q", mgr.oidc.cfg.IssuerURL)
	}
}

func TestOIDCEndToEndPKCEAndAuthorization(t *testing.T) {
	var providerSrv *httptest.Server
	var currentEmail string
	var currentVerified any
	var currentGroups []string
	var overrideNonce string
	userinfoSub := "user-123"

	var lastChallenge string
	var lastNonce string

	providerMux := http.NewServeMux()
	providerMux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(oidcDiscovery{
			Issuer:                providerSrv.URL,
			AuthorizationEndpoint: providerSrv.URL + "/authorize",
			TokenEndpoint:         providerSrv.URL + "/token",
			UserinfoEndpoint:      providerSrv.URL + "/userinfo",
		})
	})
	providerMux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse token form: %v", err)
			http.Error(w, "invalid_request", http.StatusBadRequest)
			return
		}
		verifier := r.FormValue("code_verifier")
		sum := sha256.Sum256([]byte(verifier))
		if gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:]); gotChallenge != lastChallenge {
			t.Errorf("PKCE code_verifier mismatch: got %s, want %s", gotChallenge, lastChallenge)
			http.Error(w, "invalid_grant", http.StatusBadRequest)
			return
		}
		if r.FormValue("client_id") != "test-client" || r.FormValue("client_secret") != "test-secret" {
			http.Error(w, "invalid_client", http.StatusUnauthorized)
			return
		}

		nonce := lastNonce
		if overrideNonce != "" {
			nonce = overrideNonce
		}
		idTok := makeTestJWT(t, map[string]any{
			"iss":   providerSrv.URL,
			"aud":   "test-client",
			"exp":   time.Now().Add(5 * time.Minute).Unix(),
			"nonce": nonce,
			"sub":   "user-123",
			"email": currentEmail,
		})
		_ = json.NewEncoder(w).Encode(oidcTokenResponse{
			AccessToken: "access-tok-123",
			IDToken:     idTok,
			TokenType:   "Bearer",
		})
	})
	providerMux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer access-tok-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(oidcUserInfo{
			Subject:       userinfoSub,
			Email:         currentEmail,
			EmailVerified: currentVerified,
			Groups:        currentGroups,
		})
	})

	providerSrv = httptest.NewTLSServer(providerMux)
	defer providerSrv.Close()

	loginHTML, err := staticFS.ReadFile("static/login.html")
	if err != nil {
		t.Fatalf("read login.html: %v", err)
	}
	subFS, err := fs.Sub(staticFS, "static")
	if err != nil {
		t.Fatalf("sub staticFS: %v", err)
	}

	var appSrv *httptest.Server
	authMgr, err := NewAuthManager(AuthConfig{
		Username:   "admin",
		SessionTTL: "1h",
		OIDC: OIDCConfig{
			Enabled:        true,
			Provider:       "okta",
			DisplayName:    "Okta",
			IssuerURL:      providerSrv.URL,
			ClientID:       "test-client",
			ClientSecret:   "test-secret",
			RedirectURL:    "https://127.0.0.1/auth/oidc/callback",
			AllowedEmails:  []string{"alice@example.com"},
			AllowedDomains: []string{"allowed-corp.com"},
			AllowedGroups:  []string{"net-admins"},
		},
	}, true, loginHTML)
	if err != nil {
		t.Fatalf("NewAuthManager: %v", err)
	}
	authMgr.oidc.httpClient = providerSrv.Client()

	srv := NewServer("127.0.0.1:0", "/nonexistent", "", false)
	srv.mu.Lock()
	srv.lastStats = StatsSummary{TotalFlows: 77}
	srv.mu.Unlock()

	appSrv = httptest.NewTLSServer(buildHTTPHandler(srv, authMgr, subFS))
	defer appSrv.Close()
	authMgr.oidc.cfg.RedirectURL = appSrv.URL + "/auth/oidc/callback"

	jar, _ := cookiejar.New(nil)
	client := appSrv.Client()
	client.Jar = jar
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// 1. /auth/config reports OIDC-only with Okta display name
	resp, err := client.Get(appSrv.URL + "/auth/config")
	if err != nil {
		t.Fatalf("GET /auth/config: %v", err)
	}
	var authCfg struct {
		LocalEnabled    bool   `json:"local_enabled"`
		OIDCEnabled     bool   `json:"oidc_enabled"`
		OIDCDisplayName string `json:"oidc_display_name"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&authCfg)
	resp.Body.Close()
	if authCfg.LocalEnabled || !authCfg.OIDCEnabled || authCfg.OIDCDisplayName != "Okta" {
		t.Fatalf("unexpected /auth/config response: %+v", authCfg)
	}

	startAndCallback := func() *http.Response {
		loginResp, err := client.Get(appSrv.URL + "/auth/oidc/login")
		if err != nil {
			t.Fatalf("GET /auth/oidc/login: %v", err)
		}
		loginResp.Body.Close()
		if loginResp.StatusCode != http.StatusFound {
			t.Fatalf("expected 302 from /auth/oidc/login, got %d", loginResp.StatusCode)
		}
		loc, err := url.Parse(loginResp.Header.Get("Location"))
		if err != nil {
			t.Fatalf("parse auth redirect: %v", err)
		}
		q := loc.Query()
		lastChallenge = q.Get("code_challenge")
		lastNonce = q.Get("nonce")
		if q.Get("code_challenge_method") != "S256" || lastChallenge == "" || lastNonce == "" {
			t.Fatalf("missing PKCE/nonce query params: %v", q)
		}
		cbURL := appSrv.URL + "/auth/oidc/callback?code=auth-code-1&state=" + url.QueryEscape(q.Get("state"))
		cbResp, err := client.Get(cbURL)
		if err != nil {
			t.Fatalf("GET callback: %v", err)
		}
		cbResp.Body.Close()
		return cbResp
	}

	// 2. Unverified email is rejected even if email matches allowlist
	currentEmail = "alice@example.com"
	currentVerified = false
	currentGroups = nil
	cbResp := startAndCallback()
	if cbResp.StatusCode != http.StatusFound || !strings.Contains(cbResp.Header.Get("Location"), "error=sso_unauthorized") {
		t.Fatalf("expected unverified email rejection, got %d (%s)", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}

	// 3. Unlisted verified email is rejected
	currentEmail = "stranger@gmail.com"
	currentVerified = true
	cbResp = startAndCallback()
	if cbResp.StatusCode != http.StatusFound || !strings.Contains(cbResp.Header.Get("Location"), "error=sso_unauthorized") {
		t.Fatalf("expected stranger rejection, got %d (%s)", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}

	// 4. Nonce mismatch in id_token is rejected
	currentEmail = "alice@example.com"
	currentVerified = true
	overrideNonce = "wrong-nonce"
	cbResp = startAndCallback()
	overrideNonce = ""
	if cbResp.StatusCode != http.StatusFound || !strings.Contains(cbResp.Header.Get("Location"), "error=sso_error") {
		t.Fatalf("expected nonce mismatch rejection, got %d (%s)", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}

	// 5. Verified user matching allowed_domains succeeds and can query /api/stats
	currentEmail = "bob@allowed-corp.com"
	currentVerified = true
	cbResp = startAndCallback()
	if cbResp.StatusCode != http.StatusSeeOther || cbResp.Header.Get("Location") != "/" {
		t.Fatalf("expected 303 -> / on valid OIDC login, got %d (%s)", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}

	statsResp, err := client.Get(appSrv.URL + "/api/stats")
	if err != nil {
		t.Fatalf("GET /api/stats after OIDC: %v", err)
	}
	var stats StatsSummary
	_ = json.NewDecoder(statsResp.Body).Decode(&stats)
	statsResp.Body.Close()
	if statsResp.StatusCode != http.StatusOK || stats.TotalFlows != 77 {
		t.Fatalf("expected 200 and TotalFlows=77 after OIDC login, got %d and %+v", statsResp.StatusCode, stats)
	}

	// 6. Group-authorized user succeeds even without email domain match
	jar2, _ := cookiejar.New(nil)
	client.Jar = jar2
	currentEmail = "ops@other.org"
	currentVerified = true
	currentGroups = []string{"net-admins"}
	cbResp = startAndCallback()
	if cbResp.StatusCode != http.StatusSeeOther || cbResp.Header.Get("Location") != "/" {
		t.Fatalf("expected group-authorized user to succeed, got %d (%s)", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}

	// 7. Userinfo whose sub is missing or differs from the id_token sub is rejected,
	// even for an otherwise-authorized user.
	for _, badSub := range []string{"", "someone-else"} {
		jar3, _ := cookiejar.New(nil)
		client.Jar = jar3
		userinfoSub = badSub
		cbResp = startAndCallback()
		if cbResp.StatusCode != http.StatusFound || !strings.Contains(cbResp.Header.Get("Location"), "error=sso_error") {
			t.Fatalf("expected userinfo sub %q to be rejected, got %d (%s)", badSub, cbResp.StatusCode, cbResp.Header.Get("Location"))
		}
		statsResp, err := client.Get(appSrv.URL + "/api/stats")
		if err != nil {
			t.Fatalf("GET /api/stats after rejected login: %v", err)
		}
		statsResp.Body.Close()
		if statsResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected no session after sub %q rejection, got %d", badSub, statsResp.StatusCode)
		}
	}
	userinfoSub = "user-123"
}

func TestOIDCIDTokenRequiredClaims(t *testing.T) {
	mgr, err := NewAuthManager(AuthConfig{
		Username:   "admin",
		SessionTTL: "1h",
		OIDC: OIDCConfig{
			Enabled:       true,
			IssuerURL:     "https://idp.example.com",
			ClientID:      "cid",
			ClientSecret:  "csec",
			RedirectURL:   "https://router.example.com/auth/oidc/callback",
			AllowedEmails: []string{"alice@example.com"},
		},
	}, true, []byte("login"))
	if err != nil {
		t.Fatalf("NewAuthManager: %v", err)
	}

	valid := func() map[string]any {
		return map[string]any{
			"iss":   "https://idp.example.com",
			"aud":   "cid",
			"exp":   time.Now().Add(5 * time.Minute).Unix(),
			"nonce": "n-1",
			"sub":   "user-123",
		}
	}
	if _, err := mgr.oidc.validateIDTokenClaims(makeTestJWT(t, valid()), "n-1"); err != nil {
		t.Fatalf("expected valid id_token to pass, got %v", err)
	}

	for name, mutate := range map[string]func(map[string]any){
		"missing exp": func(c map[string]any) { delete(c, "exp") },
		"expired":     func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
		"missing sub": func(c map[string]any) { delete(c, "sub") },
		"wrong aud":   func(c map[string]any) { c["aud"] = "another-client" },
		"wrong iss":   func(c map[string]any) { c["iss"] = "https://evil.example.com" },
	} {
		claims := valid()
		mutate(claims)
		if _, err := mgr.oidc.validateIDTokenClaims(makeTestJWT(t, claims), "n-1"); err == nil {
			t.Errorf("expected id_token with %s to be rejected", name)
		}
	}
}
