package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	oidcTxCookieName = "conntrack_oidc_tx"
	oidcTxTTL        = 10 * time.Minute
	oidcCacheTTL     = time.Hour
)

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

type oidcTxState struct {
	State        string `json:"s"`
	Nonce        string `json:"n"`
	CodeVerifier string `json:"v"`
	ExpiresUnix  int64  `json:"e"`
}

type oidcTokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
}

type oidcIDTokenClaims struct {
	Issuer        string   `json:"iss"`
	Audience      any      `json:"aud"`
	ExpiresUnix   int64    `json:"exp"`
	Nonce         string   `json:"nonce"`
	Subject       string   `json:"sub"`
	Email         string   `json:"email"`
	EmailVerified any      `json:"email_verified"`
	Groups        []string `json:"groups"`
}

type oidcUserInfo struct {
	Subject       string   `json:"sub"`
	Email         string   `json:"email"`
	EmailVerified any      `json:"email_verified"`
	Groups        []string `json:"groups"`
}

// OIDCProvider implements OpenID Connect Authorization Code + PKCE for Google, Okta, and generic OIDC.
type OIDCProvider struct {
	cfg        OIDCConfig
	auth       *AuthManager
	httpClient *http.Client

	allowedEmails  map[string]struct{}
	allowedDomains map[string]struct{}
	allowedGroups  map[string]struct{}

	discMu      sync.Mutex
	disc        *oidcDiscovery
	discFetched time.Time
}

// NewOIDCProvider validates OIDC configuration and creates an OIDCProvider.
func NewOIDCProvider(cfg OIDCConfig, auth *AuthManager) (*OIDCProvider, error) {
	normalizeOIDCConfig(&cfg)

	if cfg.IssuerURL == "" {
		return nil, errors.New("auth.oidc.issuer_url is required when OIDC is enabled")
	}
	if cfg.ClientID == "" {
		return nil, errors.New("auth.oidc.client_id is required when OIDC is enabled")
	}
	if cfg.ClientSecret == "" {
		return nil, errors.New("auth.oidc.client_secret is required when OIDC is enabled")
	}
	if cfg.RedirectURL == "" {
		return nil, errors.New("auth.oidc.redirect_url is required when OIDC is enabled")
	}
	if err := validateHTTPSOrLocalURL("auth.oidc.issuer_url", cfg.IssuerURL); err != nil {
		return nil, err
	}
	if err := validateHTTPSOrLocalURL("auth.oidc.redirect_url", cfg.RedirectURL); err != nil {
		return nil, err
	}
	if len(cfg.AllowedEmails) == 0 && len(cfg.AllowedDomains) == 0 && len(cfg.AllowedGroups) == 0 {
		return nil, errors.New("auth.oidc requires at least one entry in allowed_emails, allowed_domains, or allowed_groups")
	}

	emails := make(map[string]struct{}, len(cfg.AllowedEmails))
	for _, e := range cfg.AllowedEmails {
		if v := strings.ToLower(strings.TrimSpace(e)); v != "" {
			emails[v] = struct{}{}
		}
	}
	domains := make(map[string]struct{}, len(cfg.AllowedDomains))
	for _, d := range cfg.AllowedDomains {
		if v := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@")); v != "" {
			domains[v] = struct{}{}
		}
	}
	groups := make(map[string]struct{}, len(cfg.AllowedGroups))
	for _, g := range cfg.AllowedGroups {
		if v := strings.TrimSpace(g); v != "" {
			groups[v] = struct{}{}
		}
	}

	if len(emails) == 0 && len(domains) == 0 && len(groups) == 0 {
		return nil, errors.New("auth.oidc allowlists contain no non-empty entries")
	}

	return &OIDCProvider{
		cfg:            cfg,
		auth:           auth,
		httpClient:     &http.Client{Timeout: 10 * time.Second},
		allowedEmails:  emails,
		allowedDomains: domains,
		allowedGroups:  groups,
	}, nil
}

func validateHTTPSOrLocalURL(field, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("%s must be a valid URL, got %q", field, raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	host := u.Hostname()
	if u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1") {
		return nil
	}
	return fmt.Errorf("%s must use https:// (got %q)", field, raw)
}

func (o *OIDCProvider) getDiscovery(ctx context.Context) (*oidcDiscovery, error) {
	o.discMu.Lock()
	defer o.discMu.Unlock()

	if o.disc != nil && time.Since(o.discFetched) < oidcCacheTTL {
		return o.disc, nil
	}

	discURL := o.cfg.IssuerURL + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := o.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch oidc discovery: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc discovery returned HTTP %d", resp.StatusCode)
	}

	var disc oidcDiscovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&disc); err != nil {
		return nil, fmt.Errorf("decode oidc discovery: %w", err)
	}
	if strings.TrimRight(disc.Issuer, "/") != o.cfg.IssuerURL {
		return nil, fmt.Errorf("oidc discovery issuer mismatch: got %q, want %q", disc.Issuer, o.cfg.IssuerURL)
	}
	if disc.AuthorizationEndpoint == "" || disc.TokenEndpoint == "" || disc.UserinfoEndpoint == "" {
		return nil, errors.New("oidc discovery missing required endpoints")
	}

	o.disc = &disc
	o.discFetched = time.Now()
	return o.disc, nil
}

func randomURLToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// HandleLogin starts the OIDC Authorization Code + PKCE flow.
func (o *OIDCProvider) HandleLogin(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	disc, err := o.getDiscovery(r.Context())
	if err != nil {
		log.Printf("[WARN] OIDC discovery failed: %v", err)
		redirectLoginError(w, r, "sso_unavailable")
		return
	}

	state, err := randomURLToken(32)
	if err != nil {
		redirectLoginError(w, r, "sso_error")
		return
	}
	nonce, err := randomURLToken(32)
	if err != nil {
		redirectLoginError(w, r, "sso_error")
		return
	}
	verifier, err := randomURLToken(32)
	if err != nil {
		redirectLoginError(w, r, "sso_error")
		return
	}

	tx := oidcTxState{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
		ExpiresUnix:  o.auth.now().Add(oidcTxTTL).Unix(),
	}
	txJSON, err := json.Marshal(tx)
	if err != nil {
		redirectLoginError(w, r, "sso_error")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     oidcTxCookieName,
		Value:    o.auth.signBlob(txJSON),
		Path:     "/auth/oidc/",
		MaxAge:   int(oidcTxTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   o.auth.secureCookieFor(r),
	})

	authURL, err := url.Parse(disc.AuthorizationEndpoint)
	if err != nil {
		redirectLoginError(w, r, "sso_unavailable")
		return
	}
	q := authURL.Query()
	q.Set("client_id", o.cfg.ClientID)
	q.Set("redirect_uri", o.cfg.RedirectURL)
	q.Set("response_type", "code")
	q.Set("scope", strings.Join(o.cfg.Scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", pkceS256(verifier))
	q.Set("code_challenge_method", "S256")
	authURL.RawQuery = q.Encode()

	http.Redirect(w, r, authURL.String(), http.StatusFound)
}

// HandleCallback validates state/nonce/PKCE, fetches userinfo, enforces allowlists, and mints a session.
func (o *OIDCProvider) HandleCallback(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Always clear the one-time transaction cookie.
	http.SetCookie(w, &http.Cookie{
		Name:     oidcTxCookieName,
		Value:    "",
		Path:     "/auth/oidc/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   o.auth.secureCookieFor(r),
	})

	if providerErr := r.URL.Query().Get("error"); providerErr != "" {
		log.Printf("[WARN] OIDC provider returned error: %s (%s)", providerErr, r.URL.Query().Get("error_description"))
		redirectLoginError(w, r, "sso_denied")
		return
	}

	txCookie, err := r.Cookie(oidcTxCookieName)
	if err != nil {
		redirectLoginError(w, r, "sso_state")
		return
	}
	txRaw, ok := o.auth.verifyBlob(txCookie.Value)
	if !ok {
		redirectLoginError(w, r, "sso_state")
		return
	}

	var tx oidcTxState
	if err := json.Unmarshal(txRaw, &tx); err != nil || o.auth.now().Unix() > tx.ExpiresUnix {
		redirectLoginError(w, r, "sso_state")
		return
	}

	gotState := r.URL.Query().Get("state")
	if subtle.ConstantTimeCompare([]byte(gotState), []byte(tx.State)) != 1 {
		redirectLoginError(w, r, "sso_state")
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		redirectLoginError(w, r, "sso_error")
		return
	}

	disc, err := o.getDiscovery(r.Context())
	if err != nil {
		log.Printf("[WARN] OIDC discovery failed on callback: %v", err)
		redirectLoginError(w, r, "sso_unavailable")
		return
	}

	tok, err := o.exchangeCode(r.Context(), disc.TokenEndpoint, code, tx.CodeVerifier)
	if err != nil {
		log.Printf("[WARN] OIDC code exchange failed: %v", err)
		redirectLoginError(w, r, "sso_error")
		return
	}

	claims, err := o.validateIDTokenClaims(tok.IDToken, tx.Nonce)
	if err != nil {
		log.Printf("[WARN] OIDC id_token validation failed: %v", err)
		redirectLoginError(w, r, "sso_error")
		return
	}

	info, err := o.fetchUserInfo(r.Context(), disc.UserinfoEndpoint, tok.AccessToken)
	if err != nil {
		log.Printf("[WARN] OIDC userinfo fetch failed: %v", err)
		redirectLoginError(w, r, "sso_error")
		return
	}

	// OIDC Core 5.3.2: the userinfo "sub" MUST exactly match the id_token
	// "sub", otherwise the userinfo claims must not be used. A missing value
	// is a mismatch, not a pass.
	if info.Subject != claims.Subject {
		log.Printf("[WARN] OIDC subject mismatch between id_token (%q) and userinfo (%q)", claims.Subject, info.Subject)
		redirectLoginError(w, r, "sso_error")
		return
	}

	// Take email and email_verified from the same document so a verified flag
	// issued for one address can never vouch for a different one.
	email, verifiedClaim := strings.TrimSpace(info.Email), info.EmailVerified
	if email == "" {
		email, verifiedClaim = strings.TrimSpace(claims.Email), claims.EmailVerified
	} else if verifiedClaim == nil && strings.EqualFold(email, strings.TrimSpace(claims.Email)) {
		verifiedClaim = claims.EmailVerified
	}
	verified := parseBoolClaim(verifiedClaim)
	groups := info.Groups
	if len(groups) == 0 {
		groups = claims.Groups
	}

	if !o.isAuthorized(email, verified, groups) {
		log.Printf("[WARN] OIDC user %q (verified=%v, sub=%q) denied by allowlist", email, verified, info.Subject)
		redirectLoginError(w, r, "sso_unauthorized")
		return
	}

	identity := email
	if identity == "" {
		identity = claims.Subject
	}
	o.auth.setSessionCookieForUser(w, r, identity)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (o *OIDCProvider) exchangeCode(ctx context.Context, tokenEndpoint, code, verifier string) (*oidcTokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", o.cfg.RedirectURL)
	form.Set("client_id", o.cfg.ClientID)
	form.Set("client_secret", o.cfg.ClientSecret)
	form.Set("code_verifier", verifier)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := o.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token endpoint returned HTTP %d", resp.StatusCode)
	}

	var tok oidcTokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil {
		return nil, err
	}
	if tok.AccessToken == "" {
		return nil, errors.New("token response missing access_token")
	}
	if tok.IDToken == "" {
		return nil, errors.New("token response missing id_token")
	}
	return &tok, nil
}

func (o *OIDCProvider) validateIDTokenClaims(idToken, expectedNonce string) (*oidcIDTokenClaims, error) {
	// The JWT signature is intentionally not verified here: this token is
	// received directly from the token endpoint over the TLS back-channel
	// (OIDC Core 3.1.3.7 permits relying on TLS server validation in that
	// case), and the caller additionally requires the /userinfo "sub" claim
	// to match these claims before minting a session.
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed id_token JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode id_token payload: %w", err)
	}

	var claims oidcIDTokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("parse id_token claims: %w", err)
	}

	if strings.TrimRight(claims.Issuer, "/") != o.cfg.IssuerURL {
		return nil, fmt.Errorf("id_token issuer mismatch: %q", claims.Issuer)
	}
	if !audienceContains(claims.Audience, o.cfg.ClientID) {
		return nil, errors.New("id_token audience mismatch")
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
		return nil, errors.New("id_token nonce mismatch")
	}
	if claims.ExpiresUnix <= 0 {
		return nil, errors.New("id_token missing exp")
	}
	if o.auth.now().Unix() > claims.ExpiresUnix+60 {
		return nil, errors.New("id_token expired")
	}
	if claims.Subject == "" {
		return nil, errors.New("id_token missing sub")
	}
	return &claims, nil
}

func (o *OIDCProvider) fetchUserInfo(ctx context.Context, userinfoEndpoint, accessToken string) (*oidcUserInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, userinfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := o.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo endpoint returned HTTP %d", resp.StatusCode)
	}

	var info oidcUserInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info); err != nil {
		return nil, err
	}
	return &info, nil
}

func (o *OIDCProvider) isAuthorized(email string, emailVerified bool, groups []string) bool {
	emailLower := strings.ToLower(strings.TrimSpace(email))

	if len(o.allowedEmails) > 0 && emailVerified && emailLower != "" {
		if _, ok := o.allowedEmails[emailLower]; ok {
			return true
		}
	}

	if len(o.allowedDomains) > 0 && emailVerified {
		if at := strings.LastIndexByte(emailLower, '@'); at > 0 && at+1 < len(emailLower) {
			domain := emailLower[at+1:]
			if _, ok := o.allowedDomains[domain]; ok {
				return true
			}
		}
	}

	if len(o.allowedGroups) > 0 {
		for _, g := range groups {
			if _, ok := o.allowedGroups[g]; ok {
				return true
			}
		}
	}

	return false
}

func audienceContains(aud any, clientID string) bool {
	switch v := aud.(type) {
	case string:
		return v == clientID
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == clientID {
				return true
			}
		}
	}
	return false
}

func parseBoolClaim(v any) bool {
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return strings.EqualFold(b, "true")
	}
	return false
}

func redirectLoginError(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/login?error="+url.QueryEscape(code), http.StatusFound)
}
