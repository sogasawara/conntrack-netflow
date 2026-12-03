package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"
)

const DefaultConfigPath = "/etc/conntrack-dashboard/config.json"

// OIDCConfig configures OpenID Connect / OAuth2 SSO (Google, Okta, or generic OIDC).
type OIDCConfig struct {
	Enabled        bool     `json:"enabled"`
	Provider       string   `json:"provider"`
	DisplayName    string   `json:"display_name"`
	IssuerURL      string   `json:"issuer_url"`
	ClientID       string   `json:"client_id"`
	ClientSecret   string   `json:"client_secret"`
	RedirectURL    string   `json:"redirect_url"`
	Scopes         []string `json:"scopes"`
	AllowedEmails  []string `json:"allowed_emails"`
	AllowedDomains []string `json:"allowed_domains"`
	AllowedGroups  []string `json:"allowed_groups"`
}

// AuthConfig configures web UI authentication and session behavior.
type AuthConfig struct {
	Username            string     `json:"username"`
	PasswordHash        string     `json:"password_hash"`
	Password            string     `json:"password,omitempty"`
	SessionSecret       string     `json:"session_secret,omitempty"`
	SessionTTL          string     `json:"session_ttl"`
	AllowInsecureNoAuth bool       `json:"allow_insecure_no_auth"`
	TrustProxyHeaders   bool       `json:"trust_proxy_headers"`
	OIDC                OIDCConfig `json:"oidc"`
}

// Config holds daemon settings loaded from JSON and/or CLI flags.
type Config struct {
	Listen            string     `json:"listen"`
	NoHTTP            bool       `json:"no_http"`
	Interval          string     `json:"interval"`
	Proc              string     `json:"proc"`
	NetflowTarget     string     `json:"netflow_target"`
	TLSCert           string     `json:"tls_cert"`
	TLSReloadInterval string     `json:"tls_reload_interval"`
	Auth              AuthConfig `json:"auth"`
}

// DefaultConfig returns safe defaults with the web UI disabled.
func DefaultConfig() Config {
	return Config{
		Listen:            "",
		NoHTTP:            false,
		Interval:          "5s",
		Proc:              "/proc/net/nf_conntrack",
		NetflowTarget:     "",
		TLSCert:           "",
		TLSReloadInterval: "30s",
		Auth: AuthConfig{
			Username:   "admin",
			SessionTTL: "24h",
		},
	}
}

// LoadConfig loads configuration from path. If explicit is false and the file
// does not exist, DefaultConfig is returned without error.
func LoadConfig(path string, explicit bool) (Config, error) {
	cfg := DefaultConfig()
	if path == "" {
		return cfg, nil
	}

	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !explicit {
			return cfg, nil
		}
		return cfg, fmt.Errorf("stat config %s: %w", path, err)
	}

	if info.Mode().Perm()&0o077 != 0 {
		log.Printf("[WARN] Config file %s has permissive mode %04o; consider chmod 600 to protect credentials", path, info.Mode().Perm())
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}

	// Reject unknown keys: a typo in a security-relevant field (e.g. "tls_cert"
	// or an allowlist) should stop startup rather than be silently ignored.
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}

	// Fill empty string defaults if omitted in JSON
	def := DefaultConfig()
	if cfg.Interval == "" {
		cfg.Interval = def.Interval
	}
	if cfg.Proc == "" {
		cfg.Proc = def.Proc
	}
	if cfg.TLSReloadInterval == "" {
		cfg.TLSReloadInterval = def.TLSReloadInterval
	}
	if cfg.Auth.Username == "" {
		cfg.Auth.Username = def.Auth.Username
	}
	if cfg.Auth.SessionTTL == "" {
		cfg.Auth.SessionTTL = def.Auth.SessionTTL
	}
	normalizeOIDCConfig(&cfg.Auth.OIDC)

	return cfg, nil
}

func normalizeOIDCConfig(c *OIDCConfig) {
	c.Provider = strings.ToLower(strings.TrimSpace(c.Provider))
	if c.Provider == "" && strings.Contains(strings.ToLower(c.IssuerURL), "accounts.google.com") {
		c.Provider = "google"
	} else if c.Provider == "" && strings.Contains(strings.ToLower(c.IssuerURL), "okta.") {
		c.Provider = "okta"
	} else if c.Provider == "" {
		c.Provider = "oidc"
	}

	if c.Provider == "google" && c.IssuerURL == "" {
		c.IssuerURL = "https://accounts.google.com"
	}
	c.IssuerURL = strings.TrimRight(strings.TrimSpace(c.IssuerURL), "/")

	if c.DisplayName == "" {
		switch c.Provider {
		case "google":
			c.DisplayName = "Google"
		case "okta":
			c.DisplayName = "Okta"
		default:
			c.DisplayName = "SSO"
		}
	}
	if len(c.Scopes) == 0 {
		c.Scopes = []string{"openid", "email", "profile"}
	}
}

// ParseDurationField parses a positive duration string and returns an error with field context.
func ParseDurationField(field, val string) (time.Duration, error) {
	d, err := time.ParseDuration(val)
	if err != nil {
		return 0, fmt.Errorf("invalid %s duration %q: %w", field, val, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s duration must be positive, got %s", field, val)
	}
	return d, nil
}
