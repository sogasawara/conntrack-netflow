# Conntrack Dashboard & IPFIX Exporter

A lightweight, zero-dependency Go daemon that reads Linux Netfilter connection tracking state directly from `/proc/net/nf_conntrack` and provides:

1. **Live Web Dashboard (Disabled by Default)** — embedded single-page UI with 60s auto-refresh, SNAT/DNAT flow correlation, hardware offload (`[HW_OFFLOAD]` / `[OFFLOAD]`) visibility, RFC 5952 compressed IPv6 rendering, interface badge mapping, clickable IP/port drill-down modals, signed `HttpOnly` session authentication (local password and/or Google/Okta/OIDC SSO), and hot-reloading TLS.
2. **IPFIX (NetFlow v10) UDP Exporter** — streams IPv4 (Template 256) and IPv6 (Template 257) connection deltas with pre/post-NAT translation tuples (`postNATSourceIPv4Address`, `postNATDestinationIPv4Address`, `postNAPTSourceTransportPort`, `postNAPTDestinationTransportPort`, and IPv6 equivalents) and millisecond timestamps to collectors such as `nfcapd`.

## Building

Requires Go 1.24+ (standard library only, `CGO_ENABLED=0`).

```bash
# Local build
make build

# Cross-compile static ARM64 binary
make build-arm64
```

## Configuration & Security

By default, the **web UI is disabled** (`listen` is empty) so running the binary without configuration acts as a headless collector/IPFIX exporter.

When the web UI is enabled, authentication is **required** (fail-closed) via local credentials, OIDC SSO, or both, unless `auth.allow_insecure_no_auth` is explicitly set to `true`. Credentials and TLS paths live in `/etc/conntrack-dashboard/config.json` (see [`config.example.json`](config.example.json)) so passwords never appear on the command line.

### 1. Generate a Local Password Hash (Optional if using OIDC-only)

```bash
./conntrack-dashboard -hash-password
```

This outputs a PBKDF2-SHA256 hash (`$pbkdf2-sha256$...`) to paste into `auth.password_hash`. Keeping a local password alongside OIDC gives you a break-glass login if WAN/DNS is down.

### 2. Prepare a Combined HAProxy-style TLS PEM (Recommended)

Combine your certificate chain and private key into a single `.pem` file (leaf certificate first, followed by intermediates and private key):

```bash
sudo mkdir -p /etc/conntrack-dashboard
sudo sh -c 'cat /etc/letsencrypt/live/router.example.com/fullchain.pem /etc/letsencrypt/live/router.example.com/privkey.pem > /etc/conntrack-dashboard/server.pem'
sudo chmod 600 /etc/conntrack-dashboard/server.pem
```

The daemon polls `tls_cert` on disk every `tls_reload_interval` (default `30s`) and also reloads immediately on `SIGHUP` (`systemctl reload conntrack-dashboard`). If a partial/invalid file is observed during renewal, the daemon keeps serving the last valid certificate.

### 3. Create `/etc/conntrack-dashboard/config.json`

```bash
sudo cp config.example.json /etc/conntrack-dashboard/config.json
sudo chmod 600 /etc/conntrack-dashboard/config.json
# Edit listen, tls_cert, and auth settings
```

Unknown keys in `config.json` are rejected at startup, so a misspelled setting fails loudly instead of being silently ignored. `auth.session_secret` is optional: when omitted, a random secret is generated at each start (existing sessions are invalidated on restart); if you set one, it must be at least 32 characters.

### Reverse Proxy Deployments

By default the daemon trusts only the TCP peer address: the login rate limiter keys on `RemoteAddr`, and session/OIDC cookies get the `Secure` flag only when the daemon itself serves TLS (`tls_cert`). If you run the dashboard behind a TLS-terminating reverse proxy, set `auth.trust_proxy_headers: true` so the daemon honors `X-Forwarded-For` (for rate limiting) and `X-Forwarded-Proto: https` (for `Secure` cookies).

> ⚠️ Only enable `trust_proxy_headers` when the dashboard is reachable **exclusively** through the trusted proxy. If clients can reach the daemon directly, they can spoof `X-Forwarded-For` to evade login rate limiting.

## SSO Setup (Google OAuth & Okta / OIDC)

`auth.oidc` implements OpenID Connect Authorization Code Flow + PKCE (`S256`) using discovery (`/.well-known/openid-configuration`), `id_token` claim checks (`iss`, `aud`, `nonce`, `exp`), and `/userinfo` verification over HTTPS.

### Requirements

1. **HTTPS `redirect_url`**: Both Google and Okta require `https://` redirect URLs for non-localhost hosts (configure `tls_cert` or terminate TLS in front of the dashboard).
2. **Outbound HTTPS from the host**: The `conntrack-dashboard` process must be able to make outbound HTTPS requests to the identity provider's discovery, token, and userinfo endpoints during sign-in.
3. **Authorization allowlist (required)**: At least one of `allowed_emails`, `allowed_domains`, or `allowed_groups` must be non-empty. **Do not skip this** — without an allowlist, any authenticated account at the provider (such as any `@gmail.com` user) would be able to log in, so the server fails closed if all allowlists are empty.

### Google OAuth Setup

1. Open [Google Cloud Console → APIs & Services → Credentials](https://console.cloud.google.com/apis/credentials) and configure the **OAuth consent screen**.
2. Create an **OAuth client ID** of type **Web application**.
3. Under **Authorized redirect URIs**, add:
   `https://<your-host>:<port>/auth/oidc/callback`
4. Add the `oidc` block to `/etc/conntrack-dashboard/config.json`:

```json
"oidc": {
  "enabled": true,
  "provider": "google",
  "issuer_url": "https://accounts.google.com",
  "client_id": "YOUR_GOOGLE_CLIENT_ID.apps.googleusercontent.com",
  "client_secret": "YOUR_GOOGLE_CLIENT_SECRET",
  "redirect_url": "https://router.example.com:8443/auth/oidc/callback",
  "allowed_emails": ["you@gmail.com"]
}
```

For Google Workspace organizations, you can use `"allowed_domains": ["yourcompany.com"]` instead of (or in addition to) `allowed_emails` — `email_verified: true` is enforced automatically.

### Okta Setup

1. In the **Okta Admin Console**, go to **Applications → Applications → Create App Integration**.
2. Choose **OIDC - OpenID Connect** and **Web Application**.
3. Set **Sign-in redirect URIs** to:
   `https://<your-host>:<port>/auth/oidc/callback`
4. Assign the desired users or groups to the application in Okta.
5. Add the `oidc` block to `/etc/conntrack-dashboard/config.json`:

```json
"oidc": {
  "enabled": true,
  "provider": "okta",
  "display_name": "Okta",
  "issuer_url": "https://your-org.okta.com/oauth2/default",
  "client_id": "YOUR_OKTA_CLIENT_ID",
  "client_secret": "YOUR_OKTA_CLIENT_SECRET",
  "redirect_url": "https://router.example.com:8443/auth/oidc/callback",
  "allowed_emails": ["you@yourcompany.com"],
  "allowed_domains": [],
  "allowed_groups": []
}
```

- If using `allowed_groups` with Okta, include `"groups"` in `"scopes"` (e.g. `["openid", "email", "profile", "groups"]`) and configure a `groups` claim on your Okta Authorization Server (ID token or UserInfo).
- Any other OIDC-compliant provider (Authentik, Keycloak, Entra ID, etc.) works the same way by setting `"provider": "oidc"`, `"display_name"`, and `"issuer_url"`.

## Usage

```bash
# Headless IPFIX exporter only (web UI disabled by default)
./conntrack-dashboard -netflow-target 192.168.1.10:9995

# Run using /etc/conntrack-dashboard/config.json (or a custom path)
./conntrack-dashboard -config /etc/conntrack-dashboard/config.json
```

### Flags

Explicit CLI flags override values loaded from the JSON config file.

| Flag | Default | Description |
| --- | --- | --- |
| `-config` | `/etc/conntrack-dashboard/config.json` | Path to JSON config file (optional if default path does not exist) |
| `-hash-password` | `false` | Prompt/read password from stdin, print PBKDF2-SHA256 hash, and exit |
| `-listen` | `""` | `address:port` for the HTTP/HTTPS server (empty disables web UI) |
| `-no-http` | `false` | Force headless IPFIX exporter only even if `listen` is set in config |
| `-tls-cert` | `""` | Path to combined HAProxy-style PEM file (cert chain + private key) |
| `-tls-reload-interval` | `30s` | How often to poll `tls-cert` for changes on disk |
| `-auth-user` | `""` | Override `auth.username` from config |
| `-interval` | `5s` | Polling and IPFIX export interval |
| `-proc` | `/proc/net/nf_conntrack` | Path to Netfilter conntrack proc entry |
| `-netflow-target` | `""` | Optional IPFIX/NetFlow UDP collector (`host:port`) |

## Systemd Deployment

Create `/etc/conntrack-dashboard/config.json` on your target host, then deploy via SSH:

```bash
make deploy ROUTER_HOST=root@your-router
```

## Packages (`.deb` / `.rpm`)

Prebuilt `.deb` and `.rpm` packages (`amd64`/`x86_64` and `arm64`/`aarch64`) are published on tagged GitHub releases, or you can build them locally with `nfpm`:

```bash
make package VERSION=0.1.0
# Outputs dist/conntrack-dashboard_*.deb and dist/conntrack-dashboard-*.rpm
```

Install on Debian/Ubuntu or RHEL/Fedora/Alma:

```bash
sudo apt install ./dist/conntrack-dashboard_0.1.0_arm64.deb
# or:
sudo dnf install ./dist/conntrack-dashboard-0.1.0-1.x86_64.rpm
```

## Testing

```bash
go test -v ./...
```

## License

Licensed under the [MIT License](LICENSE). Provided as-is without warranty.
