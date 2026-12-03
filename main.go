package main

import (
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed static/*
var staticFS embed.FS

type Server struct {
	listenAddr    string
	headless      bool
	collector     *ConntrackCollector
	ipfixExporter *IPFIXExporter

	mu        sync.RWMutex
	lastStats StatsSummary
	lastFlows []Flow
	lastErr   error
}

func NewServer(listenAddr, procPath, netflowTarget string, headless bool) *Server {
	srv := &Server{
		listenAddr: listenAddr,
		headless:   headless,
		collector:  NewConntrackCollector(procPath, headless),
	}

	if netflowTarget != "" {
		exporter, err := NewIPFIXExporter(netflowTarget)
		if err != nil {
			log.Printf("[WARN] Failed to initialize IPFIX exporter to %s: %v", netflowTarget, err)
		} else {
			srv.ipfixExporter = exporter
			log.Printf("[INFO] IPFIX NetFlow exporter initialized -> %s", netflowTarget)
		}
	}

	return srv
}

func (s *Server) updateCache() {
	start := time.Now()
	flows, err := s.collector.ReadFlows()
	duration := time.Since(start)

	if err != nil {
		if !s.headless {
			s.mu.Lock()
			s.lastErr = err
			s.mu.Unlock()
		}
		log.Printf("[WARN] Failed to read conntrack flows: %v", err)
		return
	}

	if !s.headless {
		stats := AggregateStats(flows, duration)
		s.mu.Lock()
		s.lastErr = nil
		s.lastFlows = flows
		s.lastStats = stats
		s.mu.Unlock()
	}

	// Stream IPFIX (NetFlow v10) packets to nfcapd asynchronously
	if s.ipfixExporter != nil {
		flowsCopy := make([]Flow, len(flows))
		copy(flowsCopy, flows)
		go func(batch []Flow) {
			if err := s.ipfixExporter.SendFlows(batch); err != nil {
				log.Printf("[WARN] Failed to export IPFIX to %s: %v", s.ipfixExporter.targetAddr, err)
			}
		}(flowsCopy)
	}
}

func (s *Server) startBackgroundCollector(interval time.Duration) {
	s.updateCache()
	ticker := time.NewTicker(interval)
	go func() {
		for range ticker.C {
			s.updateCache()
		}
	}()
}

func (s *Server) handleAPIStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	stats := s.lastStats
	err := s.lastErr
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")

	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	json.NewEncoder(w).Encode(stats)
}

func (s *Server) handleAPIFlows(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	flows := s.lastFlows
	err := s.lastErr
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")

	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	query := strings.ToLower(r.URL.Query().Get("search"))
	ipFilter := strings.TrimSpace(r.URL.Query().Get("ip"))
	portFilterStr := strings.TrimSpace(r.URL.Query().Get("port"))
	protoFilter := strings.ToLower(r.URL.Query().Get("proto"))
	stateFilter := strings.ToUpper(r.URL.Query().Get("state"))
	directionFilter := strings.ToLower(r.URL.Query().Get("direction"))
	offloadFilter := strings.ToLower(r.URL.Query().Get("offload"))
	limitStr := r.URL.Query().Get("limit")

	limit := 100
	if limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
			limit = l
		}
	}

	portFilter := 0
	if portFilterStr != "" {
		portFilter, _ = strconv.Atoi(portFilterStr)
	}

	// Size for the page being returned, not the whole conntrack table, which
	// can hold hundreds of thousands of entries on a busy router.
	filtered := make([]Flow, 0, min(limit, len(flows)))
	for _, f := range flows {
		if protoFilter != "" && strings.ToLower(f.Protocol) != protoFilter {
			continue
		}
		if stateFilter != "" && strings.ToUpper(f.State) != stateFilter {
			continue
		}
		if directionFilter != "" && f.Direction != directionFilter {
			continue
		}
		if offloadFilter == "true" && !f.IsHWOffloaded {
			continue
		}

		if ipFilter != "" {
			matchIP := f.SrcIP == ipFilter || f.DstIP == ipFilter || f.ReplySrcIP == ipFilter || f.ReplyDstIP == ipFilter || f.TranslatedIP == ipFilter
			if !matchIP {
				continue
			}
		}

		if portFilter > 0 {
			matchPort := f.SrcPort == portFilter || f.DstPort == portFilter || f.ReplySrcPort == portFilter || f.ReplyDstPort == portFilter || f.TranslatedPort == portFilter
			if !matchPort {
				continue
			}
		}

		if query != "" {
			match := strings.Contains(f.SrcIP, query) ||
				strings.Contains(f.DstIP, query) ||
				strings.Contains(f.ReplySrcIP, query) ||
				strings.Contains(f.ReplyDstIP, query) ||
				strconv.Itoa(f.SrcPort) == query ||
				strconv.Itoa(f.DstPort) == query ||
				strings.Contains(strings.ToLower(f.NATType), query)
			if !match {
				continue
			}
		}

		filtered = append(filtered, f)
		if len(filtered) >= limit {
			break
		}
	}

	json.NewEncoder(w).Encode(filtered)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s.mu.RLock()
	err := s.lastErr
	parsedAt := s.lastStats.ParsedAt
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if err != nil || parsedAt.IsZero() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("unavailable\n"))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func buildHTTPHandler(server *Server, authMgr *AuthManager, staticSubFS fs.FS) http.Handler {
	protectedMux := http.NewServeMux()
	protectedMux.HandleFunc("/api/stats", server.handleAPIStats)
	protectedMux.HandleFunc("/api/flows", server.handleAPIFlows)
	protectedMux.Handle("/", http.FileServer(http.FS(staticSubFS)))

	rootMux := http.NewServeMux()
	rootMux.HandleFunc("/healthz", server.handleHealthz)
	rootMux.HandleFunc("/login", authMgr.HandleLogin)
	rootMux.HandleFunc("/logout", authMgr.HandleLogout)
	rootMux.HandleFunc("/auth/config", authMgr.HandleAuthConfig)
	if authMgr.oidc != nil {
		rootMux.HandleFunc("/auth/oidc/login", authMgr.oidc.HandleLogin)
		rootMux.HandleFunc("/auth/oidc/callback", authMgr.oidc.HandleCallback)
	}
	rootMux.Handle("/", authMgr.Middleware(protectedMux))
	return rootMux
}

func main() {
	configFlag := flag.String("config", DefaultConfigPath, "Path to JSON config file")
	hashPasswordFlag := flag.Bool("hash-password", false, "Read password from stdin, print PBKDF2-SHA256 hash, and exit")
	listenFlag := flag.String("listen", "", "Address:Port to listen on for the web UI (empty disables HTTP/HTTPS)")
	noHTTPFlag := flag.Bool("no-http", false, "Run headless IPFIX exporter only (disables web dashboard even if listen is set in config)")
	intervalFlag := flag.Duration("interval", 5*time.Second, "Conntrack polling & IPFIX export interval (e.g. 5s)")
	procFlag := flag.String("proc", "/proc/net/nf_conntrack", "Path to nf_conntrack proc file")
	netflowFlag := flag.String("netflow-target", "", "Target NetFlow/IPFIX collector host:port (e.g. 192.168.1.10:9995)")
	tlsCertFlag := flag.String("tls-cert", "", "Path to HAProxy-style combined PEM file (certificate chain + private key)")
	tlsReloadFlag := flag.Duration("tls-reload-interval", 30*time.Second, "How often to check tls-cert for changes on disk")
	authUserFlag := flag.String("auth-user", "", "Override web UI username from config")
	flag.Parse()

	if *hashPasswordFlag {
		pw, err := ReadPasswordFromInput(os.Stdin, os.Stderr)
		if err != nil {
			log.Fatalf("Failed to read password: %v", err)
		}
		hash, err := HashPassword(pw)
		if err != nil {
			log.Fatalf("Failed to hash password: %v", err)
		}
		fmt.Println(hash)
		return
	}

	// SIGHUP's default action terminates the process, and systemd counts that
	// as a clean exit, so "systemctl reload" would silently stop a daemon that
	// has no TLS certificate to reload. Ignore it here; the certificate watcher
	// re-registers for SIGHUP when TLS is enabled.
	signal.Ignore(syscall.SIGHUP)

	explicitFlags := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) {
		explicitFlags[f.Name] = true
	})

	cfg, err := LoadConfig(*configFlag, explicitFlags["config"])
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	if explicitFlags["listen"] {
		cfg.Listen = *listenFlag
	}
	if explicitFlags["no-http"] {
		cfg.NoHTTP = *noHTTPFlag
	}
	if explicitFlags["interval"] {
		cfg.Interval = intervalFlag.String()
	}
	if explicitFlags["proc"] {
		cfg.Proc = *procFlag
	}
	if explicitFlags["netflow-target"] {
		cfg.NetflowTarget = *netflowFlag
	}
	if explicitFlags["tls-cert"] {
		cfg.TLSCert = *tlsCertFlag
	}
	if explicitFlags["tls-reload-interval"] {
		cfg.TLSReloadInterval = tlsReloadFlag.String()
	}
	if explicitFlags["auth-user"] && *authUserFlag != "" {
		cfg.Auth.Username = *authUserFlag
	}

	pollInterval, err := ParseDurationField("interval", cfg.Interval)
	if err != nil {
		log.Fatalf("%v", err)
	}
	tlsReloadInterval, err := ParseDurationField("tls_reload_interval", cfg.TLSReloadInterval)
	if err != nil {
		log.Fatalf("%v", err)
	}

	headless := cfg.NoHTTP || cfg.Listen == ""
	server := NewServer(cfg.Listen, cfg.Proc, cfg.NetflowTarget, headless)
	server.startBackgroundCollector(pollInterval)

	if server.ipfixExporter != nil {
		fmt.Printf("Streaming IPFIX NetFlow records (with NAT translations) to UDP %s every %s\n", cfg.NetflowTarget, pollInterval)
	} else if cfg.NetflowTarget != "" && headless {
		// With no web UI the exporter is the daemon's only job; exit so the
		// service manager retries instead of idling forever.
		log.Fatalf("IPFIX exporter to %s could not be initialized and the web UI is disabled; nothing to do", cfg.NetflowTarget)
	}

	if headless {
		fmt.Println("Running in headless mode (web dashboard disabled by default; configure 'listen' or pass -listen to enable)")
		if cfg.NetflowTarget == "" {
			log.Printf("[WARN] Neither 'listen' nor 'netflow_target' is configured; the daemon has nothing to serve or export")
		}
		select {}
	}

	loginHTML, err := staticFS.ReadFile("static/login.html")
	if err != nil {
		log.Fatalf("Failed to load embedded login page: %v", err)
	}
	subFS, err := fs.Sub(staticFS, "static")
	if err != nil {
		log.Fatalf("Failed to load static embed filesystem: %v", err)
	}

	tlsEnabled := cfg.TLSCert != ""
	authMgr, err := NewAuthManager(cfg.Auth, tlsEnabled, loginHTML)
	if err != nil {
		log.Fatalf("Authentication configuration error: %v", err)
	}

	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           buildHTTPHandler(server, authMgr, subFS),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	if tlsEnabled {
		reloader, err := NewCertReloader(cfg.TLSCert)
		if err != nil {
			log.Fatalf("Failed to initialize TLS certificate %s: %v", cfg.TLSCert, err)
		}
		reloader.StartWatcher(tlsReloadInterval)
		defer reloader.Stop()

		httpSrv.TLSConfig = reloader.TLSConfig()
		ln, err := net.Listen("tcp", cfg.Listen)
		if err != nil {
			log.Fatalf("Failed to listen on %s: %v", cfg.Listen, err)
		}
		fmt.Printf("Starting Conntrack Dashboard service on https://%s (auto-reloading %s every %s)\n", cfg.Listen, cfg.TLSCert, tlsReloadInterval)
		log.Fatal(httpSrv.ServeTLS(ln, "", ""))
	}

	if authMgr.enabled {
		log.Printf("[WARN] Web UI is serving over plain HTTP without TLS; consider configuring tls_cert for encrypted login and Secure cookies")
	}
	fmt.Printf("Starting Conntrack Dashboard service on http://%s\n", cfg.Listen)
	log.Fatal(httpSrv.ListenAndServe())
}
