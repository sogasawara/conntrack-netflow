package main

import (
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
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
	s.mu.RLock()
	stats := s.lastStats
	err := s.lastErr
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	json.NewEncoder(w).Encode(stats)
}

func (s *Server) handleAPIFlows(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	flows := s.lastFlows
	err := s.lastErr
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")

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

	filtered := make([]Flow, 0, len(flows))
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

func main() {
	listenFlag := flag.String("listen", ":8080", "Address:Port to listen on (e.g. 192.168.1.1:8080, or empty to disable HTTP)")
	noHTTPFlag := flag.Bool("no-http", false, "Run headless IPFIX exporter only (disables web dashboard and HTTP server)")
	intervalFlag := flag.Duration("interval", 5*time.Second, "Conntrack polling & IPFIX export interval (e.g. 5s)")
	procFlag := flag.String("proc", "/proc/net/nf_conntrack", "Path to nf_conntrack proc file")
	netflowFlag := flag.String("netflow-target", "", "Target NetFlow/IPFIX collector host:port (e.g. 192.168.1.10:9995)")
	flag.Parse()

	headless := *noHTTPFlag || *listenFlag == ""
	server := NewServer(*listenFlag, *procFlag, *netflowFlag, headless)
	server.startBackgroundCollector(*intervalFlag)

	if *netflowFlag != "" {
		fmt.Printf("Streaming IPFIX NetFlow records (with NAT translations) to UDP %s every %s\n", *netflowFlag, *intervalFlag)
	}

	if headless {
		fmt.Println("Running in headless IPFIX exporter mode (HTTP dashboard disabled)")
		select {}
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/api/stats", server.handleAPIStats)
	mux.HandleFunc("/api/flows", server.handleAPIFlows)

	subFS, err := fs.Sub(staticFS, "static")
	if err != nil {
		log.Fatalf("Failed to load static embed filesystem: %v", err)
	}
	mux.Handle("/", http.FileServer(http.FS(subFS)))

	fmt.Printf("Starting Conntrack Dashboard service on http://%s\n", *listenFlag)
	log.Fatal(http.ListenAndServe(*listenFlag, mux))
}
