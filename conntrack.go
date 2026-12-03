package main

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Flow represents a single Netfilter connection tracking entry with NAT, HW Offload, & Interface mapping
type Flow struct {
	Family          string   `json:"family"`            // ipv4 or ipv6
	Protocol        string   `json:"protocol"`          // tcp, udp, icmp, etc.
	ProtocolNum     int      `json:"protocol_num"`      // IANA protocol number (6, 17, 1, 58, 4, 2, etc.)
	Timeout         int      `json:"timeout"`           // remaining ttl in seconds
	State           string   `json:"state"`             // ESTABLISHED, SYN_SENT, UNREPLIED, etc.
	SrcIP           string   `json:"src_ip"`            // Original source IP (compressed IPv6)
	DstIP           string   `json:"dst_ip"`            // Original destination IP (compressed IPv6)
	SrcPort         int      `json:"src_port"`          // Original source port
	DstPort         int      `json:"dport"`             // Original destination port (alias json)
	DstPortInt      int      `json:"dst_port"`          // Original destination port
	ReplySrcIP      string   `json:"reply_src_ip"`      // Reply source IP
	ReplyDstIP      string   `json:"reply_dst_ip"`      // Reply destination IP
	ReplySrcPort    int      `json:"reply_src_port"`    // Reply source port
	ReplyDstPort    int      `json:"reply_dst_port"`    // Reply destination port
	ICMPID          int      `json:"icmp_id,omitempty"` // ICMP echo identifier (ICMP has no ports)
	PacketsOrig     int64    `json:"packets_orig"`
	BytesOrig       int64    `json:"bytes_orig"`
	PacketsReply    int64    `json:"packets_reply"`
	BytesReply      int64    `json:"bytes_reply"`
	Mark            uint32   `json:"mark"`
	Flags           []string `json:"flags"`            // e.g. [ASSURED], [UNREPLIED], [HW_OFFLOAD]
	IsNAT           bool     `json:"is_nat"`           // true if SNAT or DNAT translation occurred
	NATType         string   `json:"nat_type"`         // "SNAT", "DNAT", "NONE"
	TranslatedIP    string   `json:"translated_ip"`    // Translated WAN / LAN IP
	TranslatedPort  int      `json:"translated_port"`  // Translated WAN / LAN port
	IsHWOffloaded   bool     `json:"is_hw_offloaded"`  // true if offloaded to MediaTek PPE hardware engine
	Direction       string   `json:"direction"`        // "outbound", "inbound", "local"
	IsLocalService  bool     `json:"is_local_service"` // true if DstIP is a local interface IP on this router
	SrcIface        string   `json:"src_iface"`        // Interface name for SrcIP if local (e.g. br-lan)
	DstIface        string   `json:"dst_iface"`        // Interface name for DstIP if local (e.g. pppoe-wan, br-wan, wg0)
	TranslatedIface string   `json:"translated_iface"` // Interface name for TranslatedIP if local
}

// IPCount holds aggregated flow counts for an IP address
type IPCount struct {
	IP        string `json:"ip"`
	Iface     string `json:"iface"`
	Count     int    `json:"count"`
	Bytes     int64  `json:"bytes"`
	Offloaded int    `json:"offloaded"`
}

// PortCount holds aggregated flow counts for a port
type PortCount struct {
	Port      int   `json:"port"`
	Count     int   `json:"count"`
	Bytes     int64 `json:"bytes"`
	Offloaded int   `json:"offloaded"`
}

// StatsSummary represents overall aggregated metrics
type StatsSummary struct {
	TotalFlows          int            `json:"total_flows"`
	IPv4Flows           int            `json:"ipv4_flows"`
	IPv6Flows           int            `json:"ipv6_flows"`
	TotalNATFlows       int            `json:"total_nat_flows"`
	TotalOffloadedFlows int            `json:"total_offloaded_flows"`
	ByProtocol          map[string]int `json:"by_protocol"`
	ByState             map[string]int `json:"by_state"`
	ByDirection         map[string]int `json:"by_direction"`
	TopLocalIPs         []IPCount      `json:"top_local_ips"`
	TopRemoteIPs        []IPCount      `json:"top_remote_ips"`
	TopOutboundPorts    []PortCount    `json:"top_outbound_ports"`
	TopInboundPorts     []PortCount    `json:"top_inbound_ports"`
	TotalBytesOrig      int64          `json:"total_bytes_orig"`
	TotalBytesReply     int64          `json:"total_bytes_reply"`
	TotalBytes          int64          `json:"total_bytes"`
	ParsedAt            time.Time      `json:"parsed_at"`
	ParseDurationMs     float64        `json:"parse_duration_ms"`
}

// MetricsExporter defines an interface for pushing conntrack stats (e.g., to InfluxDB in future)
type MetricsExporter interface {
	ExportStats(stats *StatsSummary) error
}

type ConntrackCollector struct {
	procPath        string
	skipIfaceLookup bool
}

func NewConntrackCollector(procPath string, skipIfaceLookup ...bool) *ConntrackCollector {
	if procPath == "" {
		procPath = "/proc/net/nf_conntrack"
	}
	skip := false
	if len(skipIfaceLookup) > 0 {
		skip = skipIfaceLookup[0]
	}
	return &ConntrackCollector{
		procPath:        procPath,
		skipIfaceLookup: skip,
	}
}

func compressIP(ipStr string) string {
	if parsed := net.ParseIP(ipStr); parsed != nil {
		return parsed.String()
	}
	return ipStr
}

// Fetch map of local interface names by IP address (e.g. "203.0.113.10" -> "pppoe-wan", "192.168.1.1" -> "br-lan")
func getRouterInterfaceIPMap() map[string]string {
	ipToIface := make(map[string]string)
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				var ip net.IP
				switch v := addr.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip != nil {
					compressed := compressIP(ip.String())
					ipToIface[compressed] = iface.Name
					ipToIface[ip.String()] = iface.Name
				}
			}
		}
	}
	return ipToIface
}

func (c *ConntrackCollector) ReadFlows() ([]Flow, error) {
	file, err := os.Open(c.procPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s: %w", c.procPath, err)
	}
	defer file.Close()

	var ifaceMap map[string]string
	if !c.skipIfaceLookup {
		ifaceMap = getRouterInterfaceIPMap()
	}

	var flows []Flow
	scanner := bufio.NewScanner(file)
	buf := make([]byte, 64*1024)
	scanner.Buffer(buf, 1024*1024)

	for scanner.Scan() {
		line := scanner.Text()
		flow, err := parseConntrackLine(line, ifaceMap)
		if err == nil {
			flows = append(flows, flow)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading %s: %w", c.procPath, err)
	}

	return flows, nil
}

func parseConntrackLine(line string, ifaceMap map[string]string) (Flow, error) {
	fields := strings.Fields(line)
	if len(fields) < 4 {
		return Flow{}, fmt.Errorf("invalid line length")
	}

	flow := Flow{
		NATType: "NONE",
	}
	flow.Family = fields[0]
	flow.Protocol = fields[2]

	idx := 3
	if idx < len(fields) {
		if pNum, err := strconv.Atoi(fields[idx]); err == nil {
			flow.ProtocolNum = pNum
			idx++
		}
	}

	if flow.Protocol == "unknown" {
		switch flow.ProtocolNum {
		case 2:
			flow.Protocol = "igmp"
		case 4:
			flow.Protocol = "ipip"
		case 41:
			flow.Protocol = "ipv6"
		case 47:
			flow.Protocol = "gre"
		case 50:
			flow.Protocol = "esp"
		}
	}

	if idx < len(fields) {
		if t, err := strconv.Atoi(fields[idx]); err == nil {
			flow.Timeout = t
			idx++
		}
	}

	if flow.Protocol == "tcp" && idx < len(fields) && !strings.Contains(fields[idx], "=") && !strings.HasPrefix(fields[idx], "[") {
		flow.State = fields[idx]
		idx++
	} else if flow.State == "" {
		flow.State = "NONE"
	}

	dir := 0 // 0 = original, 1 = reply
	seenOrigSrc := false
	for ; idx < len(fields); idx++ {
		token := fields[idx]

		if strings.HasPrefix(token, "[") && strings.HasSuffix(token, "]") {
			flag := strings.Trim(token, "[]")
			flow.Flags = append(flow.Flags, flag)
			if flag == "HW_OFFLOAD" || flag == "OFFLOAD" {
				flow.IsHWOffloaded = true
			}
			if flow.State == "NONE" || flow.State == "" {
				flow.State = flag
			}
			continue
		}

		parts := strings.SplitN(token, "=", 2)
		if len(parts) != 2 {
			continue
		}

		key, val := parts[0], parts[1]

		switch key {
		case "src":
			compressed := compressIP(val)
			if !seenOrigSrc {
				seenOrigSrc = true
				flow.SrcIP = compressed
			} else {
				dir = 1
				flow.ReplySrcIP = compressed
			}
		case "dst":
			compressed := compressIP(val)
			if dir == 0 {
				flow.DstIP = compressed
			} else {
				flow.ReplyDstIP = compressed
			}
		case "sport":
			p, _ := strconv.Atoi(val)
			if dir == 0 {
				flow.SrcPort = p
			} else {
				flow.ReplySrcPort = p
			}
		case "dport":
			p, _ := strconv.Atoi(val)
			if dir == 0 {
				flow.DstPort = p
				flow.DstPortInt = p
			} else {
				flow.ReplyDstPort = p
			}
		case "id":
			if dir == 0 {
				flow.ICMPID, _ = strconv.Atoi(val)
			}
		case "packets":
			pkt, _ := strconv.ParseInt(val, 10, 64)
			if dir == 0 {
				flow.PacketsOrig = pkt
			} else {
				flow.PacketsReply = pkt
			}
		case "bytes":
			b, _ := strconv.ParseInt(val, 10, 64)
			if dir == 0 {
				flow.BytesOrig = b
			} else {
				flow.BytesReply = b
			}
		case "mark":
			m, _ := strconv.ParseUint(val, 10, 32)
			flow.Mark = uint32(m)
		}
	}

	// Map interface names for local IPs
	flow.SrcIface = ifaceMap[flow.SrcIP]
	flow.DstIface = ifaceMap[flow.DstIP]

	// Detect NAT translation
	isSNAT := flow.ReplyDstIP != "" && (flow.SrcIP != flow.ReplyDstIP || flow.SrcPort != flow.ReplyDstPort)
	isDNAT := flow.ReplySrcIP != "" && (flow.DstIP != flow.ReplySrcIP || flow.DstPort != flow.ReplySrcPort)

	if isSNAT && isDNAT {
		flow.IsNAT = true
		flow.NATType = "SNAT+DNAT"
		flow.TranslatedIP = flow.ReplyDstIP
		flow.TranslatedPort = flow.ReplyDstPort
		flow.TranslatedIface = ifaceMap[flow.TranslatedIP]
	} else if isSNAT {
		flow.IsNAT = true
		flow.NATType = "SNAT"
		flow.TranslatedIP = flow.ReplyDstIP
		flow.TranslatedPort = flow.ReplyDstPort
		flow.TranslatedIface = ifaceMap[flow.TranslatedIP]
	} else if isDNAT {
		flow.IsNAT = true
		flow.NATType = "DNAT"
		flow.TranslatedIP = flow.ReplySrcIP
		flow.TranslatedPort = flow.ReplySrcPort
		flow.TranslatedIface = ifaceMap[flow.TranslatedIP]
	}

	// Check if DstIP is a local interface IP on this router
	if _, isLocal := ifaceMap[flow.DstIP]; isLocal {
		flow.IsLocalService = true
	}

	// Classify Direction
	if flow.IsLocalService {
		if !isPrivateIP(flow.SrcIP) {
			flow.Direction = "inbound"
		} else {
			flow.Direction = "local"
		}
	} else {
		srcPrivate := isPrivateIP(flow.SrcIP)
		dstPrivate := isPrivateIP(flow.DstIP)

		if srcPrivate && !dstPrivate {
			flow.Direction = "outbound"
		} else if !srcPrivate && dstPrivate {
			flow.Direction = "inbound"
		} else {
			flow.Direction = "local"
		}
	}

	return flow, nil
}

func AggregateStats(flows []Flow, parseDuration time.Duration) StatsSummary {
	summary := StatsSummary{
		TotalFlows:      len(flows),
		ByProtocol:      make(map[string]int),
		ByState:         make(map[string]int),
		ByDirection:     make(map[string]int),
		ParsedAt:        time.Now(),
		ParseDurationMs: float64(parseDuration.Microseconds()) / 1000.0,
	}

	localIPCounts := make(map[string]*IPCount)
	remoteIPCounts := make(map[string]*IPCount)
	outboundPortCounts := make(map[int]*PortCount)
	inboundPortCounts := make(map[int]*PortCount)

	for _, f := range flows {
		if f.Family == "ipv4" {
			summary.IPv4Flows++
		} else if f.Family == "ipv6" {
			summary.IPv6Flows++
		}

		if f.IsNAT {
			summary.TotalNATFlows++
		}
		if f.IsHWOffloaded {
			summary.TotalOffloadedFlows++
		}

		summary.ByProtocol[f.Protocol]++
		if f.State != "" {
			summary.ByState[f.State]++
		}
		summary.ByDirection[f.Direction]++

		flowBytes := f.BytesOrig + f.BytesReply
		summary.TotalBytesOrig += f.BytesOrig
		summary.TotalBytesReply += f.BytesReply
		summary.TotalBytes += flowBytes

		localIP, remoteIP := classifyIPs(f.SrcIP, f.DstIP)

		if localIP != "" {
			entry, exists := localIPCounts[localIP]
			if !exists {
				entry = &IPCount{IP: localIP, Iface: f.SrcIface}
				localIPCounts[localIP] = entry
			}
			entry.Count++
			entry.Bytes += flowBytes
			if f.IsHWOffloaded {
				entry.Offloaded++
			}
		}

		if remoteIP != "" {
			entry, exists := remoteIPCounts[remoteIP]
			if !exists {
				entry = &IPCount{IP: remoteIP, Iface: f.DstIface}
				remoteIPCounts[remoteIP] = entry
			}
			entry.Count++
			entry.Bytes += flowBytes
			if f.IsHWOffloaded {
				entry.Offloaded++
			}
		}

		if f.Direction == "outbound" && !f.IsLocalService && f.DstPort > 0 {
			entry, exists := outboundPortCounts[f.DstPort]
			if !exists {
				entry = &PortCount{Port: f.DstPort}
				outboundPortCounts[f.DstPort] = entry
			}
			entry.Count++
			entry.Bytes += flowBytes
			if f.IsHWOffloaded {
				entry.Offloaded++
			}
		} else if (f.IsLocalService || f.Direction == "inbound") && f.DstPort > 0 {
			entry, exists := inboundPortCounts[f.DstPort]
			if !exists {
				entry = &PortCount{Port: f.DstPort}
				inboundPortCounts[f.DstPort] = entry
			}
			entry.Count++
			entry.Bytes += flowBytes
			if f.IsHWOffloaded {
				entry.Offloaded++
			}
		}
	}

	for _, entry := range localIPCounts {
		summary.TopLocalIPs = append(summary.TopLocalIPs, *entry)
	}
	sort.Slice(summary.TopLocalIPs, func(i, j int) bool {
		return summary.TopLocalIPs[i].Count > summary.TopLocalIPs[j].Count
	})
	if len(summary.TopLocalIPs) > 15 {
		summary.TopLocalIPs = summary.TopLocalIPs[:15]
	}

	for _, entry := range remoteIPCounts {
		summary.TopRemoteIPs = append(summary.TopRemoteIPs, *entry)
	}
	sort.Slice(summary.TopRemoteIPs, func(i, j int) bool {
		return summary.TopRemoteIPs[i].Count > summary.TopRemoteIPs[j].Count
	})
	if len(summary.TopRemoteIPs) > 15 {
		summary.TopRemoteIPs = summary.TopRemoteIPs[:15]
	}

	for _, entry := range outboundPortCounts {
		summary.TopOutboundPorts = append(summary.TopOutboundPorts, *entry)
	}
	sort.Slice(summary.TopOutboundPorts, func(i, j int) bool {
		return summary.TopOutboundPorts[i].Count > summary.TopOutboundPorts[j].Count
	})
	if len(summary.TopOutboundPorts) > 15 {
		summary.TopOutboundPorts = summary.TopOutboundPorts[:15]
	}

	for _, entry := range inboundPortCounts {
		summary.TopInboundPorts = append(summary.TopInboundPorts, *entry)
	}
	sort.Slice(summary.TopInboundPorts, func(i, j int) bool {
		return summary.TopInboundPorts[i].Count > summary.TopInboundPorts[j].Count
	})
	if len(summary.TopInboundPorts) > 15 {
		summary.TopInboundPorts = summary.TopInboundPorts[:15]
	}

	return summary
}

func classifyIPs(src, dst string) (localIP, remoteIP string) {
	if isPrivateIP(src) {
		localIP = src
		if !isPrivateIP(dst) {
			remoteIP = dst
		}
	} else if isPrivateIP(dst) {
		localIP = dst
		remoteIP = src
	} else {
		localIP = src
		remoteIP = dst
	}
	return localIP, remoteIP
}

// privatePrefixes enumerates the ranges treated as "local" for direction
// classification: RFC 1918, RFC 6598 CGNAT/shared space, loopback and
// link-local for IPv4, plus IPv6 unique-local (fc00::/7), link-local
// (fe80::/10) and loopback. Using CIDR matching avoids the previous
// string-prefix heuristics, which missed fc00::/7 and miscounted edge cases.
var privatePrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC 1918
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC 1918
	netip.MustParsePrefix("192.168.0.0/16"), // RFC 1918
	netip.MustParsePrefix("100.64.0.0/10"),  // RFC 6598 CGNAT / shared
	netip.MustParsePrefix("127.0.0.0/8"),    // IPv4 loopback
	netip.MustParsePrefix("169.254.0.0/16"), // IPv4 link-local
	netip.MustParsePrefix("fc00::/7"),       // IPv6 unique-local
	netip.MustParsePrefix("fe80::/10"),      // IPv6 link-local
	netip.MustParsePrefix("::1/128"),        // IPv6 loopback
}

func isPrivateIP(ipStr string) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range privatePrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
