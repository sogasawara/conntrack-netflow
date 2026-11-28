package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type trackedFlowState struct {
	firstSeenMs uint64
	lastSeenMs  uint64
	lastPackets int64
	lastBytes   int64
}

type exportRecord struct {
	flow        Flow
	deltaPkts   uint64
	deltaBytes  uint64
	flowStartMs uint64
	flowEndMs   uint64
}

// IPFIXExporter manages UDP transmission of NetFlow v10 (IPFIX) datagrams to nfcapd
type IPFIXExporter struct {
	targetAddr string
	conn       net.Conn

	sequenceNumber uint32
	lastTemplate   time.Time
	trackedFlows   map[string]*trackedFlowState
	initialized    bool
	mu             sync.Mutex
}

func NewIPFIXExporter(targetAddr string) (*IPFIXExporter, error) {
	if targetAddr == "" {
		return nil, fmt.Errorf("target address is empty")
	}
	conn, err := net.Dial("udp", targetAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to dial UDP %s: %w", targetAddr, err)
	}
	if udpConn, ok := conn.(*net.UDPConn); ok {
		_ = udpConn.SetWriteBuffer(4 * 1024 * 1024)
	}
	return &IPFIXExporter{
		targetAddr:   targetAddr,
		conn:         conn,
		trackedFlows: make(map[string]*trackedFlowState),
	}, nil
}

func (e *IPFIXExporter) ExportStats(stats *StatsSummary) error {
	// Satisfies MetricsExporter interface
	return nil
}

// flowKey uniquely identifies a conntrack entry across both original and reply (NAT) tuples
func flowKey(f Flow) string {
	// ICMP entries have no ports, so the echo id is what tells two concurrent
	// pings between the same hosts apart; without it they would share one
	// counter baseline and export bogus deltas.
	return fmt.Sprintf("%s|%d|%s|%d|%s|%d|%s|%d|%s|%d|%d|%d",
		f.Family, f.ProtocolNum,
		f.SrcIP, f.SrcPort,
		f.DstIP, f.DstPort,
		f.ReplySrcIP, f.ReplySrcPort,
		f.ReplyDstIP, f.ReplyDstPort,
		f.Mark, f.ICMPID)
}

// SendFlows computes flow deltas, attaches flowStartMilliseconds/flowEndMilliseconds and NAT translations, and sends IPFIX Data Sets
func (e *IPFIXExporter) SendFlows(flows []Flow) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now()
	unixSecs := uint32(now.Unix())
	nowMs := uint64(now.UnixMilli())

	// Re-send templates every 1 minute so nfcapd always knows field layouts (even across nfcapd restarts)
	if now.Sub(e.lastTemplate) > 1*time.Minute {
		if err := e.sendTemplateSet(unixSecs); err != nil {
			log.Printf("[WARN] Failed to send IPFIX templates: %v", err)
		} else {
			e.lastTemplate = now
		}
	}

	seenNow := make(map[string]struct{}, len(flows))
	var ipv4Records []exportRecord
	var ipv6Records []exportRecord

	for _, f := range flows {
		key := flowKey(f)
		seenNow[key] = struct{}{}

		totalPkts := f.PacketsOrig + f.PacketsReply
		totalBytes := f.BytesOrig + f.BytesReply

		state, exists := e.trackedFlows[key]
		if !exists {
			// On initial daemon startup, baseline existing long-lived connections so we don't dump
			// gigabytes of historical counter totals into the current 5-minute nfcapd window.
			if !e.initialized {
				e.trackedFlows[key] = &trackedFlowState{
					firstSeenMs: nowMs,
					lastSeenMs:  nowMs,
					lastPackets: totalPkts,
					lastBytes:   totalBytes,
				}
				continue
			}

			e.trackedFlows[key] = &trackedFlowState{
				firstSeenMs: nowMs,
				lastSeenMs:  nowMs,
				lastPackets: totalPkts,
				lastBytes:   totalBytes,
			}

			if totalPkts <= 0 {
				continue
			}

			rec := exportRecord{
				flow:        f,
				deltaPkts:   uint64(totalPkts),
				deltaBytes:  uint64(totalBytes),
				flowStartMs: nowMs,
				flowEndMs:   nowMs,
			}
			if f.Family == "ipv4" {
				ipv4Records = append(ipv4Records, rec)
			} else if f.Family == "ipv6" {
				ipv6Records = append(ipv6Records, rec)
			}
		} else {
			var dPkts, dBytes int64
			if totalPkts < state.lastPackets || totalBytes < state.lastBytes {
				// Conntrack entry was recreated with same tuple (port reuse)
				state.firstSeenMs = nowMs
				dPkts = totalPkts
				dBytes = totalBytes
			} else {
				dPkts = totalPkts - state.lastPackets
				dBytes = totalBytes - state.lastBytes
			}

			state.lastPackets = totalPkts
			state.lastBytes = totalBytes
			state.lastSeenMs = nowMs

			if dPkts <= 0 && dBytes <= 0 {
				continue
			}

			rec := exportRecord{
				flow:        f,
				deltaPkts:   uint64(dPkts),
				deltaBytes:  uint64(dBytes),
				flowStartMs: state.firstSeenMs,
				flowEndMs:   nowMs,
			}
			if f.Family == "ipv4" {
				ipv4Records = append(ipv4Records, rec)
			} else if f.Family == "ipv6" {
				ipv6Records = append(ipv6Records, rec)
			}
		}
	}

	// Prune expired/closed flows from trackedFlows map
	for k := range e.trackedFlows {
		if _, ok := seenNow[k]; !ok {
			delete(e.trackedFlows, k)
		}
	}

	e.initialized = true

	if len(ipv4Records) > 0 {
		e.sendDataBatches(ipv4Records, 256, unixSecs, true)
	}
	if len(ipv6Records) > 0 {
		e.sendDataBatches(ipv6Records, 257, unixSecs, false)
	}

	return nil
}

func (e *IPFIXExporter) sendTemplateSet(unixSecs uint32) error {
	buf := new(bytes.Buffer)

	// IPFIX Header (16 bytes)
	binary.Write(buf, binary.BigEndian, uint16(10)) // Version 10 (IPFIX)
	binary.Write(buf, binary.BigEndian, uint16(0))  // Length placeholder
	binary.Write(buf, binary.BigEndian, unixSecs)
	binary.Write(buf, binary.BigEndian, atomic.LoadUint32(&e.sequenceNumber))
	binary.Write(buf, binary.BigEndian, uint32(1)) // Observation Domain ID = 1

	templateSetStart := buf.Len()
	// Set Header: SetID = 2 (Template Set)
	binary.Write(buf, binary.BigEndian, uint16(2))
	binary.Write(buf, binary.BigEndian, uint16(0)) // Set Length placeholder

	// Template 256: IPv4 Flow Template with NAT IEs (14 fields, 58 bytes per record)
	binary.Write(buf, binary.BigEndian, uint16(256))
	binary.Write(buf, binary.BigEndian, uint16(14))
	// 1. sourceIPv4Address (8, 4 bytes) - Pre-NAT Source IP (e.g. Container / LAN IP)
	binary.Write(buf, binary.BigEndian, uint16(8))
	binary.Write(buf, binary.BigEndian, uint16(4))
	// 2. destinationIPv4Address (12, 4 bytes) - Pre-NAT Destination IP
	binary.Write(buf, binary.BigEndian, uint16(12))
	binary.Write(buf, binary.BigEndian, uint16(4))
	// 3. sourceTransportPort (7, 2 bytes) - Pre-NAT Source Port
	binary.Write(buf, binary.BigEndian, uint16(7))
	binary.Write(buf, binary.BigEndian, uint16(2))
	// 4. destinationTransportPort (11, 2 bytes) - Pre-NAT Destination Port
	binary.Write(buf, binary.BigEndian, uint16(11))
	binary.Write(buf, binary.BigEndian, uint16(2))
	// 5. postNATSourceIPv4Address (225, 4 bytes) - Post-SNAT Source IP (ReplyDstIP / Gateway WAN IP)
	binary.Write(buf, binary.BigEndian, uint16(225))
	binary.Write(buf, binary.BigEndian, uint16(4))
	// 6. postNATDestinationIPv4Address (226, 4 bytes) - Post-DNAT Destination IP (ReplySrcIP)
	binary.Write(buf, binary.BigEndian, uint16(226))
	binary.Write(buf, binary.BigEndian, uint16(4))
	// 7. postNAPTSourceTransportPort (227, 2 bytes) - Post-SNAT Source Port (ReplyDstPort)
	binary.Write(buf, binary.BigEndian, uint16(227))
	binary.Write(buf, binary.BigEndian, uint16(2))
	// 8. postNAPTDestinationTransportPort (228, 2 bytes) - Post-DNAT Destination Port (ReplySrcPort)
	binary.Write(buf, binary.BigEndian, uint16(228))
	binary.Write(buf, binary.BigEndian, uint16(2))
	// 9. protocolIdentifier (4, 1 byte)
	binary.Write(buf, binary.BigEndian, uint16(4))
	binary.Write(buf, binary.BigEndian, uint16(1))
	// 10. tcpControlBits (6, 1 byte)
	binary.Write(buf, binary.BigEndian, uint16(6))
	binary.Write(buf, binary.BigEndian, uint16(1))
	// 11. packetDeltaCount (2, 8 bytes)
	binary.Write(buf, binary.BigEndian, uint16(2))
	binary.Write(buf, binary.BigEndian, uint16(8))
	// 12. octetDeltaCount (1, 8 bytes)
	binary.Write(buf, binary.BigEndian, uint16(1))
	binary.Write(buf, binary.BigEndian, uint16(8))
	// 13. flowStartMilliseconds (152, 8 bytes)
	binary.Write(buf, binary.BigEndian, uint16(152))
	binary.Write(buf, binary.BigEndian, uint16(8))
	// 14. flowEndMilliseconds (153, 8 bytes)
	binary.Write(buf, binary.BigEndian, uint16(153))
	binary.Write(buf, binary.BigEndian, uint16(8))

	// Template 257: IPv6 Flow Template with NAT IEs (14 fields, 106 bytes per record)
	binary.Write(buf, binary.BigEndian, uint16(257))
	binary.Write(buf, binary.BigEndian, uint16(14))
	// 1. sourceIPv6Address (27, 16 bytes)
	binary.Write(buf, binary.BigEndian, uint16(27))
	binary.Write(buf, binary.BigEndian, uint16(16))
	// 2. destinationIPv6Address (28, 16 bytes)
	binary.Write(buf, binary.BigEndian, uint16(28))
	binary.Write(buf, binary.BigEndian, uint16(16))
	// 3. sourceTransportPort (7, 2 bytes)
	binary.Write(buf, binary.BigEndian, uint16(7))
	binary.Write(buf, binary.BigEndian, uint16(2))
	// 4. destinationTransportPort (11, 2 bytes)
	binary.Write(buf, binary.BigEndian, uint16(11))
	binary.Write(buf, binary.BigEndian, uint16(2))
	// 5. postNATSourceIPv6Address (281, 16 bytes) - Post-SNAT Source IPv6 (ReplyDstIP)
	binary.Write(buf, binary.BigEndian, uint16(281))
	binary.Write(buf, binary.BigEndian, uint16(16))
	// 6. postNATDestinationIPv6Address (282, 16 bytes) - Post-DNAT Destination IPv6 (ReplySrcIP)
	binary.Write(buf, binary.BigEndian, uint16(282))
	binary.Write(buf, binary.BigEndian, uint16(16))
	// 7. postNAPTSourceTransportPort (227, 2 bytes)
	binary.Write(buf, binary.BigEndian, uint16(227))
	binary.Write(buf, binary.BigEndian, uint16(2))
	// 8. postNAPTDestinationTransportPort (228, 2 bytes)
	binary.Write(buf, binary.BigEndian, uint16(228))
	binary.Write(buf, binary.BigEndian, uint16(2))
	// 9. protocolIdentifier (4, 1 byte)
	binary.Write(buf, binary.BigEndian, uint16(4))
	binary.Write(buf, binary.BigEndian, uint16(1))
	// 10. tcpControlBits (6, 1 byte)
	binary.Write(buf, binary.BigEndian, uint16(6))
	binary.Write(buf, binary.BigEndian, uint16(1))
	// 11. packetDeltaCount (2, 8 bytes)
	binary.Write(buf, binary.BigEndian, uint16(2))
	binary.Write(buf, binary.BigEndian, uint16(8))
	// 12. octetDeltaCount (1, 8 bytes)
	binary.Write(buf, binary.BigEndian, uint16(1))
	binary.Write(buf, binary.BigEndian, uint16(8))
	// 13. flowStartMilliseconds (152, 8 bytes)
	binary.Write(buf, binary.BigEndian, uint16(152))
	binary.Write(buf, binary.BigEndian, uint16(8))
	// 14. flowEndMilliseconds (153, 8 bytes)
	binary.Write(buf, binary.BigEndian, uint16(153))
	binary.Write(buf, binary.BigEndian, uint16(8))

	packetBytes := buf.Bytes()
	totalLen := len(packetBytes)
	setLen := totalLen - templateSetStart

	binary.BigEndian.PutUint16(packetBytes[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(packetBytes[templateSetStart+2:templateSetStart+4], uint16(setLen))

	_, err := e.conn.Write(packetBytes)
	return err
}

func (e *IPFIXExporter) sendDataBatches(records []exportRecord, templateID uint16, unixSecs uint32, isIPv4 bool) {
	// Keep each UDP datagram safely below 1400-byte MTU:
	// IPv4 record = 58 bytes -> 20 records = 1180 bytes
	// IPv6 record = 106 bytes -> 12 records = 1292 bytes
	maxBatch := 20
	if !isIPv4 {
		maxBatch = 12
	}

	for i := 0; i < len(records); i += maxBatch {
		end := i + maxBatch
		if end > len(records) {
			end = len(records)
		}
		batch := records[i:end]

		buf := new(bytes.Buffer)

		// IPFIX Header (16 bytes)
		// Sequence number in IPFIX header is the cumulative count of data records exported PRIOR to this packet
		seqNum := atomic.AddUint32(&e.sequenceNumber, uint32(len(batch))) - uint32(len(batch))
		binary.Write(buf, binary.BigEndian, uint16(10)) // IPFIX Version 10
		binary.Write(buf, binary.BigEndian, uint16(0))  // Placeholder total length
		binary.Write(buf, binary.BigEndian, unixSecs)
		binary.Write(buf, binary.BigEndian, seqNum)
		binary.Write(buf, binary.BigEndian, uint32(1)) // Observation Domain ID = 1

		dataSetStart := buf.Len()
		// Data Set Header: SetID = TemplateID (256 or 257)
		binary.Write(buf, binary.BigEndian, templateID)
		binary.Write(buf, binary.BigEndian, uint16(0)) // Placeholder Set Length

		for _, rec := range batch {
			f := rec.flow
			protoNum := byte(f.ProtocolNum)
			if protoNum == 0 {
				protoNum = protoToNum(f.Protocol)
			}
			tcpFlags := stateToTCPFlags(protoNum, f.State)

			// In Netfilter conntrack:
			// - Original tuple: SrcIP:SrcPort -> DstIP:DstPort
			// - Reply tuple:    ReplySrcIP:ReplySrcPort -> ReplyDstIP:ReplyDstPort
			// Therefore:
			// - Post-NAT Source (SNAT) is ReplyDstIP:ReplyDstPort
			// - Post-NAT Destination (DNAT) is ReplySrcIP:ReplySrcPort
			postNATSrcIPStr := f.ReplyDstIP
			postNATSrcPort := f.ReplyDstPort
			if postNATSrcIPStr == "" {
				postNATSrcIPStr = f.SrcIP
				postNATSrcPort = f.SrcPort
			}

			postNATDstIPStr := f.ReplySrcIP
			postNATDstPort := f.ReplySrcPort
			if postNATDstIPStr == "" {
				postNATDstIPStr = f.DstIP
				postNATDstPort = f.DstPort
			}

			if isIPv4 {
				srcIP := parseIPv4OrZero(f.SrcIP)
				dstIP := parseIPv4OrZero(f.DstIP)
				postSrcIP := parseIPv4OrZero(postNATSrcIPStr)
				postDstIP := parseIPv4OrZero(postNATDstIPStr)

				buf.Write(srcIP)
				buf.Write(dstIP)
				binary.Write(buf, binary.BigEndian, uint16(f.SrcPort))
				binary.Write(buf, binary.BigEndian, uint16(f.DstPort))
				buf.Write(postSrcIP)
				buf.Write(postDstIP)
				binary.Write(buf, binary.BigEndian, uint16(postNATSrcPort))
				binary.Write(buf, binary.BigEndian, uint16(postNATDstPort))
			} else {
				srcIP := parseIPv6OrZero(f.SrcIP)
				dstIP := parseIPv6OrZero(f.DstIP)
				postSrcIP := parseIPv6OrZero(postNATSrcIPStr)
				postDstIP := parseIPv6OrZero(postNATDstIPStr)

				buf.Write(srcIP)
				buf.Write(dstIP)
				binary.Write(buf, binary.BigEndian, uint16(f.SrcPort))
				binary.Write(buf, binary.BigEndian, uint16(f.DstPort))
				buf.Write(postSrcIP)
				buf.Write(postDstIP)
				binary.Write(buf, binary.BigEndian, uint16(postNATSrcPort))
				binary.Write(buf, binary.BigEndian, uint16(postNATDstPort))
			}

			buf.WriteByte(protoNum)
			buf.WriteByte(tcpFlags)
			binary.Write(buf, binary.BigEndian, rec.deltaPkts)
			binary.Write(buf, binary.BigEndian, rec.deltaBytes)
			binary.Write(buf, binary.BigEndian, rec.flowStartMs)
			binary.Write(buf, binary.BigEndian, rec.flowEndMs)
		}

		packetBytes := buf.Bytes()
		totalLen := len(packetBytes)
		setLen := totalLen - dataSetStart

		padding := (4 - (setLen % 4)) % 4
		if padding > 0 {
			padBytes := make([]byte, padding)
			packetBytes = append(packetBytes, padBytes...)
			totalLen += padding
			setLen += padding
		}

		binary.BigEndian.PutUint16(packetBytes[2:4], uint16(totalLen))
		binary.BigEndian.PutUint16(packetBytes[dataSetStart+2:dataSetStart+4], uint16(setLen))

		e.conn.Write(packetBytes)
	}
}

func parseIPv4OrZero(ipStr string) []byte {
	if ip := net.ParseIP(ipStr); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4
		}
	}
	return net.IPv4zero.To4()
}

func parseIPv6OrZero(ipStr string) []byte {
	if ip := net.ParseIP(ipStr); ip != nil {
		if v6 := ip.To16(); v6 != nil {
			return v6
		}
	}
	return net.IPv6zero.To16()
}

func stateToTCPFlags(protoNum byte, state string) byte {
	if protoNum != 6 {
		return 0
	}
	// TCP control bits: FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10
	switch state {
	case "SYN_SENT":
		return 0x02 // SYN
	case "SYN_RECV":
		return 0x12 // SYN+ACK
	case "ESTABLISHED", "ASSURED", "OFFLOAD", "HW_OFFLOAD":
		return 0x18 // PSH+ACK
	case "FIN_WAIT", "CLOSE_WAIT", "LAST_ACK", "TIME_WAIT":
		return 0x11 // FIN+ACK
	case "CLOSE":
		return 0x04 // RST
	default:
		return 0x10 // ACK
	}
}

func protoToNum(proto string) byte {
	switch strings.ToLower(proto) {
	case "icmp":
		return 1
	case "igmp":
		return 2
	case "ipip":
		return 4
	case "tcp":
		return 6
	case "udp":
		return 17
	case "ipv6":
		return 41
	case "gre":
		return 47
	case "esp":
		return 50
	case "icmpv6":
		return 58
	default:
		return 0
	}
}
