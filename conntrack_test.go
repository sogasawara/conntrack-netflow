package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

func TestParseConntrackLines(t *testing.T) {
	ifaceMap := map[string]string{
		"192.168.1.1":  "br-lan",
		"203.0.113.10": "pppoe-wan",
	}

	// 1. ICMP line with SNAT (no sport/dport, should switch to reply on second src=)
	icmpLine := "ipv4     2 icmp     1 8 src=192.168.1.29 dst=1.1.1.1 type=8 code=0 id=19270 packets=3 bytes=84 src=1.1.1.1 dst=203.0.113.10 type=0 code=0 id=19270 packets=3 bytes=84 mark=0 use=2"
	f1, err := parseConntrackLine(icmpLine, ifaceMap)
	if err != nil {
		t.Fatalf("unexpected error parsing icmp line: %v", err)
	}
	if f1.SrcIP != "192.168.1.29" || f1.DstIP != "1.1.1.1" {
		t.Errorf("expected orig 192.168.1.29 -> 1.1.1.1, got %s -> %s", f1.SrcIP, f1.DstIP)
	}
	if f1.ReplySrcIP != "1.1.1.1" || f1.ReplyDstIP != "203.0.113.10" {
		t.Errorf("expected reply 1.1.1.1 -> 203.0.113.10, got %s -> %s", f1.ReplySrcIP, f1.ReplyDstIP)
	}
	if f1.PacketsOrig != 3 || f1.PacketsReply != 3 || f1.BytesOrig != 84 || f1.BytesReply != 84 {
		t.Errorf("unexpected packet/byte counts: orig=%d/%d reply=%d/%d", f1.PacketsOrig, f1.BytesOrig, f1.PacketsReply, f1.BytesReply)
	}
	if !f1.IsNAT || f1.NATType != "SNAT" || f1.TranslatedIP != "203.0.113.10" {
		t.Errorf("expected SNAT to 203.0.113.10, got IsNAT=%v NATType=%s TranslatedIP=%s", f1.IsNAT, f1.NATType, f1.TranslatedIP)
	}

	// Two concurrent pings between the same hosts differ only by ICMP id and
	// must not collapse onto one IPFIX tracking key.
	if f1.ICMPID != 19270 {
		t.Errorf("expected ICMP id 19270, got %d", f1.ICMPID)
	}
	otherPing, err := parseConntrackLine(strings.ReplaceAll(icmpLine, "id=19270", "id=19271"), ifaceMap)
	if err != nil {
		t.Fatalf("unexpected error parsing second icmp line: %v", err)
	}
	if flowKey(f1) == flowKey(otherPing) {
		t.Errorf("expected distinct flow keys for ICMP ids 19270 and 19271, both were %q", flowKey(f1))
	}

	// 2. PPE Offloaded TCP line (no timeout or TCP state token before src=)
	ppeLine := "ipv6     10 tcp      6 src=2001:0db8:85a3:0000:5054:00ff:feb3:0f6e dst=2001:0db8:0301:000b:73a9:31ed:496a:3043 sport=40911 dport=9001 packets=2 bytes=152 src=2001:0db8:0301:000b:73a9:31ed:496a:3043 dst=2001:0db8:85a3:0000:5054:00ff:feb3:0f6e sport=9001 dport=40911 packets=1 bytes=80 [OFFLOAD] mark=0 use=3"
	f2, err := parseConntrackLine(ppeLine, ifaceMap)
	if err != nil {
		t.Fatalf("unexpected error parsing ppe line: %v", err)
	}
	if f2.SrcIP != "2001:db8:85a3:0:5054:ff:feb3:f6e" {
		t.Errorf("unexpected SrcIP: %s", f2.SrcIP)
	}
	if f2.SrcPort != 40911 || f2.DstPort != 9001 {
		t.Errorf("unexpected ports: %d -> %d", f2.SrcPort, f2.DstPort)
	}
	if !f2.IsHWOffloaded || f2.State != "OFFLOAD" {
		t.Errorf("expected OFFLOAD state and IsHWOffloaded=true, got State=%s IsHWOffloaded=%v", f2.State, f2.IsHWOffloaded)
	}

	// 3. MAP-E IP-in-IP ("unknown 4") line
	ipipLine := "ipv6     10 unknown  4 599 src=2001:0db8:a120:0000:0000:0000:0000:0009 dst=2001:0db8:3843:5500:00cb:0071:0a00:1500 packets=437774091 bytes=488700319586 src=2001:0db8:3843:5500:00cb:0071:0a00:1500 dst=2001:0db8:a120:0000:0000:0000:0000:0009 packets=204272375 bytes=109471093693 mark=0 use=2"
	f3, err := parseConntrackLine(ipipLine, ifaceMap)
	if err != nil {
		t.Fatalf("unexpected error parsing ipip line: %v", err)
	}
	if f3.Protocol != "ipip" || f3.ProtocolNum != 4 {
		t.Errorf("expected protocol ipip (4), got %s (%d)", f3.Protocol, f3.ProtocolNum)
	}
	if f3.PacketsOrig != 437774091 || f3.PacketsReply != 204272375 {
		t.Errorf("expected both orig and reply packets preserved, got %d and %d", f3.PacketsOrig, f3.PacketsReply)
	}
}

func TestIPFIXExporterNATAndTimestamps(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen udp: %v", err)
	}
	defer pc.Close()

	exp, err := NewIPFIXExporter(pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("NewIPFIXExporter error: %v", err)
	}

	// Container 10.244.1.55:49152 -> 8.8.8.8:443 SNAT'd to Gateway WAN 203.0.113.10:61001
	flow := Flow{
		Family:       "ipv4",
		Protocol:     "tcp",
		ProtocolNum:  6,
		State:        "ESTABLISHED",
		SrcIP:        "10.244.1.55",
		DstIP:        "8.8.8.8",
		SrcPort:      49152,
		DstPort:      443,
		ReplySrcIP:   "8.8.8.8",
		ReplySrcPort: 443,
		ReplyDstIP:   "203.0.113.10",
		ReplyDstPort: 61001,
		PacketsOrig:  10,
		BytesOrig:    1000,
		PacketsReply: 10,
		BytesReply:   5000,
	}

	// First call: baselines existing flows, sends template only
	if err := exp.SendFlows([]Flow{flow}); err != nil {
		t.Fatalf("SendFlows 1 error: %v", err)
	}

	buf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("failed to read template packet: %v", err)
	}
	// Verify SetID = 2 (Template Set)
	setID := binary.BigEndian.Uint16(buf[16:18])
	if setID != 2 {
		t.Errorf("expected template set ID 2, got %d (len=%d)", setID, n)
	}

	// Second call with increased counters: should export delta (5 pkts, 2000 bytes) with NAT fields & timestamps
	flow.PacketsOrig = 12
	flow.PacketsReply = 13
	flow.BytesOrig = 1500
	flow.BytesReply = 6500
	if err := exp.SendFlows([]Flow{flow}); err != nil {
		t.Fatalf("SendFlows 2 error: %v", err)
	}

	n, _, err = pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("failed to read data packet: %v", err)
	}
	dataPkt := buf[:n]
	setID = binary.BigEndian.Uint16(dataPkt[16:18])
	if setID != 256 {
		t.Fatalf("expected data set ID 256, got %d", setID)
	}

	// Record starts at offset 20 (58 bytes total):
	// [0:4]   srcIP (10.244.1.55)
	// [4:8]   dstIP (8.8.8.8)
	// [8:10]  sport (49152)
	// [10:12] dport (443)
	// [12:16] postNATSourceIPv4Address (203.0.113.10)
	// [16:20] postNATDestinationIPv4Address (8.8.8.8)
	// [20:22] postNAPTSourceTransportPort (61001)
	// [22:24] postNAPTDestinationTransportPort (443)
	// [24]    proto (6)
	// [25]    tcpControlBits (0x18)
	// [26:34] packetDeltaCount (8)
	// [34:42] octetDeltaCount (8)
	// [42:50] flowStartMilliseconds (8)
	// [50:58] flowEndMilliseconds (8)
	rec := dataPkt[20:]
	if len(rec) < 58 {
		t.Fatalf("record too short: %d bytes", len(rec))
	}
	if !bytes.Equal(rec[0:4], []byte{10, 244, 1, 55}) {
		t.Errorf("unexpected pre-NAT srcIP: %v", rec[0:4])
	}
	if !bytes.Equal(rec[12:16], []byte{203, 0, 113, 10}) {
		t.Errorf("unexpected post-NAT srcIP: %v", rec[12:16])
	}
	if !bytes.Equal(rec[16:20], []byte{8, 8, 8, 8}) {
		t.Errorf("unexpected post-NAT dstIP: %v", rec[16:20])
	}
	postSrcPort := binary.BigEndian.Uint16(rec[20:22])
	postDstPort := binary.BigEndian.Uint16(rec[22:24])
	if postSrcPort != 61001 || postDstPort != 443 {
		t.Errorf("expected post-NAT ports 61001 -> 443, got %d -> %d", postSrcPort, postDstPort)
	}
	if rec[24] != 6 || rec[25] != 0x18 {
		t.Errorf("expected proto=6 flags=0x18, got proto=%d flags=0x%x", rec[24], rec[25])
	}
	deltaPkts := binary.BigEndian.Uint64(rec[26:34])
	deltaBytes := binary.BigEndian.Uint64(rec[34:42])
	startMs := binary.BigEndian.Uint64(rec[42:50])
	endMs := binary.BigEndian.Uint64(rec[50:58])

	if deltaPkts != 5 || deltaBytes != 2000 {
		t.Errorf("expected delta 5 pkts / 2000 bytes, got %d pkts / %d bytes", deltaPkts, deltaBytes)
	}
	if startMs == 0 || endMs == 0 || endMs < startMs {
		t.Errorf("invalid timestamps: startMs=%d endMs=%d", startMs, endMs)
	}
}

func TestIsPrivateIP(t *testing.T) {
	private := []string{
		"10.0.0.1",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.1.1",
		"100.64.0.1",  // RFC 6598 CGNAT
		"127.0.0.1",   // loopback
		"169.254.1.1", // link-local
		"fd00::1",     // IPv6 unique-local (fd)
		"fc00::1",     // IPv6 unique-local (fc) - previously missed
		"fe80::1",     // IPv6 link-local
		"::1",         // IPv6 loopback
	}
	for _, ip := range private {
		if !isPrivateIP(ip) {
			t.Errorf("expected %s to be classified as private/local", ip)
		}
	}

	public := []string{
		"8.8.8.8",
		"172.32.0.1",  // just outside 172.16/12
		"100.128.0.1", // just outside 100.64/10
		"1.1.1.1",
		"2001:db8::1",     // documentation range, not private
		"2606:4700::1111", // Cloudflare
		"not-an-ip",
	}
	for _, ip := range public {
		if isPrivateIP(ip) {
			t.Errorf("expected %s NOT to be classified as private/local", ip)
		}
	}
}
