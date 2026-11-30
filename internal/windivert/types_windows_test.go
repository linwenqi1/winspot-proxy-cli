//go:build windows

package windivert

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

func TestAddressLayout(t *testing.T) {
	var addr Address

	if got := unsafe.Sizeof(addr); got != 80 {
		t.Fatalf("unsafe.Sizeof(Address{}) = %d, want 80", got)
	}
	if got := unsafe.Offsetof(addr.Timestamp); got != 0 {
		t.Fatalf("Offsetof(Timestamp) = %d, want 0", got)
	}
	if got := unsafe.Offsetof(addr.Layer); got != 8 {
		t.Fatalf("Offsetof(Layer) = %d, want 8", got)
	}
	if got := unsafe.Offsetof(addr.Event); got != 9 {
		t.Fatalf("Offsetof(Event) = %d, want 9", got)
	}
	if got := unsafe.Offsetof(addr.Flags); got != 10 {
		t.Fatalf("Offsetof(Flags) = %d, want 10", got)
	}
	if got := unsafe.Offsetof(addr.Reserved1); got != 11 {
		t.Fatalf("Offsetof(Reserved1) = %d, want 11", got)
	}
	if got := unsafe.Offsetof(addr.Reserved2); got != 12 {
		t.Fatalf("Offsetof(Reserved2) = %d, want 12", got)
	}
	if got := unsafe.Offsetof(addr.IfIdx); got != 16 {
		t.Fatalf("Offsetof(IfIdx) = %d, want 16", got)
	}
	if got := unsafe.Offsetof(addr.SubIfIdx); got != 20 {
		t.Fatalf("Offsetof(SubIfIdx) = %d, want 20", got)
	}

	addr.SetOutbound(true)
	if !addr.Outbound() || addr.Flags != AddrFlagOutbound {
		t.Fatalf("SetOutbound(true) failed: Flags=0x%02x", addr.Flags)
	}
	addr.SetOutbound(false)
	if addr.Outbound() || addr.Flags != 0 {
		t.Fatalf("SetOutbound(false) failed: Flags=0x%02x", addr.Flags)
	}
}

func TestHelperCompileFilterAndCalcChecksums(t *testing.T) {
	// Verify Phase 1 & Phase 2 dynamic filters compile cleanly with real WinDivert.dll.
	filterPhase1 := "(ipv6) or (ip and ip.SrcAddr == 10.25.182.18 and (ip.DstAddr < 192.168.137.0 or ip.DstAddr > 192.168.137.255) and ip.DstAddr < 224.0.0.0 and (tcp or (udp and udp.DstPort == 443)))"
	if err := HelperCompileFilter(filterPhase1, LayerNetworkForward); err != nil {
		t.Fatalf("HelperCompileFilter(Phase 1 filter) failed: %v", err)
	}

	filterPhase2 := "(ipv6) or (ip and ip.SrcAddr == 10.25.182.18 and (ip.DstAddr < 192.168.137.0 or ip.DstAddr > 192.168.137.255) and ip.DstAddr < 224.0.0.0 and (tcp or (udp and (udp.DstPort == 443 or udp.DstPort == 53))))"
	if err := HelperCompileFilter(filterPhase2, LayerNetworkForward); err != nil {
		t.Fatalf("HelperCompileFilter(Phase 2 forward filter) failed: %v", err)
	}

	filterPreSniff := "ip and ip.SrcAddr != 10.25.182.18 and (ip.DstAddr < 192.168.137.0 or ip.DstAddr > 192.168.137.255) and ip.DstAddr < 224.0.0.0 and ((tcp and tcp.Syn == 1 and tcp.Ack == 0) or (udp and (udp.DstPort == 443 or udp.DstPort == 53)))"
	if err := HelperCompileFilter(filterPreSniff, LayerNetworkForward); err != nil {
		t.Fatalf("HelperCompileFilter(PRE-NAT sniff filter) failed: %v", err)
	}

	// Verify Phase 2 gateway DNS filter also compiles cleanly.
	dnsFilter := "inbound and ip and udp and ip.SrcAddr >= 192.168.137.2 and ip.SrcAddr <= 192.168.137.254 and ip.DstAddr == 192.168.137.1 and udp.DstPort == 53"
	if err := HelperCompileFilter(dnsFilter, LayerNetwork); err != nil {
		t.Fatalf("HelperCompileFilter(Phase 2 DNS filter) failed: %v", err)
	}

	// Build a minimal 40-byte IPv4 + TCP SYN packet with zero checksums and ask WinDivert.dll to calculate them.
	pkt := make([]byte, 40)
	pkt[0] = 0x45                             // IPv4, IHL=5
	binary.BigEndian.PutUint16(pkt[2:4], 40)  // Total Length
	pkt[8] = 64                               // TTL
	pkt[9] = 6                                // TCP
	copy(pkt[12:16], []byte{223, 5, 5, 5})    // Src IP
	copy(pkt[16:20], []byte{10, 25, 182, 18}) // Dst IP
	binary.BigEndian.PutUint16(pkt[20:22], 80)
	binary.BigEndian.PutUint16(pkt[22:24], 54321)
	pkt[32] = 0x50 // TCP data offset = 5 (20 bytes)
	pkt[33] = 0x12 // SYN+ACK
	binary.BigEndian.PutUint16(pkt[34:36], 65535)

	addr := Address{Layer: uint8(LayerNetwork)}
	if ok := HelperCalcChecksums(pkt, &addr, ChecksumAll); !ok {
		t.Fatalf("HelperCalcChecksums returned false")
	}

	ipCsum := binary.BigEndian.Uint16(pkt[10:12])
	tcpCsum := binary.BigEndian.Uint16(pkt[36:38])
	if ipCsum == 0 || tcpCsum == 0 {
		t.Fatalf("expected non-zero checksums, got ip=0x%04x tcp=0x%04x", ipCsum, tcpCsum)
	}
	if !addr.IPChecksum() || !addr.TCPChecksum() {
		t.Fatalf("expected IPChecksum & TCPChecksum bits set in Address, got flags=0x%02x", addr.Flags)
	}
}
