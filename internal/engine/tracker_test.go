package engine

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func buildTestIPv4TCP(srcIP, dstIP [4]byte, srcPort, dstPort uint16, seq uint32, flags byte) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[9] = 6
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint32(pkt[24:28], seq)
	pkt[32] = 0x50
	pkt[33] = flags
	return pkt
}

func buildTestIPv4UDP(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	total := 28 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[9] = 17
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	return pkt
}

func TestFlowTrackerTCPHotspotVsWSL(t *testing.T) {
	tr := newFlowTracker(
		netip.MustParseAddr("192.168.137.2"),
		netip.MustParseAddr("192.168.137.254"),
		netip.MustParsePrefix("198.19.0.0/16"),
	)

	hostIP := [4]byte{10, 25, 182, 18}
	phoneIP := [4]byte{192, 168, 137, 132}
	wslIP := [4]byte{172, 24, 128, 5}
	remoteIP := [4]byte{223, 5, 5, 5}

	// 1. Hotspot PRE SYN -> POST SYN -> matched as Hotspot, subsequent DATA also Hotspot.
	preHotspotSyn := buildTestIPv4TCP(phoneIP, remoteIP, 40001, 443, 0x11223344, 0x02)
	tr.RecordPrePacket(preHotspotSyn)

	postHotspotSyn := buildTestIPv4TCP(hostIP, remoteIP, 60001, 443, 0x11223344, 0x02)
	v, ch, _, _ := tr.ClassifyPostTCP(postHotspotSyn)
	if v != verdictHotspot || ch != nil {
		t.Fatalf("hotspot POST SYN = (%v, %v), want (verdictHotspot, nil)", v, ch)
	}

	postHotspotData := buildTestIPv4TCP(hostIP, remoteIP, 60001, 443, 0x11223345, 0x18)
	v, ch, _, _ = tr.ClassifyPostTCP(postHotspotData)
	if v != verdictHotspot || ch != nil {
		t.Fatalf("hotspot POST DATA = (%v, %v), want (verdictHotspot, nil)", v, ch)
	}

	// 2. WSL2 PRE SYN -> POST SYN -> immediate Passthrough (zero wait!).
	preWSLSyn := buildTestIPv4TCP(wslIP, remoteIP, 41002, 443, 0x55667788, 0x02)
	tr.RecordPrePacket(preWSLSyn)

	postWSLSyn := buildTestIPv4TCP(hostIP, remoteIP, 60002, 443, 0x55667788, 0x02)
	v, ch, _, _ = tr.ClassifyPostTCP(postWSLSyn)
	if v != verdictPassthrough || ch != nil {
		t.Fatalf("WSL2 POST SYN = (%v, %v), want (verdictPassthrough, nil)", v, ch)
	}

	postWSLData := buildTestIPv4TCP(hostIP, remoteIP, 60002, 443, 0x55667789, 0x18)
	v, ch, _, _ = tr.ClassifyPostTCP(postWSLData)
	if v != verdictPassthrough || ch != nil {
		t.Fatalf("WSL2 POST DATA = (%v, %v), want (verdictPassthrough, nil)", v, ch)
	}

	// 3. Fake-IP destination -> instant Hotspot shortcut even without PRE record.
	fakeDst := [4]byte{198, 19, 0, 10}
	postFakeSyn := buildTestIPv4TCP(hostIP, fakeDst, 60003, 443, 0x99aabbcc, 0x02)
	v, ch, _, _ = tr.ClassifyPostTCP(postFakeSyn)
	if v != verdictHotspot || ch != nil {
		t.Fatalf("Fake-IP POST SYN = (%v, %v), want (verdictHotspot, nil)", v, ch)
	}
}

func TestFlowTrackerOutOfOrderRaceWakeup(t *testing.T) {
	tr := newFlowTracker(
		netip.MustParseAddr("192.168.137.2"),
		netip.MustParseAddr("192.168.137.254"),
		netip.MustParsePrefix("198.19.0.0/16"),
	)

	hostIP := [4]byte{10, 25, 182, 18}
	phoneIP := [4]byte{192, 168, 137, 88}
	remoteIP := [4]byte{1, 1, 1, 1}

	// POST SYN arrives BEFORE PRE SYN due to thread scheduling.
	postSyn := buildTestIPv4TCP(hostIP, remoteIP, 61001, 443, 0xabcdef01, 0x02)
	v, waitCh, synKey, fk := tr.ClassifyPostTCP(postSyn)
	if v != verdictUnknown || waitCh == nil {
		t.Fatalf("expected (verdictUnknown, non-nil waitCh), got (%v, %v)", v, waitCh)
	}

	go func() {
		time.Sleep(500 * time.Microsecond)
		preSyn := buildTestIPv4TCP(phoneIP, remoteIP, 45001, 443, 0xabcdef01, 0x02)
		tr.RecordPrePacket(preSyn)
	}()

	select {
	case <-waitCh:
	case <-time.After(100 * time.Millisecond):
		t.Fatalf("waitCh did not wake up when PRE SYN arrived")
	}

	if resolved := tr.ResolvePostTCP(synKey, fk); resolved != verdictHotspot {
		t.Fatalf("ResolvePostTCP() = %v, want verdictHotspot", resolved)
	}

	// Subsequent DATA on this flow should now immediately classify as Hotspot.
	postData := buildTestIPv4TCP(hostIP, remoteIP, 61001, 443, 0xabcdef02, 0x18)
	v, ch, _, _ := tr.ClassifyPostTCP(postData)
	if v != verdictHotspot || ch != nil {
		t.Fatalf("subsequent DATA = (%v, %v), want (verdictHotspot, nil)", v, ch)
	}
}

func TestFlowTrackerUDPPairing(t *testing.T) {
	tr := newFlowTracker(
		netip.MustParseAddr("192.168.137.2"),
		netip.MustParseAddr("192.168.137.254"),
		netip.MustParsePrefix("198.19.0.0/16"),
	)

	hostIP := [4]byte{10, 25, 182, 18}
	phoneIP := [4]byte{192, 168, 137, 132}
	wslIP := [4]byte{172, 24, 128, 5}
	dnsServer := [4]byte{8, 8, 8, 8}

	dnsQueryPhone := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 'g', 'o', 'o', 'g', 'l', 'e'}
	tr.RecordPrePacket(buildTestIPv4UDP(phoneIP, dnsServer, 50001, 53, dnsQueryPhone))

	v, ch, _ := tr.ClassifyPostUDP(buildTestIPv4UDP(hostIP, dnsServer, 62001, 53, dnsQueryPhone))
	if v != verdictHotspot || ch != nil {
		t.Fatalf("hotspot UDP 53 = (%v, %v), want (verdictHotspot, nil)", v, ch)
	}

	dnsQueryWSL := []byte{0x56, 0x78, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 'u', 'b', 'u', 'n', 't', 'u'}
	tr.RecordPrePacket(buildTestIPv4UDP(wslIP, dnsServer, 50002, 53, dnsQueryWSL))

	v, ch, _ = tr.ClassifyPostUDP(buildTestIPv4UDP(hostIP, dnsServer, 62002, 53, dnsQueryWSL))
	if v != verdictPassthrough || ch != nil {
		t.Fatalf("WSL2 UDP 53 = (%v, %v), want (verdictPassthrough, nil)", v, ch)
	}
}
