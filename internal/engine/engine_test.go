//go:build windows

package engine

import (
	"encoding/binary"
	"testing"

	"hotspot-proxy/internal/config"
)

func TestFlowIfaceTracking(t *testing.T) {
	cfg := config.Default()
	cfg.HostIP = "10.25.182.18"
	eng, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("engine.New() error: %v", err)
	}

	// Outbound POST-NAT TCP packet: 10.25.182.18:54321 -> 223.5.5.5:80 on (IfIdx=6, SubIfIdx=0)
	outPkt := make([]byte, 40)
	outPkt[0] = 0x45
	outPkt[9] = 6
	copy(outPkt[12:16], []byte{10, 25, 182, 18})
	copy(outPkt[16:20], []byte{223, 5, 5, 5})
	binary.BigEndian.PutUint16(outPkt[20:22], 54321)
	binary.BigEndian.PutUint16(outPkt[22:24], 80)

	eng.recordOutboundIface(outPkt, 6, 0)

	// Return packet from netstack: 223.5.5.5:80 -> 10.25.182.18:54321
	retPkt := make([]byte, 40)
	retPkt[0] = 0x45
	retPkt[9] = 6
	copy(retPkt[12:16], []byte{223, 5, 5, 5})
	copy(retPkt[16:20], []byte{10, 25, 182, 18})
	binary.BigEndian.PutUint16(retPkt[20:22], 80)
	binary.BigEndian.PutUint16(retPkt[22:24], 54321)

	ifIdx, subIfIdx := eng.lookupReturnIface(retPkt)
	if ifIdx != 6 || subIfIdx != 0 {
		t.Fatalf("lookupReturnIface() = (%d, %d), want (6, 0)", ifIdx, subIfIdx)
	}

	// Unknown flow should fall back to last seen interface.
	otherRet := make([]byte, 40)
	otherRet[0] = 0x45
	otherRet[9] = 6
	copy(otherRet[12:16], []byte{1, 1, 1, 1})
	copy(otherRet[16:20], []byte{10, 25, 182, 18})
	binary.BigEndian.PutUint16(otherRet[20:22], 443)
	binary.BigEndian.PutUint16(otherRet[22:24], 60000)

	ifIdx, subIfIdx = eng.lookupReturnIface(otherRet)
	if ifIdx != 6 || subIfIdx != 0 {
		t.Fatalf("fallback lookupReturnIface() = (%d, %d), want (6, 0)", ifIdx, subIfIdx)
	}
}
