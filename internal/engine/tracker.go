package engine

import (
	"encoding/binary"
	"hash/crc32"
	"net/netip"
	"sync"
	"time"
)

const (
	preEntryTTL        = 2 * time.Second
	hotspotFlowIdleTTL = 10 * time.Minute
	flowTouchInterval  = 30 * time.Second
	maxPreTableSize    = 8192
	maxHotspotFlows    = 32768
	udpSigMaxBytes     = 64
)

type flowVerdict uint8

const (
	verdictUnknown flowVerdict = iota
	verdictHotspot
	verdictPassthrough
)

type tcpSynKey struct {
	dstIP   [4]byte
	dstPort uint16
	seq     uint32
}

type udpSigKey struct {
	dstIP      [4]byte
	dstPort    uint16
	payloadLen uint16
	crc        uint32
}

type preEntry struct {
	verdict   flowVerdict
	createdAt int64
	waitCh    chan struct{} // closed once verdict becomes known
}

// flowTracker pairs read-only PRE-NAT packets (from Handle D) with intercepted
// POST-NAT packets (from Handle A) so --strict-hotspot only proxies traffic
// originating from [clientStart..clientEnd] and passes WSL2/Hyper-V traffic through untouched.
type flowTracker struct {
	clientStart  netip.Addr
	clientEnd    netip.Addr
	fakeIPPrefix netip.Prefix

	preMu       sync.Mutex
	preSynTable map[tcpSynKey]*preEntry
	preUDPTable map[udpSigKey]*preEntry

	flowMu       sync.RWMutex
	hotspotFlows map[flowKey]int64 // lastSeen UnixNano
}

func newFlowTracker(clientStart, clientEnd netip.Addr, fakeIPPrefix netip.Prefix) *flowTracker {
	return &flowTracker{
		clientStart:  clientStart,
		clientEnd:    clientEnd,
		fakeIPPrefix: fakeIPPrefix,
		preSynTable:  make(map[tcpSynKey]*preEntry, 512),
		preUDPTable:  make(map[udpSigKey]*preEntry, 512),
		hotspotFlows: make(map[flowKey]int64, 1024),
	}
}

func (t *flowTracker) isHotspotClient(ip netip.Addr) bool {
	return ip.Compare(t.clientStart) >= 0 && ip.Compare(t.clientEnd) <= 0
}

func (t *flowTracker) isFakeIP(ip netip.Addr) bool {
	return t.fakeIPPrefix.IsValid() && t.fakeIPPrefix.Contains(ip)
}

// RecordPrePacket ingests a PRE-NAT packet captured by Handle D (Flag.SNIFF),
// classifies it as Hotspot or Passthrough by source IP, and wakes any POST waiter.
func (t *flowTracker) RecordPrePacket(raw []byte) {
	if len(raw) < 20 || raw[0]>>4 != 4 {
		return
	}
	ihl := int(raw[0]&0x0f) * 4
	if ihl < 20 || len(raw) < ihl+8 {
		return
	}

	srcIP := netip.AddrFrom4([4]byte(raw[12:16]))
	verdict := verdictPassthrough
	if t.isHotspotClient(srcIP) {
		verdict = verdictHotspot
	}
	now := time.Now().UnixNano()

	switch raw[9] {
	case 6: // TCP SYN (non-ACK)
		if len(raw) < ihl+14 {
			return
		}
		flags := raw[ihl+13]
		if flags&0x02 == 0 || flags&0x10 != 0 {
			return
		}
		key := tcpSynKey{
			dstIP:   [4]byte(raw[16:20]),
			dstPort: binary.BigEndian.Uint16(raw[ihl+2 : ihl+4]),
			seq:     binary.BigEndian.Uint32(raw[ihl+4 : ihl+8]),
		}

		t.preMu.Lock()
		if len(t.preSynTable) >= maxPreTableSize {
			t.sweepPreSynLocked(now)
		}
		if existing, ok := t.preSynTable[key]; ok {
			existing.verdict = verdict
			existing.createdAt = now
			if existing.waitCh != nil {
				close(existing.waitCh)
				existing.waitCh = nil
			}
		} else {
			t.preSynTable[key] = &preEntry{
				verdict:   verdict,
				createdAt: now,
			}
		}
		t.preMu.Unlock()

	case 17: // UDP 53 / 443
		key, ok := buildUDPSigKey(raw, ihl)
		if !ok {
			return
		}

		t.preMu.Lock()
		if len(t.preUDPTable) >= maxPreTableSize {
			t.sweepPreUDPLocked(now)
		}
		if existing, ok := t.preUDPTable[key]; ok {
			existing.verdict = verdict
			existing.createdAt = now
			if existing.waitCh != nil {
				close(existing.waitCh)
				existing.waitCh = nil
			}
		} else {
			t.preUDPTable[key] = &preEntry{
				verdict:   verdict,
				createdAt: now,
			}
		}
		t.preMu.Unlock()
	}
}

// ClassifyPostTCP determines whether a POST-NAT IPv4 TCP packet belongs to a hotspot client.
// For non-SYN packets or Fake-IP destinations, the decision is always immediate (waitCh == nil).
// For a rare scheduling race where a non-Fake-IP POST SYN arrives before its PRE SYN,
// it returns (verdictUnknown, waitCh, synKey, fk) so the caller can wait briefly without blocking recvLoop.
func (t *flowTracker) ClassifyPostTCP(raw []byte) (flowVerdict, <-chan struct{}, tcpSynKey, flowKey) {
	if len(raw) < 20 || raw[0]>>4 != 4 {
		return verdictPassthrough, nil, tcpSynKey{}, flowKey{}
	}
	ihl := int(raw[0]&0x0f) * 4
	if ihl < 20 || len(raw) < ihl+14 {
		return verdictPassthrough, nil, tcpSynKey{}, flowKey{}
	}

	dstBytes := [4]byte(raw[16:20])
	dstIP := netip.AddrFrom4(dstBytes)
	srcPort := binary.BigEndian.Uint16(raw[ihl : ihl+2])
	dstPort := binary.BigEndian.Uint16(raw[ihl+2 : ihl+4])
	flags := raw[ihl+13]
	isSyn := flags&0x02 != 0 && flags&0x10 == 0
	isRst := flags&0x04 != 0

	fk := flowKey{
		hostPort:   srcPort,
		remoteIP:   dstBytes,
		remotePort: dstPort,
	}
	now := time.Now().UnixNano()

	// Fast path 1: destinations in Fake-IP CIDR are exclusively allocated to hotspot clients.
	if t.isFakeIP(dstIP) {
		if isSyn {
			t.markHotspotFlow(fk, now)
		} else if isRst {
			t.deleteHotspotFlow(fk)
		}
		return verdictHotspot, nil, tcpSynKey{}, fk
	}

	// Fast path 2: non-SYN packets check the established hotspot flow table in O(1).
	if !isSyn {
		t.flowMu.RLock()
		lastSeen, ok := t.hotspotFlows[fk]
		t.flowMu.RUnlock()
		if !ok {
			return verdictPassthrough, nil, tcpSynKey{}, fk
		}
		if isRst {
			t.deleteHotspotFlow(fk)
		} else if now-lastSeen > int64(flowTouchInterval) {
			t.markHotspotFlow(fk, now)
		}
		return verdictHotspot, nil, tcpSynKey{}, fk
	}

	// New TCP SYN: look up PRE-NAT verdict by (dstIP, dstPort, seq).
	synKey := tcpSynKey{
		dstIP:   dstBytes,
		dstPort: dstPort,
		seq:     binary.BigEndian.Uint32(raw[ihl+4 : ihl+8]),
	}
	cutoff := now - int64(preEntryTTL)

	t.preMu.Lock()
	if existing, ok := t.preSynTable[synKey]; ok && existing.createdAt >= cutoff {
		switch existing.verdict {
		case verdictHotspot:
			t.preMu.Unlock()
			t.markHotspotFlow(fk, now)
			return verdictHotspot, nil, synKey, fk
		case verdictPassthrough:
			t.preMu.Unlock()
			t.deleteHotspotFlow(fk)
			return verdictPassthrough, nil, synKey, fk
		default:
			ch := existing.waitCh
			t.preMu.Unlock()
			return verdictUnknown, ch, synKey, fk
		}
	}

	// Not seen in PRE yet: install a pending entry with a wake-up channel.
	if len(t.preSynTable) >= maxPreTableSize {
		t.sweepPreSynLocked(now)
	}
	ch := make(chan struct{})
	t.preSynTable[synKey] = &preEntry{
		verdict:   verdictUnknown,
		createdAt: now,
		waitCh:    ch,
	}
	t.preMu.Unlock()
	return verdictUnknown, ch, synKey, fk
}

// ResolvePostTCP finalizes a deferred TCP SYN verdict after waitCh closes or times out.
func (t *flowTracker) ResolvePostTCP(synKey tcpSynKey, fk flowKey) flowVerdict {
	now := time.Now().UnixNano()
	t.preMu.Lock()
	entry, ok := t.preSynTable[synKey]
	verdict := verdictUnknown
	if ok {
		verdict = entry.verdict
	}
	t.preMu.Unlock()

	switch verdict {
	case verdictHotspot:
		t.markHotspotFlow(fk, now)
	case verdictPassthrough:
		t.deleteHotspotFlow(fk)
	}
	return verdict
}

// ClassifyPostUDP determines whether a POST-NAT UDP 53/443 packet belongs to a hotspot client.
func (t *flowTracker) ClassifyPostUDP(raw []byte) (flowVerdict, <-chan struct{}, udpSigKey) {
	if len(raw) < 20 || raw[0]>>4 != 4 {
		return verdictPassthrough, nil, udpSigKey{}
	}
	ihl := int(raw[0]&0x0f) * 4
	if ihl < 20 || len(raw) < ihl+8 {
		return verdictPassthrough, nil, udpSigKey{}
	}

	dstIP := netip.AddrFrom4([4]byte(raw[16:20]))
	if t.isFakeIP(dstIP) {
		return verdictHotspot, nil, udpSigKey{}
	}

	key, ok := buildUDPSigKey(raw, ihl)
	if !ok {
		return verdictPassthrough, nil, udpSigKey{}
	}

	now := time.Now().UnixNano()
	cutoff := now - int64(preEntryTTL)

	t.preMu.Lock()
	if existing, ok := t.preUDPTable[key]; ok && existing.createdAt >= cutoff {
		switch existing.verdict {
		case verdictHotspot, verdictPassthrough:
			v := existing.verdict
			t.preMu.Unlock()
			return v, nil, key
		default:
			ch := existing.waitCh
			t.preMu.Unlock()
			return verdictUnknown, ch, key
		}
	}

	if len(t.preUDPTable) >= maxPreTableSize {
		t.sweepPreUDPLocked(now)
	}
	ch := make(chan struct{})
	t.preUDPTable[key] = &preEntry{
		verdict:   verdictUnknown,
		createdAt: now,
		waitCh:    ch,
	}
	t.preMu.Unlock()
	return verdictUnknown, ch, key
}

// ResolvePostUDP finalizes a deferred UDP verdict after waitCh closes or times out.
func (t *flowTracker) ResolvePostUDP(key udpSigKey) flowVerdict {
	t.preMu.Lock()
	defer t.preMu.Unlock()
	if entry, ok := t.preUDPTable[key]; ok {
		return entry.verdict
	}
	return verdictUnknown
}

func (t *flowTracker) markHotspotFlow(fk flowKey, now int64) {
	t.flowMu.Lock()
	if len(t.hotspotFlows) >= maxHotspotFlows {
		cutoff := now - int64(hotspotFlowIdleTTL)
		for k, ts := range t.hotspotFlows {
			if ts < cutoff {
				delete(t.hotspotFlows, k)
			}
		}
	}
	t.hotspotFlows[fk] = now
	t.flowMu.Unlock()
}

func (t *flowTracker) deleteHotspotFlow(fk flowKey) {
	t.flowMu.Lock()
	delete(t.hotspotFlows, fk)
	t.flowMu.Unlock()
}

func (t *flowTracker) sweepPreSynLocked(now int64) {
	cutoff := now - int64(preEntryTTL)
	for k, v := range t.preSynTable {
		if v.createdAt < cutoff {
			if v.waitCh != nil {
				close(v.waitCh)
				v.waitCh = nil
			}
			delete(t.preSynTable, k)
		}
	}
}

func (t *flowTracker) sweepPreUDPLocked(now int64) {
	cutoff := now - int64(preEntryTTL)
	for k, v := range t.preUDPTable {
		if v.createdAt < cutoff {
			if v.waitCh != nil {
				close(v.waitCh)
				v.waitCh = nil
			}
			delete(t.preUDPTable, k)
		}
	}
}

func buildUDPSigKey(raw []byte, ihl int) (udpSigKey, bool) {
	if len(raw) < ihl+8 {
		return udpSigKey{}, false
	}
	udpLen := int(binary.BigEndian.Uint16(raw[ihl+4 : ihl+6]))
	if udpLen < 8 || ihl+udpLen > len(raw) {
		udpLen = len(raw) - ihl
	}
	payload := raw[ihl+8 : ihl+udpLen]
	sigLen := len(payload)
	if sigLen > udpSigMaxBytes {
		sigLen = udpSigMaxBytes
	}
	var crc uint32
	if sigLen > 0 {
		crc = crc32.ChecksumIEEE(payload[:sigLen])
	}
	return udpSigKey{
		dstIP:      [4]byte(raw[16:20]),
		dstPort:    binary.BigEndian.Uint16(raw[ihl+2 : ihl+4]),
		payloadLen: uint16(len(payload)),
		crc:        crc,
	}, true
}
