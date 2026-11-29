package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"

	"hotspot-proxy/internal/config"
)

func buildTestDNSQuery(id uint16, domain string, qtype uint16) []byte {
	var buf []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	hdr[2] = 0x01 // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	buf = append(buf, hdr...)

	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0x00)
	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], ClassIN)
	buf = append(buf, tail...)
	return buf
}

func TestFakeIPPoolAllocationAndLRU(t *testing.T) {
	// Small /29 subnet: 198.19.0.0/29 -> usable IPs: .2, .3, .4, .5, .6 (5 entries)
	pool, err := NewFakeIPPool(netip.MustParsePrefix("198.19.0.0/29"))
	if err != nil {
		t.Fatalf("NewFakeIPPool() error: %v", err)
	}

	ip1, err := pool.Allocate("Google.COM.")
	if err != nil {
		t.Fatalf("Allocate error: %v", err)
	}
	ip1Again, err := pool.Allocate("google.com")
	if err != nil {
		t.Fatalf("Allocate duplicate error: %v", err)
	}
	if ip1 != ip1Again {
		t.Fatalf("expected same Fake-IP for normalized domain: %s != %s", ip1, ip1Again)
	}
	if !pool.IsFakeIP(ip1) {
		t.Fatalf("IsFakeIP(%s) = false, want true", ip1)
	}
	if domain, ok := pool.Lookup(ip1); !ok || domain != "google.com" {
		t.Fatalf("Lookup(%s) = (%q, %v), want (google.com, true)", ip1, domain, ok)
	}

	// Fill remaining 4 slots
	domains := []string{"a.com", "b.com", "c.com", "d.com"}
	for _, d := range domains {
		if _, err := pool.Allocate(d); err != nil {
			t.Fatalf("Allocate(%s) error: %v", d, err)
		}
	}
	if pool.Len() != 5 {
		t.Fatalf("Len() = %d, want 5", pool.Len())
	}

	// Touch google.com so a.com becomes LRU
	_, _ = pool.Lookup(ip1)

	// Allocate 6th domain -> should evict a.com and keep google.com intact
	ipEvicted, err := pool.Allocate("e.com")
	if err != nil {
		t.Fatalf("Allocate(e.com) error: %v", err)
	}
	if d, ok := pool.Lookup(ipEvicted); !ok || d != "e.com" {
		t.Fatalf("Lookup(evicted ip) = (%q, %v), want (e.com, true)", d, ok)
	}
	if d, ok := pool.Lookup(ip1); !ok || d != "google.com" {
		t.Fatalf("google.com should not have been evicted: got (%q, %v)", d, ok)
	}
}

func TestHandlerFakeIPMode(t *testing.T) {
	// Mock SOCKS5 server handling DNS-over-TCP for TXT queries.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var g [3]byte
				if _, err := io.ReadFull(c, g[:]); err != nil {
					return
				}
				_, _ = c.Write([]byte{0x05, 0x00})
				var req [10]byte
				if _, err := io.ReadFull(c, req[:]); err != nil {
					return
				}
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 53})

				var lbuf [2]byte
				if _, err := io.ReadFull(c, lbuf[:]); err != nil {
					return
				}
				qlen := binary.BigEndian.Uint16(lbuf[:])
				q := make([]byte, qlen)
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				parsed, err := ParseQuery(q)
				if err != nil {
					return
				}
				resp := BuildNODATAResponse(q, parsed)
				out := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(out[0:2], uint16(len(resp)))
				copy(out[2:], resp)
				_, _ = c.Write(out)
			}(conn)
		}
	}()

	h, err := NewHandler(Options{
		Mode:            config.DNSModeFakeIP,
		FakeIPPrefix:    netip.MustParsePrefix("198.19.0.0/16"),
		SocksAddr:       ln.Addr().String(),
		FallbackDNSIP:   netip.MustParseAddr("1.1.1.1"),
		FallbackDNSPort: 53,
	})
	if err != nil {
		t.Fatalf("NewHandler() error: %v", err)
	}

	// 1. A query -> Fake-IP response
	qA := buildTestDNSQuery(0x1234, "YouTube.com", TypeA)
	respA, err := h.HandleQuery(context.Background(), qA)
	if err != nil {
		t.Fatalf("HandleQuery(A) error: %v", err)
	}
	if binary.BigEndian.Uint16(respA[0:2]) != 0x1234 {
		t.Fatalf("ID mismatch")
	}
	if respA[2]&0x80 == 0 || respA[3]&0x80 == 0 || respA[3]&0x0f != 0 {
		t.Fatalf("unexpected DNS response flags: 0x%02x 0x%02x", respA[2], respA[3])
	}
	if binary.BigEndian.Uint16(respA[6:8]) != 1 {
		t.Fatalf("ANCOUNT = %d, want 1", binary.BigEndian.Uint16(respA[6:8]))
	}
	gotIP := netip.AddrFrom4([4]byte(respA[len(respA)-4:]))
	if !h.IsFakeIP(gotIP) {
		t.Fatalf("returned IP %s not in Fake-IP prefix", gotIP)
	}
	if domain, ok := h.LookupDomain(gotIP); !ok || domain != "youtube.com" {
		t.Fatalf("LookupDomain(%s) = (%q, %v), want (youtube.com, true)", gotIP, domain, ok)
	}

	// 2. AAAA & HTTPS queries -> immediate NODATA (ANCOUNT=0, RCODE=0)
	for _, qt := range []uint16{TypeAAAA, TypeHTTPS} {
		q := buildTestDNSQuery(0x5678, "youtube.com", qt)
		resp, err := h.HandleQuery(context.Background(), q)
		if err != nil {
			t.Fatalf("HandleQuery(%d) error: %v", qt, err)
		}
		if binary.BigEndian.Uint16(resp[6:8]) != 0 || resp[3]&0x0f != 0 {
			t.Fatalf("expected NODATA for qtype=%d, got ANCOUNT=%d RCODE=%d", qt, binary.BigEndian.Uint16(resp[6:8]), resp[3]&0x0f)
		}
	}

	// 3. TXT query (qtype=16) -> forwarded over SOCKS5 DNS-over-TCP
	qTXT := buildTestDNSQuery(0x9abc, "example.com", 16)
	respTXT, err := h.HandleQuery(context.Background(), qTXT)
	if err != nil {
		t.Fatalf("HandleQuery(TXT) error: %v", err)
	}
	if binary.BigEndian.Uint16(respTXT[0:2]) != 0x9abc || respTXT[2]&0x80 == 0 {
		t.Fatalf("unexpected TXT fallback response")
	}
}

func TestHandlerUpstreamMode(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock udp dns: %v", err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 1024)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		q, err := ParseQuery(buf[:n])
		if err != nil {
			return
		}
		resp := BuildAResponse(buf[:n], q, [4]byte{1, 2, 3, 4}, 30)
		_, _ = pc.WriteTo(resp, addr)
	}()

	h, err := NewHandler(Options{
		Mode:         config.DNSModeUpstream,
		UpstreamAddr: pc.LocalAddr().String(),
	})
	if err != nil {
		t.Fatalf("NewHandler(upstream) error: %v", err)
	}

	q := buildTestDNSQuery(0x2222, "ip.sb", TypeA)
	resp, err := h.HandleQuery(context.Background(), q)
	if err != nil {
		t.Fatalf("HandleQuery(upstream) error: %v", err)
	}
	gotIP := netip.AddrFrom4([4]byte(resp[len(resp)-4:]))
	if gotIP.String() != "1.2.3.4" {
		t.Fatalf("upstream returned IP %s, want 1.2.3.4", gotIP)
	}
}

func TestBuildIPv4UDPPacket(t *testing.T) {
	pkt, err := BuildIPv4UDPPacket([4]byte{192, 168, 137, 1}, [4]byte{192, 168, 137, 132}, 53, 55555, []byte("hello"))
	if err != nil {
		t.Fatalf("BuildIPv4UDPPacket error: %v", err)
	}
	if len(pkt) != 20+8+5 {
		t.Fatalf("len = %d, want 33", len(pkt))
	}
	if pkt[0] != 0x45 || pkt[9] != 17 {
		t.Fatalf("bad IPv4 header: ver/ihl=0x%02x proto=%d", pkt[0], pkt[9])
	}
	if binary.BigEndian.Uint16(pkt[20:22]) != 53 || binary.BigEndian.Uint16(pkt[22:24]) != 55555 {
		t.Fatalf("bad UDP ports")
	}
	if string(pkt[28:]) != "hello" {
		t.Fatalf("bad UDP payload: %q", pkt[28:])
	}
}

func TestFakeIPPoolPersistenceAcrossRestarts(t *testing.T) {
	cachePath := t.TempDir() + "/fakeip-cache.json"
	prefix := netip.MustParsePrefix("198.19.0.0/16")

	pool1, err := NewFakeIPPoolWithCache(prefix, cachePath)
	if err != nil {
		t.Fatalf("NewFakeIPPoolWithCache(1) error: %v", err)
	}
	ipGoogle, err := pool1.Allocate("www.google.com")
	if err != nil {
		t.Fatalf("Allocate(google) error: %v", err)
	}
	ipYT, err := pool1.Allocate("www.youtube.com")
	if err != nil {
		t.Fatalf("Allocate(youtube) error: %v", err)
	}
	if err := pool1.Close(); err != nil {
		t.Fatalf("pool1.Close() error: %v", err)
	}

	// Simulate restart with fresh pool loading the same cache file.
	pool2, err := NewFakeIPPoolWithCache(prefix, cachePath)
	if err != nil {
		t.Fatalf("NewFakeIPPoolWithCache(2) error: %v", err)
	}
	defer pool2.Close()

	if pool2.Len() != 2 {
		t.Fatalf("pool2.Len() = %d, want 2", pool2.Len())
	}
	if d, ok := pool2.Lookup(ipGoogle); !ok || d != "www.google.com" {
		t.Fatalf("Lookup(ipGoogle) = (%q, %v), want (www.google.com, true)", d, ok)
	}
	if d, ok := pool2.Lookup(ipYT); !ok || d != "www.youtube.com" {
		t.Fatalf("Lookup(ipYT) = (%q, %v), want (www.youtube.com, true)", d, ok)
	}

	// New allocation must not collide with restored IPs.
	ipNew, err := pool2.Allocate("github.com")
	if err != nil {
		t.Fatalf("Allocate(github) error: %v", err)
	}
	if ipNew == ipGoogle || ipNew == ipYT {
		t.Fatalf("new allocation %s collided with restored IPs (%s, %s)", ipNew, ipGoogle, ipYT)
	}
}
