package netstack

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func startMockSocks5Echo(t *testing.T, reject bool) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}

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
				if reject {
					_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50})

				// Echo back whatever the client sends, prefixed with "ECHO:"
				buf := make([]byte, 4096)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				_, _ = c.Write(append([]byte("ECHO:"), buf[:n]...))
			}(conn)
		}
	}()

	return ln.Addr().String(), func() { _ = ln.Close() }
}

func newTestClientStack(t *testing.T, clientIP tcpip.Address) (*stack.Stack, *channel.Endpoint) {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	ep := channel.New(256, DefaultMTU, "")
	if err := s.CreateNIC(1, ep); err != nil {
		t.Fatalf("client CreateNIC: %v", err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: clientIP.WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("client AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
	})
	return s, ep
}

func TestNetstackEndToEndTCPForwarding(t *testing.T) {
	socksAddr, stopSocks := startMockSocks5Echo(t, false)
	defer stopSocks()

	stats := &TCPStats{}
	proxyStack, err := New(Options{
		SocksAddr: socksAddr,
		MTU:       DefaultMTU,
		Stats:     stats,
	})
	if err != nil {
		t.Fatalf("netstack.New() error: %v", err)
	}
	defer proxyStack.Close()

	// Simulated phone (POST-NAT source IP 10.25.182.18) talking to remote 223.5.5.5:80
	clientIP := tcpip.AddrFrom4([4]byte{10, 25, 182, 18})
	clientStk, clientEP := newTestClientStack(t, clientIP)
	defer func() {
		clientEP.Close()
		clientStk.Close()
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Virtual wire: client -> proxyStack
	go func() {
		for {
			pkt := clientEP.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			proxyStack.InjectIPv4(v.AsSlice())
			v.Release()
			pkt.DecRef()
		}
	}()

	// Virtual wire: proxyStack -> client
	go func() {
		for {
			pkt := proxyStack.ReadOutbound(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			in := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(v.AsSlice()),
			})
			clientEP.InjectInbound(header.IPv4ProtocolNumber, in)
			in.DecRef()
			v.Release()
			pkt.DecRef()
		}
	}()

	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()

	conn, err := gonet.DialContextTCP(dialCtx, clientStk, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{223, 5, 5, 5}),
		Port: 80,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.DialContextTCP() error: %v", err)
	}
	defer conn.Close()

	payload := []byte("GET / HTTP/1.1\r\nHost: 223.5.5.5\r\n\r\n")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("conn.Write() error: %v", err)
	}

	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("io.ReadAll() error: %v", err)
	}
	want := append([]byte("ECHO:"), payload...)
	if !bytes.Equal(resp, want) {
		t.Fatalf("response = %q, want %q", resp, want)
	}

	if stats.TotalConns.Load() != 1 {
		t.Fatalf("TotalConns = %d, want 1", stats.TotalConns.Load())
	}
	if stats.UplinkBytes.Load() != int64(len(payload)) {
		t.Fatalf("UplinkBytes = %d, want %d", stats.UplinkBytes.Load(), len(payload))
	}
	if stats.DownlinkBytes.Load() != int64(len(want)) {
		t.Fatalf("DownlinkBytes = %d, want %d", stats.DownlinkBytes.Load(), len(want))
	}
}

func TestNetstackSendsRSTWhenSocks5Fails(t *testing.T) {
	socksAddr, stopSocks := startMockSocks5Echo(t, true)
	defer stopSocks()

	stats := &TCPStats{}
	proxyStack, err := New(Options{
		SocksAddr: socksAddr,
		MTU:       DefaultMTU,
		Stats:     stats,
	})
	if err != nil {
		t.Fatalf("netstack.New() error: %v", err)
	}
	defer proxyStack.Close()

	clientIP := tcpip.AddrFrom4([4]byte{10, 25, 182, 18})
	clientStk, clientEP := newTestClientStack(t, clientIP)
	defer func() {
		clientEP.Close()
		clientStk.Close()
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gotRST := make(chan bool, 1)

	go func() {
		for {
			pkt := clientEP.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			proxyStack.InjectIPv4(v.AsSlice())
			v.Release()
			pkt.DecRef()
		}
	}()

	go func() {
		for {
			pkt := proxyStack.ReadOutbound(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			raw := v.AsSlice()
			if len(raw) >= 40 && raw[9] == 6 {
				ihl := int(raw[0]&0x0f) * 4
				if len(raw) >= ihl+14 && raw[ihl+13]&0x04 != 0 {
					select {
					case gotRST <- true:
					default:
					}
				}
			}
			in := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(raw),
			})
			clientEP.InjectInbound(header.IPv4ProtocolNumber, in)
			in.DecRef()
			v.Release()
			pkt.DecRef()
		}
	}()

	// Avoid unused import warning for binary in case needed later
	_ = binary.BigEndian

	dialCtx, dialCancel := context.WithTimeout(ctx, 3*time.Second)
	defer dialCancel()

	conn, err := gonet.DialContextTCP(dialCtx, clientStk, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{1, 1, 1, 1}),
		Port: 443,
	}, ipv4.ProtocolNumber)
	if err == nil {
		defer conn.Close()
		// Local 3-way handshake completes immediately; SOCKS5 rejection triggers TCP RST right after.
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		if _, readErr := conn.Read(buf); readErr == nil {
			t.Fatalf("expected read error after SOCKS5 rejection RST, got nil")
		}
	}

	select {
	case <-gotRST:
	case <-time.After(2 * time.Second):
		t.Fatalf("did not observe TCP RST packet when SOCKS5 rejected connection")
	}

	if stats.FailedConns.Load() == 0 {
		t.Fatalf("expected FailedConns >= 1, got 0")
	}
}

type stubResolver struct {
	prefix  netip.Prefix
	domains map[netip.Addr]string
}

func (r *stubResolver) LookupDomain(ip netip.Addr) (string, bool) {
	d, ok := r.domains[ip.Unmap()]
	return d, ok
}

func (r *stubResolver) IsFakeIP(ip netip.Addr) bool {
	return r.prefix.Contains(ip.Unmap())
}

func TestNetstackFakeIPDomainForwarding(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5h: %v", err)
	}
	defer ln.Close()

	gotDomain := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var g [3]byte
		if _, err := io.ReadFull(conn, g[:]); err != nil {
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x00})

		var hdr [5]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		if hdr[3] != 0x03 {
			_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		rest := make([]byte, int(hdr[4])+2)
		if _, err := io.ReadFull(conn, rest); err != nil {
			return
		}
		gotDomain <- string(rest[:int(hdr[4])])
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb})

		buf := make([]byte, 1024)
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		_, _ = conn.Write(append([]byte("SOCKS5H:"), buf[:n]...))
	}()

	fakeIP := netip.MustParseAddr("198.19.0.10")
	resolver := &stubResolver{
		prefix:  netip.MustParsePrefix("198.19.0.0/16"),
		domains: map[netip.Addr]string{fakeIP: "www.google.com"},
	}

	stats := &TCPStats{}
	proxyStack, err := New(Options{
		SocksAddr: ln.Addr().String(),
		MTU:       DefaultMTU,
		Resolver:  resolver,
		Stats:     stats,
	})
	if err != nil {
		t.Fatalf("netstack.New() error: %v", err)
	}
	defer proxyStack.Close()

	clientIP := tcpip.AddrFrom4([4]byte{10, 25, 182, 18})
	clientStk, clientEP := newTestClientStack(t, clientIP)
	defer func() {
		clientEP.Close()
		clientStk.Close()
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		for {
			pkt := clientEP.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			proxyStack.InjectIPv4(v.AsSlice())
			v.Release()
			pkt.DecRef()
		}
	}()
	go func() {
		for {
			pkt := proxyStack.ReadOutbound(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			in := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(v.AsSlice()),
			})
			clientEP.InjectInbound(header.IPv4ProtocolNumber, in)
			in.DecRef()
			v.Release()
			pkt.DecRef()
		}
	}()

	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()

	conn, err := gonet.DialContextTCP(dialCtx, clientStk, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(fakeIP.As4()),
		Port: 443,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.DialContextTCP(fakeIP) error: %v", err)
	}
	defer conn.Close()

	payload := []byte("hello google")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("Write error: %v", err)
	}
	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll error: %v", err)
	}
	if !bytes.Equal(resp, append([]byte("SOCKS5H:"), payload...)) {
		t.Fatalf("response = %q, want SOCKS5H:hello google", resp)
	}
	if d := <-gotDomain; d != "www.google.com" {
		t.Fatalf("SOCKS5h received domain = %q, want www.google.com", d)
	}
	if stats.DomainConns.Load() != 1 {
		t.Fatalf("DomainConns = %d, want 1", stats.DomainConns.Load())
	}
}

func TestNetstackStaleFakeIPSniffRecovery(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5h: %v", err)
	}
	defer ln.Close()

	gotDomain := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var g [3]byte
		if _, err := io.ReadFull(conn, g[:]); err != nil {
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x00})

		var hdr [5]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		if hdr[3] != 0x03 {
			_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		rest := make([]byte, int(hdr[4])+2)
		if _, err := io.ReadFull(conn, rest); err != nil {
			return
		}
		gotDomain <- string(rest[:int(hdr[4])])
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb})

		// Verify the peeked ClientHello bytes were replayed intact to upstream.
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		_, _ = conn.Write(append([]byte("RECOVERED:"), buf[:n]...))
	}()

	// Empty map -> 198.19.0.37 is in Fake-IP CIDR but unknown (stale from previous run).
	resolver := &stubResolver{
		prefix:  netip.MustParsePrefix("198.19.0.0/16"),
		domains: map[netip.Addr]string{},
	}

	stats := &TCPStats{}
	proxyStack, err := New(Options{
		SocksAddr: ln.Addr().String(),
		MTU:       DefaultMTU,
		Resolver:  resolver,
		Stats:     stats,
	})
	if err != nil {
		t.Fatalf("netstack.New() error: %v", err)
	}
	defer proxyStack.Close()

	clientIP := tcpip.AddrFrom4([4]byte{10, 25, 182, 18})
	clientStk, clientEP := newTestClientStack(t, clientIP)
	defer func() {
		clientEP.Close()
		clientStk.Close()
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		for {
			pkt := clientEP.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			proxyStack.InjectIPv4(v.AsSlice())
			v.Release()
			pkt.DecRef()
		}
	}()
	go func() {
		for {
			pkt := proxyStack.ReadOutbound(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			in := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(v.AsSlice()),
			})
			clientEP.InjectInbound(header.IPv4ProtocolNumber, in)
			in.DecRef()
			v.Release()
			pkt.DecRef()
		}
	}()

	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()

	conn, err := gonet.DialContextTCP(dialCtx, clientStk, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{198, 19, 0, 37}),
		Port: 443,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.DialContextTCP(stale fakeIP) error: %v", err)
	}
	defer conn.Close()

	clientHello := buildTestClientHello("www.youtube.com")
	if _, err := conn.Write(clientHello); err != nil {
		t.Fatalf("Write(clientHello) error: %v", err)
	}
	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll error: %v", err)
	}
	if !bytes.Equal(resp, append([]byte("RECOVERED:"), clientHello...)) {
		t.Fatalf("response mismatch: got %d bytes, want %d bytes", len(resp), len("RECOVERED:")+len(clientHello))
	}
	if d := <-gotDomain; d != "www.youtube.com" {
		t.Fatalf("SNI recovered domain = %q, want www.youtube.com", d)
	}
	if stats.DomainConns.Load() != 1 {
		t.Fatalf("DomainConns = %d, want 1", stats.DomainConns.Load())
	}
}
