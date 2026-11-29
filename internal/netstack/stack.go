package netstack

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"hotspot-proxy/internal/socks5"
)

const (
	// DefaultMTU uses 1460 bytes (slightly below standard 1500) to avoid PMTU
	// blackholes on Wi-Fi hotspot / PPPoE / campus networks.
	DefaultMTU         = 1460
	defaultNICID       = tcpip.NICID(1)
	defaultChannelSize = 4096
	maxInFlightTCP     = 2048

	tcpBufMin     = 4 * 1024
	tcpBufDefault = 256 * 1024
	tcpBufMax     = 4 * 1024 * 1024

	// Generous half-close grace window so long-running HTTP/1.1 downloads after
	// client FIN are not prematurely aborted.
	halfCloseGrace = 60 * time.Second
)

// TCPStats holds atomic counters updated by the netstack TCP forwarder.
type TCPStats struct {
	ActiveConns   atomic.Int64
	TotalConns    atomic.Int64
	FailedConns   atomic.Int64
	UplinkBytes   atomic.Int64
	DownlinkBytes atomic.Int64
}

// StackDiagnostics exposes internal gVisor TCP/IP drop and retransmit counters.
type StackDiagnostics struct {
	ChecksumErrors   uint64
	InvalidSegments  uint64
	Retransmits      uint64
	Timeouts         uint64
	Resets           uint64
	MaxInFlightDrops uint64
	MalformedIP      uint64
	OutboundQueued   int
}

// Options configures a gVisor netstack instance.
type Options struct {
	SocksAddr string
	MTU       uint32
	Debug     bool
	Logger    *slog.Logger
	Stats     *TCPStats
}

// Stack wraps a gVisor user-space TCP/IP stack backed by a channel.Endpoint.
type Stack struct {
	stk    *stack.Stack
	ep     *channel.Endpoint
	socks  *socks5.Client
	logger *slog.Logger
	debug  bool
	stats  *TCPStats

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	wg        sync.WaitGroup

	connMu      sync.Mutex
	activeConns map[io.Closer]struct{}
}

// New initializes a gVisor IPv4/TCP netstack with PromiscuousMode, Spoofing,
// Cubic congestion control, RACK loss detection, TCP SACK, and a TCP Forwarder
// that relays connections to the configured SOCKS5 proxy.
func New(opts Options) (*Stack, error) {
	if opts.SocksAddr == "" {
		return nil, fmt.Errorf("netstack: SocksAddr 不能为空")
	}
	mtu := opts.MTU
	if mtu == 0 {
		mtu = DefaultMTU
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	stats := opts.Stats
	if stats == nil {
		stats = &TCPStats{}
	}

	stk := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
		},
	})

	// Configure TCP SACK, Cubic congestion control, RACK recovery, and buffer auto-tuning.
	sackEnabled := tcpip.TCPSACKEnabled(true)
	if err := stk.SetTransportProtocolOption(tcp.ProtocolNumber, &sackEnabled); err != nil {
		stk.Close()
		return nil, fmt.Errorf("netstack: 启用 TCP SACK 失败: %v", err)
	}

	ccOpt := tcpip.CongestionControlOption("cubic")
	if err := stk.SetTransportProtocolOption(tcp.ProtocolNumber, &ccOpt); err != nil {
		logger.Warn("netstack: 启用 Cubic 拥塞控制失败，回退默认算法", "err", err)
	}

	recovery := tcpip.TCPRecovery(tcpip.TCPRACKLossDetection)
	if err := stk.SetTransportProtocolOption(tcp.ProtocolNumber, &recovery); err != nil {
		logger.Warn("netstack: 启用 RACK 丢包检测失败", "err", err)
	}

	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	if err := stk.SetTransportProtocolOption(tcp.ProtocolNumber, &moderate); err != nil {
		stk.Close()
		return nil, fmt.Errorf("netstack: 配置 TCP 接收窗口自动调节失败: %v", err)
	}

	rcvBuf := tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     tcpBufMin,
		Default: tcpBufDefault,
		Max:     tcpBufMax,
	}
	if err := stk.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvBuf); err != nil {
		stk.Close()
		return nil, fmt.Errorf("netstack: 配置 TCP 接收缓冲区失败: %v", err)
	}

	sndBuf := tcpip.TCPSendBufferSizeRangeOption{
		Min:     tcpBufMin,
		Default: tcpBufDefault,
		Max:     tcpBufMax,
	}
	if err := stk.SetTransportProtocolOption(tcp.ProtocolNumber, &sndBuf); err != nil {
		stk.Close()
		return nil, fmt.Errorf("netstack: 配置 TCP 发送缓冲区失败: %v", err)
	}

	delayDisabled := tcpip.TCPDelayEnabled(false)
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &delayDisabled)

	ep := channel.New(defaultChannelSize, mtu, "")
	if err := stk.CreateNIC(defaultNICID, ep); err != nil {
		ep.Close()
		stk.Close()
		return nil, fmt.Errorf("netstack: CreateNIC 失败: %v", err)
	}

	if err := stk.SetPromiscuousMode(defaultNICID, true); err != nil {
		ep.Close()
		stk.Close()
		return nil, fmt.Errorf("netstack: SetPromiscuousMode 失败: %v", err)
	}

	if err := stk.SetSpoofing(defaultNICID, true); err != nil {
		ep.Close()
		stk.Close()
		return nil, fmt.Errorf("netstack: SetSpoofing 失败: %v", err)
	}

	stk.SetRouteTable([]tcpip.Route{
		{
			Destination: header.IPv4EmptySubnet,
			NIC:         defaultNICID,
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	ns := &Stack{
		stk:         stk,
		ep:          ep,
		socks:       socks5.NewClient(opts.SocksAddr),
		logger:      logger,
		debug:       opts.Debug,
		stats:       stats,
		ctx:         ctx,
		cancel:      cancel,
		activeConns: make(map[io.Closer]struct{}),
	}

	fwd := tcp.NewForwarder(stk, 0, maxInFlightTCP, ns.handleTCPForward)
	stk.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)

	return ns, nil
}

// Diagnostics returns internal gVisor TCP/IP stack counters for health visibility.
func (s *Stack) Diagnostics() StackDiagnostics {
	st := s.stk.Stats()
	return StackDiagnostics{
		ChecksumErrors:   st.TCP.ChecksumErrors.Value(),
		InvalidSegments:  st.TCP.InvalidSegmentsReceived.Value(),
		Retransmits:      st.TCP.FastRetransmit.Value() + st.TCP.SlowStartRetransmits.Value(),
		Timeouts:         st.TCP.Timeouts.Value(),
		Resets:           st.TCP.EstablishedResets.Value(),
		MaxInFlightDrops: st.TCP.ForwardMaxInFlightDrop.Value(),
		MalformedIP:      st.IP.MalformedPacketsReceived.Value(),
		OutboundQueued:   s.ep.NumQueued(),
	}
}

// InjectIPv4 feeds a raw IPv4 packet into the gVisor netstack.
// The caller's slice is copied into a gVisor packet buffer so the caller may reuse it immediately.
func (s *Stack) InjectIPv4(raw []byte) {
	if len(raw) < header.IPv4MinimumSize {
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(raw),
	})
	s.ep.InjectInbound(header.IPv4ProtocolNumber, pkt)
	pkt.DecRef()
}

// ReadOutbound blocks until the netstack emits a raw IPv4 packet or ctx is canceled / stack is closed.
// Returns nil when closed or canceled.
func (s *Stack) ReadOutbound(ctx context.Context) *stack.PacketBuffer {
	return s.ep.ReadContext(ctx)
}

// Close shuts down the gVisor stack, aborts in-flight dials, closes active connections,
// and unblocks ReadOutbound. Safe to call multiple times.
func (s *Stack) Close() {
	s.closeOnce.Do(func() {
		s.cancel()

		s.connMu.Lock()
		conns := make([]io.Closer, 0, len(s.activeConns))
		for c := range s.activeConns {
			conns = append(conns, c)
		}
		s.connMu.Unlock()

		for _, c := range conns {
			_ = c.Close()
		}

		s.ep.Close()
		s.stk.Close()
		s.wg.Wait()
	})
}

func (s *Stack) handleTCPForward(r *tcp.ForwarderRequest) {
	s.wg.Add(1)
	defer s.wg.Done()

	id := r.ID()
	dstIP, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		s.stats.FailedConns.Add(1)
		r.Complete(true)
		return
	}
	dstIP = dstIP.Unmap()
	dstPort := id.LocalPort
	srcIP, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	srcPort := id.RemotePort

	if s.ctx.Err() != nil {
		r.Complete(true)
		return
	}

	if s.debug {
		s.logger.Debug("TCP 新连接",
			"src", fmt.Sprintf("%s:%d", srcIP.Unmap(), srcPort),
			"dst", fmt.Sprintf("%s:%d", dstIP, dstPort),
		)
	}

	// Complete the local 3-way handshake with the hotspot client immediately so
	// SYN-ACK is never delayed behind remote proxy RTT, Windows ICS NAT promotes
	// the flow to ESTABLISHED right away, and client TLS ClientHello can pipeline.
	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		s.stats.FailedConns.Add(1)
		if s.debug {
			s.logger.Debug("创建 gVisor TCP Endpoint 失败",
				"dst", fmt.Sprintf("%s:%d", dstIP, dstPort),
				"err", tcpErr,
			)
		}
		r.Complete(true)
		return
	}
	r.Complete(false)

	configureEndpointKeepalive(ep)
	clientConn := gonet.NewTCPConn(&wq, ep)
	s.trackConn(clientConn)

	upstream, err := s.socks.DialIP(s.ctx, dstIP, dstPort)
	if err != nil {
		s.untrackConn(clientConn)
		s.stats.FailedConns.Add(1)
		if s.debug {
			s.logger.Debug("SOCKS5 拨号失败，发送 RST 终止连接",
				"dst", fmt.Sprintf("%s:%d", dstIP, dstPort),
				"err", err,
			)
		}
		// Abort sends an immediate TCP RST so the client fails fast instead of hanging.
		ep.Abort()
		_ = clientConn.Close()
		return
	}

	s.stats.TotalConns.Add(1)
	s.stats.ActiveConns.Add(1)
	s.trackConn(upstream)

	defer func() {
		s.untrackConn(clientConn)
		s.untrackConn(upstream)
		_ = clientConn.Close()
		_ = upstream.Close()
		s.stats.ActiveConns.Add(-1)
		if s.debug {
			s.logger.Debug("TCP 连接关闭",
				"src", fmt.Sprintf("%s:%d", srcIP.Unmap(), srcPort),
				"dst", fmt.Sprintf("%s:%d", dstIP, dstPort),
			)
		}
	}()

	relayBidirectional(clientConn, upstream, &s.stats.UplinkBytes, &s.stats.DownlinkBytes)
}

func configureEndpointKeepalive(ep tcpip.Endpoint) {
	ep.SocketOptions().SetKeepAlive(true)
	idle := tcpip.KeepaliveIdleOption(60 * time.Second)
	_ = ep.SetSockOpt(&idle)
	interval := tcpip.KeepaliveIntervalOption(15 * time.Second)
	_ = ep.SetSockOpt(&interval)
	_ = ep.SetSockOptInt(tcpip.KeepaliveCountOption, 4)
}

func (s *Stack) trackConn(c io.Closer) {
	s.connMu.Lock()
	s.activeConns[c] = struct{}{}
	s.connMu.Unlock()
}

func (s *Stack) untrackConn(c io.Closer) {
	s.connMu.Lock()
	delete(s.activeConns, c)
	s.connMu.Unlock()
}

type writeCloser interface {
	CloseWrite() error
}

func relayBidirectional(clientConn, upstream net.Conn, uplinkCounter, downlinkCounter *atomic.Int64) {
	done := make(chan error, 1)

	// Uplink: client (phone) -> upstream (SOCKS5)
	go func() {
		_, err := copyWithCounter(upstream, clientConn, uplinkCounter)
		if wc, ok := upstream.(writeCloser); ok {
			_ = wc.CloseWrite()
		}
		if err != nil {
			_ = upstream.SetReadDeadline(time.Now())
		} else {
			_ = upstream.SetReadDeadline(time.Now().Add(halfCloseGrace))
		}
		done <- err
	}()

	// Downlink: upstream (SOCKS5) -> client (phone)
	_, downErr := copyWithCounter(clientConn, upstream, downlinkCounter)
	if wc, ok := clientConn.(writeCloser); ok {
		_ = wc.CloseWrite()
	}
	if downErr != nil {
		_ = clientConn.SetReadDeadline(time.Now())
	} else {
		_ = clientConn.SetReadDeadline(time.Now().Add(halfCloseGrace))
	}

	<-done
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

func copyWithCounter(dst io.Writer, src io.Reader, counter *atomic.Int64) (int64, error) {
	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	buf := *bufPtr

	var total int64
	for {
		nr, rErr := src.Read(buf)
		if nr > 0 {
			nw, wErr := dst.Write(buf[:nr])
			if nw > 0 {
				total += int64(nw)
				counter.Add(int64(nw))
			}
			if wErr != nil {
				return total, wErr
			}
			if nr != nw {
				return total, io.ErrShortWrite
			}
		}
		if rErr != nil {
			if rErr == io.EOF {
				return total, nil
			}
			return total, rErr
		}
	}
}
