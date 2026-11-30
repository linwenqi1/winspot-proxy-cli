//go:build windows

package engine

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hotspot-proxy/internal/config"
	"hotspot-proxy/internal/dns"
	"hotspot-proxy/internal/netstack"
	"hotspot-proxy/internal/windivert"
)

const (
	packetBufSize    = 65535
	dnsPacketBufSize = 4096

	// Generous WinDivert queue limits for smooth video streaming under burst load.
	divertQueueLen  = 8192
	divertQueueTime = 2000             // ms
	divertQueueSize = 16 * 1024 * 1024 // 16 MB

	dnsQueueLen  = 4096
	dnsQueueSize = 4 * 1024 * 1024 // 4 MB

	preSniffPriority    = 100
	preMatchWaitTimeout = 3 * time.Millisecond
	maxConcurrentDefer  = 128

	maxConcurrentDNS    = 256
	maxFlowIfaceEntries = 16384
	flowIfaceTTL        = 5 * time.Minute
)

// State represents the lifecycle state of the proxy engine.
type State string

const (
	StateStopped  State = "stopped"
	StateStarting State = "starting"
	StateRunning  State = "running"
	StateStopping State = "stopping"
)

// StatsSnapshot is a point-in-time snapshot of engine metrics.
type StatsSnapshot struct {
	State              State
	StartedAt          time.Time
	ActiveTCPConns     int64
	TotalTCPConns      int64
	DomainTCPConns     int64
	FailedTCPConns     int64
	UplinkBytes        int64
	DownlinkBytes      int64
	DroppedQUIC        int64
	DroppedIPv6        int64
	DNSHijacks         int64
	FakeIPCount        int
	RecvTCPPackets     int64
	InjectPackets      int64
	InjectErrors       int64
	PassthroughPackets int64
	PreMatchHits       int64
	PreMatchTimeouts   int64
	StackDiag          netstack.StackDiagnostics
}

type flowKey struct {
	hostPort   uint16
	remoteIP   [4]byte
	remotePort uint16
}

type ifaceEntry struct {
	ifIdx    uint32
	subIfIdx uint32
	lastSeen int64
}

// Engine orchestrates WinDivert capture/injection, DNS hijacking (Fake-IP / Upstream),
// and the gVisor user-space TCP/IP stack.
// It has zero CLI or UI dependencies so callers can embed or reuse the core directly.
type Engine struct {
	cfg    config.Config
	logger *slog.Logger

	mu          sync.Mutex
	state       State
	startedAt   time.Time
	capHandle   *windivert.Handle
	injHandle   *windivert.Handle
	dnsHandle   *windivert.Handle
	sniffHandle *windivert.Handle
	ns          *netstack.Stack
	dnsHandler  *dns.Handler
	tracker     *flowTracker
	runCancel   context.CancelFunc
	doneCh      chan struct{}

	// Serializes concurrent WinDivertSend calls from TCP injectLoop and async DNS responders.
	sendMu       sync.Mutex
	capSendMu    sync.Mutex
	lastWarnMu   sync.Mutex
	lastSendWarn time.Time

	dnsSem   chan struct{}
	dnsWG    sync.WaitGroup
	deferSem chan struct{}
	deferWG  sync.WaitGroup

	tcpStats           netstack.TCPStats
	droppedQUIC        atomic.Int64
	droppedIPv6        atomic.Int64
	dnsHijacks         atomic.Int64
	recvTCPPackets     atomic.Int64
	injectPackets      atomic.Int64
	injectErrors       atomic.Int64
	passthroughPackets atomic.Int64
	preMatchHits       atomic.Int64
	preMatchTimeouts   atomic.Int64

	// Dynamic per-flow physical interface tracking + atomic fallback.
	lastIface atomic.Uint64 // high 32 bits: IfIdx, low 32 bits: SubIfIdx
	ifaceMu   sync.RWMutex
	flowIface map[flowKey]ifaceEntry
}

// New constructs a new Engine after validating cfg.
func New(cfg config.Config, logger *slog.Logger) (*Engine, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if _, err := cfg.ResolveHostIP(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Engine{
		cfg:       cfg,
		logger:    logger,
		state:     StateStopped,
		dnsSem:    make(chan struct{}, maxConcurrentDNS),
		deferSem:  make(chan struct{}, maxConcurrentDefer),
		flowIface: make(map[flowKey]ifaceEntry, 256),
	}, nil
}

// Config returns a copy of the validated runtime configuration.
func (e *Engine) Config() config.Config {
	return e.cfg
}

// Start opens the WinDivert handles, starts DNS hijacking (when enabled) and the gVisor
// netstack, and blocks until ctx is canceled, Stop() is called, or a fatal error occurs.
func (e *Engine) Start(ctx context.Context) error {
	forwardFilter, err := e.cfg.ForwardFilter()
	if err != nil {
		return err
	}

	e.mu.Lock()
	if e.state != StateStopped {
		e.mu.Unlock()
		return fmt.Errorf("引擎当前状态为 %s，无法重复启动", e.state)
	}
	e.state = StateStarting
	e.mu.Unlock()

	rollback := func() {
		e.mu.Lock()
		e.state = StateStopped
		e.mu.Unlock()
	}

	var dnsHandler *dns.Handler
	var dnsHandle *windivert.Handle
	if e.cfg.DNSEnabled() {
		dnsHandler, err = dns.NewHandler(dns.Options{
			Mode:            e.cfg.DNSMode,
			FakeIPPrefix:    e.cfg.ParsedFakeIPPrefix,
			FakeIPCachePath: resolveCachePath(e.cfg.FakeIPCache),
			UpstreamAddr:    e.cfg.DNSAddr(),
			SocksAddr:       e.cfg.SocksAddr(),
			FallbackDNSIP:   e.cfg.FallbackDNSIP,
			FallbackDNSPort: e.cfg.FallbackDNSPort,
			Debug:           e.cfg.Debug,
			Logger:          e.logger,
		})
		if err != nil {
			rollback()
			return fmt.Errorf("初始化 DNS 劫持模块失败: %w", err)
		}

		gwDNSFilter, err := e.cfg.GatewayDNSFilter()
		if err != nil {
			rollback()
			return err
		}
		// Handle C: capture hotspot client UDP 53 destined to hotspot gateway on Layer.NETWORK.
		dnsHandle, err = windivert.Open(gwDNSFilter, windivert.LayerNetwork, 0, windivert.FlagDefault)
		if err != nil {
			rollback()
			return fmt.Errorf("打开 WinDivert 网关 DNS 捕获句柄失败: %w", err)
		}
		_ = dnsHandle.SetParam(windivert.ParamQueueLen, dnsQueueLen)
		_ = dnsHandle.SetParam(windivert.ParamQueueTime, divertQueueTime)
		_ = dnsHandle.SetParam(windivert.ParamQueueSize, dnsQueueSize)
	}

	var sniffHandle *windivert.Handle
	var tracker *flowTracker
	if e.cfg.StrictHotspot {
		preFilter, err := e.cfg.PreNATSniffFilter()
		if err != nil {
			if dnsHandle != nil {
				_ = dnsHandle.Close()
			}
			rollback()
			return err
		}
		// Handle D: read-only SNIFF handle capturing PRE-NAT SYNs & UDP 53/443 at higher priority.
		sniffHandle, err = windivert.Open(preFilter, windivert.LayerNetworkForward, preSniffPriority, windivert.FlagSniff)
		if err != nil {
			if dnsHandle != nil {
				_ = dnsHandle.Close()
			}
			rollback()
			return fmt.Errorf("打开 WinDivert PRE-NAT 旁路句柄失败: %w", err)
		}
		_ = sniffHandle.SetParam(windivert.ParamQueueLen, dnsQueueLen)
		_ = sniffHandle.SetParam(windivert.ParamQueueTime, divertQueueTime)
		_ = sniffHandle.SetParam(windivert.ParamQueueSize, dnsQueueSize)

		var fakePrefix netip.Prefix
		if e.cfg.DNSMode == config.DNSModeFakeIP {
			fakePrefix = e.cfg.ParsedFakeIPPrefix
		}
		tracker = newFlowTracker(e.cfg.ClientStartIP, e.cfg.ClientEndIP, fakePrefix)
	}

	// Handle A: capture POST-NAT IPv4 TCP + UDP 443 (+ UDP 53 when DNS enabled) on NETWORK_FORWARD.
	capHandle, err := windivert.Open(forwardFilter, windivert.LayerNetworkForward, 0, windivert.FlagDefault)
	if err != nil {
		if sniffHandle != nil {
			_ = sniffHandle.Close()
		}
		if dnsHandle != nil {
			_ = dnsHandle.Close()
		}
		rollback()
		return fmt.Errorf("打开 WinDivert 转发层捕获句柄失败: %w", err)
	}

	// Best-effort tuning for high throughput.
	_ = capHandle.SetParam(windivert.ParamQueueLen, divertQueueLen)
	_ = capHandle.SetParam(windivert.ParamQueueTime, divertQueueTime)
	_ = capHandle.SetParam(windivert.ParamQueueSize, divertQueueSize)

	// Handle B: inject netstack TCP & DNS return packets on NETWORK layer.
	injHandle, err := windivert.Open("false", windivert.LayerNetwork, 0, windivert.FlagSendOnly)
	if err != nil {
		_ = capHandle.Close()
		if sniffHandle != nil {
			_ = sniffHandle.Close()
		}
		if dnsHandle != nil {
			_ = dnsHandle.Close()
		}
		rollback()
		return fmt.Errorf("打开 WinDivert 回注句柄失败: %w", err)
	}

	var resolver netstack.DomainResolver
	if dnsHandler != nil {
		resolver = dnsHandler
	}

	ns, err := netstack.New(netstack.Options{
		SocksAddr: e.cfg.SocksAddr(),
		MTU:       netstack.DefaultMTU,
		Resolver:  resolver,
		Debug:     e.cfg.Debug,
		Logger:    e.logger,
		Stats:     &e.tcpStats,
	})
	if err != nil {
		_ = injHandle.Close()
		_ = capHandle.Close()
		if sniffHandle != nil {
			_ = sniffHandle.Close()
		}
		if dnsHandle != nil {
			_ = dnsHandle.Close()
		}
		rollback()
		return fmt.Errorf("初始化 gVisor Netstack 失败: %w", err)
	}

	// Use an independent context for injectLoop so it can still flush RST packets
	// to mobile clients for ~80ms after the caller cancels ctx (Ctrl+C).
	runCtx, runCancel := context.WithCancel(context.Background())
	doneCh := make(chan struct{})

	e.mu.Lock()
	e.capHandle = capHandle
	e.injHandle = injHandle
	e.dnsHandle = dnsHandle
	e.sniffHandle = sniffHandle
	e.ns = ns
	e.dnsHandler = dnsHandler
	e.tracker = tracker
	e.runCancel = runCancel
	e.doneCh = doneCh
	e.startedAt = time.Now()
	e.state = StateRunning
	e.mu.Unlock()

	restoredFakeIPs := 0
	if dnsHandler != nil {
		restoredFakeIPs = dnsHandler.FakeIPCount()
	}

	e.logger.Info("透明代理引擎已启动",
		"host_ip", e.cfg.HostIP,
		"hotspot_cidr", e.cfg.HotspotCIDR,
		"socks5", e.cfg.SocksAddr(),
		"dns_mode", e.cfg.DNSMode,
		"strict_hotspot", e.cfg.StrictHotspot,
		"fakeip_restored", restoredFakeIPs,
		"udp_mode", e.cfg.UDPMode,
	)

	var loopWG sync.WaitGroup
	errCh := make(chan error, 4)

	loopWG.Add(2)
	go func() {
		defer loopWG.Done()
		if err := e.recvLoop(runCtx, capHandle, injHandle, ns, dnsHandler, tracker); err != nil {
			errCh <- err
		}
	}()
	go func() {
		defer loopWG.Done()
		if err := e.injectLoop(runCtx, injHandle, ns); err != nil {
			errCh <- err
		}
	}()
	if dnsHandle != nil && dnsHandler != nil {
		loopWG.Add(1)
		go func() {
			defer loopWG.Done()
			if err := e.gatewayDNSLoop(runCtx, dnsHandle, injHandle, dnsHandler); err != nil {
				errCh <- err
			}
		}()
	}
	if sniffHandle != nil && tracker != nil {
		loopWG.Add(1)
		go func() {
			defer loopWG.Done()
			if err := e.preSniffLoop(runCtx, sniffHandle, tracker); err != nil {
				errCh <- err
			}
		}()
	}

	var runErr error
	select {
	case <-ctx.Done():
	case <-runCtx.Done():
	case err := <-errCh:
		runErr = err
	}

	// Tear down in strict order so hotspot clients immediately receive RSTs for
	// active Fake-IP connections, Fake-IP cache is saved, and direct routing resumes.
	e.shutdownResources()
	loopWG.Wait()
	e.deferWG.Wait()
	e.dnsWG.Wait()

	e.mu.Lock()
	e.state = StateStopped
	e.capHandle = nil
	e.injHandle = nil
	e.dnsHandle = nil
	e.sniffHandle = nil
	e.ns = nil
	e.dnsHandler = nil
	e.tracker = nil
	e.runCancel = nil
	close(doneCh)
	e.doneCh = nil
	e.mu.Unlock()

	e.logger.Info("透明代理引擎已停止，热点流量已恢复系统直连")
	return runErr
}

// Stop idempotently stops the running engine and waits for all resources to close.
func (e *Engine) Stop() error {
	e.mu.Lock()
	if e.state == StateStopped {
		e.mu.Unlock()
		return nil
	}
	doneCh := e.doneCh
	e.mu.Unlock()

	e.shutdownResources()

	if doneCh != nil {
		<-doneCh
	}
	return nil
}

func (e *Engine) shutdownResources() {
	e.mu.Lock()
	if e.state == StateStopped || e.state == StateStopping {
		e.mu.Unlock()
		return
	}
	e.state = StateStopping
	capH := e.capHandle
	dnsH := e.dnsHandle
	sniffH := e.sniffHandle
	injH := e.injHandle
	ns := e.ns
	dh := e.dnsHandler
	cancel := e.runCancel
	e.mu.Unlock()

	// 1. Close capture handles first so Windows immediately stops diverting new traffic & DNS.
	if capH != nil {
		_ = capH.Close()
	}
	if dnsH != nil {
		_ = dnsH.Close()
	}
	if sniffH != nil {
		_ = sniffH.Close()
	}

	// 2. Send TCP RST to all active phone sockets while injectLoop + injH are still alive,
	// so mobile devices drop Fake-IP sockets immediately instead of hanging.
	if ns != nil {
		ns.AbortActive()
		time.Sleep(80 * time.Millisecond)
	}

	// 3. Cancel loops and persist Fake-IP cache to disk so next startup has zero stale IPs.
	if cancel != nil {
		cancel()
	}
	if dh != nil {
		if err := dh.Close(); err != nil {
			e.logger.Warn("保存 Fake-IP 缓存失败", "err", err)
		}
	}

	// 4. Close netstack and injection handle.
	if ns != nil {
		ns.Close()
	}
	if injH != nil {
		_ = injH.Close()
	}
}

func resolveCachePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	if exe, err := os.Executable(); err == nil {
		return filepath.Join(filepath.Dir(exe), p)
	}
	return p
}

// Stats returns a thread-safe snapshot of current engine metrics.
func (e *Engine) Stats() StatsSnapshot {
	e.mu.Lock()
	state := e.state
	startedAt := e.startedAt
	ns := e.ns
	dh := e.dnsHandler
	e.mu.Unlock()

	var diag netstack.StackDiagnostics
	if ns != nil {
		diag = ns.Diagnostics()
	}
	fakeIPCount := 0
	if dh != nil {
		fakeIPCount = dh.FakeIPCount()
	}

	return StatsSnapshot{
		State:          state,
		StartedAt:      startedAt,
		ActiveTCPConns: e.tcpStats.ActiveConns.Load(),
		TotalTCPConns:  e.tcpStats.TotalConns.Load(),
		DomainTCPConns: e.tcpStats.DomainConns.Load(),
		FailedTCPConns: e.tcpStats.FailedConns.Load(),
		UplinkBytes:    e.tcpStats.UplinkBytes.Load(),
		DownlinkBytes:  e.tcpStats.DownlinkBytes.Load(),
		DroppedQUIC:    e.droppedQUIC.Load(),
		DroppedIPv6:    e.droppedIPv6.Load(),
		DNSHijacks:     e.dnsHijacks.Load(),
		FakeIPCount:    fakeIPCount,
		RecvTCPPackets:     e.recvTCPPackets.Load(),
		InjectPackets:      e.injectPackets.Load(),
		InjectErrors:       e.injectErrors.Load(),
		PassthroughPackets: e.passthroughPackets.Load(),
		PreMatchHits:       e.preMatchHits.Load(),
		PreMatchTimeouts:   e.preMatchTimeouts.Load(),
		StackDiag:          diag,
	}
}

func (e *Engine) preSniffLoop(ctx context.Context, sniffHandle *windivert.Handle, tracker *flowTracker) error {
	buf := make([]byte, dnsPacketBufSize)
	var addr windivert.Address

	for {
		n, err := sniffHandle.Recv(buf, &addr)
		if err != nil {
			if ctx.Err() != nil || windivert.IsClosedError(err) {
				return nil
			}
			return fmt.Errorf("WinDivertRecv(PreSniff) 异常: %w", err)
		}
		if n < 28 {
			continue
		}
		tracker.RecordPrePacket(buf[:n])
	}
}

func (e *Engine) recvLoop(
	ctx context.Context,
	capHandle *windivert.Handle,
	injHandle *windivert.Handle,
	ns *netstack.Stack,
	dnsHandler *dns.Handler,
	tracker *flowTracker,
) error {
	buf := make([]byte, packetBufSize)
	var addr windivert.Address

	for {
		n, err := capHandle.Recv(buf, &addr)
		if err != nil {
			if ctx.Err() != nil || windivert.IsClosedError(err) {
				return nil
			}
			return fmt.Errorf("WinDivertRecv(Forward) 异常: %w", err)
		}
		if n <= 0 {
			continue
		}

		raw := buf[:n]
		version := raw[0] >> 4

		// Drop IPv6 packets to force IPv4 fallback.
		if version == 6 || addr.IPv6() {
			e.droppedIPv6.Add(1)
			continue
		}
		if version != 4 || n < 20 {
			continue
		}

		proto := raw[9]
		switch proto {
		case 17: // UDP: either DNS (port 53) or QUIC (port 443)
			if tracker != nil {
				verdict, waitCh, udpKey := tracker.ClassifyPostUDP(raw)
				switch verdict {
				case verdictPassthrough:
					e.passThroughForward(capHandle, raw, &addr)
					continue
				case verdictHotspot:
					e.preMatchHits.Add(1)
				case verdictUnknown:
					e.deferPostUDP(ctx, capHandle, injHandle, dnsHandler, tracker, raw, addr, waitCh, udpKey)
					continue
				}
			}
			e.handleHotspotUDP(ctx, injHandle, dnsHandler, raw, addr.IfIdx, addr.SubIfIdx)

		case 6: // TCP
			if tracker != nil {
				verdict, waitCh, synKey, fk := tracker.ClassifyPostTCP(raw)
				switch verdict {
				case verdictPassthrough:
					e.passThroughForward(capHandle, raw, &addr)
					continue
				case verdictHotspot:
					e.preMatchHits.Add(1)
				case verdictUnknown:
					e.deferPostTCP(ctx, capHandle, ns, tracker, raw, addr, waitCh, synKey, fk)
					continue
				}
			}
			e.handleHotspotTCP(ns, raw, &addr)
		}
	}
}

func (e *Engine) handleHotspotUDP(
	ctx context.Context,
	injHandle *windivert.Handle,
	dnsHandler *dns.Handler,
	raw []byte,
	ifIdx, subIfIdx uint32,
) {
	ihl := int(raw[0]&0x0f) * 4
	if dnsHandler != nil && ihl >= 20 && len(raw) >= ihl+8 {
		dstPort := binary.BigEndian.Uint16(raw[ihl+2 : ihl+4])
		if dstPort == 53 {
			// Hardcoded external DNS: reply INBOUND to physical NIC so ICS NAT reverses it.
			e.dispatchUDPDNS(ctx, injHandle, dnsHandler, raw, ifIdx, subIfIdx, false)
			return
		}
	}
	e.droppedQUIC.Add(1)
}

func (e *Engine) handleHotspotTCP(ns *netstack.Stack, raw []byte, addr *windivert.Address) {
	e.recvTCPPackets.Add(1)
	e.recordOutboundIface(raw, addr.IfIdx, addr.SubIfIdx)

	// Unconditionally recalculate IP/TCP checksums before injecting into gVisor
	// so offloaded or ICS NAT impostor packets are never silently dropped.
	windivert.HelperCalcChecksums(raw, addr, windivert.ChecksumAll)

	ns.InjectIPv4(raw)
}

func (e *Engine) passThroughForward(capHandle *windivert.Handle, raw []byte, addr *windivert.Address) {
	e.capSendMu.Lock()
	_, err := capHandle.Send(raw, addr)
	e.capSendMu.Unlock()
	if err == nil {
		e.passthroughPackets.Add(1)
	}
}

func (e *Engine) deferPostTCP(
	ctx context.Context,
	capHandle *windivert.Handle,
	ns *netstack.Stack,
	tracker *flowTracker,
	raw []byte,
	addr windivert.Address,
	waitCh <-chan struct{},
	synKey tcpSynKey,
	fk flowKey,
) {
	select {
	case e.deferSem <- struct{}{}:
	default:
		// Concurrency saturated: fail-open to avoid blocking non-hotspot traffic.
		e.preMatchTimeouts.Add(1)
		e.passThroughForward(capHandle, raw, &addr)
		return
	}

	pktCopy := make([]byte, len(raw))
	copy(pktCopy, raw)

	e.deferWG.Add(1)
	go func() {
		defer e.deferWG.Done()
		defer func() { <-e.deferSem }()

		timer := time.NewTimer(preMatchWaitTimeout)
		defer timer.Stop()

		select {
		case <-waitCh:
		case <-timer.C:
		case <-ctx.Done():
			return
		}

		switch tracker.ResolvePostTCP(synKey, fk) {
		case verdictHotspot:
			e.preMatchHits.Add(1)
			e.handleHotspotTCP(ns, pktCopy, &addr)
		case verdictPassthrough:
			e.preMatchHits.Add(1)
			e.passThroughForward(capHandle, pktCopy, &addr)
		default:
			e.preMatchTimeouts.Add(1)
			e.passThroughForward(capHandle, pktCopy, &addr)
		}
	}()
}

func (e *Engine) deferPostUDP(
	ctx context.Context,
	capHandle *windivert.Handle,
	injHandle *windivert.Handle,
	dnsHandler *dns.Handler,
	tracker *flowTracker,
	raw []byte,
	addr windivert.Address,
	waitCh <-chan struct{},
	udpKey udpSigKey,
) {
	select {
	case e.deferSem <- struct{}{}:
	default:
		e.preMatchTimeouts.Add(1)
		e.passThroughForward(capHandle, raw, &addr)
		return
	}

	pktCopy := make([]byte, len(raw))
	copy(pktCopy, raw)

	e.deferWG.Add(1)
	go func() {
		defer e.deferWG.Done()
		defer func() { <-e.deferSem }()

		timer := time.NewTimer(preMatchWaitTimeout)
		defer timer.Stop()

		select {
		case <-waitCh:
		case <-timer.C:
		case <-ctx.Done():
			return
		}

		switch tracker.ResolvePostUDP(udpKey) {
		case verdictHotspot:
			e.preMatchHits.Add(1)
			e.handleHotspotUDP(ctx, injHandle, dnsHandler, pktCopy, addr.IfIdx, addr.SubIfIdx)
		case verdictPassthrough:
			e.preMatchHits.Add(1)
			e.passThroughForward(capHandle, pktCopy, &addr)
		default:
			e.preMatchTimeouts.Add(1)
			e.passThroughForward(capHandle, pktCopy, &addr)
		}
	}()
}

func (e *Engine) gatewayDNSLoop(
	ctx context.Context,
	dnsHandle *windivert.Handle,
	injHandle *windivert.Handle,
	dnsHandler *dns.Handler,
) error {
	buf := make([]byte, dnsPacketBufSize)
	var addr windivert.Address

	for {
		n, err := dnsHandle.Recv(buf, &addr)
		if err != nil {
			if ctx.Err() != nil || windivert.IsClosedError(err) {
				return nil
			}
			return fmt.Errorf("WinDivertRecv(GatewayDNS) 异常: %w", err)
		}
		if n < 28 {
			continue
		}

		raw := buf[:n]
		if raw[0]>>4 != 4 || raw[9] != 17 {
			continue
		}

		// Hotspot gateway DNS: reply OUTBOUND onto hotspot NIC directly back to phone.
		e.dispatchUDPDNS(ctx, injHandle, dnsHandler, raw, addr.IfIdx, addr.SubIfIdx, true)
	}
}

func (e *Engine) dispatchUDPDNS(
	ctx context.Context,
	injHandle *windivert.Handle,
	dnsHandler *dns.Handler,
	raw []byte,
	ifIdx, subIfIdx uint32,
	outbound bool,
) {
	ihl := int(raw[0]&0x0f) * 4
	if ihl < 20 || len(raw) < ihl+8+12 {
		return
	}

	var srcIP, dstIP [4]byte
	copy(srcIP[:], raw[12:16])
	copy(dstIP[:], raw[16:20])

	srcPort := binary.BigEndian.Uint16(raw[ihl : ihl+2])
	dstPort := binary.BigEndian.Uint16(raw[ihl+2 : ihl+4])
	udpLen := int(binary.BigEndian.Uint16(raw[ihl+4 : ihl+6]))
	if udpLen < 8 || ihl+udpLen > len(raw) {
		udpLen = len(raw) - ihl
	}
	if udpLen <= 8 {
		return
	}

	query := make([]byte, udpLen-8)
	copy(query, raw[ihl+8:ihl+udpLen])

	select {
	case e.dnsSem <- struct{}{}:
	default:
		// Drop excess DNS queries if concurrency cap is reached.
		return
	}

	e.dnsHijacks.Add(1)
	e.dnsWG.Add(1)
	go func() {
		defer e.dnsWG.Done()
		defer func() { <-e.dnsSem }()

		respPayload, err := dnsHandler.HandleQuery(ctx, query)
		if err != nil || len(respPayload) == 0 {
			if err != nil && e.cfg.Debug && ctx.Err() == nil {
				e.logger.Debug("DNS 处理失败", "err", err)
			}
			return
		}

		// Swap src/dst IP and port to form the reply packet.
		respPkt, err := dns.BuildIPv4UDPPacket(dstIP, srcIP, dstPort, srcPort, respPayload)
		if err != nil {
			return
		}

		sendAddr := windivert.Address{
			Layer:    uint8(windivert.LayerNetwork),
			IfIdx:    ifIdx,
			SubIfIdx: subIfIdx,
		}
		sendAddr.SetOutbound(outbound)
		windivert.HelperCalcChecksums(respPkt, &sendAddr, windivert.ChecksumAll)

		e.sendPacket(ctx, injHandle, respPkt, &sendAddr)
	}()
}

func (e *Engine) injectLoop(ctx context.Context, injHandle *windivert.Handle, ns *netstack.Stack) error {
	for {
		pkt := ns.ReadOutbound(ctx)
		if pkt == nil {
			return nil
		}

		view := pkt.ToView()
		raw := view.AsSlice()
		if len(raw) >= 20 && raw[0]>>4 == 4 {
			ifIdx, subIfIdx := e.lookupReturnIface(raw)
			sendAddr := windivert.Address{
				Layer:    uint8(windivert.LayerNetwork),
				Flags:    0, // Outbound=0 => INBOUND injection into physical NIC
				IfIdx:    ifIdx,
				SubIfIdx: subIfIdx,
			}
			windivert.HelperCalcChecksums(raw, &sendAddr, windivert.ChecksumAll)

			if closed := e.sendPacket(ctx, injHandle, raw, &sendAddr); closed {
				view.Release()
				pkt.DecRef()
				return nil
			}
		}

		view.Release()
		pkt.DecRef()
	}
}

func (e *Engine) sendPacket(ctx context.Context, injHandle *windivert.Handle, raw []byte, addr *windivert.Address) (closed bool) {
	e.sendMu.Lock()
	_, err := injHandle.Send(raw, addr)
	e.sendMu.Unlock()

	if err != nil {
		if ctx.Err() != nil || windivert.IsClosedError(err) {
			return true
		}
		errCount := e.injectErrors.Add(1)
		e.lastWarnMu.Lock()
		shouldWarn := e.cfg.Debug || errCount <= 5 || time.Since(e.lastSendWarn) >= 5*time.Second
		if shouldWarn {
			e.lastSendWarn = time.Now()
		}
		e.lastWarnMu.Unlock()
		if shouldWarn {
			e.logger.Warn("WinDivertSend 回注失败",
				"count", errCount,
				"ifIdx", addr.IfIdx,
				"subIfIdx", addr.SubIfIdx,
				"outbound", addr.Outbound(),
				"len", len(raw),
				"err", err,
			)
		}
		return false
	}

	e.injectPackets.Add(1)
	return false
}

func packIface(ifIdx, subIfIdx uint32) uint64 {
	return (uint64(ifIdx) << 32) | uint64(subIfIdx)
}

func unpackIface(v uint64) (uint32, uint32) {
	return uint32(v >> 32), uint32(v & 0xffffffff)
}

func (e *Engine) recordOutboundIface(ipv4TCP []byte, ifIdx, subIfIdx uint32) {
	e.lastIface.Store(packIface(ifIdx, subIfIdx))

	ihl := int(ipv4TCP[0]&0x0f) * 4
	if ihl < 20 || len(ipv4TCP) < ihl+4 {
		return
	}

	var key flowKey
	key.hostPort = binary.BigEndian.Uint16(ipv4TCP[ihl : ihl+2])
	copy(key.remoteIP[:], ipv4TCP[16:20])
	key.remotePort = binary.BigEndian.Uint16(ipv4TCP[ihl+2 : ihl+4])

	now := time.Now().UnixNano()

	// Fast path: if already mapped to the same interface, avoid write lock.
	e.ifaceMu.RLock()
	existing, ok := e.flowIface[key]
	e.ifaceMu.RUnlock()
	if ok && existing.ifIdx == ifIdx && existing.subIfIdx == subIfIdx {
		return
	}

	e.ifaceMu.Lock()
	if len(e.flowIface) >= maxFlowIfaceEntries {
		cutoff := now - int64(flowIfaceTTL)
		for k, v := range e.flowIface {
			if v.lastSeen < cutoff {
				delete(e.flowIface, k)
			}
		}
		if len(e.flowIface) >= maxFlowIfaceEntries {
			clear(e.flowIface)
		}
	}
	e.flowIface[key] = ifaceEntry{
		ifIdx:    ifIdx,
		subIfIdx: subIfIdx,
		lastSeen: now,
	}
	e.ifaceMu.Unlock()
}

func (e *Engine) lookupReturnIface(ipv4TCP []byte) (uint32, uint32) {
	ihl := int(ipv4TCP[0]&0x0f) * 4
	if ihl >= 20 && len(ipv4TCP) >= ihl+4 {
		// Outbound from netstack has Src=remoteIP:remotePort, Dst=HostIP:hostPort.
		var key flowKey
		copy(key.remoteIP[:], ipv4TCP[12:16])
		key.remotePort = binary.BigEndian.Uint16(ipv4TCP[ihl : ihl+2])
		key.hostPort = binary.BigEndian.Uint16(ipv4TCP[ihl+2 : ihl+4])

		e.ifaceMu.RLock()
		entry, ok := e.flowIface[key]
		e.ifaceMu.RUnlock()
		if ok {
			return entry.ifIdx, entry.subIfIdx
		}
	}

	return unpackIface(e.lastIface.Load())
}
