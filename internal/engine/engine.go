//go:build windows

package engine

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"hotspot-proxy/internal/config"
	"hotspot-proxy/internal/netstack"
	"hotspot-proxy/internal/windivert"
)

const (
	packetBufSize = 65535

	// Generous WinDivert queue limits for smooth video streaming under burst load.
	divertQueueLen  = 8192
	divertQueueTime = 2000             // ms
	divertQueueSize = 16 * 1024 * 1024 // 16 MB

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

// StatsSnapshot is a point-in-time snapshot of engine metrics for CLI or Tray UI display.
type StatsSnapshot struct {
	State          State
	StartedAt      time.Time
	ActiveTCPConns int64
	TotalTCPConns  int64
	FailedTCPConns int64
	UplinkBytes    int64
	DownlinkBytes  int64
	DroppedQUIC    int64
	DroppedIPv6    int64
	DNSHijacks     int64
	RecvTCPPackets int64
	InjectPackets  int64
	InjectErrors   int64
	StackDiag      netstack.StackDiagnostics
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

// Engine orchestrates WinDivert capture/injection and the gVisor user-space TCP/IP stack.
// It has zero CLI or GUI dependencies so cmd/hotspot-cli and future cmd/hotspot-tray
// can share the exact same core.
type Engine struct {
	cfg    config.Config
	logger *slog.Logger

	mu        sync.Mutex
	state     State
	startedAt time.Time
	capHandle *windivert.Handle
	injHandle *windivert.Handle
	ns        *netstack.Stack
	runCancel context.CancelFunc
	doneCh    chan struct{}

	tcpStats       netstack.TCPStats
	droppedQUIC    atomic.Int64
	droppedIPv6    atomic.Int64
	dnsHijacks     atomic.Int64
	recvTCPPackets atomic.Int64
	injectPackets  atomic.Int64
	injectErrors   atomic.Int64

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
		flowIface: make(map[flowKey]ifaceEntry, 256),
	}, nil
}

// Config returns a copy of the validated runtime configuration.
func (e *Engine) Config() config.Config {
	return e.cfg
}

// Start opens the WinDivert handles, starts the gVisor netstack, and blocks until
// ctx is canceled, Stop() is called, or an unrecoverable error occurs.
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

	// Handle A: capture POST-NAT IPv4 TCP + UDP 443 + IPv6 on NETWORK_FORWARD.
	capHandle, err := windivert.Open(forwardFilter, windivert.LayerNetworkForward, 0, windivert.FlagDefault)
	if err != nil {
		rollback()
		return fmt.Errorf("打开 WinDivert 转发层捕获句柄失败: %w", err)
	}

	// Best-effort tuning for high throughput.
	_ = capHandle.SetParam(windivert.ParamQueueLen, divertQueueLen)
	_ = capHandle.SetParam(windivert.ParamQueueTime, divertQueueTime)
	_ = capHandle.SetParam(windivert.ParamQueueSize, divertQueueSize)

	// Handle B: inject netstack return packets as INBOUND on NETWORK layer.
	injHandle, err := windivert.Open("false", windivert.LayerNetwork, 0, windivert.FlagSendOnly)
	if err != nil {
		_ = capHandle.Close()
		rollback()
		return fmt.Errorf("打开 WinDivert 回注句柄失败: %w", err)
	}

	ns, err := netstack.New(netstack.Options{
		SocksAddr: e.cfg.SocksAddr(),
		MTU:       netstack.DefaultMTU,
		Debug:     e.cfg.Debug,
		Logger:    e.logger,
		Stats:     &e.tcpStats,
	})
	if err != nil {
		_ = injHandle.Close()
		_ = capHandle.Close()
		rollback()
		return fmt.Errorf("初始化 gVisor Netstack 失败: %w", err)
	}

	runCtx, runCancel := context.WithCancel(ctx)
	doneCh := make(chan struct{})

	e.mu.Lock()
	e.capHandle = capHandle
	e.injHandle = injHandle
	e.ns = ns
	e.runCancel = runCancel
	e.doneCh = doneCh
	e.startedAt = time.Now()
	e.state = StateRunning
	e.mu.Unlock()

	e.logger.Info("透明代理引擎已启动",
		"host_ip", e.cfg.HostIP,
		"hotspot_cidr", e.cfg.HotspotCIDR,
		"socks5", e.cfg.SocksAddr(),
		"udp_mode", e.cfg.UDPMode,
	)

	var loopWG sync.WaitGroup
	errCh := make(chan error, 2)

	loopWG.Add(2)
	go func() {
		defer loopWG.Done()
		if err := e.recvLoop(runCtx, capHandle, ns); err != nil {
			errCh <- err
		}
	}()
	go func() {
		defer loopWG.Done()
		if err := e.injectLoop(runCtx, injHandle, ns); err != nil {
			errCh <- err
		}
	}()

	var runErr error
	select {
	case <-runCtx.Done():
	case err := <-errCh:
		runErr = err
	}

	// Tear down in strict order so hotspot clients immediately resume direct connectivity.
	e.shutdownResources()
	loopWG.Wait()

	e.mu.Lock()
	e.state = StateStopped
	e.capHandle = nil
	e.injHandle = nil
	e.ns = nil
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
	if e.state == StateRunning || e.state == StateStarting {
		e.state = StateStopping
	}
	capH := e.capHandle
	injH := e.injHandle
	ns := e.ns
	cancel := e.runCancel
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	// Close capture handle first so Windows immediately stops diverting hotspot packets.
	if capH != nil {
		_ = capH.Close()
	}
	if ns != nil {
		ns.Close()
	}
	if injH != nil {
		_ = injH.Close()
	}
}

// Stats returns a thread-safe snapshot of current engine metrics.
func (e *Engine) Stats() StatsSnapshot {
	e.mu.Lock()
	state := e.state
	startedAt := e.startedAt
	ns := e.ns
	e.mu.Unlock()

	var diag netstack.StackDiagnostics
	if ns != nil {
		diag = ns.Diagnostics()
	}

	return StatsSnapshot{
		State:          state,
		StartedAt:      startedAt,
		ActiveTCPConns: e.tcpStats.ActiveConns.Load(),
		TotalTCPConns:  e.tcpStats.TotalConns.Load(),
		FailedTCPConns: e.tcpStats.FailedConns.Load(),
		UplinkBytes:    e.tcpStats.UplinkBytes.Load(),
		DownlinkBytes:  e.tcpStats.DownlinkBytes.Load(),
		DroppedQUIC:    e.droppedQUIC.Load(),
		DroppedIPv6:    e.droppedIPv6.Load(),
		DNSHijacks:     e.dnsHijacks.Load(),
		RecvTCPPackets: e.recvTCPPackets.Load(),
		InjectPackets:  e.injectPackets.Load(),
		InjectErrors:   e.injectErrors.Load(),
		StackDiag:      diag,
	}
}

func (e *Engine) recvLoop(ctx context.Context, capHandle *windivert.Handle, ns *netstack.Stack) error {
	buf := make([]byte, packetBufSize)
	var addr windivert.Address

	for {
		n, err := capHandle.Recv(buf, &addr)
		if err != nil {
			if ctx.Err() != nil || windivert.IsClosedError(err) {
				return nil
			}
			return fmt.Errorf("WinDivertRecv 异常: %w", err)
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
		case 17: // UDP (Phase 1 filter captures UDP 443 QUIC only)
			e.droppedQUIC.Add(1)
			continue

		case 6: // TCP
			e.recvTCPPackets.Add(1)
			e.recordOutboundIface(raw, addr.IfIdx, addr.SubIfIdx)

			// Unconditionally recalculate IP/TCP checksums before injecting into gVisor
			// so offloaded or ICS NAT impostor packets are never silently dropped.
			windivert.HelperCalcChecksums(raw, &addr, windivert.ChecksumAll)

			ns.InjectIPv4(raw)
		}
	}
}

func (e *Engine) injectLoop(ctx context.Context, injHandle *windivert.Handle, ns *netstack.Stack) error {
	var lastWarn time.Time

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

			if _, err := injHandle.Send(raw, &sendAddr); err != nil {
				if ctx.Err() != nil || windivert.IsClosedError(err) {
					view.Release()
					pkt.DecRef()
					return nil
				}
				errCount := e.injectErrors.Add(1)
				if e.cfg.Debug || errCount <= 5 || time.Since(lastWarn) >= 5*time.Second {
					lastWarn = time.Now()
					e.logger.Warn("WinDivertSend 回注失败",
						"count", errCount,
						"ifIdx", ifIdx,
						"subIfIdx", subIfIdx,
						"len", len(raw),
						"err", err,
					)
				}
			} else {
				e.injectPackets.Add(1)
			}
		}

		view.Release()
		pkt.DecRef()
	}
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
		// Hard cap fallback if all entries are fresh.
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
