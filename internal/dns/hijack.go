package dns

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"hotspot-proxy/internal/config"
	"hotspot-proxy/internal/socks5"
)

const (
	defaultFakeIPTTL  = 1 // 1s TTL so clients recover immediately after Ctrl+C
	defaultDNSTimeout = 3 * time.Second
)

// Options configures the DNS hijacking handler.
type Options struct {
	Mode            string // "fakeip" or "upstream"
	FakeIPPrefix    netip.Prefix
	FakeIPCachePath string // optional JSON cache path for surviving restarts
	FakeIPTTL       uint32
	UpstreamAddr    string // used in "upstream" mode (e.g. 127.0.0.1:1053)
	SocksAddr       string // used in "fakeip" mode for non-A/AAAA/HTTPS fallback queries
	FallbackDNSIP   netip.Addr
	FallbackDNSPort uint16
	Debug           bool
	Logger          *slog.Logger
}

// Handler answers intercepted UDP 53 queries and provides Fake-IP -> domain lookup
// for the netstack TCP forwarder (enabling true socks5h).
type Handler struct {
	mode            string
	pool            *FakeIPPool
	ttl             uint32
	upstreamAddr    string
	socksClient     *socks5.Client
	fallbackDNSIP   netip.Addr
	fallbackDNSPort uint16
	debug           bool
	logger          *slog.Logger
}

// NewHandler creates a DNS hijack handler according to opts.Mode.
func NewHandler(opts Options) (*Handler, error) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	ttl := opts.FakeIPTTL
	if ttl == 0 {
		ttl = defaultFakeIPTTL
	}

	h := &Handler{
		mode:            opts.Mode,
		ttl:             ttl,
		upstreamAddr:    opts.UpstreamAddr,
		fallbackDNSIP:   opts.FallbackDNSIP,
		fallbackDNSPort: opts.FallbackDNSPort,
		debug:           opts.Debug,
		logger:          logger,
	}

	switch opts.Mode {
	case config.DNSModeFakeIP:
		pool, err := NewFakeIPPoolWithCache(opts.FakeIPPrefix, opts.FakeIPCachePath)
		if err != nil {
			return nil, err
		}
		h.pool = pool
		if opts.SocksAddr != "" {
			sc := socks5.NewClient(opts.SocksAddr)
			sc.ConnectTimeout = defaultDNSTimeout
			h.socksClient = sc
		}
	case config.DNSModeUpstream:
		if opts.UpstreamAddr == "" {
			return nil, fmt.Errorf("dns: upstream 模式必须指定上游 DNS 地址")
		}
	default:
		return nil, fmt.Errorf("dns: 不支持的 DNS 模式 %q", opts.Mode)
	}

	return h, nil
}

// LookupDomain resolves a Fake-IP back to its original domain name (implements netstack.DomainResolver).
func (h *Handler) LookupDomain(ip netip.Addr) (string, bool) {
	if h == nil || h.pool == nil {
		return "", false
	}
	return h.pool.Lookup(ip)
}

// IsFakeIP reports whether ip belongs to this handler's Fake-IP subnet (implements netstack.DomainResolver).
func (h *Handler) IsFakeIP(ip netip.Addr) bool {
	if h == nil || h.pool == nil {
		return false
	}
	return h.pool.IsFakeIP(ip)
}

// FakeIPCount returns the current number of cached Fake-IP domain entries.
func (h *Handler) FakeIPCount() int {
	if h == nil || h.pool == nil {
		return 0
	}
	return h.pool.Len()
}

// Close persists the Fake-IP cache to disk if configured.
func (h *Handler) Close() error {
	if h == nil || h.pool == nil {
		return nil
	}
	return h.pool.Close()
}

// HandleQuery processes a raw DNS UDP payload and returns a raw DNS response payload.
func (h *Handler) HandleQuery(ctx context.Context, query []byte) ([]byte, error) {
	if h.mode == config.DNSModeUpstream {
		return h.forwardUpstreamUDP(ctx, query)
	}
	return h.handleFakeIP(ctx, query)
}

func (h *Handler) handleFakeIP(ctx context.Context, query []byte) ([]byte, error) {
	q, err := ParseQuery(query)
	if err != nil {
		return nil, err
	}

	switch q.QType {
	case TypeA:
		if q.QClass != ClassIN || q.Name == "" {
			return BuildNODATAResponse(query, q), nil
		}
		if q.Name == "localhost" {
			return BuildAResponse(query, q, [4]byte{127, 0, 0, 1}, 60), nil
		}
		if literal, err := netip.ParseAddr(q.Name); err == nil && literal.Is4() {
			return BuildAResponse(query, q, literal.As4(), 60), nil
		}

		fakeIP, err := h.pool.Allocate(q.Name)
		if err != nil {
			return BuildServFailResponse(query, q), err
		}
		if h.debug {
			h.logger.Debug("DNS Fake-IP 响应", "domain", q.Name, "fakeip", fakeIP.String())
		}
		return BuildAResponse(query, q, fakeIP.As4(), h.ttl), nil

	case TypeAAAA, TypeHTTPS, TypeSVCB:
		// Return empty NOERROR to steer dual-stack / HTTP3 clients directly to IPv4 TCP.
		if h.debug {
			h.logger.Debug("DNS 返回 NODATA（强制 IPv4/TCP）", "domain", q.Name, "qtype", q.QType)
		}
		return BuildNODATAResponse(query, q), nil

	default:
		// Rare query types (TXT, SRV, MX, CNAME, PTR, etc.): forward via DNS-over-TCP over SOCKS5.
		if h.socksClient == nil || !h.fallbackDNSIP.IsValid() || h.fallbackDNSPort == 0 {
			return BuildNODATAResponse(query, q), nil
		}
		resp, err := h.queryViaSocks5TCP(ctx, query)
		if err != nil {
			if h.debug {
				h.logger.Debug("DNS SOCKS5 TCP 回退查询失败",
					"domain", q.Name,
					"qtype", q.QType,
					"err", err,
				)
			}
			return BuildServFailResponse(query, q), nil
		}
		return resp, nil
	}
}

func (h *Handler) forwardUpstreamUDP(ctx context.Context, query []byte) ([]byte, error) {
	dialCtx, cancel := context.WithTimeout(ctx, defaultDNSTimeout)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "udp4", h.upstreamAddr)
	if err != nil {
		return nil, fmt.Errorf("dns: 连接上游 UDP %s 失败: %w", h.upstreamAddr, err)
	}
	defer conn.Close()

	if deadline, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	if _, err := conn.Write(query); err != nil {
		return nil, fmt.Errorf("dns: 发送上游查询失败: %w", err)
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("dns: 读取上游响应失败: %w", err)
	}
	return buf[:n], nil
}

func (h *Handler) queryViaSocks5TCP(ctx context.Context, query []byte) ([]byte, error) {
	if len(query) > 65535 {
		return nil, fmt.Errorf("dns: 查询报文过长")
	}

	qCtx, cancel := context.WithTimeout(ctx, defaultDNSTimeout)
	defer cancel()

	conn, err := h.socksClient.DialIP(qCtx, h.fallbackDNSIP, h.fallbackDNSPort)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if deadline, ok := qCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	// RFC 1035 TCP framing: 2-byte big-endian length prefix + DNS payload.
	framed := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(query)))
	copy(framed[2:], query)

	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > 4096 {
		return nil, fmt.Errorf("dns: TCP 响应长度异常 (%d)", respLen)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}
