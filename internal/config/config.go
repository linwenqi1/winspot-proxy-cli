package config

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	UDPModeDropQUIC = "drop-quic"
	UDPModeSOCKS5   = "socks5"

	DNSModeFakeIP   = "fakeip"
	DNSModeUpstream = "upstream"
	DNSModeOff      = "off"
)

// Config holds runtime configuration for the transparent proxy engine.
// All network ranges and proxy endpoints are injected via configuration so
// core packages never hardcode environment-specific addresses.
type Config struct {
	HotspotCIDR   string
	HotspotGW     string
	SocksIP       string
	SocksPort     int
	HostIP        string
	DNSMode       string
	FakeIPCIDR    string
	FakeIPCache   string
	FallbackDNS   string
	DNSIP         string
	DNSPort       int
	EnableDNS     bool
	StrictHotspot bool
	UDPMode       string
	StatsInterval time.Duration
	Debug         bool

	// Computed & cached during Validate / Prepare.
	HotspotPrefix      netip.Prefix
	NetStartIP         netip.Addr
	NetEndIP           netip.Addr
	ClientStartIP      netip.Addr
	ClientEndIP        netip.Addr
	ParsedGW           netip.Addr
	ParsedHostIP       netip.Addr
	ParsedSocksIP      netip.Addr
	ParsedDNSIP        netip.Addr
	ParsedFakeIPPrefix netip.Prefix
	FallbackDNSIP      netip.Addr
	FallbackDNSPort    uint16
}

// Default returns the CLI default configuration.
func Default() Config {
	return Config{
		HotspotCIDR:   "192.168.137.0/24",
		HotspotGW:     "192.168.137.1",
		SocksIP:       "127.0.0.1",
		SocksPort:     7890,
		HostIP:        "",
		DNSMode:       DNSModeFakeIP,
		FakeIPCIDR:    "198.19.0.0/16",
		FakeIPCache:   "fakeip-cache.json",
		FallbackDNS:   "1.1.1.1:53",
		DNSIP:         "127.0.0.1",
		DNSPort:       1053,
		EnableDNS:     true,
		StrictHotspot: false,
		UDPMode:       UDPModeDropQUIC,
		StatsInterval: 30 * time.Second,
		Debug:         false,
	}
}

// DNSEnabled reports whether DNS hijacking is active.
func (c Config) DNSEnabled() bool {
	return c.DNSMode != "" && c.DNSMode != DNSModeOff
}

// Validate checks all configuration fields and computes CIDR boundary addresses.
// It performs no network or OS side effects.
func (c *Config) Validate() error {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(c.HotspotCIDR))
	if err != nil {
		return fmt.Errorf("无效的热点网段 --hotspot-cidr %q: %w", c.HotspotCIDR, err)
	}
	if !prefix.Addr().Is4() {
		return fmt.Errorf("热点网段 --hotspot-cidr %q 必须是 IPv4 CIDR", c.HotspotCIDR)
	}
	if prefix.Bits() < 8 || prefix.Bits() > 30 {
		return fmt.Errorf("热点网段 --hotspot-cidr %q 掩码长度必须在 /8 到 /30 之间", c.HotspotCIDR)
	}
	masked := prefix.Masked()
	netStart, netEnd := ipv4PrefixBounds(masked)

	gw, err := parseIPv4(c.HotspotGW)
	if err != nil {
		return fmt.Errorf("无效的热点网关 --hotspot-gw %q: %w", c.HotspotGW, err)
	}
	if !masked.Contains(gw) {
		return fmt.Errorf("热点网关 --hotspot-gw (%s) 不在热点网段 %s 内", gw, masked)
	}
	if gw == netStart || gw == netEnd {
		return fmt.Errorf("热点网关 --hotspot-gw (%s) 不能是网络地址或广播地址", gw)
	}

	clientStart := netStart.Next()
	if gw == clientStart {
		clientStart = gw.Next()
	}
	clientEnd := netEnd.Prev()
	if gw == clientEnd {
		clientEnd = gw.Prev()
	}
	if clientStart.Compare(clientEnd) > 0 {
		return fmt.Errorf("热点网段 %s 可用客户端地址范围为空", masked)
	}

	socksIP, err := parseIPv4(c.SocksIP)
	if err != nil {
		return fmt.Errorf("无效的 SOCKS5 地址 --socks-ip %q: %w", c.SocksIP, err)
	}
	if c.SocksPort < 1 || c.SocksPort > 65535 {
		return fmt.Errorf("无效的 SOCKS5 端口 --socks-port %d（有效范围 1-65535）", c.SocksPort)
	}

	dnsMode := strings.ToLower(strings.TrimSpace(c.DNSMode))
	if dnsMode == "" {
		if c.EnableDNS {
			dnsMode = DNSModeFakeIP
		} else {
			dnsMode = DNSModeOff
		}
	}
	switch dnsMode {
	case DNSModeFakeIP, DNSModeUpstream, DNSModeOff:
	default:
		return fmt.Errorf("不支持的 --dns-mode %q（可选: %s, %s, %s）", c.DNSMode, DNSModeFakeIP, DNSModeUpstream, DNSModeOff)
	}
	c.DNSMode = dnsMode
	c.EnableDNS = dnsMode != DNSModeOff

	fakePrefix, err := netip.ParsePrefix(strings.TrimSpace(c.FakeIPCIDR))
	if err != nil {
		return fmt.Errorf("无效的 Fake-IP 网段 --fakeip-cidr %q: %w", c.FakeIPCIDR, err)
	}
	if !fakePrefix.Addr().Is4() {
		return fmt.Errorf("Fake-IP 网段 --fakeip-cidr %q 必须是 IPv4 CIDR", c.FakeIPCIDR)
	}
	if fakePrefix.Bits() < 16 || fakePrefix.Bits() > 24 {
		return fmt.Errorf("Fake-IP 网段 --fakeip-cidr %q 掩码长度必须在 /16 到 /24 之间", c.FakeIPCIDR)
	}
	fakeMasked := fakePrefix.Masked()
	if fakeMasked.Overlaps(masked) {
		return fmt.Errorf("Fake-IP 网段 %s 不能与热点网段 %s 重叠", fakeMasked, masked)
	}
	fakeStart, fakeEnd := ipv4PrefixBounds(fakeMasked)
	if fakeEnd.As4()[0] >= 224 || fakeStart.IsLoopback() || fakeStart.IsUnspecified() {
		return fmt.Errorf("Fake-IP 网段 %s 必须位于常规单播 IPv4 地址段内（推荐 198.19.0.0/16）", fakeMasked)
	}

	fbHost, fbPortStr, err := net.SplitHostPort(strings.TrimSpace(c.FallbackDNS))
	if err != nil {
		return fmt.Errorf("无效的备用 DNS 地址 --fallback-dns %q（应为 ip:port）: %w", c.FallbackDNS, err)
	}
	fbIP, err := parseIPv4(fbHost)
	if err != nil {
		return fmt.Errorf("无效的备用 DNS IP %q: %w", fbHost, err)
	}
	fbPort, err := strconv.Atoi(fbPortStr)
	if err != nil || fbPort < 1 || fbPort > 65535 {
		return fmt.Errorf("无效的备用 DNS 端口 %q（有效范围 1-65535）", fbPortStr)
	}

	dnsIP, err := parseIPv4(c.DNSIP)
	if err != nil {
		return fmt.Errorf("无效的上游 DNS 地址 --dns-ip %q: %w", c.DNSIP, err)
	}
	if c.DNSPort < 1 || c.DNSPort > 65535 {
		return fmt.Errorf("无效的上游 DNS 端口 --dns-port %d（有效范围 1-65535）", c.DNSPort)
	}

	switch c.UDPMode {
	case UDPModeDropQUIC, UDPModeSOCKS5:
	default:
		return fmt.Errorf("不支持的 --udp-mode %q（可选: %s, %s）", c.UDPMode, UDPModeDropQUIC, UDPModeSOCKS5)
	}

	if c.StatsInterval <= 0 {
		return fmt.Errorf("无效的统计打印间隔 --stats-interval %s（必须大于 0）", c.StatsInterval)
	}

	var hostIP netip.Addr
	if strings.TrimSpace(c.HostIP) != "" {
		hostIP, err = parseIPv4(c.HostIP)
		if err != nil {
			return fmt.Errorf("无效的宿主机出网 IP --host-ip %q: %w", c.HostIP, err)
		}
		if hostIP.IsLoopback() || hostIP.IsUnspecified() {
			return fmt.Errorf("宿主机出网 IP --host-ip (%s) 不能为回环地址或全零地址", hostIP)
		}
		c.HostIP = hostIP.String()
	}

	c.HotspotCIDR = masked.String()
	c.HotspotPrefix = masked
	c.NetStartIP = netStart
	c.NetEndIP = netEnd
	c.ClientStartIP = clientStart
	c.ClientEndIP = clientEnd
	c.HotspotGW = gw.String()
	c.ParsedGW = gw
	c.SocksIP = socksIP.String()
	c.ParsedSocksIP = socksIP
	c.DNSIP = dnsIP.String()
	c.ParsedDNSIP = dnsIP
	c.FakeIPCIDR = fakeMasked.String()
	c.ParsedFakeIPPrefix = fakeMasked
	c.FallbackDNSIP = fbIP
	c.FallbackDNSPort = uint16(fbPort)
	c.FallbackDNS = net.JoinHostPort(fbIP.String(), strconv.Itoa(fbPort))
	c.ParsedHostIP = hostIP

	return nil
}

// ResolveHostIP detects the host outbound IPv4 address if HostIP is empty.
func (c *Config) ResolveHostIP() (netip.Addr, error) {
	if c.ParsedHostIP.IsValid() {
		return c.ParsedHostIP, nil
	}
	if strings.TrimSpace(c.HostIP) != "" {
		ip, err := parseIPv4(c.HostIP)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("无效的宿主机出网 IP --host-ip %q: %w", c.HostIP, err)
		}
		c.HostIP = ip.String()
		c.ParsedHostIP = ip
		return ip, nil
	}

	ip, err := DetectHostIP("223.5.5.5:80")
	if err != nil {
		return netip.Addr{}, fmt.Errorf("自动探测宿主机出网 IP 失败（请检查网络连接或使用 --host-ip 手动指定）: %w", err)
	}
	c.HostIP = ip.String()
	c.ParsedHostIP = ip
	return ip, nil
}

// DetectHostIP uses a UDP4 dial to learn the kernel-selected outbound IPv4 address.
func DetectHostIP(probeTarget string) (netip.Addr, error) {
	conn, err := net.DialTimeout("udp4", probeTarget, 2*time.Second)
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()

	udpAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || udpAddr == nil {
		return netip.Addr{}, fmt.Errorf("无法解析本地 UDP 地址")
	}
	ip, ok := netip.AddrFromSlice(udpAddr.IP.To4())
	if !ok || !ip.Is4() || ip.IsUnspecified() {
		return netip.Addr{}, fmt.Errorf("探测到无效的本地 IPv4 地址: %v", udpAddr.IP)
	}
	return ip, nil
}

// ProbeSocks checks whether the configured SOCKS5 proxy is listening via a short TCP dial.
func (c Config) ProbeSocks(timeout time.Duration) error {
	if timeout <= 0 {
		timeout = time.Second
	}
	conn, err := net.DialTimeout("tcp", c.SocksAddr(), timeout)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

// SocksAddr returns "ip:port" for the configured SOCKS5 proxy.
func (c Config) SocksAddr() string {
	return net.JoinHostPort(c.SocksIP, strconv.Itoa(c.SocksPort))
}

// DNSAddr returns "ip:port" for the configured upstream DNS server.
func (c Config) DNSAddr() string {
	return net.JoinHostPort(c.DNSIP, strconv.Itoa(c.DNSPort))
}

// ForwardFilter builds the WinDivert NETWORK_FORWARD filter for Handle A.
// Per verified WinDivert constraint, compound negation `not (A and B)` is strictly avoided.
func (c Config) ForwardFilter() (string, error) {
	if !c.ParsedHostIP.IsValid() {
		return "", fmt.Errorf("宿主机出网 IP 尚未解析，无法生成 WinDivert 过滤表达式")
	}
	if !c.NetStartIP.IsValid() || !c.NetEndIP.IsValid() {
		return "", fmt.Errorf("热点网段边界尚未计算，请先调用 Validate()")
	}

	udpClause := "(udp and udp.DstPort == 443)"
	if c.DNSEnabled() {
		udpClause = "(udp and (udp.DstPort == 443 or udp.DstPort == 53))"
	}

	ipv4Clause := fmt.Sprintf(
		"ip and ip.SrcAddr == %s and (ip.DstAddr < %s or ip.DstAddr > %s) and ip.DstAddr < 224.0.0.0 and (tcp or %s)",
		c.ParsedHostIP.String(),
		c.NetStartIP.String(),
		c.NetEndIP.String(),
		udpClause,
	)

	// In strict-hotspot + fakeip mode, hotspot IPv6 is already suppressed via AAAA/HTTPS NODATA,
	// so omit unconditional global IPv6 dropping to avoid interfering with WSL2/Hyper-V IPv6.
	if c.StrictHotspot && c.DNSMode == DNSModeFakeIP {
		return ipv4Clause, nil
	}

	return fmt.Sprintf("(ipv6) or (%s)", ipv4Clause), nil
}

// PreNATSniffFilter builds the read-only Flag.SNIFF NETWORK_FORWARD filter for Handle D
// used in --strict-hotspot mode to classify PRE-NAT flows by source IP before ICS NAT rewrites them.
func (c Config) PreNATSniffFilter() (string, error) {
	if !c.ParsedHostIP.IsValid() {
		return "", fmt.Errorf("宿主机出网 IP 尚未解析，无法生成 PRE-NAT 旁路过滤表达式")
	}
	if !c.NetStartIP.IsValid() || !c.NetEndIP.IsValid() {
		return "", fmt.Errorf("热点网段边界尚未计算，请先调用 Validate()")
	}

	udpClause := "(udp and udp.DstPort == 443)"
	if c.DNSEnabled() {
		udpClause = "(udp and (udp.DstPort == 443 or udp.DstPort == 53))"
	}

	return fmt.Sprintf(
		"ip and ip.SrcAddr != %s and (ip.DstAddr < %s or ip.DstAddr > %s) and ip.DstAddr < 224.0.0.0 and ((tcp and tcp.Syn == 1 and tcp.Ack == 0) or %s)",
		c.ParsedHostIP.String(),
		c.NetStartIP.String(),
		c.NetEndIP.String(),
		udpClause,
	), nil
}

// GatewayDNSFilter builds the WinDivert NETWORK filter for local hotspot gateway DNS hijacking (Handle C).
func (c Config) GatewayDNSFilter() (string, error) {
	if !c.ClientStartIP.IsValid() || !c.ClientEndIP.IsValid() || !c.ParsedGW.IsValid() {
		return "", fmt.Errorf("热点网段与网关尚未校验，请先调用 Validate()")
	}
	return fmt.Sprintf(
		"inbound and ip and udp and ip.SrcAddr >= %s and ip.SrcAddr <= %s and ip.DstAddr == %s and udp.DstPort == 53",
		c.ClientStartIP.String(),
		c.ClientEndIP.String(),
		c.ParsedGW.String(),
	), nil
}

func parseIPv4(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, err
	}
	if !addr.Is4() {
		return netip.Addr{}, fmt.Errorf("仅支持 IPv4 地址")
	}
	return addr, nil
}

func ipv4PrefixBounds(p netip.Prefix) (netip.Addr, netip.Addr) {
	masked := p.Masked()
	startBytes := masked.Addr().As4()
	startU32 := binary.BigEndian.Uint32(startBytes[:])
	hostMask := uint32(0xffffffff) >> uint(masked.Bits())
	endU32 := startU32 | hostMask

	var endBytes [4]byte
	binary.BigEndian.PutUint32(endBytes[:], endU32)
	return netip.AddrFrom4(startBytes), netip.AddrFrom4(endBytes)
}
