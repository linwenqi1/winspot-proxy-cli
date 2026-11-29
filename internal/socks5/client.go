package socks5

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

const (
	socksVersion5 = 0x05
	methodNoAuth  = 0x00
	cmdConnect    = 0x01
	atypIPv4      = 0x01
	atypDomain    = 0x03
	atypIPv6      = 0x04
)

// Client dials TCP targets through a SOCKS5 proxy (RFC 1928, no-auth CONNECT).
type Client struct {
	ProxyAddr      string
	ConnectTimeout time.Duration
}

// NewClient constructs a SOCKS5 client targeting proxyAddr ("ip:port").
func NewClient(proxyAddr string) *Client {
	return &Client{
		ProxyAddr:      proxyAddr,
		ConnectTimeout: 10 * time.Second,
	}
}

// DialIP connects to dstIP:dstPort via the configured SOCKS5 proxy.
func (c *Client) DialIP(ctx context.Context, dstIP netip.Addr, dstPort uint16) (net.Conn, error) {
	if !dstIP.IsValid() {
		return nil, fmt.Errorf("socks5: 无效的目标 IP")
	}
	if dstPort == 0 {
		return nil, fmt.Errorf("socks5: 无效的目标端口 0")
	}

	timeout := c.ConnectTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "tcp", c.ProxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5: 连接代理 %s 失败: %w", c.ProxyAddr, err)
	}

	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	if deadline, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	if err := handshakeConnectIP(conn, dstIP, dstPort); err != nil {
		_ = conn.Close()
		return nil, err
	}

	// Clear handshake deadline so long-lived proxied streams do not time out prematurely.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5: 重置连接超时失败: %w", err)
	}

	return conn, nil
}

func handshakeConnectIP(conn net.Conn, dstIP netip.Addr, dstPort uint16) error {
	// 1. Greeting: VER=5, NMETHODS=1, METHOD=NO_AUTH(0x00)
	if _, err := conn.Write([]byte{socksVersion5, 0x01, methodNoAuth}); err != nil {
		return fmt.Errorf("socks5: 发送握手请求失败: %w", err)
	}

	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return fmt.Errorf("socks5: 读取握手响应失败: %w", err)
	}
	if methodResp[0] != socksVersion5 {
		return fmt.Errorf("socks5: 不支持的协议版本 0x%02x", methodResp[0])
	}
	if methodResp[1] != methodNoAuth {
		return fmt.Errorf("socks5: 代理拒绝无认证模式 (method=0x%02x)", methodResp[1])
	}

	// 2. CONNECT request
	var req [22]byte
	var reqLen int
	req[0] = socksVersion5
	req[1] = cmdConnect
	req[2] = 0x00 // RSV

	ip := dstIP.Unmap()
	if ip.Is4() {
		req[3] = atypIPv4
		addr4 := ip.As4()
		copy(req[4:8], addr4[:])
		binary.BigEndian.PutUint16(req[8:10], dstPort)
		reqLen = 10
	} else {
		req[3] = atypIPv6
		addr16 := ip.As16()
		copy(req[4:20], addr16[:])
		binary.BigEndian.PutUint16(req[20:22], dstPort)
		reqLen = 22
	}

	if _, err := conn.Write(req[:reqLen]); err != nil {
		return fmt.Errorf("socks5: 发送 CONNECT 请求失败: %w", err)
	}

	// 3. CONNECT reply header: VER, REP, RSV, ATYP
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fmt.Errorf("socks5: 读取 CONNECT 响应头失败: %w", err)
	}
	if hdr[0] != socksVersion5 {
		return fmt.Errorf("socks5: CONNECT 响应协议版本错误 0x%02x", hdr[0])
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("socks5: CONNECT 被拒绝 (%s, code=0x%02x)", replyCodeString(hdr[1]), hdr[1])
	}

	// 4. Consume BND.ADDR + BND.PORT cleanly.
	var discardLen int
	switch hdr[3] {
	case atypIPv4:
		discardLen = 4 + 2
	case atypIPv6:
		discardLen = 16 + 2
	case atypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return fmt.Errorf("socks5: 读取响应域名长度失败: %w", err)
		}
		discardLen = int(lenBuf[0]) + 2
	default:
		return fmt.Errorf("socks5: 响应包含未知地址类型 0x%02x", hdr[3])
	}

	var discard [260]byte
	if _, err := io.ReadFull(conn, discard[:discardLen]); err != nil {
		return fmt.Errorf("socks5: 读取响应绑定地址失败: %w", err)
	}

	return nil
}

func replyCodeString(code byte) string {
	switch code {
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return "unknown error"
	}
}
