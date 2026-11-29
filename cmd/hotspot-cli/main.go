//go:build windows

package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"hotspot-proxy/internal/config"
	"hotspot-proxy/internal/engine"
)

func main() {
	cfg := config.Default()

	flag.StringVar(&cfg.HotspotCIDR, "hotspot-cidr", cfg.HotspotCIDR, "热点网段 (IPv4 CIDR)")
	flag.StringVar(&cfg.HotspotGW, "hotspot-gw", cfg.HotspotGW, "热点网关地址 (IPv4)")
	flag.StringVar(&cfg.SocksIP, "socks-ip", cfg.SocksIP, "SOCKS5 代理 IP")
	flag.IntVar(&cfg.SocksPort, "socks-port", cfg.SocksPort, "SOCKS5 代理端口 (1-65535)")
	flag.StringVar(&cfg.HostIP, "host-ip", cfg.HostIP, "宿主机出网 IP（留空则自动探测）")
	flag.StringVar(&cfg.DNSIP, "dns-ip", cfg.DNSIP, "[Phase 2] 上游代理 DNS IP")
	flag.IntVar(&cfg.DNSPort, "dns-port", cfg.DNSPort, "[Phase 2] 上游代理 DNS 端口")
	flag.BoolVar(&cfg.EnableDNS, "enable-dns", cfg.EnableDNS, "[Phase 2] 是否启用 DNS 劫持")
	flag.StringVar(&cfg.UDPMode, "udp-mode", cfg.UDPMode, "UDP 策略: drop-quic 或 socks5 (Phase 2)")
	flag.DurationVar(&cfg.StatsInterval, "stats-interval", cfg.StatsInterval, "控制台打印运行统计的间隔")
	flag.BoolVar(&cfg.Debug, "debug", cfg.Debug, "开启单连接调试日志")
	flag.Parse()

	logLevel := slog.LevelInfo
	if cfg.Debug {
		logLevel = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: logLevel,
	}))

	// 1. 校验 Windows 管理员权限
	if err := config.CheckAdmin(); err != nil {
		fmt.Fprintf(os.Stderr, "[错误] %v\n", err)
		os.Exit(1)
	}

	// 2. 校验参数并计算热点网段边界
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "[错误] 参数校验失败: %v\n", err)
		os.Exit(1)
	}

	// 3. 解析/自动探测宿主机出网 IP
	autoHostIP := cfg.HostIP == ""
	hostIP, err := cfg.ResolveHostIP()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[错误] %v\n", err)
		os.Exit(1)
	}

	// 4. 探测本地 SOCKS5 连通性（短超时 1s，未监听时给出明确警告）
	if err := cfg.ProbeSocks(time.Second); err != nil {
		logger.Warn("SOCKS5 代理连通性探测失败（程序仍将启动，请尽快确认本地代理已监听）",
			"socks5", cfg.SocksAddr(),
			"err", err,
		)
	} else {
		logger.Info("SOCKS5 代理连通性探测正常", "socks5", cfg.SocksAddr())
	}

	if cfg.EnableDNS {
		logger.Warn("当前为 Phase 1 版本，--enable-dns 将在 Phase 2 启用，本次运行暂不劫持 DNS")
	}
	if cfg.UDPMode == config.UDPModeSOCKS5 {
		logger.Warn("当前为 Phase 1 版本，--udp-mode=socks5 将在 Phase 2 启用，本次运行仍按 drop-quic 丢弃 UDP 443")
	}

	filter, err := cfg.ForwardFilter()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[错误] 生成过滤规则失败: %v\n", err)
		os.Exit(1)
	}

	hostIPSource := "手动指定"
	if autoHostIP {
		hostIPSource = "自动探测"
	}

	fmt.Println("============================================================")
	fmt.Println(" Windows 热点透明代理 (Phase 1 MVP - WinDivert + gVisor)")
	fmt.Println("============================================================")
	fmt.Printf(" 热点网段   : %s (范围 %s - %s, 客户端 %s - %s)\n",
		cfg.HotspotCIDR, cfg.NetStartIP, cfg.NetEndIP, cfg.ClientStartIP, cfg.ClientEndIP)
	fmt.Printf(" 热点网关   : %s\n", cfg.HotspotGW)
	fmt.Printf(" 宿主机 IP  : %s (%s)\n", hostIP, hostIPSource)
	fmt.Printf(" SOCKS5 目标: %s\n", cfg.SocksAddr())
	fmt.Printf(" UDP 策略   : %s\n", cfg.UDPMode)
	fmt.Printf(" 统计间隔   : %s\n", cfg.StatsInterval)
	fmt.Printf(" 过滤表达式 : %s\n", filter)
	fmt.Println(" 按 Ctrl+C 停止代理并立即恢复热点直连...")
	fmt.Println("============================================================")

	eng, err := engine.New(cfg, logger)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[错误] 初始化代理引擎失败: %v\n", err)
		os.Exit(1)
	}

	ctx, stopSignal := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignal()

	// 定时打印运行统计
	statsDone := make(chan struct{})
	go func() {
		defer close(statsDone)
		ticker := time.NewTicker(cfg.StatsInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				printStats("运行统计", eng.Stats())
			}
		}
	}()

	err = eng.Start(ctx)
	stopSignal()
	<-statsDone

	printStats("最终统计", eng.Stats())

	if err != nil {
		fmt.Fprintf(os.Stderr, "[错误] 代理引擎异常退出: %v\n", err)
		os.Exit(1)
	}
}

func printStats(label string, s engine.StatsSnapshot) {
	var uptime time.Duration
	if !s.StartedAt.IsZero() {
		uptime = time.Since(s.StartedAt).Truncate(time.Second)
	}
	d := s.StackDiag
	fmt.Printf("[%s] 状态=%s 运行=%s | TCP 活跃=%d 累计=%d 失败=%d | 上行=%s 下行=%s | 收包=%d 回注=%d(错=%d) | 丢弃 QUIC=%d IPv6=%d | 协议栈 csum=%d inv=%d retx=%d to=%d rst=%d q=%d\n",
		label,
		s.State,
		uptime,
		s.ActiveTCPConns,
		s.TotalTCPConns,
		s.FailedTCPConns,
		formatBytes(s.UplinkBytes),
		formatBytes(s.DownlinkBytes),
		s.RecvTCPPackets,
		s.InjectPackets,
		s.InjectErrors,
		s.DroppedQUIC,
		s.DroppedIPv6,
		d.ChecksumErrors,
		d.InvalidSegments,
		d.Retransmits,
		d.Timeouts,
		d.Resets,
		d.OutboundQueued,
	)
}

func formatBytes(b int64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case b >= gb:
		return fmt.Sprintf("%.2f GiB", float64(b)/float64(gb))
	case b >= mb:
		return fmt.Sprintf("%.2f MiB", float64(b)/float64(mb))
	case b >= kb:
		return fmt.Sprintf("%.2f KiB", float64(b)/float64(kb))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
