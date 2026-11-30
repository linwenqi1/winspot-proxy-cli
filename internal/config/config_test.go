package config

import (
	"strings"
	"testing"
	"time"
)

func TestValidateAndForwardFilter(t *testing.T) {
	cfg := Default()
	cfg.HostIP = "10.25.182.18"

	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() unexpected error: %v", err)
	}

	if got, want := cfg.NetStartIP.String(), "192.168.137.0"; got != want {
		t.Fatalf("NetStartIP = %s, want %s", got, want)
	}
	if got, want := cfg.NetEndIP.String(), "192.168.137.255"; got != want {
		t.Fatalf("NetEndIP = %s, want %s", got, want)
	}
	if got, want := cfg.ClientStartIP.String(), "192.168.137.2"; got != want {
		t.Fatalf("ClientStartIP = %s, want %s", got, want)
	}
	if got, want := cfg.ClientEndIP.String(), "192.168.137.254"; got != want {
		t.Fatalf("ClientEndIP = %s, want %s", got, want)
	}

	// Default DNSMode is fakeip -> includes UDP 53 in Handle A filter.
	filter, err := cfg.ForwardFilter()
	if err != nil {
		t.Fatalf("ForwardFilter() unexpected error: %v", err)
	}
	wantFilter := "(ipv6) or (ip and ip.SrcAddr == 10.25.182.18 and (ip.DstAddr < 192.168.137.0 or ip.DstAddr > 192.168.137.255) and ip.DstAddr < 224.0.0.0 and (tcp or (udp and (udp.DstPort == 443 or udp.DstPort == 53))))"
	if filter != wantFilter {
		t.Fatalf("ForwardFilter() =\n  %s\nwant:\n  %s", filter, wantFilter)
	}
	if strings.Contains(filter, "not (") || strings.Contains(filter, "not(") {
		t.Fatalf("ForwardFilter() must not contain compound negation: %s", filter)
	}

	// DNSMode off -> Phase 1 filter without UDP 53.
	cfgOff := cfg
	cfgOff.DNSMode = DNSModeOff
	if err := cfgOff.Validate(); err != nil {
		t.Fatalf("Validate(off) unexpected error: %v", err)
	}
	filterOff, err := cfgOff.ForwardFilter()
	if err != nil {
		t.Fatalf("ForwardFilter(off) unexpected error: %v", err)
	}
	wantFilterOff := "(ipv6) or (ip and ip.SrcAddr == 10.25.182.18 and (ip.DstAddr < 192.168.137.0 or ip.DstAddr > 192.168.137.255) and ip.DstAddr < 224.0.0.0 and (tcp or (udp and udp.DstPort == 443)))"
	if filterOff != wantFilterOff {
		t.Fatalf("ForwardFilter(off) =\n  %s\nwant:\n  %s", filterOff, wantFilterOff)
	}

	dnsFilter, err := cfg.GatewayDNSFilter()
	if err != nil {
		t.Fatalf("GatewayDNSFilter() unexpected error: %v", err)
	}
	wantDNSFilter := "inbound and ip and udp and ip.SrcAddr >= 192.168.137.2 and ip.SrcAddr <= 192.168.137.254 and ip.DstAddr == 192.168.137.1 and udp.DstPort == 53"
	if dnsFilter != wantDNSFilter {
		t.Fatalf("GatewayDNSFilter() =\n  %s\nwant:\n  %s", dnsFilter, wantDNSFilter)
	}

	// StrictHotspot + fakeip omits global (ipv6) drop and builds PreNATSniffFilter without negation.
	cfgStrict := cfg
	cfgStrict.StrictHotspot = true
	strictFwd, err := cfgStrict.ForwardFilter()
	if err != nil {
		t.Fatalf("ForwardFilter(strict) error: %v", err)
	}
	wantStrictFwd := "ip and ip.SrcAddr == 10.25.182.18 and (ip.DstAddr < 192.168.137.0 or ip.DstAddr > 192.168.137.255) and ip.DstAddr < 224.0.0.0 and (tcp or (udp and (udp.DstPort == 443 or udp.DstPort == 53)))"
	if strictFwd != wantStrictFwd {
		t.Fatalf("ForwardFilter(strict) =\n  %s\nwant:\n  %s", strictFwd, wantStrictFwd)
	}

	preFilter, err := cfgStrict.PreNATSniffFilter()
	if err != nil {
		t.Fatalf("PreNATSniffFilter() error: %v", err)
	}
	wantPreFilter := "ip and ip.SrcAddr != 10.25.182.18 and (ip.DstAddr < 192.168.137.0 or ip.DstAddr > 192.168.137.255) and ip.DstAddr < 224.0.0.0 and ((tcp and tcp.Syn == 1 and tcp.Ack == 0) or (udp and (udp.DstPort == 443 or udp.DstPort == 53)))"
	if preFilter != wantPreFilter {
		t.Fatalf("PreNATSniffFilter() =\n  %s\nwant:\n  %s", preFilter, wantPreFilter)
	}
	if strings.Contains(preFilter, "not (") || strings.Contains(preFilter, "not(") {
		t.Fatalf("PreNATSniffFilter() must not contain compound negation: %s", preFilter)
	}
}

func TestValidateCustomCIDR(t *testing.T) {
	cfg := Default()
	cfg.HotspotCIDR = "10.0.4.12/28"
	cfg.HotspotGW = "10.0.4.1"
	cfg.SocksIP = "127.0.0.1"
	cfg.SocksPort = 10808
	cfg.HostIP = "172.16.1.5"

	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() unexpected error: %v", err)
	}
	if cfg.HotspotCIDR != "10.0.4.0/28" {
		t.Fatalf("HotspotCIDR = %s, want 10.0.4.0/28", cfg.HotspotCIDR)
	}
	if cfg.NetStartIP.String() != "10.0.4.0" || cfg.NetEndIP.String() != "10.0.4.15" {
		t.Fatalf("bounds = %s..%s, want 10.0.4.0..10.0.4.15", cfg.NetStartIP, cfg.NetEndIP)
	}
	if cfg.ClientStartIP.String() != "10.0.4.2" || cfg.ClientEndIP.String() != "10.0.4.14" {
		t.Fatalf("clients = %s..%s, want 10.0.4.2..10.0.4.14", cfg.ClientStartIP, cfg.ClientEndIP)
	}
}

func TestValidateErrors(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name:   "invalid cidr",
			mutate: func(c *Config) { c.HotspotCIDR = "not-a-cidr" },
		},
		{
			name:   "ipv6 cidr",
			mutate: func(c *Config) { c.HotspotCIDR = "fe80::/64" },
		},
		{
			name:   "gw outside cidr",
			mutate: func(c *Config) { c.HotspotGW = "192.168.1.1" },
		},
		{
			name:   "gw equals network addr",
			mutate: func(c *Config) { c.HotspotGW = "192.168.137.0" },
		},
		{
			name:   "socks port out of range",
			mutate: func(c *Config) { c.SocksPort = 70000 },
		},
		{
			name:   "invalid udp mode",
			mutate: func(c *Config) { c.UDPMode = "invalid" },
		},
		{
			name:   "invalid dns mode",
			mutate: func(c *Config) { c.DNSMode = "badmode" },
		},
		{
			name:   "fakeip overlaps hotspot",
			mutate: func(c *Config) { c.FakeIPCIDR = "192.168.137.0/24" },
		},
		{
			name:   "fakeip multicast",
			mutate: func(c *Config) { c.FakeIPCIDR = "224.0.0.0/16" },
		},
		{
			name:   "invalid fallback dns",
			mutate: func(c *Config) { c.FallbackDNS = "1.1.1.1" },
		},
		{
			name:   "zero stats interval",
			mutate: func(c *Config) { c.StatsInterval = 0 },
		},
		{
			name:   "loopback host ip",
			mutate: func(c *Config) { c.HostIP = "127.0.0.1" },
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.StatsInterval = 5 * time.Second
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}
