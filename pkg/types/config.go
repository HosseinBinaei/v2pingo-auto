package types

import (
	"fmt"
	"time"

	"github.com/sagernet/sing-box/option"
)

// ProxyConfig holds normalized configuration details for a parsed proxy node.
type ProxyConfig struct {
	Index    int
	Protocol string // "vless", "vmess", "trojan", "shadowsocks", "socks", "hysteria2", "wireguard"
	Host     string
	Port     uint16
	RawLink  string
	Options  option.Outbound
	// Endpoint is set for protocols that sing-box exposes as endpoints instead
	// of outbounds (currently WireGuard). When it is non-nil the node is tested
	// through the endpoint manager and Options is ignored.
	Endpoint *option.Endpoint
}

// Target returns the formatted host:port string for the proxy destination.
func (c ProxyConfig) Target() string {
	return fmt.Sprintf("%s:%d", c.Host, c.Port)
}

// SiteCheck is one verification target's measurements in the multi-site
// acceptance check: real delay (time to the response header) and the amount
// of the body streamed within the timeout for the speed measurement.
type SiteCheck struct {
	URL        string
	StatusCode int
	Latency    time.Duration
	Bytes      int64
	SpeedKbps  int64
	OK         bool
}

// TestResult represents the outcome of an end-to-end connectivity test for a proxy node.
type TestResult struct {
	Config     ProxyConfig
	Success    bool
	StatusCode int
	Latency    time.Duration
	Error      error
	// SpeedKbps is the slowest verification target's measured speed; zero for
	// single-site runs that were not accepted or failed early.
	SpeedKbps int64
	// Sites carries the per-target measurements of the multi-site check.
	Sites []SiteCheck
}
