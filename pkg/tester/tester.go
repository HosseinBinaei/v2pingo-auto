package tester

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"v2pingo/pkg/types"
)

// defaultTargets are the built-in verification targets every run checks: a
// node is accepted only when instagram.com, youtube.com AND google.com all
// answer and stream their page — proving the node really works for the big
// filtered services, not just for any single URL. Override with -url.
var defaultTargets = []string{
	"https://www.instagram.com/",
	"https://www.youtube.com/",
	"https://www.google.com/",
}

// DefaultTargets returns the built-in verification targets.
func DefaultTargets() []string {
	return append([]string(nil), defaultTargets...)
}

// speedTestBytes caps how much of a target's body is streamed for the per-site
// speed measurement: a real 2 MB download window, ending early on EOF.
const speedTestBytes = 2 * 1024 * 1024

func CreateBoxContext(ctx context.Context) context.Context {
	return box.Context(
		ctx,
		include.InboundRegistry(),
		include.OutboundRegistry(),
		include.EndpointRegistry(),
		include.DNSTransportRegistry(),
		include.ServiceRegistry(),
		include.CertificateProviderRegistry(),
	)
}

// StartNode builds and starts a long-lived in-process box for one parsed node
// and returns its dialer plus a cleanup func that closes the box. The test
// pool uses it for one-shot end-to-end tests; the serve proxy keeps the
// returned dialer alive to dial many client connections through the node.
func StartNode(cfg types.ProxyConfig) (N.Dialer, func(), error) {
	boxOptions := option.Options{
		Log: &option.LogOptions{
			Disabled: true,
			Level:    "panic",
		},
	}
	// WireGuard is exposed by sing-box as an endpoint, every other supported
	// protocol is a regular outbound.
	if cfg.Endpoint != nil {
		boxOptions.Endpoints = []option.Endpoint{*cfg.Endpoint}
	} else {
		boxOptions.Outbounds = []option.Outbound{cfg.Options}
	}

	b, err := box.New(box.Options{
		Context: CreateBoxContext(context.Background()),
		Options: boxOptions,
	})
	if err != nil {
		return nil, nil, err
	}
	if err := b.Start(); err != nil {
		_ = b.Close()
		return nil, nil, err
	}
	dialer, err := resolveDialer(b, cfg)
	if err != nil {
		_ = b.Close()
		return nil, nil, err
	}
	return dialer, func() { _ = b.Close() }, nil
}

// TestProxy verifies a single target URL: the one-site variant of
// VerifyTargets.
func TestProxy(ctx context.Context, cfg types.ProxyConfig, targetURL string, timeout time.Duration) types.TestResult {
	return VerifyTargets(ctx, cfg, []string{targetURL}, timeout)
}

// VerifyTargets runs the multi-site acceptance check: EVERY target must
// answer with a non-error status and stream its page (up to the 2 MB speed
// window) within the timeout. Real delay is the time to each response header
// and the speed is measured over the streamed bytes. A node is accepted only
// when all targets pass; the result carries the average delay and the
// slowest site's speed.
func VerifyTargets(ctx context.Context, cfg types.ProxyConfig, targets []string, timeout time.Duration) types.TestResult {
	dialer, closeBox, err := StartNode(cfg)
	if err != nil {
		return types.TestResult{
			Config:  cfg,
			Success: false,
			Error:   err,
		}
	}
	defer closeBox()

	transport := &http.Transport{
		DialContext: func(dc context.Context, network, addr string) (net.Conn, error) {
			destination := M.ParseSocksaddr(addr)
			return dialer.DialContext(dc, network, destination)
		},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: timeout,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport:     transport,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	var checks []types.SiteCheck
	var totalLatency time.Duration
	var minSpeed int64 = -1
	for _, target := range targets {
		check := checkSite(ctx, client, target, timeout)
		check.URL = target
		if !check.OK {
			return types.TestResult{
				Config:     cfg,
				Success:    false,
				StatusCode: check.StatusCode,
				Error:      fmt.Errorf("%s: no usable answer within %s", target, timeout),
			}
		}
		checks = append(checks, check)
		totalLatency += check.Latency
		if minSpeed < 0 || check.SpeedKbps < minSpeed {
			minSpeed = check.SpeedKbps
		}
	}

	return types.TestResult{
		Config:     cfg,
		Success:    true,
		StatusCode: checks[0].StatusCode,
		Latency:    totalLatency / time.Duration(len(checks)),
		SpeedKbps:  minSpeed,
		Sites:      checks,
	}
}

// checkSite measures one target: the real delay is the time to the response
// header and up to speedTestBytes of the body are streamed for the speed
// measurement. A site passes when it answers with a non-error status and the
// body download completes within the timeout — a download still running at
// the deadline means the node is too slow for that site.
func checkSite(ctx context.Context, client *http.Client, url string, timeout time.Duration) types.SiteCheck {
	check := types.SiteCheck{URL: url}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(tctx, http.MethodGet, url, nil)
	if err != nil {
		return check
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return check
	}
	defer resp.Body.Close()
	check.StatusCode = resp.StatusCode
	check.Latency = time.Since(start)

	n, copyErr := io.Copy(io.Discard, io.LimitReader(resp.Body, speedTestBytes))
	elapsed := time.Since(start)
	check.Bytes = n
	if copyErr != nil {
		return check // the deadline hit mid-download: the node is too slow
	}
	if resp.StatusCode >= 400 || n == 0 {
		return check
	}
	check.OK = true
	if elapsed > 0 {
		check.SpeedKbps = int64(float64(n) / elapsed.Seconds() / 1024)
	}
	return check
}

// resolveDialer returns the in-process dialer of the tested node. Nodes backed by
// an endpoint (WireGuard) are resolved through the endpoint manager, every other
// node through the outbound manager.
func resolveDialer(b *box.Box, cfg types.ProxyConfig) (N.Dialer, error) {
	if cfg.Endpoint != nil {
		endpoint, ok := b.Endpoint().Get(cfg.Endpoint.Tag)
		if !ok {
			return nil, fmt.Errorf("endpoint %q not found in box", cfg.Endpoint.Tag)
		}
		return endpoint, nil
	}

	outbound, ok := b.Outbound().Outbound(cfg.Options.Tag)
	if !ok {
		return nil, fmt.Errorf("outbound %q not found in box", cfg.Options.Tag)
	}
	return outbound, nil
}

func RunPool(ctx context.Context, configs []types.ProxyConfig, targets []string, concurrency int, timeout time.Duration, onResult func(types.TestResult)) {
	if concurrency <= 0 {
		concurrency = 20
	}

	jobs := make(chan types.ProxyConfig, len(configs))
	for _, cfg := range configs {
		jobs <- cfg
	}
	close(jobs)

	results := make(chan types.TestResult, len(configs))

	workerCount := concurrency
	if workerCount > len(configs) && len(configs) > 0 {
		workerCount = len(configs)
	}

	var wg sync.WaitGroup
	preTimeout := precheckTimeout(timeout)
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case cfg, ok := <-jobs:
					if !ok {
						return
					}
					// Phase 1 (method A): cheap TCP dial without a box.
					// Dead nodes fail here and never pay box.New/Start + HTTP cost.
					if err := TCPPrecheck(ctx, cfg, preTimeout); err != nil {
						res := types.TestResult{
							Config:  cfg,
							Success: false,
							Error:   err,
						}
						select {
						case <-ctx.Done():
							return
						case results <- res:
						}
						continue
					}
					res := VerifyTargets(ctx, cfg, targets, timeout)
					select {
					case <-ctx.Done():
						return
					case results <- res:
					}
				}
			}
		}()
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case res, ok := <-results:
			if !ok {
				return
			}
			if onResult != nil {
				onResult(res)
			}
		}
	}
}
