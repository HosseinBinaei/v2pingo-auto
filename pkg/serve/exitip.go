package serve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// exitProbeURLs are plain-text IP echo services tried in order through one
// node; the first answer is that node's real exit address.
var exitProbeURLs = []string{
	"https://api.ipify.org",
	"https://icanhazip.com",
	"https://ifconfig.me/ip",
}

// exitProbeTimeout bounds one echo request inside a node.
const exitProbeTimeout = 12 * time.Second

// exitProbeFunc measures a node's real exit address: the address a remote
// site sees after the traffic went through the node. It is the authority of
// the non-US pool, because a node's host address is not always the address it
// exits from (CDN fronting, relays, address churn).
type exitProbeFunc func(ctx context.Context, key string, dialer N.Dialer) (netip.Addr, error)

// probeExitIP asks the echo services in order through the node.
func probeExitIP(ctx context.Context, key string, dialer N.Dialer) (netip.Addr, error) {
	var lastErr error
	for _, url := range exitProbeURLs {
		addr, err := probeExitURL(ctx, dialer, url)
		if err == nil {
			return addr, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no exit probe endpoint")
	}
	return netip.Addr{}, fmt.Errorf("exit probe through %s: %w", key, lastErr)
}

// probeExitURL performs one echo request through the node.
func probeExitURL(ctx context.Context, dialer N.Dialer, url string) (netip.Addr, error) {
	probeCtx, cancel := context.WithTimeout(ctx, exitProbeTimeout)
	defer cancel()

	transport := &http.Transport{
		DialContext: func(dc context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(dc, "tcp", M.ParseSocksaddr(addr))
		},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: exitProbeTimeout,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   exitProbeTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, url, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	req.Header.Set("User-Agent", "v2pingo-serve")

	resp, err := client.Do(req)
	if err != nil {
		return netip.Addr{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return netip.Addr{}, fmt.Errorf("%s: %s", url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512))
	if err != nil {
		return netip.Addr{}, err
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%s did not answer an address: %w", url, err)
	}
	return addr.Unmap(), nil
}

// exitCacheTTL is how long a measured exit address is trusted, so a pool
// rebuild after every results append does not re-probe every node.
const exitCacheTTL = time.Hour

type exitCacheEntry struct {
	addr    netip.Addr
	expires time.Time
}

var (
	exitCacheMu sync.Mutex
	exitCache   = make(map[string]exitCacheEntry)
)

// cachedExitProbe memoizes measured exit addresses per node.
func cachedExitProbe(probe exitProbeFunc) exitProbeFunc {
	return func(ctx context.Context, key string, dialer N.Dialer) (netip.Addr, error) {
		exitCacheMu.Lock()
		if e, ok := exitCache[key]; ok && time.Now().Before(e.expires) {
			exitCacheMu.Unlock()
			return e.addr, nil
		}
		exitCacheMu.Unlock()

		addr, err := probe(ctx, key, dialer)
		if err != nil {
			return netip.Addr{}, err
		}
		exitCacheMu.Lock()
		if len(exitCache) > 4096 {
			exitCache = make(map[string]exitCacheEntry)
		}
		exitCache[key] = exitCacheEntry{addr: addr, expires: time.Now().Add(exitCacheTTL)}
		exitCacheMu.Unlock()
		return addr, nil
	}
}
