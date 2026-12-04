package serve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Country data for the second pool comes from the aggregated per-country
// blocks published by ipverse (plain CIDR lines generated from the RIR
// delegations) and is cached on disk, so a restart classifies nodes even when
// GitHub is unreachable.
const (
	usIPv4BlocksURL = "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/us/ipv4-aggregated.txt"
	usIPv6BlocksURL = "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/us/ipv6-aggregated.txt"

	// usRangesMaxAge is how old the cached list may get before a refresh is
	// attempted; a failed refresh keeps the cached list in use.
	usRangesMaxAge = 7 * 24 * time.Hour
	// geoRetryEvery bounds how often a failed load is retried, so a broken
	// network never makes every pool refresh pay the lookups again.
	geoRetryEvery = 10 * time.Minute

	geoFetchTimeout   = 2 * time.Minute
	geoResolveTimeout = 5 * time.Second
)

// ipRange is one inclusive address range: the merged form of a CIDR list.
type ipRange struct {
	start, end netip.Addr
}

// fetcher abstracts the network for tests.
type fetcher func(url string) ([]byte, error)

// GeoFilter classifies hosts by whether their addresses fall in the United
// States, so a pool can leave those nodes out. The range list is loaded
// lazily (cache first, then the network) and is never reloaded once a load
// succeeded.
type GeoFilter struct {
	cachePath string
	fetch     fetcher
	resolve   func(host string) ([]netip.Addr, error)
	now       func() time.Time

	mu      sync.RWMutex
	ranges  []ipRange
	loaded  bool
	lastTry time.Time

	cacheMu sync.Mutex
	hosts   map[string]bool
}

// LoadGeoFilter builds the filter used by the non-US pool. Nothing is
// fetched until the first host is classified.
func LoadGeoFilter(cachePath string) *GeoFilter {
	return &GeoFilter{
		cachePath: cachePath,
		fetch:     httpFetch,
		resolve:   defaultResolve,
		now:       time.Now,
		hosts:     make(map[string]bool),
	}
}

// Ready reports whether the US range list is loaded.
func (g *GeoFilter) Ready() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.loaded
}

// RangeCount reports how many merged ranges the list holds (0 before load).
func (g *GeoFilter) RangeCount() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.ranges)
}

// IsUSHost reports whether host (an IP literal or a domain name) has a United
// States address. Any of the host's addresses in the US counts as US; a host
// that cannot be resolved is an error rather than a guess, so an unknown node
// never sneaks into a non-US pool.
func (g *GeoFilter) IsUSHost(host string) (bool, error) {
	if err := g.ensure(); err != nil {
		return false, err
	}
	host = normalizeHost(host)
	if host == "" {
		return false, errors.New("empty host")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return g.Contains(addr), nil
	}

	g.cacheMu.Lock()
	us, ok := g.hosts[host]
	g.cacheMu.Unlock()
	if ok {
		return us, nil
	}

	addrs, err := g.resolve(host)
	if err != nil {
		return false, fmt.Errorf("resolve %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return false, fmt.Errorf("resolve %s: no addresses", host)
	}
	us = false
	for _, a := range addrs {
		if g.Contains(a) {
			us = true
			break
		}
	}

	// A bounded cache: DNS answers rarely change and a reset only costs a
	// fresh lookup for the entries of the next pool build.
	g.cacheMu.Lock()
	if len(g.hosts) > 4096 {
		g.hosts = make(map[string]bool)
	}
	g.hosts[host] = us
	g.cacheMu.Unlock()
	return us, nil
}

// AllowNonUS is the node filter of the second pool: it admits a host only
// when it is certainly not in the United States.
func (g *GeoFilter) AllowNonUS(host string) (bool, error) {
	us, err := g.IsUSHost(host)
	if err != nil {
		return false, err
	}
	return !us, nil
}

// Contains reports whether addr falls inside one of the loaded US ranges.
func (g *GeoFilter) Contains(addr netip.Addr) bool {
	addr = addr.Unmap()
	g.mu.RLock()
	defer g.mu.RUnlock()
	// the ranges are sorted by start, so the only candidate is the last range
	// that starts at or before addr
	i := sort.Search(len(g.ranges), func(i int) bool { return g.ranges[i].start.Compare(addr) > 0 })
	if i == 0 {
		return false
	}
	return addr.Compare(g.ranges[i-1].end) <= 0
}

// ensure loads the range list on first use and retries a failed load at most
// once per geoRetryEvery.
func (g *GeoFilter) ensure() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.loaded {
		return nil
	}
	if !g.lastTry.IsZero() && g.now().Sub(g.lastTry) < geoRetryEvery {
		return errors.New("us ip range list is not available yet")
	}
	g.lastTry = g.now()
	ranges, err := g.loadRanges()
	if err != nil {
		return err
	}
	g.ranges, g.loaded = ranges, true
	return nil
}

// loadRanges returns the US ranges: a fresh cache is used as is, a stale or
// missing cache is refreshed from the network, and a failed refresh falls
// back to the stale cache.
func (g *GeoFilter) loadRanges() ([]ipRange, error) {
	cached, age, cacheErr := readRangeCache(g.cachePath)
	if cacheErr == nil && age < usRangesMaxAge {
		return cached, nil
	}
	text, fetchErr := fetchUSText(g.fetch)
	if fetchErr == nil {
		ranges := mergeRanges(parsePrefixes(text))
		if len(ranges) == 0 {
			fetchErr = errors.New("the us range sources returned no CIDR blocks")
		} else {
			if g.cachePath != "" {
				if err := os.WriteFile(g.cachePath, []byte(text), 0o644); err != nil {
					log.Printf("warn: caching the us ip ranges in %s: %v", g.cachePath, err)
				}
			}
			return ranges, nil
		}
	}
	if cacheErr == nil {
		log.Printf("warn: refreshing the us ip ranges failed (%v) — using the cached list in %s", fetchErr, g.cachePath)
		return cached, nil
	}
	return nil, fmt.Errorf("no us ip range list: %w", fetchErr)
}

// normalizeHost lowercases a host and drops a trailing dot or IPv6 brackets.
func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	host = strings.Trim(host, "[]")
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// fetchUSText downloads both ipverse US lists. They fail independently, so a
// single broken source never disables the filter.
func fetchUSText(fetch fetcher) (string, error) {
	v4, v4err := fetch(usIPv4BlocksURL)
	v6, v6err := fetch(usIPv6BlocksURL)
	if len(v4) == 0 && len(v6) == 0 {
		return "", fmt.Errorf("ipv4 list: %v (and ipv6 list: %v)", v4err, v6err)
	}
	if v4err != nil || v6err != nil {
		log.Printf("warn: one us ip range source failed (ipv4: %v, ipv6: %v)", v4err, v6err)
	}
	return string(v4) + "\n" + string(v6), nil
}

// httpFetch is the production fetcher behind the geo refresh.
func httpFetch(url string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	// a real User-Agent: some endpoints reject the Go default one
	req.Header.Set("User-Agent", "v2pingo-serve")
	client := &http.Client{Timeout: geoFetchTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
}

// defaultResolve looks a host up, bounded by geoResolveTimeout.
func defaultResolve(host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), geoResolveTimeout)
	defer cancel()
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// readRangeCache reads the cached CIDR list and how old it is.
func readRangeCache(path string) ([]ipRange, time.Duration, error) {
	if path == "" {
		return nil, 0, errors.New("no cache file configured")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, 0, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	ranges := mergeRanges(parsePrefixes(string(data)))
	if len(ranges) == 0 {
		return nil, 0, fmt.Errorf("%s holds no CIDR blocks", filepath.Base(path))
	}
	return ranges, time.Since(info.ModTime()), nil
}

// parsePrefixes reads CIDR lines, ignoring comments and unparsable lines.
func parsePrefixes(text string) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, line := range strings.Split(text, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if p, err := netip.ParsePrefix(line); err == nil {
			prefixes = append(prefixes, p.Masked())
		}
	}
	return prefixes
}

// mergeRanges turns CIDR blocks into sorted, non-overlapping address ranges,
// which is what makes a membership test a binary search.
func mergeRanges(prefixes []netip.Prefix) []ipRange {
	ranges := make([]ipRange, 0, len(prefixes))
	for _, p := range prefixes {
		ranges = append(ranges, ipRange{start: p.Addr(), end: lastAddr(p)})
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].start.Less(ranges[j].start) })
	merged := ranges[:0]
	for _, r := range ranges {
		if n := len(merged); n > 0 {
			prev := &merged[n-1]
			// overlapping or adjacent ranges collapse into one
			if r.start.Compare(prev.end) <= 0 || prev.end.Next() == r.start {
				if r.end.Compare(prev.end) > 0 {
					prev.end = r.end
				}
				continue
			}
		}
		merged = append(merged, r)
	}
	return merged
}

// lastAddr is the highest address a prefix covers.
func lastAddr(p netip.Prefix) netip.Addr {
	addr := p.Masked().Addr()
	bits := addr.BitLen()
	b := addr.AsSlice()
	for i := p.Bits(); i < bits; i++ {
		b[i/8] |= 1 << (7 - uint(i%8))
	}
	out, _ := netip.AddrFromSlice(b)
	return out
}
