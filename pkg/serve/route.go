package serve

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"math/bits"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Iran-bypass sources — the same upstreams the standard geosite:ir /
// geoip:ir databases are built from:
//   - domains: v2fly domain-list-community, category-ir (Iran TLDs, banks,
//     government, shopping, media, ... resolved through its include: chain)
//   - IP ranges: the aggregated per-country blocks from ipverse (plain CIDR
//     lines generated from RIR delegations), falling back to APNIC's
//     delegated statistics when that source yields nothing
const (
	domainListURL  = "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/"
	ipv4BlocksURL  = "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/ir/ipv4-aggregated.txt"
	ipv6BlocksURL  = "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/ir/ipv6-aggregated.txt"
	apnicListURL   = "https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest"
	domainsCache   = "ir-domains.txt"
	cidrsCache     = "ir-cidrs.txt"
	fetchTimeout   = 2 * time.Minute
	geoRefreshTick = 24 * time.Hour
)

// DirectRouter answers whether a destination should bypass the proxy pool
// and dial straight out of this server: Iranian domains and Iranian IP
// ranges. ponytail: the domain walk is O(labels) per connection instead of a
// bloom filter — upgrade only if the list ever grows past a few 10k entries.
type DirectRouter struct {
	mu      sync.RWMutex
	domains map[string]struct{}
	cidrs   []*net.IPNet
}

func NewDirectRouter() *DirectRouter {
	return &DirectRouter{domains: make(map[string]struct{})}
}

// Match reports whether host (a domain name or an IP literal) is Iranian and
// therefore must not leave through the proxy nodes.
func (r *DirectRouter) Match(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if ip := net.ParseIP(host); ip != nil {
		r.mu.RLock()
		defer r.mu.RUnlock()
		for _, cidr := range r.cidrs {
			if cidr.Contains(ip) {
				return true
			}
		}
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	// walk the domain from the full name up to the TLD: "a.b.example.ir"
	// matches entries "a.b.example.ir", "b.example.ir" and "example.ir"
	for {
		if _, ok := r.domains[host]; ok {
			return true
		}
		dot := strings.Index(host, ".")
		if dot < 0 {
			return false
		}
		host = host[dot+1:]
	}
}

// Size reports the current list counts, for the startup log.
func (r *DirectRouter) Size() (domains, cidrs int) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.domains), len(r.cidrs)
}

// swap replaces both lists atomically.
func (r *DirectRouter) swap(domains map[string]struct{}, cidrs []*net.IPNet) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.domains = domains
	r.cidrs = cidrs
}

func (r *DirectRouter) setDomains(domains map[string]struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.domains = domains
}

func (r *DirectRouter) setCidrs(cidrs []*net.IPNet) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cidrs = cidrs
}

// LoadDirectRules loads the geo cache from dir, fetching fresh copies when
// the cache is missing. The ".ir" TLD is always matched, even when both
// sources fail, so the router degrades to TLD-only routing instead of
// proxying Iranian traffic. An empty dir returns a TLD-only router.
func LoadDirectRules(dir string) (*DirectRouter, error) {
	return loadDirectRules(dir, httpFetch)
}

func loadDirectRules(dir string, fetch fetcher) (*DirectRouter, error) {
	r := NewDirectRouter()
	r.domains["ir"] = struct{}{} // the Iran TLD is unconditional
	if dir == "" {
		return r, nil
	}
	domainsPath := filepath.Join(dir, domainsCache)
	cidrsPath := filepath.Join(dir, cidrsCache)

	domains, derr := loadDomainsCache(domainsPath)
	cidrs, cerr := loadCidrsCache(cidrsPath)
	if derr == nil && cerr == nil {
		for d := range domains {
			r.domains[d] = struct{}{}
		}
		r.cidrs = cidrs
		return r, nil
	}

	log.Printf("geo: no usable cache in %s, fetching fresh lists", dir)
	if err := r.refresh(dir, fetch); err != nil {
		return r, err // r still matches the ".ir" TLD
	}
	return r, nil
}

// httpFetch is the production fetcher behind the geo refreshes.
func httpFetch(url string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	// a real User-Agent: some endpoints reject the Go default one
	req.Header.Set("User-Agent", "v2pingo-serve")
	client := &http.Client{Timeout: fetchTimeout}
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

// Refresh re-downloads both sources, rewrites the cache files and swaps the
// live lists. On any failure the previous lists stay active.
func (r *DirectRouter) Refresh(dir string) error {
	return r.refresh(dir, httpFetch)
}

// refresh re-downloads both lists. They fail independently: a broken APNIC
// download keeps the previous IP ranges while the fresh domain list still
// lands, and vice versa. The whole refresh fails only when both sources fail.
func (r *DirectRouter) refresh(dir string, fetch fetcher) error {
	domains, domErr := fetchDirectDomains(fetch)
	cidrs, cidrErr := fetchDirectCidrs(fetch)
	if domErr != nil && cidrErr != nil {
		return fmt.Errorf("ir domain list: %w (and ip range list: %v)", domErr, cidrErr)
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if domErr == nil {
		if err := writeLines(filepath.Join(dir, domainsCache), sortedKeys(domains)); err != nil {
			return err
		}
		r.setDomains(domains)
	} else {
		log.Printf("warn: keeping the previous ir domain list: %v", domErr)
	}
	if cidrErr == nil {
		if err := writeCidrs(filepath.Join(dir, cidrsCache), cidrs); err != nil {
			return err
		}
		r.setCidrs(cidrs)
	} else {
		log.Printf("warn: keeping the previous ir ip range list: %v", cidrErr)
	}
	return nil
}

// RefreshLoop re-fetches the lists every interval.
func (r *DirectRouter) RefreshLoop(ctx context.Context, dir string) {
	ticker := time.NewTicker(geoRefreshTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if err := r.Refresh(dir); err != nil {
			log.Printf("warn: geo refresh failed, keeping the previous lists: %v", err)
			continue
		}
		domains, cidrs := r.Size()
		log.Printf("geo refreshed: %d ir domains, %d ir ip ranges", domains, cidrs)
	}
}

// fetchDirectDomains resolves the category-ir include chain into a flat set
// of domain entries. An empty upstream is an error so a broken source never
// wipes the live list, and the ".ir" TLD is unconditional.
func fetchDirectDomains(fetch fetcher) (map[string]struct{}, error) {
	lines, err := resolveIncludes(fetch, "category-ir", make(map[string]bool))
	if err != nil {
		return nil, err
	}
	domains := make(map[string]struct{})
	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "regexp:"), strings.HasPrefix(line, "keyword:"), strings.HasPrefix(line, "attr:"):
			// not representable as a plain suffix entry; skipped
			continue
		case strings.HasPrefix(line, "full:"):
			domains[strings.ToLower(strings.TrimPrefix(line, "full:"))] = struct{}{}
		case strings.HasPrefix(line, "domain:"):
			domains[strings.ToLower(strings.TrimPrefix(line, "domain:"))] = struct{}{}
		default:
			domains[strings.ToLower(line)] = struct{}{}
		}
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("no domains found in %scategory-ir", domainListURL)
	}
	domains["ir"] = struct{}{}
	return domains, nil
}

// fetchDirectCidrs downloads the IR IP ranges: the aggregated per-country
// lists from ipverse first (plain CIDR lines generated from RIR delegations),
// falling back to the APNIC delegated statistics when that source yields
// nothing.
func fetchDirectCidrs(fetch fetcher) ([]*net.IPNet, error) {
	v4, v4err := parseCidrFile(fetch, ipv4BlocksURL)
	v6, v6err := parseCidrFile(fetch, ipv6BlocksURL)
	if len(v4)+len(v6) == 0 {
		apnic, apnicErr := fetchDirectCidrsFromApnic(fetch)
		if apnicErr != nil {
			return nil, fmt.Errorf("primary sources failed (%v, %v) and the APNIC fallback failed: %w", v4err, v6err, apnicErr)
		}
		return apnic, nil
	}
	if v4err != nil || v6err != nil {
		log.Printf("warn: one ir ip-range source failed, using what landed: (%v, %v)", v4err, v6err)
	}
	return append(v4, v6...), nil
}

// parseCidrFile reads a plain list of CIDR blocks (one per line, # comments).
func parseCidrFile(fetch fetcher, url string) ([]*net.IPNet, error) {
	data, err := fetch(url)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	var cidrs []*net.IPNet
	for _, line := range strings.Split(string(data), "\n") {
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, ipnet, err := net.ParseCIDR(line); err == nil {
			cidrs = append(cidrs, ipnet)
		}
	}
	return cidrs, nil
}

// fetchDirectCidrsFromApnic filters the APNIC delegated statistics down to
// the IR allocations and converts each to a CIDR block. Per the RIR
// delegated format, the ipv4 value is the address count and the ipv6 value
// is the prefix length.
func fetchDirectCidrsFromApnic(fetch fetcher) ([]*net.IPNet, error) {
	data, err := fetch(apnicListURL)
	if err != nil {
		return nil, err
	}
	var cidrs []*net.IPNet
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		fields := strings.Split(line, "|")
		if len(fields) < 5 || fields[1] != "IR" {
			continue
		}
		var prefix int
		switch fields[2] {
		case "ipv4":
			size, err := strconv.Atoi(fields[4])
			if err != nil || size <= 0 {
				continue
			}
			prefix = 32 - bits.Len(uint(size)-1)
		case "ipv6":
			prefix, err = strconv.Atoi(fields[4])
			if err != nil || prefix <= 0 || prefix > 128 {
				continue
			}
		default:
			continue
		}
		_, ipnet, err := net.ParseCIDR(fmt.Sprintf("%s/%d", fields[3], prefix))
		if err != nil {
			continue
		}
		cidrs = append(cidrs, ipnet)
	}
	if len(cidrs) == 0 {
		return nil, fmt.Errorf("no IR allocations found in %s", apnicListURL)
	}
	return cidrs, scanner.Err()
}

// fetcher abstracts the network for tests.
type fetcher func(url string) ([]byte, error)

// resolveIncludes walks the v2fly domain-list data format: every "include:x"
// line is replaced by the lines of data/x (recursively, cycle-safe); comment
// lines and blank lines are dropped. A failing include aborts the whole
// resolution so a refresh never silently halves the list.
func resolveIncludes(fetch fetcher, entry string, seen map[string]bool) ([]string, error) {
	if seen[entry] {
		return nil, nil
	}
	seen[entry] = true
	data, err := fetch(domainListURL + entry)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", entry, err)
	}
	var out []string
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := scanner.Text()
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if after, ok := strings.CutPrefix(line, "include:"); ok {
			nested, err := resolveIncludes(fetch, strings.TrimSpace(after), seen)
			if err != nil {
				return nil, err
			}
			out = append(out, nested...)
			continue
		}
		out = append(out, line)
	}
	return out, scanner.Err()
}

func loadDomainsCache(path string) (map[string]struct{}, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	domains := make(map[string]struct{})
	for _, line := range strings.FieldsFunc(string(data), func(r rune) bool { return r == '\n' || r == '\r' }) {
		if line = strings.TrimSpace(line); line != "" {
			domains[strings.ToLower(line)] = struct{}{}
		}
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("%s is empty", path)
	}
	return domains, nil
}

func loadCidrsCache(path string) ([]*net.IPNet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cidrs []*net.IPNet
	for _, line := range strings.FieldsFunc(string(data), func(r rune) bool { return r == '\n' || r == '\r' }) {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if _, ipnet, err := net.ParseCIDR(line); err == nil {
			cidrs = append(cidrs, ipnet)
		}
	}
	if len(cidrs) == 0 {
		return nil, fmt.Errorf("%s is empty", path)
	}
	return cidrs, nil
}

func sortedKeys(m map[string]struct{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func writeLines(path string, lines []string) error {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}

func writeCidrs(path string, cidrs []*net.IPNet) error {
	var b strings.Builder
	for _, c := range cidrs {
		b.WriteString(c.String())
		b.WriteByte('\n')
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}
