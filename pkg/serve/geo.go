package serve

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Country data for the country-bound pools comes from the DB-IP Lite country
// database (https://db-ip.com, CC BY 4.0): one monthly CSV of address ranges
// with their country. Only the ranges of the pool's own country are kept, as a
// merged sorted table so a membership test is a binary search.
//
// The RIR delegation lists used before were not enough: a block can be
// allocated through RIPE (so absent from a per-country RIR list) and still be
// located in the United States, which let a US exit address into the non-US
// pool.
const (
	dbipURLTemplate = "https://download.db-ip.com/free/dbip-country-lite-%s.csv.gz"
	// rangeCacheHeaderFormat marks a cache written from the DB-IP CSV for one
	// country; a file with any other header (another country, an older list)
	// is ignored and replaced instead of being trusted.
	rangeCacheHeaderFormat = "# dbip-lite country=%s v2"

	// CountryUS is the table behind the non-US pool, CountryDE the one behind
	// the German pool.
	CountryUS = "US"
	CountryDE = "DE"

	// rangesMaxAge is how old a cached table may get before a refresh is
	// attempted; the database itself is rebuilt monthly.
	rangesMaxAge = 30 * 24 * time.Hour
	// geoRetryEvery bounds how often a failed load is retried.
	geoRetryEvery = 10 * time.Minute

	geoFetchTimeout = 3 * time.Minute
)

// ipRange is one inclusive address range.
type ipRange struct {
	start, end netip.Addr
}

// fetcher abstracts the network for tests.
type fetcher func(url string) ([]byte, error)

// GeoFilter holds the address table of one country. The table is loaded lazily
// (cache first, then the network) and is never reloaded once a load succeeded.
//
// A filter that could not load any data refuses everything it is asked:
// AllowExit and AllowInside fail closed, so a country pool stays empty instead
// of silently accepting every node.
type GeoFilter struct {
	country   string // ISO 3166 alpha-2 code of the table, e.g. "US" or "DE"
	cachePath string
	fetch     fetcher
	now       func() time.Time

	mu      sync.RWMutex
	ranges  []ipRange
	loaded  bool
	lastTry time.Time
}

// LoadGeoFilter builds the US country filter used by the non-US pool. Nothing
// is downloaded until the first question.
func LoadGeoFilter(cachePath string) *GeoFilter {
	return LoadCountryFilter(cachePath, CountryUS)
}

// LoadCountryFilter builds the filter of one country, used by the pool that
// only serves nodes exiting there.
func LoadCountryFilter(cachePath, country string) *GeoFilter {
	return &GeoFilter{
		country:   strings.ToUpper(strings.TrimSpace(country)),
		cachePath: cachePath,
		fetch:     httpFetch,
		now:       time.Now,
	}
}

// countryCode is the table's country, defaulting to the US table.
func (g *GeoFilter) countryCode() string {
	if g.country == "" {
		return CountryUS
	}
	return g.country
}

// Ready reports whether the table is loaded.
func (g *GeoFilter) Ready() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.loaded
}

// RangeCount reports how many merged ranges the table holds.
func (g *GeoFilter) RangeCount() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.ranges)
}

// Contains reports whether addr falls inside one of the loaded ranges.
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

// AllowExit is the gate of the non-US pool (a US table): it admits a node only
// when its measured exit address is outside the United States. A missing
// country table fails closed.
func (g *GeoFilter) AllowExit(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	if err := g.ensure(); err != nil {
		return false
	}
	return !g.Contains(addr)
}

// AllowInside is the gate of a country pool: it admits a node only when its
// measured exit address is inside the filter's own country (Germany for the
// German pool). A missing country table fails closed.
func (g *GeoFilter) AllowInside(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	if err := g.ensure(); err != nil {
		return false
	}
	return g.Contains(addr)
}

// USLiteralFilter is the cheap prefilter of the non-US pool: an entry whose
// host is a US IP literal is dropped before any node is started. A domain is
// never judged here — for those only the measured exit address decides.
func (g *GeoFilter) USLiteralFilter(host string) (bool, error) {
	return g.literalFilter(host, false)
}

// InsideLiteralFilter is the cheap prefilter of a country pool: an entry whose
// host is an IP literal outside the country is dropped before any node is
// started. A domain is never judged here.
func (g *GeoFilter) InsideLiteralFilter(host string) (bool, error) {
	return g.literalFilter(host, true)
}

// literalFilter judges an IP literal host. keepInside asks for the country
// pool rule (only literals inside the country pass), otherwise for the
// non-US rule (US literals are dropped). Anything that is not a literal, and
// every host while the table is missing, passes so the exit probe decides.
func (g *GeoFilter) literalFilter(host string, keepInside bool) (bool, error) {
	addr, err := netip.ParseAddr(normalizeHost(host))
	if err != nil {
		return true, nil // not a literal: the exit probe decides
	}
	if err := g.ensure(); err != nil {
		return true, nil // no table yet: let the exit probe decide
	}
	if keepInside {
		return g.Contains(addr), nil
	}
	return !g.Contains(addr), nil
}

// ensure loads the table on first use and retries a failed load at most once
// per geoRetryEvery.
func (g *GeoFilter) ensure() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.loaded {
		return nil
	}
	if !g.lastTry.IsZero() && g.now().Sub(g.lastTry) < geoRetryEvery {
		return fmt.Errorf("the %s country table is not available yet", g.countryCode())
	}
	g.lastTry = g.now()
	ranges, err := g.loadRanges()
	if err != nil {
		return err
	}
	g.ranges, g.loaded = ranges, true
	return nil
}

// loadRanges returns the country's ranges: a fresh cache is used as is, a
// stale or missing cache is rebuilt from the network, and a failed rebuild
// falls back to the stale cache.
func (g *GeoFilter) loadRanges() ([]ipRange, error) {
	country := g.countryCode()
	cached, age, cacheErr := readRangeCache(g.cachePath, country)
	if cacheErr == nil && age < rangesMaxAge {
		return cached, nil
	}
	ranges, fetchErr := fetchCountryRanges(g.fetch, g.now, country)
	if fetchErr == nil {
		if g.cachePath != "" {
			if err := writeRangeCache(g.cachePath, country, ranges); err != nil {
				log.Printf("warn: caching the %s ip ranges in %s: %v", country, g.cachePath, err)
			}
		}
		return ranges, nil
	}
	if cacheErr == nil {
		log.Printf("warn: refreshing the %s country table failed (%v) — using the cached one in %s", country, fetchErr, g.cachePath)
		return cached, nil
	}
	return nil, fmt.Errorf("no %s country table: %w", country, fetchErr)
}

// normalizeHost lowercases a host and drops a trailing dot or IPv6 brackets.
func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	host = strings.Trim(host, "[]")
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// fetchCountryRanges downloads the newest DB-IP Lite country CSV it can find:
// the current month, then the previous one (the file for a month appears with
// it).
func fetchCountryRanges(fetch fetcher, now func() time.Time, country string) ([]ipRange, error) {
	months := []string{
		now().UTC().Format("2006-01"),
		now().UTC().AddDate(0, -1, 0).Format("2006-01"),
	}
	var lastErr error
	for _, month := range months {
		data, err := fetch(fmt.Sprintf(dbipURLTemplate, month))
		if err != nil {
			lastErr = err
			continue
		}
		ranges, err := parseDBIPCountry(data, country)
		if err != nil {
			lastErr = err
			continue
		}
		return ranges, nil
	}
	return nil, lastErr
}

// parseDBIPCountry reads the gzipped "start_ip,end_ip,country" CSV and keeps
// the ranges of one country.
func parseDBIPCountry(data []byte, country string) ([]ipRange, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("db-ip csv is not gzip: %w", err)
	}
	defer zr.Close()

	r := csv.NewReader(zr)
	r.FieldsPerRecord = -1
	var ranges []ipRange
	first := true
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("db-ip csv: %w", err)
		}
		if first {
			first = false
			if len(rec) > 0 && strings.EqualFold(strings.TrimSpace(rec[0]), "start_ip") {
				continue // header row
			}
		}
		if len(rec) < 3 || !strings.EqualFold(strings.TrimSpace(rec[2]), country) {
			continue
		}
		start, err := netip.ParseAddr(strings.TrimSpace(rec[0]))
		if err != nil {
			continue
		}
		end, err := netip.ParseAddr(strings.TrimSpace(rec[1]))
		if err != nil {
			continue
		}
		ranges = append(ranges, ipRange{start: start, end: end})
	}
	merged := mergeIPRanges(ranges)
	if len(merged) == 0 {
		return nil, fmt.Errorf("the db-ip csv held no %s ranges", country)
	}
	return merged, nil
}

// parseDBIPUS is the US form of parseDBIPCountry.
func parseDBIPUS(data []byte) ([]ipRange, error) {
	return parseDBIPCountry(data, CountryUS)
}

// rangeCacheHeader is the first line of a cache written for one country.
func rangeCacheHeader(country string) string {
	return fmt.Sprintf(rangeCacheHeaderFormat, country)
}

// readRangeCache reads the cached table of one country and how old it is. A
// cache written for another country (or by another source) counts as missing.
func readRangeCache(path, country string) ([]ipRange, time.Duration, error) {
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
	lines := strings.Split(string(data), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != rangeCacheHeader(country) {
		return nil, 0, fmt.Errorf("%s was not written from the db-ip %s country table", path, country)
	}
	var ranges []ipRange
	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		startText, endText, ok := strings.Cut(line, ",")
		if !ok {
			continue
		}
		start, err := netip.ParseAddr(strings.TrimSpace(startText))
		if err != nil {
			continue
		}
		end, err := netip.ParseAddr(strings.TrimSpace(endText))
		if err != nil {
			continue
		}
		ranges = append(ranges, ipRange{start: start, end: end})
	}
	merged := mergeIPRanges(ranges)
	if len(merged) == 0 {
		return nil, 0, fmt.Errorf("%s holds no ranges", path)
	}
	return merged, time.Since(info.ModTime()), nil
}

// writeRangeCache stores one country's table with its format header.
func writeRangeCache(path, country string, ranges []ipRange) error {
	var b strings.Builder
	b.WriteString(rangeCacheHeader(country))
	b.WriteByte('\n')
	b.WriteString("# IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0\n")
	for _, r := range ranges {
		b.WriteString(r.start.String())
		b.WriteByte(',')
		b.WriteString(r.end.String())
		b.WriteByte('\n')
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}

// mergeIPRanges sorts ranges by start and collapses the overlapping or
// adjacent ones, which is what keeps a membership test a binary search.
func mergeIPRanges(ranges []ipRange) []ipRange {
	valid := ranges[:0]
	for _, r := range ranges {
		if r.start.IsValid() && r.end.IsValid() && r.start.Compare(r.end) <= 0 {
			valid = append(valid, r)
		}
	}
	sort.Slice(valid, func(i, j int) bool { return valid[i].start.Compare(valid[j].start) < 0 })
	merged := valid[:0]
	for _, r := range valid {
		if n := len(merged); n > 0 {
			prev := &merged[n-1]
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

// httpFetch is the production fetcher behind the country table refresh.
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
	return io.ReadAll(io.LimitReader(resp.Body, 128<<20))
}
