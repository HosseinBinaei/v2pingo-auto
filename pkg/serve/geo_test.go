package serve

import (
	"bytes"
	"compress/gzip"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testCSV is a tiny DB-IP Lite country CSV: two US blocks (one of them split
// into two adjacent rows), one IPv6 US block and two foreign ones.
var testCSV = [][]string{
	{"start_ip", "end_ip", "country"},
	{"1.0.0.0", "1.0.0.255", "US"},
	{"1.0.1.0", "1.0.1.255", "US"},
	{"8.8.8.0", "8.8.8.255", "US"},
	{"5.5.5.0", "5.5.5.255", "RU"},
	{"185.230.230.0", "185.230.230.255", "US"},
	{"2606:4700::", "2606:4700:ffff:ffff:ffff:ffff:ffff:ffff", "US"},
	{"2a00:1450::", "2a00:1450:ffff:ffff:ffff:ffff:ffff:ffff", "NL"},
}

// gzipCSV renders CSV rows as the gzipped payload DB-IP serves.
func gzipCSV(t *testing.T, rows [][]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	for _, row := range rows {
		if _, err := zw.Write([]byte(strings.Join(row, ",") + "\n")); err != nil {
			t.Fatalf("build csv: %v", err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("build csv: %v", err)
	}
	return buf.Bytes()
}

// testGeoFilter is a filter with the US table already cached, so no test
// touches the network.
func testGeoFilter(t *testing.T) *GeoFilter {
	t.Helper()
	ranges, err := parseDBIPUS(gzipCSV(t, testCSV))
	if err != nil {
		t.Fatalf("parse test csv: %v", err)
	}
	path := filepath.Join(t.TempDir(), "us-ip-ranges.txt")
	g := &GeoFilter{
		cachePath: path,
		fetch:     func(string) ([]byte, error) { return nil, errors.New("offline") },
		now:       time.Now,
	}
	if err := writeRangeCache(path, CountryUS, ranges); err != nil {
		t.Fatalf("write cache: %v", err)
	}
	return g
}

func TestParseDBIPUS_KeepsAndMergesUSRanges(t *testing.T) {
	ranges, err := parseDBIPUS(gzipCSV(t, testCSV))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// 1.0.0.0-1.0.0.255 and 1.0.1.0-1.0.1.255 collapse into one range
	if len(ranges) != 4 {
		t.Fatalf("merged ranges = %d, want 4", len(ranges))
	}
	g := &GeoFilter{ranges: ranges, loaded: true}
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"1.0.0.7", true},
		{"1.0.1.200", true}, // the merged continuation
		{"8.8.8.8", true},
		{"185.230.230.142", true}, // the address the old RIR list missed
		{"2606:4700::1111", true},
		{"5.5.5.5", false},
		{"2a00:1450::1", false},
	} {
		addr := netip.MustParseAddr(tc.ip)
		if got := g.Contains(addr); got != tc.want {
			t.Fatalf("Contains(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestParseDBIPUS_RejectsNonGzipAndEmpty(t *testing.T) {
	if _, err := parseDBIPUS([]byte("start_ip,end_ip,country\n")); err == nil {
		t.Fatal("a non-gzip payload must fail")
	}
	if _, err := parseDBIPUS(gzipCSV(t, [][]string{{"start_ip", "end_ip", "country"}, {"5.5.5.0", "5.5.5.255", "RU"}})); err == nil {
		t.Fatal("a payload without US rows must fail instead of returning an empty table")
	}
}

// AllowExit is the gate of the non-US pool: US addresses are refused.
func TestGeoFilter_AllowExit(t *testing.T) {
	g := testGeoFilter(t)
	if g.AllowExit(netip.MustParseAddr("185.230.230.142")) {
		t.Fatal("a US exit address must be refused")
	}
	if !g.AllowExit(netip.MustParseAddr("5.5.5.5")) {
		t.Fatal("a non-US exit address must be allowed")
	}
	if g.AllowExit(netip.Addr{}) {
		t.Fatal("an unknown exit address must be refused")
	}
}

// Without a country table nothing joins the pool: the gate fails closed.
func TestGeoFilter_FailsClosedWithoutTable(t *testing.T) {
	g := LoadGeoFilter(filepath.Join(t.TempDir(), "missing.txt"))
	g.fetch = func(string) ([]byte, error) { return nil, errors.New("offline") }
	if g.AllowExit(netip.MustParseAddr("5.5.5.5")) {
		t.Fatal("an unavailable table must refuse every exit address")
	}
	if g.Ready() {
		t.Fatal("a failed load must not mark the filter ready")
	}
}

// The prefilter only judges IP literals; a domain never decides a node's
// country, and a missing table never drops a candidate that could still pass
// the exit check.
func TestGeoFilter_USLiteralFilter(t *testing.T) {
	g := testGeoFilter(t)
	for _, tc := range []struct {
		host string
		want bool
	}{
		{"185.230.230.142", false},
		{"8.8.8.8", false},
		{"[2606:4700::1]", false},
		{"5.5.5.5", true},
		{"edge.example.com", true},
		{"", true},
	} {
		allowed, err := g.USLiteralFilter(tc.host)
		if err != nil || allowed != tc.want {
			t.Fatalf("USLiteralFilter(%q) = %v, %v; want %v", tc.host, allowed, err, tc.want)
		}
	}

	noTable := LoadGeoFilter(filepath.Join(t.TempDir(), "missing.txt"))
	noTable.fetch = func(string) ([]byte, error) { return nil, errors.New("offline") }
	if allowed, _ := noTable.USLiteralFilter("8.8.8.8"); !allowed {
		t.Fatal("without a table the prefilter must not drop candidates")
	}
}

// The first start downloads the table and caches it; the next start reads the
// cache without the network.
func TestGeoFilter_FetchesThenUsesTheCache(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "us-ip-ranges.txt")
	g := LoadGeoFilter(cache)
	fetched := 0
	g.fetch = func(url string) ([]byte, error) {
		fetched++
		if !strings.Contains(url, time.Now().UTC().Format("2006-01")) {
			t.Fatalf("unexpected database url %q", url)
		}
		return gzipCSV(t, testCSV), nil
	}
	if !g.AllowExit(netip.MustParseAddr("5.5.5.5")) || g.AllowExit(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("the fetched table was not used")
	}
	if fetched != 1 {
		t.Fatalf("fetch calls = %d, want 1", fetched)
	}
	data, err := os.ReadFile(cache)
	if err != nil {
		t.Fatalf("cache file: %v", err)
	}
	if !strings.HasPrefix(string(data), rangeCacheHeader(CountryUS)) {
		t.Fatalf("cache header missing: %q", string(data[:40]))
	}

	g2 := LoadGeoFilter(cache)
	g2.fetch = func(string) ([]byte, error) {
		t.Fatal("a fresh cache must not be downloaded again")
		return nil, nil
	}
	if !g2.AllowExit(netip.MustParseAddr("5.5.5.5")) {
		t.Fatal("the cached table was not used")
	}
}

// An old cache is refreshed, and a cache written by the previous source is
// ignored instead of being trusted.
func TestGeoFilter_StaleAndForeignCaches(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "us-ip-ranges.txt")
	ranges, err := parseDBIPUS(gzipCSV(t, testCSV))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := writeRangeCache(cache, CountryUS, ranges); err != nil {
		t.Fatalf("write cache: %v", err)
	}
	old := time.Now().Add(-40 * 24 * time.Hour)
	if err := os.Chtimes(cache, old, old); err != nil {
		t.Fatalf("age the cache: %v", err)
	}

	fresh := &GeoFilter{cachePath: cache, fetch: func(string) ([]byte, error) {
		return gzipCSV(t, [][]string{
			{"start_ip", "end_ip", "country"},
			{"9.9.9.0", "9.9.9.255", "US"},
		}), nil
	}, now: time.Now}
	if fresh.AllowExit(netip.MustParseAddr("9.9.9.9")) {
		t.Fatal("the refreshed table must be used")
	}
	if !fresh.AllowExit(netip.MustParseAddr("5.5.5.5")) {
		t.Fatal("the refreshed table replaced the old rows, so 5.5.5.5 is simply unknown")
	}

	// the old cache format (plain CIDR lines, no header) is not trusted
	foreignCache := filepath.Join(t.TempDir(), "us-ip-ranges.txt")
	if err := os.WriteFile(foreignCache, []byte("1.0.0.0/24\n"), 0o600); err != nil {
		t.Fatalf("write foreign cache: %v", err)
	}
	foreign := &GeoFilter{cachePath: foreignCache, fetch: func(string) ([]byte, error) {
		return gzipCSV(t, testCSV), nil
	}, now: time.Now}
	if foreign.AllowExit(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("the foreign cache must be replaced by the db-ip table")
	}
}
