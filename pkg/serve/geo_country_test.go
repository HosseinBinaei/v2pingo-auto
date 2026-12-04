package serve

import (
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
)

// testDECSV is a tiny DB-IP Lite country CSV: two German blocks and one
// foreign block, so the German gate has something on both sides.
var testDECSV = [][]string{
	{"start_ip", "end_ip", "country"},
	{"185.1.0.0", "185.1.255.255", "DE"},
	{"45.10.0.0", "45.10.0.255", "DE"},
	{"8.8.8.0", "8.8.8.255", "US"},
}

// testCountryFilter is a filter of one country with its table already cached,
// so no test touches the network.
func testCountryFilter(t *testing.T, country string, rows [][]string) *GeoFilter {
	t.Helper()
	ranges, err := parseDBIPCountry(gzipCSV(t, rows), country)
	if err != nil {
		t.Fatalf("parse %s csv: %v", country, err)
	}
	path := filepath.Join(t.TempDir(), "country-ip-ranges.txt")
	g := LoadCountryFilter(path, country)
	g.fetch = func(string) ([]byte, error) { return nil, errors.New("offline") }
	if err := writeRangeCache(path, country, ranges); err != nil {
		t.Fatalf("write cache: %v", err)
	}
	return g
}

// The German pool gate admits only exits that are really in Germany.
func TestCountryFilter_AdmitsOnlyGermanExits(t *testing.T) {
	g := testCountryFilter(t, CountryDE, testDECSV)
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"185.1.2.3", true},
		{"45.10.0.7", true},
		{"8.8.8.8", false}, // the US row is not in the German table
		{"5.5.5.5", false}, // unknown to the table
		{"2a00:1450::1", false},
	} {
		addr := netip.MustParseAddr(tc.ip)
		if got := g.AllowInside(addr); got != tc.want {
			t.Fatalf("AllowInside(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	if g.AllowInside(netip.Addr{}) {
		t.Fatal("an unknown exit address must be refused")
	}
}

// Without a German table the pool stays empty instead of accepting every node.
func TestCountryFilter_FailsClosedWithoutGermanTable(t *testing.T) {
	g := LoadCountryFilter(filepath.Join(t.TempDir(), "missing.txt"), CountryDE)
	g.fetch = func(string) ([]byte, error) { return nil, errors.New("offline") }
	if g.AllowInside(netip.MustParseAddr("185.1.2.3")) {
		t.Fatal("an unavailable German table must refuse every exit address")
	}
	if g.Ready() {
		t.Fatal("a failed load must not mark the filter ready")
	}
}

// The prefilter drops IP literals outside Germany before a node is started and
// leaves domains alone, because only the measured exit decides those.
func TestCountryFilter_GermanLiteralPrefilter(t *testing.T) {
	g := testCountryFilter(t, CountryDE, testDECSV)
	for _, tc := range []struct {
		host string
		want bool
	}{
		{"185.1.2.3", true},
		{"[2606:4700::1]", false},
		{"8.8.8.8", false},
		{"5.5.5.5", false},
		{"edge.example.com", true},
		{"", true},
	} {
		allowed, err := g.InsideLiteralFilter(tc.host)
		if err != nil || allowed != tc.want {
			t.Fatalf("InsideLiteralFilter(%q) = %v, %v; want %v", tc.host, allowed, err, tc.want)
		}
	}

	noTable := LoadCountryFilter(filepath.Join(t.TempDir(), "missing.txt"), CountryDE)
	noTable.fetch = func(string) ([]byte, error) { return nil, errors.New("offline") }
	if allowed, _ := noTable.InsideLiteralFilter("8.8.8.8"); !allowed {
		t.Fatal("without a table the prefilter must not drop candidates")
	}
}

// A German cache is only trusted for the German table: the non-US pool does
// not read it as its US table.
func TestCountryFilter_CacheIsPerCountry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "de-ip-ranges.txt")
	g := LoadCountryFilter(path, CountryDE)
	ranges, err := parseDBIPCountry(gzipCSV(t, testDECSV), CountryDE)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := writeRangeCache(path, CountryDE, ranges); err != nil {
		t.Fatalf("write cache: %v", err)
	}
	if _, _, err := readRangeCache(path, CountryDE); err != nil {
		t.Fatalf("the German cache must be readable as German: %v", err)
	}
	if _, _, err := readRangeCache(path, CountryUS); err == nil {
		t.Fatal("a German cache must not be read as the US table")
	}

	// the German filter loads its own cache without the network
	g.fetch = func(string) ([]byte, error) {
		t.Fatal("a fresh German cache must not be downloaded again")
		return nil, nil
	}
	if !g.AllowInside(netip.MustParseAddr("185.1.2.3")) {
		t.Fatal("the cached German table was not used")
	}
	if got, want := g.RangeCount(), len(ranges); got != want {
		t.Fatalf("range count = %d, want %d", got, want)
	}
	// and the US address stays out
	if g.AllowInside(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("a US address must not pass the German gate")
	}
}
