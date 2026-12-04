package serve

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testUSRanges is a small slice shaped like the ipverse US list.
const testUSRanges = `# ipverse country-ip-blocks, country/us
1.0.0.0/24
1.0.1.0/24
8.8.8.0/24
2606:4700::/32
`

// testGeoFilter is a filter with the US list already cached and a fake
// resolver, so no test ever touches the network.
func testGeoFilter(t *testing.T) *GeoFilter {
	t.Helper()
	g := &GeoFilter{
		cachePath: filepath.Join(t.TempDir(), "us-ip-ranges.txt"),
		fetch:     func(string) ([]byte, error) { return nil, errors.New("offline") },
		resolve: func(host string) ([]netip.Addr, error) {
			switch host {
			case "us.example":
				return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
			case "mixed.example":
				return []netip.Addr{netip.MustParseAddr("5.5.5.5"), netip.MustParseAddr("1.0.0.9")}, nil
			case "eu.example":
				return []netip.Addr{netip.MustParseAddr("5.5.5.5")}, nil
			}
			return nil, errors.New("no such host")
		},
		now:   time.Now,
		hosts: make(map[string]bool),
	}
	if err := os.WriteFile(g.cachePath, []byte(testUSRanges), 0o600); err != nil {
		t.Fatalf("write cache: %v", err)
	}
	return g
}

func TestGeoFilter_ClassifiesIPLiterals(t *testing.T) {
	g := testGeoFilter(t)
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"1.0.0.7", true},
		{"8.8.8.8", true},
		{"2606:4700::1111", true},
		{"5.5.5.5", false},
		{"185.1.1.1", false},
		{"2a00:1450::1", false},
	} {
		got, err := g.IsUSHost(tc.ip)
		if err != nil {
			t.Fatalf("IsUSHost(%s): %v", tc.ip, err)
		}
		if got != tc.want {
			t.Fatalf("IsUSHost(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

// Adjacent blocks collapse into one range, which is what keeps the membership
// test a binary search instead of a scan.
func TestGeoFilter_MergesAdjacentRanges(t *testing.T) {
	g := testGeoFilter(t)
	if err := g.ensure(); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	// 1.0.0.0/24 + 1.0.1.0/24 -> one range, plus 8.8.8.0/24 and the v6 block
	if n := g.RangeCount(); n != 3 {
		t.Fatalf("merged range count = %d, want 3", n)
	}
	if !g.Contains(netip.MustParseAddr("1.0.1.255")) {
		t.Fatal("the merged range must cover the second block")
	}
}

func TestGeoFilter_ClassifiesDomains(t *testing.T) {
	g := testGeoFilter(t)
	for host, want := range map[string]bool{
		"us.example":    true,
		"mixed.example": true, // any US address makes the host US
		"eu.example":    false,
	} {
		got, err := g.IsUSHost(host)
		if err != nil {
			t.Fatalf("IsUSHost(%s): %v", host, err)
		}
		if got != want {
			t.Fatalf("IsUSHost(%s) = %v, want %v", host, got, want)
		}
	}

	allowed, err := g.AllowNonUS("eu.example")
	if err != nil || !allowed {
		t.Fatalf("AllowNonUS(eu.example) = %v, %v", allowed, err)
	}
	allowed, err = g.AllowNonUS("us.example")
	if err != nil || allowed {
		t.Fatalf("AllowNonUS(us.example) = %v, %v (a US host must be rejected)", allowed, err)
	}
}

// A host that cannot be resolved is an error, not a silent pass.
func TestGeoFilter_UnresolvableHostIsAnError(t *testing.T) {
	g := testGeoFilter(t)
	if _, err := g.AllowNonUS("nowhere.example"); err == nil {
		t.Fatal("an unresolvable host must report an error")
	}
}

func TestGeoFilter_UnavailableListIsAnError(t *testing.T) {
	g := LoadGeoFilter(filepath.Join(t.TempDir(), "missing.txt"))
	g.fetch = func(string) ([]byte, error) { return nil, errors.New("offline") }
	if _, err := g.AllowNonUS("1.0.0.1"); err == nil {
		t.Fatal("without a US list every classification must fail")
	}
	if g.Ready() {
		t.Fatal("a failed load must not mark the filter ready")
	}
}

// A first start downloads the list and caches it; the next start reads the
// cache without the network.
func TestGeoFilter_FetchesThenUsesTheCache(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "us-ip-ranges.txt")
	g := LoadGeoFilter(cache)
	g.fetch = func(url string) ([]byte, error) {
		if strings.Contains(url, "ipv6") {
			return nil, errors.New("ipv6 source down")
		}
		return []byte("9.9.9.0/24\n"), nil
	}
	us, err := g.IsUSHost("9.9.9.9")
	if err != nil || !us {
		t.Fatalf("IsUSHost after fetch = %v, %v", us, err)
	}
	if !g.Ready() {
		t.Fatal("filter must be ready after a partial fetch")
	}
	data, err := os.ReadFile(cache)
	if err != nil || !strings.Contains(string(data), "9.9.9.0/24") {
		t.Fatalf("cache file not written: %v (%q)", err, string(data))
	}

	g2 := LoadGeoFilter(cache)
	g2.fetch = func(string) ([]byte, error) { return nil, errors.New("offline") }
	if us, err := g2.IsUSHost("9.9.9.9"); err != nil || !us {
		t.Fatalf("cached start = %v, %v", us, err)
	}
}

// An old cache is refreshed; a failed refresh keeps it in use.
func TestGeoFilter_StaleCacheIsRefreshed(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "us-ip-ranges.txt")
	if err := os.WriteFile(cache, []byte("1.0.0.0/24\n"), 0o600); err != nil {
		t.Fatalf("write cache: %v", err)
	}
	old := time.Now().Add(-30 * 24 * time.Hour)
	if err := os.Chtimes(cache, old, old); err != nil {
		t.Fatalf("age the cache: %v", err)
	}

	g := LoadGeoFilter(cache)
	g.fetch = func(string) ([]byte, error) { return []byte("9.9.9.0/24\n"), nil }
	if us, err := g.IsUSHost("9.9.9.9"); err != nil || !us {
		t.Fatalf("refreshed list = %v, %v", us, err)
	}
	if g.Contains(netip.MustParseAddr("1.0.0.9")) {
		t.Fatal("the stale range must be replaced by the refreshed list")
	}

	// same age, but the refresh fails: the stale list still answers
	failing := testGeoFilter(t)
	if err := os.Chtimes(failing.cachePath, old, old); err != nil {
		t.Fatalf("age the cache: %v", err)
	}
	if us, err := failing.IsUSHost("1.0.0.9"); err != nil || !us {
		t.Fatalf("a failed refresh must keep the cached list: %v, %v", us, err)
	}
}
