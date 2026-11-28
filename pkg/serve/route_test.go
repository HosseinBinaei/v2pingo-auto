package serve

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeFetch serves in-memory files: the include chain of the v2fly data
// format without touching the network.
func fakeFetch(files map[string]string) fetcher {
	return func(url string) ([]byte, error) {
		for path, body := range files {
			if strings.HasSuffix(url, path) {
				return []byte(body), nil
			}
		}
		return nil, os.ErrNotExist
	}
}

func TestResolveIncludes_WalksTheChain(t *testing.T) {
	fetch := fakeFetch(map[string]string{
		"category-ir": "# Iran TLDs\nir\ninclude:cat-shop\ninclude:cat-shop\n\nfull:host.ir\n",
		"cat-shop":    "digikala.com\nregexp:^ads\\.\n",
	})
	lines, err := resolveIncludes(fetch, "category-ir", make(map[string]bool))
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	got := strings.Join(lines, "|")
	if got != "ir|digikala.com|regexp:^ads\\.|full:host.ir" {
		t.Fatalf("unexpected lines: %q", got)
	}
}

func TestResolveIncludes_CycleSafeAndErrorsOnMissing(t *testing.T) {
	cycle := fakeFetch(map[string]string{
		"a": "include:b\n",
		"b": "include:a\n",
	})
	if _, err := resolveIncludes(cycle, "a", make(map[string]bool)); err != nil {
		t.Fatalf("include cycle must terminate, got %v", err)
	}

	missing := fakeFetch(map[string]string{"a": "include:does-not-exist\n"})
	if _, err := resolveIncludes(missing, "a", make(map[string]bool)); err == nil {
		t.Fatal("a failing include must abort the resolution")
	}
}

func TestFetchDirectDomains_PrefixesAndComments(t *testing.T) {
	fetch := fakeFetch(map[string]string{
		"category-ir": "# header\nir\n" +
			"Digikala.COM\n" + // bare entry, upper case
			"domain:snapp.ir\n" + // domain: prefix
			"full:host.ir\n" + // exact host
			"regexp:^ads\\.\n" + // skipped
			"keyword:bonus\n" + // skipped
			"attr:foo,bar\n", // skipped
	})
	domains, err := fetchDirectDomains(fetch)
	if err != nil {
		t.Fatalf("fetch domains: %v", err)
	}
	for _, want := range []string{"ir", "digikala.com", "snapp.ir", "host.ir"} {
		if _, ok := domains[want]; !ok {
			t.Fatalf("entry %q missing from %+v", want, domains)
		}
	}
	for _, unwanted := range []string{"regexp:^ads\\.", "keyword:bonus", "attr:foo,bar"} {
		if _, ok := domains[unwanted]; ok {
			t.Fatalf("entry %q must be skipped", unwanted)
		}
	}
}

func TestFetchDirectCidrs_PrimaryAndFallback(t *testing.T) {
	// primary sources: the aggregated ipverse lists (plain CIDR lines)
	primary := fakeFetch(map[string]string{
		"ir/ipv4-aggregated.txt": "# Country: Iran (IR)\n2.144.0.0/14\n5.22.0.0/17\n",
		"ir/ipv6-aggregated.txt": "# Country: Iran (IR)\n2a0a:a000::/32\n",
	})
	cidrs, err := fetchDirectCidrs(primary)
	if err != nil {
		t.Fatalf("primary fetch: %v", err)
	}
	got := make([]string, 0, len(cidrs))
	for _, c := range cidrs {
		got = append(got, c.String())
	}
	want := []string{"2.144.0.0/14", "5.22.0.0/17", "2a0a:a000::/32"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("cidrs = %v, want %v", got, want)
	}

	// fallback: both ipverse files unreachable -> the APNIC delegated file
	// is parsed instead (ipv4 value = address count, ipv6 value = prefix)
	fallback := fakeFetch(map[string]string{
		"delegated-apnic-extended-latest": strings.Join([]string{
			"# delegated file",
			"2|apnic|20260101|20260101",
			"apnic|IR|ipv4|5.144.128.0|2048|20230101|allocated", // 2^11 addresses -> /21
			"apnic|IR|ipv6|2a0a:a000::|32|20230101|allocated",   // value IS the prefix
			"apnic|NL|ipv4|5.0.0.0|4096|20230101|allocated",     // not Iran
			"apnic|IR|asn|200000|20230101|allocated",            // not an address range
		}, "\n"),
	})
	cidrs, err = fetchDirectCidrs(fallback)
	if err != nil {
		t.Fatalf("apnic fallback: %v", err)
	}
	got = got[:0]
	for _, c := range cidrs {
		got = append(got, c.String())
	}
	if strings.Join(got, ",") != "5.144.128.0/21,2a0a:a000::/32" {
		t.Fatalf("fallback cidrs = %v", got)
	}

	// nothing works anywhere: a combined error names every source
	if _, err := fetchDirectCidrs(fakeFetch(map[string]string{})); err == nil {
		t.Fatal("all sources failing must return an error")
	}
}

func TestDirectRouter_Match(t *testing.T) {
	r := NewDirectRouter()
	r.swap(map[string]struct{}{"ir": {}, "digikala.com": {}}, mustParseCidrs(t, "5.144.0.0/16", "2a0a:a000::/32"))

	for _, host := range []string{
		"example.ir",        // the TLD itself
		"digikala.com",      // exact entry
		"www.digikala.com",  // any subdomain
		"a.b.DIGIKALA.com.", // case and trailing dot
		"5.144.1.2",         // inside the IPv4 range
		"2a0a:a000::1",      // inside the IPv6 range
	} {
		if !r.Match(host) {
			t.Fatalf("%q must match", host)
		}
	}
	for _, host := range []string{"instagram.com", "5.145.0.1", "8.8.8.8", "digikala.com.evil.example"} {
		if r.Match(host) {
			t.Fatalf("%q must not match", host)
		}
	}
}

// A broken APNIC download must keep the previous IP ranges while the fresh
// domain list still lands, and the reverse.
func TestRefresh_PartialFailureKeepsTheGoodList(t *testing.T) {
	dir := t.TempDir()
	r := NewDirectRouter()
	r.swap(map[string]struct{}{"old.example": {}}, mustParseCidrs(t, "1.0.0.0/8"))

	fetch := fakeFetch(map[string]string{
		"category-ir":                     "ir\nnew.example\n",
		"delegated-apnic-extended-latest": "not a delegated file",
	})
	if err := r.refresh(dir, fetch); err != nil {
		t.Fatalf("partial refresh must succeed: %v", err)
	}
	if !r.Match("new.example") || r.Match("old.example") {
		t.Fatal("the fresh domain list must have landed")
	}
	if !r.Match("1.2.3.4") {
		t.Fatal("the previous ip ranges must survive a failed cidr fetch")
	}

	// the reverse: domains fetch broken, cidrs fine
	r2 := NewDirectRouter()
	r2.swap(map[string]struct{}{"ir": {}, "old.example": {}}, mustParseCidrs(t, "1.0.0.0/8"))
	fetch2 := fakeFetch(map[string]string{
		"category-ir":                     "",
		"delegated-apnic-extended-latest": "apnic|IR|ipv4|5.144.128.0|2048|20230101|allocated\n",
	})
	if err := r2.refresh(dir, fetch2); err != nil {
		t.Fatalf("partial refresh must succeed: %v", err)
	}
	domains, cidrs := r2.Size()
	t.Logf("after refresh: %d domains, %d cidrs", domains, cidrs)
	if !r2.Match("5.144.128.5") {
		t.Fatal("stale cidrs were not replaced")
	}
	if !r2.Match("old.example") {
		t.Fatal("domains were not kept on a partial failure")
	}
}

func TestLoadDirectRules_FromCacheAndFallback(t *testing.T) {	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, domainsCache), []byte("digikala.com\nir\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, cidrsCache), []byte("5.144.0.0/16\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := LoadDirectRules(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !r.Match("www.digikala.com") || !r.Match("5.144.9.9") {
		t.Fatal("cached lists must route digikala and the range directly")
	}
	if r.Match("instagram.com") {
		t.Fatal("non-Iranian host must not match")
	}
	if domains, cidrs := r.Size(); domains != 2 || cidrs != 1 {
		t.Fatalf("size = %d domains, %d cidrs", domains, cidrs)
	}

	// no cache at all and the sources unreachable: only the .ir TLD routes
	// directly and the error is reported, no network is touched by the test
	offline := func(string) ([]byte, error) { return nil, os.ErrNotExist }
	r2, err := loadDirectRules(filepath.Join(t.TempDir(), "empty"), offline)
	if err == nil {
		t.Fatal("an offline first fetch must report an error")
	}
	if !strings.Contains(err.Error(), "ir domain list") {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r2.Match("anything.ir") {
		t.Fatal("the .ir TLD must always route directly")
	}
	if r2.Match("digikala.com") || r2.Match("1.2.3.4") {
		t.Fatal("without lists nothing else may match")
	}

	// an empty GeoDir disables everything but the TLD
	r3, err := loadDirectRules("", offline)
	if err != nil {
		t.Fatalf("empty dir load: %v", err)
	}
	if !r3.Match("a.ir") || r3.Match("a.com") {
		t.Fatal("empty GeoDir must route only .ir")
	}
}
