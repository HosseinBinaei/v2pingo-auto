package reporter_test

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"v2pingo/pkg/reporter"
)

func TestAppendJSONL_AppendsEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "results.jsonl")
	if err := reporter.AppendJSONL(path, []reporter.ResultEntry{
		{Link: "socks5://10.0.0.1:1080", Protocol: "socks", Host: "10.0.0.1", Port: 1080, LatencyMs: 250},
	}); err != nil {
		t.Fatalf("first append: %v", err)
	}
	if err := reporter.AppendJSONL(path, []reporter.ResultEntry{
		{Link: "vless://x@10.0.0.2:443", Protocol: "vless", Host: "10.0.0.2", Port: 443, LatencyMs: 120},
	}); err != nil {
		t.Fatalf("second append: %v", err)
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()

	var got []reporter.ResultEntry
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var e reporter.ResultEntry
		if err := json.Unmarshal(scanner.Bytes(), &e); err != nil {
			t.Fatalf("line %q is not valid JSON: %v", scanner.Text(), err)
		}
		got = append(got, e)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(got))
	}
	if got[0].Link != "socks5://10.0.0.1:1080" || got[0].LatencyMs != 250 {
		t.Fatalf("unexpected first entry: %+v", got[0])
	}
	if got[1].Port != 443 || got[1].LatencyMs != 120 {
		t.Fatalf("unexpected second entry: %+v", got[1])
	}
}

// An empty append must not create a file, so a run with no healthy configs
// leaves no results for the serve proxy to pick up.
func TestAppendJSONL_EmptyCreatesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	if err := reporter.AppendJSONL(path, nil); err != nil {
		t.Fatalf("empty append: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected no file, got %v", err)
	}
}
