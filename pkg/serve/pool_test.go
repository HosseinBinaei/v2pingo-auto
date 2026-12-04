package serve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	"v2pingo/pkg/reporter"
)

// fakeDialer either fails or hands out one end of an in-memory pipe, so pool
// tests never touch the network.
type fakeDialer struct {
	err error
}

func (d fakeDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if d.err != nil {
		return nil, d.err
	}
	client, server := net.Pipe()
	_ = server.Close()
	return client, nil
}

func (d fakeDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("ListenPacket is not used by the pool")
}

func dest() M.Socksaddr {
	return M.ParseSocksaddr("example.com:80")
}

func quietPool() *Pool {
	return &Pool{Warn: func(string, ...any) {}}
}

func TestSelectEntries_RanksByLatencyAndCaps(t *testing.T) {
	entries := []reporter.ResultEntry{
		{Link: "l4", LatencyMs: 400},
		{Link: "l1", LatencyMs: 100},
		{Link: "l2", LatencyMs: 200},
		{Link: "l0", LatencyMs: 50},
	}
	got := SelectEntries(entries, 2)
	if len(got) != 2 || got[0].Link != "l0" || got[1].Link != "l1" {
		t.Fatalf("unexpected top-2 selection: %+v", got)
	}
	all := SelectEntries(entries, 0)
	if len(all) != 4 || all[0].Link != "l0" || all[3].Link != "l4" {
		t.Fatalf("unexpected uncapped ranking: %+v", all)
	}
}

// A dial failure marks the node bad and the next node serves the connection.
// Measured speed dominates the ranking: a node with a worse ping but a much
// fatter pipe ranks first, because the pool exists to move traffic.
func TestSelectEntries_RanksBySpeedFirst(t *testing.T) {
	entries := []reporter.ResultEntry{
		{Link: "fast-ping-slow-pipe", LatencyMs: 10, SpeedKbps: 100},
		{Link: "slow-ping-fat-pipe", LatencyMs: 500, SpeedKbps: 5000},
	}
	got := SelectEntries(entries, 2)
	if got[0].Link != "slow-ping-fat-pipe" {
		t.Fatalf("speed must dominate the ranking: %+v", got)
	}
}

// The pool filter keeps the ranking order, drops the rejected entries and
// honours the top cap.
func TestFilterEntries_KeepsRankOrderAndCaps(t *testing.T) {
	entries := []reporter.ResultEntry{
		{Link: "a", Host: "us1.example", Protocol: "vless", Port: 443},
		{Link: "b", Host: "eu.example", Protocol: "vless", Port: 443},
		{Link: "c", Host: "us2.example", Protocol: "vless", Port: 443},
		{Link: "d", Host: "ap.example", Protocol: "vless", Port: 443},
	}
	filter := func(host string) (bool, error) { return !strings.HasPrefix(host, "us"), nil }

	chosen, rejected := filterEntries(entries, 1, filter, nil)
	if len(chosen) != 1 || chosen[0].Link != "b" {
		t.Fatalf("top-1 selection = %+v", chosen)
	}
	if rejected != 1 {
		t.Fatalf("rejected = %d, want 1", rejected)
	}

	all, rejected := filterEntries(entries, 0, filter, nil)
	if len(all) != 2 || all[0].Link != "b" || all[1].Link != "d" {
		t.Fatalf("uncapped selection = %+v", all)
	}
	if rejected != 2 {
		t.Fatalf("rejected = %d, want 2", rejected)
	}
}

// Without a filter the entries are only capped.
func TestFilterEntries_NoFilterCaps(t *testing.T) {
	entries := []reporter.ResultEntry{{Link: "a"}, {Link: "b"}, {Link: "c"}}
	got, rejected := filterEntries(entries, 2, nil, nil)
	if len(got) != 2 || got[1].Link != "b" || rejected != 0 {
		t.Fatalf("capped selection = %+v (rejected %d)", got, rejected)
	}
	if all, _ := filterEntries(entries, 0, nil, nil); len(all) != 3 {
		t.Fatalf("uncapped selection = %+v", all)
	}
}

// A host that cannot be classified is left out and reported once, so an
// unclassified node never ends up in a filtered pool.
func TestFilterEntries_ClassificationFailureIsReported(t *testing.T) {
	entries := []reporter.ResultEntry{
		{Link: "a", Host: "broken.example", Protocol: "trojan", Port: 443},
		{Link: "b", Host: "ok.example", Protocol: "trojan", Port: 443},
	}
	warns := 0
	filter := func(host string) (bool, error) {
		if host == "broken.example" {
			return false, errors.New("no such host")
		}
		return true, nil
	}
	chosen, _ := filterEntries(entries, 0, filter, func(string, ...any) { warns++ })
	if len(chosen) != 1 || chosen[0].Link != "b" {
		t.Fatalf("selection = %+v", chosen)
	}
	if warns != 1 {
		t.Fatalf("warnings = %d, want one summary warning", warns)
	}
}

// A pool made of mostly rejected nodes never classifies the whole results
// file: the scan is capped.
func TestFilterEntries_BoundsTheScan(t *testing.T) {
	var entries []reporter.ResultEntry
	for i := 0; i < 500; i++ {
		entries = append(entries, reporter.ResultEntry{Link: fmt.Sprintf("l%d", i), Host: "us.example"})
	}
	var calls atomic.Int64
	chosen, _ := filterEntries(entries, 1, func(string) (bool, error) {
		calls.Add(1)
		return false, nil
	}, nil)
	if len(chosen) != 0 {
		t.Fatalf("selection = %+v", chosen)
	}
	if got := calls.Load(); got != 200 {
		t.Fatalf("classified %d entries, want the 200 cap", got)
	}
}

func TestPool_FailoverMarksBadAndSkips(t *testing.T) {
	pool := quietPool()
	pool.nodes = []*Node{
		{display: "bad", dialer: fakeDialer{err: errors.New("down")}},
		{display: "good", dialer: fakeDialer{}},
	}
	conn, err := pool.DialContext(context.Background(), "tcp", dest(), time.Second)
	if err != nil {
		t.Fatalf("expected failover dial to succeed: %v", err)
	}
	_ = conn.Close()

	// rotation wraps through the bad node and lands back on the good one
	if display, pos, size := pool.Rotate(); display != "good" || pos != 2 || size != 2 {
		t.Fatalf("rotate after failover: %q %d/%d", display, pos, size)
	}
}

func TestPool_AllNodesBadErrors(t *testing.T) {
	pool := quietPool()
	pool.nodes = []*Node{
		{display: "a", dialer: fakeDialer{err: errors.New("x")}},
	}
	if _, err := pool.DialContext(context.Background(), "tcp", dest(), time.Second); err == nil {
		t.Fatal("expected the first dial to fail")
	}
	// the node is now marked bad, so the pool refuses without dialing
	_, err := pool.DialContext(context.Background(), "tcp", dest(), time.Second)
	if err == nil || !strings.Contains(err.Error(), "marked bad") {
		t.Fatalf("expected a marked-bad error, got %v", err)
	}
}

func TestPool_RotateCycles(t *testing.T) {
	pool := &Pool{}
	pool.nodes = []*Node{
		{display: "a", dialer: fakeDialer{}},
		{display: "b", dialer: fakeDialer{}},
		{display: "c", dialer: fakeDialer{}},
	}
	if display, pos, size := pool.Rotate(); display != "b" || pos != 2 || size != 3 {
		t.Fatalf("first rotation: %q %d/%d", display, pos, size)
	}
	if display, _, _ := pool.Rotate(); display != "c" {
		t.Fatalf("second rotation: %q", display)
	}
	if display, _, _ := pool.Rotate(); display != "a" {
		t.Fatalf("third rotation wraps: %q", display)
	}
}
