package serve

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// probeTally is a fake prober: per node it answers with a fixed latency (or
// an error) and counts every invocation.
type probeTally struct {
	mu       sync.Mutex
	calls    map[int]int
	latency  map[int]time.Duration
	failIdx  map[int]bool
	failAll  bool
	lastURL  string
	deadline bool // sleep until the caller's context expires
}

func (t *probeTally) fn(ctx context.Context, idx int, url string) (time.Duration, error) {
	t.mu.Lock()
	if t.calls == nil {
		t.calls = make(map[int]int)
	}
	t.calls[idx]++
	t.lastURL = url
	lat, hasLat := t.latency[idx]
	_, fail := t.failIdx[idx]
	failAll := t.failAll
	deadline := t.deadline
	t.mu.Unlock()

	if deadline {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	if failAll || fail {
		return 0, errors.New("unreachable")
	}
	if !hasLat {
		return 0, errors.New("no route")
	}
	return lat, nil
}

func (t *probeTally) count(idx int) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.calls[idx]
}

func testSelector(t *testing.T, tally *probeTally) *DestSelector {
	t.Helper()
	pool := quietPool()
	pool.nodes = []*Node{
		{display: "n0", dialer: fakeDialer{}},
		{display: "n1", dialer: fakeDialer{}},
		{display: "n2", dialer: fakeDialer{}},
	}
	s := NewDestSelector(pool)
	s.probeFn = tally.fn
	return s
}

func TestDestSelector_PicksFastestAndCaches(t *testing.T) {
	tally := &probeTally{latency: map[int]time.Duration{
		0: 100 * time.Millisecond,
		1: 20 * time.Millisecond,
		2: 50 * time.Millisecond,
	}}
	s := testSelector(t, tally)

	idx, err := s.Pick(context.Background(), "Example.com", 443)
	if err != nil {
		t.Fatalf("pick: %v", err)
	}
	if idx != 1 {
		t.Fatalf("picked node %d, want the fastest (1)", idx)
	}

	// cached: the second pick must not probe again
	if _, err := s.Pick(context.Background(), "example.com", 443); err != nil {
		t.Fatalf("cached pick: %v", err)
	}
	for i := 0; i < 3; i++ {
		if c := tally.count(i); c != 1 {
			t.Fatalf("node %d probed %d times after a cache hit, want 1", i, c)
		}
	}
	// the probe URL uses https for the TLS port
	if tally.lastURL != "https://example.com:443" {
		t.Fatalf("probe url = %q", tally.lastURL)
	}
}

func TestDestSelector_Singleflight(t *testing.T) {
	tally := &probeTally{latency: map[int]time.Duration{
		0: 30 * time.Millisecond, 1: 10 * time.Millisecond, 2: 60 * time.Millisecond,
	}}
	s := testSelector(t, tally)

	var wg sync.WaitGroup
	var firstErr error
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			idx, err := s.Pick(context.Background(), "x.com", 443)
			if err != nil && firstErr == nil {
				firstErr = err
			}
			if err == nil && idx != 1 {
				t.Errorf("picked node %d, want 1", idx)
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		t.Fatalf("concurrent pick: %v", firstErr)
	}
	for i := 0; i < 3; i++ {
		if c := tally.count(i); c != 1 {
			t.Fatalf("node %d probed %d times across 5 concurrent picks, want 1", i, c)
		}
	}
}

func TestDestSelector_TTLExpiryReprobes(t *testing.T) {
	tally := &probeTally{latency: map[int]time.Duration{0: 10 * time.Millisecond}}
	s := testSelector(t, tally)
	s.ttl = 30 * time.Millisecond

	if _, err := s.Pick(context.Background(), "a.com", 443); err != nil {
		t.Fatalf("first pick: %v", err)
	}
	time.Sleep(60 * time.Millisecond) // entry expires
	if _, err := s.Pick(context.Background(), "a.com", 443); err != nil {
		t.Fatalf("pick after expiry: %v", err)
	}
	if c := tally.count(0); c != 2 {
		t.Fatalf("node probed %d times, want 2 after the ttl expired", c)
	}
}

func TestDestSelector_AllProbesFail(t *testing.T) {
	tally := &probeTally{failAll: true}
	s := testSelector(t, tally)
	if _, err := s.Pick(context.Background(), "dead.example", 443); err == nil {
		t.Fatal("a fully failing probe must return an error (caller falls back to the pool)")
	}
}

func TestPool_DialNode(t *testing.T) {
	pool := quietPool()
	pool.nodes = []*Node{
		{display: "a", dialer: fakeDialer{err: errors.New("down")}},
		{display: "b", dialer: fakeDialer{}},
	}
	if _, err := pool.DialNode(context.Background(), 9, "tcp", dest(), time.Second); err == nil {
		t.Fatal("out-of-range index must fail")
	}
	if _, err := pool.DialNode(context.Background(), 0, "tcp", dest(), time.Second); err == nil {
		t.Fatal("dialing through a dead node must fail")
	}
	conn, err := pool.DialNode(context.Background(), 1, "tcp", dest(), time.Second)
	if err != nil {
		t.Fatalf("dial through node 1: %v", err)
	}
	_ = conn.Close()
}
