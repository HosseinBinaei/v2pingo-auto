package serve

import (
	"context"
	"errors"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// DestSelector picks the pool node per destination: on the first visit of a
// host every live node is probed against that host (any HTTP answer counts —
// a 403 or a redirect still proves the tunnel reaches it) and the fastest
// responder wins. The winner is cached per host for the selector TTL, so a
// site keeps riding its own measured-best node. ponytail: probing is lazy
// (per first visit) instead of a background sweeper — upgrade to a periodic
// sweep only if first-visit probes ever show up in the latency budget.
type DestSelector struct {
	pool         *Pool
	ttl          time.Duration
	probeTimeout time.Duration

	// probeFn measures one node against one destination URL and is
	// overridable in tests.
	probeFn func(ctx context.Context, idx int, url string) (time.Duration, error)

	mu       sync.Mutex
	cache    map[string]destEntry
	inflight map[string]*destProbe
}

type destEntry struct {
	idx     int
	expires time.Time
}

// destProbe is one in-flight host measurement. Its fields are written before
// done is closed and read after, so no extra lock is needed.
type destProbe struct {
	done chan struct{}
	idx  int
	err  error
}

func NewDestSelector(pool *Pool) *DestSelector {
	s := &DestSelector{
		pool:         pool,
		ttl:          10 * time.Minute,
		probeTimeout: 4 * time.Second,
		cache:        make(map[string]destEntry),
		inflight:     make(map[string]*destProbe),
	}
	s.probeFn = s.probeHTTP
	return s
}

// Pick returns the pool index of the node measured fastest for host:port.
// Concurrent picks for the same host share one probe.
func (s *DestSelector) Pick(ctx context.Context, host string, port uint16) (int, error) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for {
		s.mu.Lock()
		if e, ok := s.cache[host]; ok && time.Now().Before(e.expires) {
			idx := e.idx
			s.mu.Unlock()
			return idx, nil
		}
		if call, ok := s.inflight[host]; ok {
			s.mu.Unlock()
			if err := s.wait(ctx, call); err != nil {
				return -1, err
			}
			return call.idx, call.err
		}
		call := &destProbe{done: make(chan struct{})}
		s.inflight[host] = call
		s.mu.Unlock()

		go s.probe(ctx, host, port, call)

		if err := s.wait(ctx, call); err != nil {
			return -1, err
		}
		return call.idx, call.err
	}
}

func (s *DestSelector) wait(ctx context.Context, call *destProbe) error {
	select {
	case <-call.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// probe measures every live node against host:port in parallel and caches
// the winner.
func (s *DestSelector) probe(ctx context.Context, host string, port uint16, call *destProbe) {
	defer func() {
		s.mu.Lock()
		delete(s.inflight, host)
		s.mu.Unlock()
		close(call.done)
	}()

	n := s.pool.Len()
	if n == 0 {
		call.err = errors.New("no live upstream nodes")
		return
	}
	url := probeURL(host, port)

	type scored struct {
		idx int
		lat time.Duration
	}
	results := make(chan scored, n)
	var wg sync.WaitGroup
	for idx := 0; idx < n; idx++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			lat, err := s.probeFn(ctx, idx, url)
			if err != nil {
				return
			}
			results <- scored{idx: idx, lat: lat}
		}(idx)
	}
	wg.Wait()
	close(results)

	best := scored{idx: -1, lat: math.MaxInt64}
	for r := range results {
		if r.lat < best.lat {
			best = r
		}
	}
	if best.idx < 0 {
		call.err = errors.New("no pool node reached the destination")
		return
	}

	s.mu.Lock()
	if len(s.cache) > 4096 {
		s.cache = make(map[string]destEntry) // simple reset; entries re-probe lazily
	}
	s.cache[host] = destEntry{idx: best.idx, expires: time.Now().Add(s.ttl)}
	s.mu.Unlock()
	call.idx = best.idx
}

// probeURL builds the URL the prober measures a destination with: https for
// the TLS port, plain http for everything else.
func probeURL(host string, port uint16) string {
	scheme := "http"
	if port == 443 {
		scheme = "https"
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(int(port)))
}

// probeHTTP sends one HEAD request to the destination through node idx and
// reports how long it took to answer. ANY answer proves the tunnel reaches
// the destination — even a 403 or a redirect.
func (s *DestSelector) probeHTTP(ctx context.Context, idx int, url string) (time.Duration, error) {
	dialer, ok := s.pool.nodeDialer(idx)
	if !ok {
		return 0, errors.New("node gone")
	}
	probeCtx, cancel := context.WithTimeout(ctx, s.probeTimeout)
	defer cancel()

	transport := &http.Transport{
		DialContext: func(dc context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(dc, "tcp", M.ParseSocksaddr(addr))
		},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: s.probeTimeout,
	}
	client := &http.Client{
		Transport:     transport,
		Timeout:       s.probeTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(probeCtx, http.MethodHead, url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "v2pingo-serve")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return time.Since(start), nil
}
