// Package serve turns v2pingo's healthy test results into a personal SOCKS5
// proxy: it keeps the fastest nodes alive in-process and rotates the active
// one, so client connections always ride one of the best measured nodes.
package serve

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"sort"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"v2pingo/pkg/parser"
	"v2pingo/pkg/reporter"
	"v2pingo/pkg/tester"
	"v2pingo/pkg/types"
)

// Node is one live upstream proxy: a parsed config with its long-lived
// in-process dialer.
type Node struct {
	cfg     types.ProxyConfig
	dialer  N.Dialer
	close   func()
	display string // "<protocol> <host:port>" for logs
	bad     bool   // failed since the last pool refresh; skipped until then
}

// SelectEntries ranks entries by measured speed descending (the slowest
// verification site's speed, from the multi-site test) with latency as the
// tie-breaker, and returns at most the top ones — the rotation candidates. A
// top of 0 or less caps nothing. ponytail: the ranking comes from the last
// test run and goes stale until the next one; upgrade path is a cheap
// periodic re-probe of the pool.
func SelectEntries(entries []reporter.ResultEntry, top int) []reporter.ResultEntry {
	sorted := make([]reporter.ResultEntry, len(entries))
	copy(sorted, entries)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].SpeedKbps != sorted[j].SpeedKbps {
			return sorted[i].SpeedKbps > sorted[j].SpeedKbps
		}
		return sorted[i].LatencyMs < sorted[j].LatencyMs
	})
	if top > 0 && len(sorted) > top {
		sorted = sorted[:top]
	}
	return sorted
}

// buildNodes parses entries and starts one live box per node. Entries whose
// config cannot be parsed or whose box fails to start are skipped with a
// warning; every started node joins the rotation.
func buildNodes(entries []reporter.ResultEntry, warn func(format string, args ...any)) []*Node {
	var nodes []*Node
	for i, e := range entries {
		cfg, err := parser.ParseAndConvert(e.Link, i+1)
		if err != nil {
			warn("skip %s %s:%d: %v", e.Protocol, e.Host, e.Port, err)
			continue
		}
		dialer, closeBox, err := tester.StartNode(*cfg)
		if err != nil {
			warn("start %s %s:%d: %v", cfg.Protocol, cfg.Host, cfg.Port, err)
			continue
		}
		nodes = append(nodes, &Node{
			cfg:     *cfg,
			dialer:  dialer,
			close:   closeBox,
			display: cfg.Protocol + " " + cfg.Target(),
		})
	}
	return nodes
}

// Pool holds the live nodes and rotates the active one. Dialing fails over
// immediately: a node whose dial fails is marked bad and every later attempt
// skips it until the next pool refresh builds a fresh pool.
type Pool struct {
	mu     sync.Mutex
	nodes  []*Node
	active int
	// Warn receives non-fatal pool events (a node marked bad). Nil means the
	// standard logger.
	Warn func(format string, args ...any)
}

func (p *Pool) warnf(format string, args ...any) {
	if p.Warn != nil {
		p.Warn(format, args...)
		return
	}
	log.Printf(format, args...)
}

// DialContext dials destination through the active node with its own timeout
// per attempt. On failure the node is marked bad and the next one is tried,
// wrapping at most once through the whole pool before giving up.
func (p *Pool) DialContext(ctx context.Context, network string, destination M.Socksaddr, timeout time.Duration) (net.Conn, error) {
	p.mu.Lock()
	n := len(p.nodes)
	start := p.active
	p.mu.Unlock()
	if n == 0 {
		return nil, errors.New("no live upstream nodes (waiting for the first test run)")
	}

	var lastErr error
	tried := 0
	for step := 0; step < n; step++ {
		idx := (start + step) % n
		p.mu.Lock()
		node := p.nodes[idx]
		skip := node.bad
		p.mu.Unlock()
		if skip {
			continue
		}
		tried++
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		conn, err := node.dialer.DialContext(attemptCtx, network, destination)
		cancel()
		if err == nil {
			p.mu.Lock()
			p.active = idx
			p.mu.Unlock()
			return conn, nil
		}
		lastErr = err
		p.mu.Lock()
		node.bad = true
		p.mu.Unlock()
		p.warnf("upstream %s failed: %v — marked bad until the next pool refresh", node.display, err)
	}
	if tried == 0 {
		return nil, errors.New("every pool node is marked bad; waiting for the next test run")
	}
	return nil, fmt.Errorf("all %d tried pool nodes failed: %w", tried, lastErr)
}

// Rotate advances the active node to the next healthy one and returns its
// display string plus 1-based position and pool size for logging. An empty
// display means the pool is empty or every node is marked bad.
func (p *Pool) Rotate() (display string, position, size int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := len(p.nodes)
	if n == 0 {
		return "", 0, 0
	}
	for step := 1; step <= n; step++ {
		idx := (p.active + step) % n
		if !p.nodes[idx].bad {
			p.active = idx
			return p.nodes[idx].display, idx + 1, n
		}
	}
	return "", 0, n
}

// Replace swaps in a fresh node list and resets the rotation to its fastest
// node. The old nodes keep serving already-open connections for grace and
// are closed afterwards.
func (p *Pool) Replace(nodes []*Node, grace time.Duration) {
	p.mu.Lock()
	old := p.nodes
	p.nodes = nodes
	p.active = 0
	p.mu.Unlock()
	if len(old) > 0 {
		time.AfterFunc(grace, func() { closeNodes(old) })
	}
}

func closeNodes(nodes []*Node) {
	for _, n := range nodes {
		n.close()
	}
}

// Close shuts every live node down.
func (p *Pool) Close() {
	p.mu.Lock()
	nodes := p.nodes
	p.nodes = nil
	p.mu.Unlock()
	closeNodes(nodes)
}

// Len reports the number of live nodes.
func (p *Pool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.nodes)
}

// nodeDialer returns the dialer of node idx, for the destination prober.
func (p *Pool) nodeDialer(idx int) (N.Dialer, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if idx < 0 || idx >= len(p.nodes) {
		return nil, false
	}
	return p.nodes[idx].dialer, true
}

// DialNode dials through one specific pool node by index, without touching
// the active-node rotation state.
func (p *Pool) DialNode(ctx context.Context, idx int, network string, destination M.Socksaddr, timeout time.Duration) (net.Conn, error) {
	p.mu.Lock()
	var node *Node
	if idx >= 0 && idx < len(p.nodes) {
		node = p.nodes[idx]
	}
	skip := node == nil || node.bad
	p.mu.Unlock()
	if node == nil || skip {
		return nil, fmt.Errorf("node %d is not available", idx)
	}
	attemptCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return node.dialer.DialContext(attemptCtx, network, destination)
}

// Stats reports the display string of the active node and how many nodes
// there are in total.
func (p *Pool) Stats() (display string, healthy, total int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.nodes) == 0 {
		return "", 0, 0
	}
	for _, n := range p.nodes {
		if !n.bad {
			healthy++
		}
	}
	return p.nodes[p.active].display, healthy, len(p.nodes)
}
