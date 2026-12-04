// Package serve turns v2pingo's healthy test results into a personal SOCKS5
// proxy: it keeps the fastest nodes alive in-process and rotates the active
// one, so client connections always ride one of the best measured nodes.
package serve

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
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
	// exit is the address a remote site sees when the traffic goes through
	// this node, filled at build time for the country pools and in the
	// background for the default one; nil until measured. It is an atomic so
	// the panel can read it while a measurement is running.
	exit atomic.Pointer[netip.Addr]
}

// setExit records the measured exit address of the node.
func (n *Node) setExit(addr netip.Addr) {
	if n == nil || !addr.IsValid() {
		return
	}
	value := addr
	n.exit.Store(&value)
}

// exitString is the measured exit address, or "" while it is unknown.
func (n *Node) exitString() string {
	if n == nil {
		return ""
	}
	if value := n.exit.Load(); value != nil {
		return value.String()
	}
	return ""
}

// NodeStatus is one node as the panel shows it.
type NodeStatus struct {
	Display string `json:"display"`
	Exit    string `json:"exit"`
	Active  bool   `json:"active"`
	Bad     bool   `json:"bad"`
}

// PoolStatus is one pool as the panel shows it: how many nodes are live and
// healthy, which one is active and where each node really exits.
type PoolStatus struct {
	Name    string       `json:"name"`
	Title   string       `json:"title"`
	Healthy int          `json:"healthy"`
	Total   int          `json:"total"`
	Nodes   []NodeStatus `json:"nodes"`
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
	// Name identifies the pool in logs (PoolDefault, PoolNonUS, ...).
	Name   string
	mu     sync.Mutex
	nodes  []*Node
	active int
	// Warn receives non-fatal pool events (a node marked bad). Nil means the
	// standard logger.
	Warn func(format string, args ...any)
}

// label names the pool in log lines.
func (p *Pool) label() string {
	if p.Name == "" {
		return PoolDefault
	}
	return p.Name
}

func (p *Pool) warnf(format string, args ...any) {
	format = "pool " + p.label() + ": " + format
	if p.Warn != nil {
		p.Warn(format, args...)
		return
	}
	log.Printf(format, args...)
}

// nodeFilter reports whether an entry's host may join a pool. An error means
// the host could not be classified, which keeps the entry out of the pool.
type nodeFilter func(host string) (bool, error)

const (
	// filterWorkers bounds the concurrent host classifications of one build:
	// a domain host costs a DNS lookup, so they run in parallel.
	filterWorkers = 16
	// filterScanFactor is how many ranked entries per wanted node are
	// classified at most (with the default top of 10 that is 200 lookups),
	// so a pool made of mostly rejected nodes never spends minutes on it.
	filterScanFactor = 20
)

// scanLimit is the largest number of ranked entries one build may classify.
func scanLimit(top int) int {
	if top <= 0 {
		return math.MaxInt
	}
	if limit := top * filterScanFactor; limit > 200 {
		return limit
	}
	return 200
}

// filterEntries walks the ranked entries and returns the ones the filter
// allows, in ranking order, up to top (0 caps nothing). A rejected entry is
// skipped silently, an entry that cannot be classified is left out and
// reported once, together with how many were reported.
func filterEntries(entries []reporter.ResultEntry, top int, filter nodeFilter, warn func(format string, args ...any)) (chosen []reporter.ResultEntry, rejected int) {
	if filter == nil {
		if top > 0 && len(entries) > top {
			return entries[:top], 0
		}
		return entries, 0
	}
	scan := len(entries)
	if limit := scanLimit(top); scan > limit {
		scan = limit
	}
	candidates := entries[:scan]

	type verdict struct {
		ok  bool
		err error
	}
	verdicts := make([]verdict, scan)
	sem := make(chan struct{}, filterWorkers)
	var wg sync.WaitGroup
	for i := range candidates {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ok, err := filter(candidates[i].Host)
			verdicts[i] = verdict{ok: ok, err: err}
		}(i)
	}
	wg.Wait()

	failures, firstErr := 0, error(nil)
	for i, e := range candidates {
		v := verdicts[i]
		if v.err != nil {
			failures++
			if firstErr == nil {
				firstErr = fmt.Errorf("%s %s:%d: %w", e.Protocol, e.Host, e.Port, v.err)
			}
			continue
		}
		if !v.ok {
			rejected++
			continue
		}
		chosen = append(chosen, e)
		if top > 0 && len(chosen) >= top {
			break
		}
	}
	if failures > 0 && warn != nil {
		warn("skip %d entr(ies) that could not be classified (first: %v)", failures, firstErr)
	}
	return chosen, rejected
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

// Status snapshots the pool for the panel: every live node with its measured
// exit address, which one is active and which ones are marked bad.
func (p *Pool) Status() PoolStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	status := PoolStatus{Name: p.label(), Title: poolTitle(p.label()), Total: len(p.nodes)}
	status.Nodes = make([]NodeStatus, 0, len(p.nodes))
	for i, n := range p.nodes {
		if !n.bad {
			status.Healthy++
		}
		status.Nodes = append(status.Nodes, NodeStatus{
			Display: n.display,
			Exit:    n.exitString(),
			Active:  i == p.active,
			Bad:     n.bad,
		})
	}
	return status
}

// FillExits measures the real exit address of every node that does not have
// one yet, so the panel can show where each node leaves from. It is meant to
// run in the background after a pool was replaced; the country pools already
// know their nodes' exits from the gate that admitted them.
func (p *Pool) FillExits(probe exitProbeFunc) {
	if probe == nil {
		return
	}
	p.mu.Lock()
	nodes := make([]*Node, 0, len(p.nodes))
	for _, n := range p.nodes {
		if n.exitString() == "" {
			nodes = append(nodes, n)
		}
	}
	p.mu.Unlock()
	if len(nodes) == 0 {
		return
	}
	for i, v := range measureExits(nodes, probe) {
		if v.err == nil {
			nodes[i].setExit(v.addr)
		}
	}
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

// warnFunc receives non-fatal pool events (a skipped entry, a rejected node).
type warnFunc func(format string, args ...any)

// nodeBuilder starts the live nodes of one chunk of candidate entries.
type nodeBuilder func(entries []reporter.ResultEntry) []*Node

const (
	// exitProbeWorkers bounds the concurrent exit measurements of one wave.
	exitProbeWorkers = 8
	// exitWaveFactor is how many candidate entries one wave starts per wanted
	// node, so a pool made of mostly US exits still fills up without starting
	// hundreds of nodes at once.
	exitWaveFactor = 3
	exitWaveMin    = 12
)

// waveSize is how many candidate entries one build wave starts.
func waveSize(top int) int {
	if top <= 0 {
		return exitWaveMin
	}
	if n := top * exitWaveFactor; n > exitWaveMin {
		return n
	}
	return exitWaveMin
}

// exitVerdict is the measured exit address of one candidate node.
type exitVerdict struct {
	addr netip.Addr
	err  error
}

// collectFilteredNodes starts candidates in waves and keeps only the nodes
// whose measured exit address the gate allows, in ranking order, up to top (0
// caps nothing). A rejected or unverifiable node is closed immediately, so a
// node that exits through the wrong country never serves a client.
func collectFilteredNodes(entries []reporter.ResultEntry, top int, build nodeBuilder, allow func(netip.Addr) bool, probe exitProbeFunc, warn warnFunc) []*Node {
	wave := waveSize(top)
	limit := scanLimit(top)
	var kept []*Node
	started, rejected, unverified := 0, 0, 0

	for start := 0; start < len(entries) && started < limit && (top <= 0 || len(kept) < top); start += wave {
		end := start + wave
		if end > len(entries) {
			end = len(entries)
		}
		candidates := build(entries[start:end])
		started += len(candidates)
		verdicts := measureExits(candidates, probe)

		for i, n := range candidates {
			v := verdicts[i]
			switch {
			case v.err != nil:
				unverified++
				closeNode(n)
			case !allow(v.addr):
				rejected++
				closeNode(n)
			default:
				n.setExit(v.addr) // already known: the panel shows it without re-probing
				kept = append(kept, n)
				if top > 0 && len(kept) >= top {
					for _, extra := range candidates[i+1:] {
						closeNode(extra)
					}
					if warn != nil {
						warn("%d candidate(s) rejected by exit IP, %d could not be verified", rejected, unverified)
					}
					return kept
				}
			}
		}
	}
	if warn != nil && (rejected > 0 || unverified > 0) {
		warn("%d candidate(s) rejected by exit IP, %d could not be verified (started %d)", rejected, unverified, started)
	}
	return kept
}

// measureExits measures every candidate's real exit address in parallel.
func measureExits(nodes []*Node, probe exitProbeFunc) []exitVerdict {
	verdicts := make([]exitVerdict, len(nodes))
	sem := make(chan struct{}, exitProbeWorkers)
	var wg sync.WaitGroup
	for i := range nodes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			addr, err := probe(context.Background(), nodes[i].display, nodes[i].dialer)
			verdicts[i] = exitVerdict{addr: addr, err: err}
		}(i)
	}
	wg.Wait()
	return verdicts
}

// closeNode shuts one node down right away.
func closeNode(n *Node) {
	if n == nil || n.close == nil {
		return
	}
	n.close()
}
