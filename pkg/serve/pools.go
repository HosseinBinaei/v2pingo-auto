package serve

import (
	"fmt"
	"strings"
)

// Pool names. Every SOCKS account is bound to exactly one of them: the
// default pool serves every healthy node, the non-US pool only the nodes
// whose IP is outside the United States, the German pool only the nodes whose
// IP is in Germany. Rotation, failover and per-destination selection work the
// same way inside each pool.
const (
	PoolDefault = "default"
	PoolNonUS   = "nonus"
	PoolDE      = "de"
)

// ParsePoolName normalizes a pool name coming from the panel, the users file
// or the command line. Empty means the default pool.
func ParsePoolName(name string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", PoolDefault:
		return PoolDefault, nil
	case PoolNonUS, "non-us", "non_us":
		return PoolNonUS, nil
	case PoolDE, "de-de", "germany", "deu":
		return PoolDE, nil
	}
	return "", fmt.Errorf("unknown pool %q (use %q, %q or %q)", strings.TrimSpace(name), PoolDefault, PoolNonUS, PoolDE)
}

// poolTitle is the human label of a pool, used by the panel and the logs.
func poolTitle(name string) string {
	switch name {
	case PoolNonUS:
		return "non-US (no US IPs)"
	case PoolDE:
		return "Germany (DE exit only)"
	}
	return "default (all nodes)"
}

// poolShortLabel is the compact pool label the panel's user table shows.
func poolShortLabel(name string) string {
	switch name {
	case PoolNonUS:
		return "non-US"
	case PoolDE:
		return "Germany"
	}
	return "default"
}

// PoolSet holds the live pools by name, each with its own per-destination
// selector. It is built once at startup and only read afterwards, so a
// connection can look its user's pool up without a lock.
type PoolSet struct {
	pools     map[string]*Pool
	selectors map[string]*DestSelector
	order     []string
}

func NewPoolSet() *PoolSet {
	return &PoolSet{pools: make(map[string]*Pool), selectors: make(map[string]*DestSelector)}
}

// Add registers a live pool and its selector (the selector may be nil).
func (s *PoolSet) Add(name string, pool *Pool, selector *DestSelector) {
	if _, exists := s.pools[name]; !exists {
		s.order = append(s.order, name)
	}
	s.pools[name] = pool
	if selector != nil {
		s.selectors[name] = selector
	}
}

// Names returns the configured pool names in registration order.
func (s *PoolSet) Names() []string {
	out := make([]string, len(s.order))
	copy(out, s.order)
	return out
}

// Lookup returns the pool of a user's pool name. An unknown or unconfigured
// pool is an error rather than a fall back to the default pool: a non-US or
// German user must never be served by a node the filter rejected.
func (s *PoolSet) Lookup(name string) (*Pool, *DestSelector, error) {
	key, err := ParsePoolName(name)
	if err != nil {
		return nil, nil, err
	}
	pool, ok := s.pools[key]
	if !ok {
		return nil, nil, fmt.Errorf("pool %q is not served by this server", key)
	}
	return pool, s.selectors[key], nil
}
