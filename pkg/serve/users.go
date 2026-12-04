package serve

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// User is one SOCKS5 account: its password, the pool that serves its traffic
// and its lifetime traffic. The byte counters are atomics because every
// relayed byte updates them.
type User struct {
	Name    string `json:"name"`
	Pass    string `json:"pass"`
	Pool    string `json:"pool,omitempty"`
	Created string `json:"created"`
	In      int64  `json:"in"`
	Out     int64  `json:"out"`

	in    atomic.Int64 // bytes read from the client (its uploads)
	out   atomic.Int64 // bytes written to the client (its downloads)
	dirty atomic.Bool  // counters changed since the last save
	conns map[*countingConn]struct{}
}

// UserView is a safe snapshot of a user for the panel API.
type UserView struct {
	Name    string `json:"name"`
	Pass    string `json:"pass"`
	Pool    string `json:"pool"`
	Created string `json:"created"`
	In      int64  `json:"in"`
	Out     int64  `json:"out"`
	Active  int    `json:"active"`
}

// UserStore holds every SOCKS account in memory and persists them to a JSON
// file. Create and Remove are immediate: a Remove also closes the user's
// live connections, so the user is truly cut off the moment the panel says
// so, and an Add is usable without any restart.
type UserStore struct {
	mu    sync.Mutex
	path  string
	users map[string]*User
}

// usersFile is the on-disk layout of the users store.
type usersFile struct {
	Users []*User `json:"users"`
}

// LoadUserStore reads the users file; a missing file yields an empty store
// (the caller seeds the first user).
func LoadUserStore(path string) (*UserStore, error) {
	s := &UserStore{path: path, users: make(map[string]*User)}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("failed to read users file %s: %w", path, err)
	}
	var f usersFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("failed to parse users file %s: %w", path, err)
	}
	for _, u := range f.Users {
		// an account written before pools existed belongs to the default one
		if pool, err := ParsePoolName(u.Pool); err == nil {
			u.Pool = pool
		} else {
			log.Printf("warn: user %s: %v — using the %s pool", u.Name, err, PoolDefault)
			u.Pool = PoolDefault
		}
		u.in.Store(u.In)
		u.out.Store(u.Out)
		u.conns = make(map[*countingConn]struct{})
		s.users[u.Name] = u
	}
	return s, nil
}

// Seed adds the initial user when the store has none — the pair from the
// classic serve-auth.txt keeps working after an upgrade to multi-user mode.
func (s *UserStore) Seed(name, pass string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.users) > 0 || name == "" || pass == "" {
		return false
	}
	s.addLocked(name, pass, PoolDefault)
	_ = s.saveLocked()
	return true
}

// Authenticate verifies a SOCKS5 login and returns the live user.
func (s *UserStore) Authenticate(name, pass string) (*User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[name]
	if !ok {
		return nil, false
	}
	if subtle.ConstantTimeCompare([]byte(pass), []byte(u.Pass)) != 1 {
		return nil, false
	}
	return u, true
}

// Add creates a SOCKS user in the default pool; it is immediately usable.
func (s *UserStore) Add(name, pass string) error {
	return s.AddTo(name, pass, PoolDefault)
}

// AddTo creates a SOCKS user bound to a pool; it is immediately usable. The
// pool decides which live nodes serve that user's traffic.
func (s *UserStore) AddTo(name, pass, pool string) error {
	pool, err := ParsePoolName(pool)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.users[name]; exists {
		return fmt.Errorf("user %s already exists", name)
	}
	if err := validateName(name); err != nil {
		return err
	}
	if len(pass) < 1 || len(pass) > 128 {
		return fmt.Errorf("password length must be 1-128 characters")
	}
	s.addLocked(name, pass, pool)
	return s.saveLocked()
}

func (s *UserStore) addLocked(name, pass, pool string) {
	s.users[name] = &User{
		Name:    name,
		Pass:    pass,
		Pool:    pool,
		Created: time.Now().UTC().Format(time.RFC3339),
		conns:   make(map[*countingConn]struct{}),
	}
}

// Remove deletes a SOCKS user and closes all its live connections, so the
// user cannot keep using an open session after being deleted.
func (s *UserStore) Remove(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[name]
	if !ok {
		return fmt.Errorf("user %s does not exist", name)
	}
	for c := range u.conns {
		_ = c.Close()
	}
	delete(s.users, name)
	return s.saveLocked()
}

// List returns a snapshot of every user for the panel, oldest account first.
func (s *UserStore) List() []UserView {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]UserView, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, UserView{
			Name:    u.Name,
			Pass:    u.Pass,
			Pool:    u.Pool,
			Created: u.Created,
			In:      u.in.Load(),
			Out:     u.out.Load(),
			Active:  len(u.conns),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created < out[j].Created })
	return out
}

// Count reports how many users exist.
func (s *UserStore) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.users)
}

// register tracks a live authenticated connection so Remove can kill it.
func (s *UserStore) register(u *User, c *countingConn) {
	s.mu.Lock()
	u.conns[c] = struct{}{}
	s.mu.Unlock()
}

// unregister forgets a finished connection.
func (s *UserStore) unregister(u *User, c *countingConn) {
	s.mu.Lock()
	delete(u.conns, c)
	s.mu.Unlock()
}

// FlushLoop persists the traffic counters periodically so a restart never
// loses more than a few seconds of accounting.
func (s *UserStore) FlushLoop(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			s.mu.Lock()
			if err := s.saveLocked(); err != nil {
				log.Printf("warn: final save of users file: %v", err)
			}
			s.mu.Unlock()
			return
		case <-ticker.C:
			s.mu.Lock()
			if s.hasDirtyLocked() {
				if err := s.saveLocked(); err != nil {
					log.Printf("warn: saving users file: %v", err)
				}
			}
			s.mu.Unlock()
		}
	}
}

func (s *UserStore) hasDirtyLocked() bool {
	for _, u := range s.users {
		if u.dirty.Load() {
			return true
		}
	}
	return false
}

// saveLocked rewrites the users file (called with s.mu held). An in-memory
// store without a path (tests) saves nothing. The per-user dirty flags are
// cleared only after the rename succeeded, so a failed write keeps the
// counters pending for the next flush instead of silently dropping them.
func (s *UserStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	f := usersFile{Users: make([]*User, 0, len(s.users))}
	for _, u := range s.users {
		u.In = u.in.Load()
		u.Out = u.out.Load()
		f.Users = append(f.Users, u)
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	// write-then-rename so a crash never leaves a truncated store
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("failed to write users file %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("failed to move users file into place %s: %w", s.path, err)
	}
	for _, u := range s.users {
		u.dirty.Store(false)
	}
	return nil
}

// validateName accepts safe identifiers: 1-32 chars of [A-Za-z0-9._-].
func validateName(name string) error {
	if len(name) < 1 || len(name) > 32 {
		return fmt.Errorf("username length must be 1-32 characters")
	}
	for _, r := range name {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '.' || r == '_' || r == '-'
		if !ok {
			return fmt.Errorf("username may only contain letters, digits, dot, underscore and dash")
		}
	}
	return nil
}

// countingConn counts the bytes of one authenticated client connection:
// Read is what the client uploaded, Write is what it downloaded. The remote
// side is not counted — it mirrors the client side modulo protocol overhead.
type countingConn struct {
	net.Conn
	user *User
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.user.in.Add(int64(n))
		c.user.dirty.Store(true)
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.user.out.Add(int64(n))
		c.user.dirty.Store(true)
	}
	return n, err
}
