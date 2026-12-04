package serve

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// testStore builds an in-memory store (no file writes) seeded with one user.
func testStore(name, pass string) *UserStore {
	s := &UserStore{users: make(map[string]*User)}
	s.Seed(name, pass)
	return s
}

func TestUserStore_SeedOnlyWhenEmpty(t *testing.T) {
	s := &UserStore{users: make(map[string]*User)}
	if !s.Seed("a", "p1") {
		t.Fatal("seed on empty store must add the user")
	}
	if s.Seed("b", "p2") {
		t.Fatal("seed on a non-empty store must be a no-op")
	}
	if _, ok := s.Authenticate("b", "p2"); ok {
		t.Fatal("second seed must not have created a user")
	}
	if _, ok := s.Authenticate("a", "p1"); !ok {
		t.Fatal("seeded user must authenticate")
	}
}

func TestUserStore_AuthenticateIsExact(t *testing.T) {
	s := testStore("u", "p")
	for _, pair := range [][2]string{{"u", "x"}, {"x", "p"}, {"", ""}} {
		if _, ok := s.Authenticate(pair[0], pair[1]); ok {
			t.Fatalf("pair %v must not authenticate", pair)
		}
	}
	if _, ok := s.Authenticate("u", "p"); !ok {
		t.Fatal("correct pair must authenticate")
	}
}

func TestUserStore_AddRemoveList(t *testing.T) {
	s := testStore("seed", "sp")
	if err := s.Add("bob", "bp"); err != nil {
		t.Fatalf("add bob: %v", err)
	}
	if err := s.Add("bob", "again"); err == nil {
		t.Fatal("duplicate user must fail")
	}
	for _, bad := range []string{"", "bad name", strings.Repeat("x", 33)} {
		if err := s.Add(bad, "p"); err == nil {
			t.Fatalf("invalid name %q must fail", bad)
		}
	}
	if err := s.Add("ok-name.1_x", "p"); err != nil {
		t.Fatalf("valid name rejected: %v", err)
	}
	if err := s.AddTo("pooled", "p", PoolNonUS); err != nil {
		t.Fatalf("add to the non-US pool: %v", err)
	}
	if s.Count() != 4 {
		t.Fatalf("expected 4 users, got %d", s.Count())
	}
	if err := s.Remove("bob"); err != nil {
		t.Fatalf("remove bob: %v", err)
	}
	if _, ok := s.Authenticate("bob", "bp"); ok {
		t.Fatal("removed user must not authenticate")
	}
	if err := s.Remove("bob"); err == nil {
		t.Fatal("removing a missing user must fail")
	}
}

// Deleting a user must cut off its live connections immediately.
func TestUserStore_RemoveKillsLiveConnections(t *testing.T) {
	s := testStore("alice", "ap")
	raw, remote := net.Pipe()
	defer remote.Close()

	u, ok := s.Authenticate("alice", "ap")
	if !ok {
		t.Fatal("seeded user must authenticate")
	}
	cc := &countingConn{Conn: raw, user: u}
	s.register(u, cc)

	// the peer sees the connection drop when Remove closes it
	done := make(chan error, 1)
	go func() {
		_, err := remote.Read(make([]byte, 1))
		done <- err
	}()

	time.Sleep(50 * time.Millisecond)
	if err := s.Remove("alice"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected the peer read to fail after deletion")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("connection was not closed on deletion")
	}
}

func TestCountingConn_CountsTraffic(t *testing.T) {
	s := testStore("u", "p")
	u, _ := s.Authenticate("u", "p")

	raw, remote := net.Pipe()
	cc := &countingConn{Conn: raw, user: u}

	go func() {
		_, _ = remote.Write([]byte("download-payload"))
		buf := make([]byte, 5)
		_, _ = remote.Read(buf)
		_ = remote.Close()
	}()

	buf := make([]byte, 16)
	n, err := cc.Read(buf) // a Read on the wrapper counts as client upload
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if _, err := cc.Write([]byte("hi")); err != nil { // a Write counts as client download
		t.Fatalf("write: %v", err)
	}
	_ = cc.Close()

	if got := u.in.Load(); got != int64(n) {
		t.Fatalf("in counter = %d, want %d", got, n)
	}
	if got := u.out.Load(); got != 2 {
		t.Fatalf("out counter = %d, want 2", got)
	}
}

func TestUserStore_PersistenceRoundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	s, err := LoadUserStore(path)
	if err != nil {
		t.Fatalf("load empty: %v", err)
	}
	s.Seed("seed", "sp")
	if err := s.Add("bob", "bp"); err != nil {
		t.Fatalf("add: %v", err)
	}
	u, _ := s.Authenticate("bob", "bp")
	u.in.Add(1000)
	u.out.Add(5000)
	u.dirty.Store(true)
	s.mu.Lock()
	_ = s.saveLocked()
	s.mu.Unlock()

	// a fresh process sees the same users and counters
	s2, err := LoadUserStore(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if s2.Count() != 2 {
		t.Fatalf("expected 2 users after reload, got %d", s2.Count())
	}
	if _, ok := s2.Authenticate("bob", "bp"); !ok {
		t.Fatal("password did not survive the roundtrip")
	}
	var view *UserView
	users := s2.List()
	for i := range users {
		if users[i].Name == "bob" {
			view = &users[i]
		}
	}
	if view == nil || view.In != 1000 || view.Out != 5000 {
		t.Fatalf("counters did not survive the roundtrip: %+v", view)
	}
}

// The pool of an account survives a restart, and an unknown pool is refused.
func TestUserStore_PoolRoundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	s, err := LoadUserStore(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	s.Seed("seed", "sp")
	if err := s.AddTo("bob", "bp", "non-us"); err != nil {
		t.Fatalf("add non-US user: %v", err)
	}
	if err := s.AddTo("mars", "mp", "mars"); err == nil {
		t.Fatal("an unknown pool must be refused")
	}

	s2, err := LoadUserStore(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	pools := make(map[string]string)
	for _, v := range s2.List() {
		pools[v.Name] = v.Pool
	}
	if pools["bob"] != PoolNonUS {
		t.Fatalf("bob pool = %q, want %q", pools["bob"], PoolNonUS)
	}
	if pools["seed"] != PoolDefault {
		t.Fatalf("seed pool = %q, want %q", pools["seed"], PoolDefault)
	}
}

// A users file written before pools existed keeps working: its accounts land
// in the default pool.
func TestUserStore_LegacyUserGetsDefaultPool(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	legacy := `{"users":[{"name":"old","pass":"op","created":"2026-01-01T00:00:00Z","in":10,"out":20}]}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatalf("write legacy store: %v", err)
	}
	s, err := LoadUserStore(path)
	if err != nil {
		t.Fatalf("load legacy: %v", err)
	}
	u, ok := s.Authenticate("old", "op")
	if !ok || u.Pool != PoolDefault {
		t.Fatalf("legacy user pool = %q (authenticated %v), want %q", u.Pool, ok, PoolDefault)
	}
}

func TestUserStore_FlushLoopPersistsTraffic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	s, err := LoadUserStore(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	s.Seed("u", "p")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		s.FlushLoop(ctx, 20*time.Millisecond)
		close(done)
	}()

	u, _ := s.Authenticate("u", "p")
	u.in.Add(123)
	u.dirty.Store(true)

	persisted := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s2, err := LoadUserStore(path); err == nil && s2.Count() == 1 {
			if v := s2.List()[0]; v.In == 123 {
				persisted = true
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	// stop the loop and wait for it, so its final save cannot race the
	// TempDir cleanup below
	cancel()
	<-done
	if !persisted {
		t.Fatal("flush loop never persisted the traffic counter")
	}
}

func TestUserStore_FilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes are meaningless on Windows")
	}
	path := filepath.Join(t.TempDir(), "users.json")
	s, _ := LoadUserStore(path)
	s.Seed("u", "p")
	if err := s.Add("bob", "bp"); err != nil {
		t.Fatalf("add: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("users file mode = %v, want 0600", fi.Mode().Perm())
	}
}
