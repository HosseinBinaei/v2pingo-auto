package serve

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"v2pingo/pkg/reporter"
)

// Options configures the proxy daemon.
type Options struct {
	Port        int           // TCP port of the SOCKS5 listener and the admin panel (binds all interfaces)
	AuthFile    string        // file that stores the seed user:pass pair (created on first start)
	User        string        // explicit override of the stored seed username (empty = stored/generated)
	Password    string        // explicit override of the stored seed password (empty = stored/generated)
	UsersFile   string        // JSON file holding every SOCKS user, password and traffic counter
	PanelFile   string        // JSON file holding the admin panel login and its secret URL path
	GeoDir      string        // directory caching the Iran direct-routing lists (empty disables direct routing)
	ResultsDir  string        // directory holding the results_*.jsonl files written by v2pingo runs
	Top         int           // how many of the fastest measured nodes stay live in the rotation
	Rotate      time.Duration // how long one node stays active before rotating
	DialTimeout time.Duration // per-attempt timeout for dialing through a node
}

// Run starts the SOCKS5 listener and the background pool loops and blocks
// until ctx is cancelled or the listener fails. The same port carries the
// admin panel: a connection whose first byte is 0x05 is SOCKS5, anything
// else is plain HTTP and lands on the panel handler.
func Run(ctx context.Context, opts Options) error {
	store, err := LoadUserStore(opts.UsersFile)
	if err != nil {
		return err
	}
	if store.Count() == 0 {
		seedUser, seedPass, err := loadCredentials(opts.AuthFile, opts.User, opts.Password)
		if err != nil {
			return err
		}
		store.Seed(seedUser, seedPass)
		log.Printf("seeded SOCKS user %s from %s", seedUser, opts.AuthFile)
	}
	panel, err := loadPanelConfig(opts.PanelFile, opts.Port)
	if err != nil {
		return err
	}
	log.Printf("SOCKS5 proxy on :%d — %d user(s), users in %s", opts.Port, store.Count(), opts.UsersFile)
	log.Printf("admin panel: http://<this-server>:%d/%s — admin user %s (config in %s)",
		opts.Port, panel.Path, panel.User, opts.PanelFile)

	pool := &Pool{}
	current := newestResults(opts.ResultsDir)
	if current != "" {
		refreshPool(pool, current, opts.Top)
	} else {
		log.Printf("no results_*.jsonl in %s yet — waiting for the first v2pingo run", opts.ResultsDir)
	}

	// Iranian domains and IP ranges bypass the pool and leave from this
	// server directly; the lists refresh daily.
	var router *DirectRouter
	if opts.GeoDir != "" {
		router, err = LoadDirectRules(opts.GeoDir)
		if err != nil {
			log.Printf("warn: ir geo lists unavailable, only the .ir TLD routes directly: %v", err)
		}
		domains, cidrs := router.Size()
		log.Printf("ir bypass active: %d domains, %d ip ranges route directly (refreshing daily)", domains, cidrs)
		go router.RefreshLoop(ctx, opts.GeoDir)
	}

	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", opts.Port))
	if err != nil {
		return fmt.Errorf("listen on :%d: %w", opts.Port, err)
	}
	_, healthy, total := pool.Stats()
	log.Printf("ready: %d node(s) in rotation, %d healthy", total, healthy)

	go store.FlushLoop(ctx, 10*time.Second)
	go refreshLoop(ctx, pool, opts, current)
	// rotate <= 0 disables rotation: the pool stays on its best-ranked node
	// (with the instant dial-failure failover) until the next pool refresh.
	if opts.Rotate > 0 {
		go rotateLoop(ctx, pool, opts.Rotate)
	}

	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	panelHandler := newPanelHandler(panel, store)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				pool.Close()
				return nil
			}
			return fmt.Errorf("accept: %w", err)
		}
		go handleConn(ctx, conn, store, pool, panelHandler, router, opts.DialTimeout)
	}
}

// handleConn sniffs the first byte and routes the connection: 0x05 starts a
// SOCKS5 handshake, anything else is served as plain HTTP by the admin
// panel. Nothing else on this port is reachable from the internet.
func handleConn(ctx context.Context, conn net.Conn, store *UserStore, pool *Pool, panel http.Handler, router *DirectRouter, dialTimeout time.Duration) {
	pc := &prefixConn{Conn: conn}
	var head [1]byte
	// both protocols send their first byte immediately; the deadline only
	// bounds a client that connects and then stays silent
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := pc.Conn.Read(head[:])
	if err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	pc.prefix = head[:n]
	if head[0] == socksVersion {
		if err := ServeConn(ctx, pc, store, pool, router, dialTimeout); err != nil {
			log.Printf("%s: %v", conn.RemoteAddr(), err)
		}
		return
	}
	_ = http.Serve(&oneConnListener{conn: pc}, panel)
}

// oneConnListener feeds one already-accepted connection to http.Serve, which
// expects a listener.
type oneConnListener struct {
	conn net.Conn
	used bool
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	if l.used {
		return nil, errors.New("listener has no more connections")
	}
	l.used = true
	return l.conn, nil
}

func (l *oneConnListener) Close() error { return nil }

func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

// prefixConn replays the sniffed first byte(s) before reading the socket, so
// the SOCKS handshake and net/http both see a pristine stream.
type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// refreshLoop watches the results directory and rebuilds the pool whenever a
// results file appears or grows — a v2pingo run appends per batch, so the
// pool improves while the run is still going.
func refreshLoop(ctx context.Context, pool *Pool, opts Options, current string) {
	var lastSize int64
	if current != "" {
		if fi, err := os.Stat(current); err == nil {
			lastSize = fi.Size()
		}
	}
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		path := newestResults(opts.ResultsDir)
		if path == "" {
			continue
		}
		fi, err := os.Stat(path)
		if err != nil {
			continue
		}
		if path == current && fi.Size() == lastSize {
			continue
		}
		current, lastSize = path, fi.Size()
		refreshPool(pool, path, opts.Top)
	}
}

// rotateLoop advances the active node every rotate interval.
func rotateLoop(ctx context.Context, pool *Pool, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if display, pos, size := pool.Rotate(); display != "" {
			log.Printf("rotation: node %d/%d — %s", pos, size, display)
		}
	}
}

// refreshPool loads path, selects the fastest entries and swaps the live
// pool. A file with no usable entries keeps the current pool untouched.
func refreshPool(pool *Pool, path string, top int) {
	entries, err := loadEntries(path)
	if err != nil {
		log.Printf("warn: reading %s: %v — keeping the current pool", filepath.Base(path), err)
		return
	}
	if len(entries) == 0 {
		log.Printf("warn: %s has no healthy entries — keeping the current pool", filepath.Base(path))
		return
	}
	nodes := buildNodes(SelectEntries(entries, top), func(format string, args ...any) {
		log.Printf("warn: "+format, args...)
	})
	if len(nodes) == 0 {
		log.Printf("warn: none of the top entries could start — keeping the current pool")
		return
	}
	pool.Replace(nodes, 5*time.Minute)
	log.Printf("pool refreshed from %s: %d node(s) in rotation", filepath.Base(path), len(nodes))
}

// newestResults returns the newest results_*.jsonl file in dir, or "".
func newestResults(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	best, bestTime := "", time.Time{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().After(bestTime) {
			best, bestTime = filepath.Join(dir, e.Name()), info.ModTime()
		}
	}
	return best
}

// loadEntries reads a results JSONL file. A torn final line (written while a
// run was still appending) ends the read without failing the whole file.
func loadEntries(path string) ([]reporter.ResultEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var entries []reporter.ResultEntry
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var e reporter.ResultEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			break // partial trailing line of an in-flight run
		}
		if e.Link != "" {
			entries = append(entries, e)
		}
	}
	return entries, scanner.Err()
}

// loadCredentials returns the seed SOCKS user:pass pair. Explicit flags win;
// the auth file comes next (one "user:pass" line); when neither exists a
// strong random pair is generated and stored so credentials survive restarts.
func loadCredentials(path, user, password string) (string, string, error) {
	if storedUser, storedPass, ok := readAuthFile(path); ok {
		if user == "" {
			user = storedUser
		}
		if password == "" {
			password = storedPass
		}
	}
	if user == "" && password == "" {
		var err error
		if user, err = randomHex(4); err != nil {
			return "", "", err
		}
		if password, err = randomHex(16); err != nil {
			return "", "", err
		}
		user = "vp" + user
		if err := os.WriteFile(path, []byte(user+":"+password+"\n"), 0o600); err != nil {
			return "", "", fmt.Errorf("failed to store credentials in %s: %w", path, err)
		}
	}
	if user == "" || password == "" {
		return "", "", fmt.Errorf("need both -user and -pass (or a readable %s)", path)
	}
	return user, password, nil
}

// readAuthFile parses the stored "user:pass" line.
func readAuthFile(path string) (string, string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", false
	}
	user, pass, ok := strings.Cut(strings.TrimSpace(string(data)), ":")
	if !ok || user == "" || pass == "" {
		return "", "", false
	}
	return user, pass, true
}
