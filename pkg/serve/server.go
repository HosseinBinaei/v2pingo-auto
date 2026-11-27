package serve

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"v2pingo/pkg/reporter"
)

// Options configures the proxy daemon.
type Options struct {
	Port        int           // TCP port of the SOCKS5 listener (binds all interfaces)
	AuthFile    string        // file that stores the user:pass pair (created on first start)
	User        string        // explicit override of the stored username (empty = stored/generated)
	Password    string        // explicit override of the stored password (empty = stored/generated)
	ResultsDir  string        // directory holding the results_*.jsonl files written by v2pingo runs
	Top         int           // how many of the fastest measured nodes stay live in the rotation
	Rotate      time.Duration // how long one node stays active before rotating
	DialTimeout time.Duration // per-attempt timeout for dialing through a node
}

// Run starts the SOCKS5 listener and the background pool loops and blocks
// until ctx is cancelled or the listener fails.
func Run(ctx context.Context, opts Options) error {
	cred, err := loadCredentials(opts.AuthFile, opts.User, opts.Password)
	if err != nil {
		return err
	}
	log.Printf("SOCKS5 proxy on :%d — user %s (credentials in %s)", opts.Port, cred.User, opts.AuthFile)

	pool := &Pool{}
	current := newestResults(opts.ResultsDir)
	if current != "" {
		refreshPool(pool, current, opts.Top)
	} else {
		log.Printf("no results_*.jsonl in %s yet — waiting for the first v2pingo run", opts.ResultsDir)
	}

	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", opts.Port))
	if err != nil {
		return fmt.Errorf("listen on :%d: %w", opts.Port, err)
	}
	_, healthy, total := pool.Stats()
	log.Printf("ready: %d node(s) in rotation, %d healthy", total, healthy)

	go refreshLoop(ctx, pool, opts, current)
	go rotateLoop(ctx, pool, opts.Rotate)

	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				pool.Close()
				return nil
			}
			return fmt.Errorf("accept: %w", err)
		}
		go func() {
			if err := ServeConn(ctx, conn, pool, &cred, opts.DialTimeout); err != nil {
				log.Printf("%s: %v", conn.RemoteAddr(), err)
			}
		}()
	}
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

// loadCredentials returns the SOCKS5 credentials. Explicit flags win; the
// auth file comes next (one "user:pass" line); when neither exists a strong
// random pair is generated and stored so credentials survive restarts.
func loadCredentials(path, user, password string) (Credentials, error) {
	if storedUser, storedPass, ok := readAuthFile(path); ok {
		if user == "" {
			user = storedUser
		}
		if password == "" {
			password = storedPass
		}
	}
	if user == "" && password == "" {
		var u [4]byte
		var p [16]byte
		if _, err := rand.Read(u[:]); err != nil {
			return Credentials{}, err
		}
		if _, err := rand.Read(p[:]); err != nil {
			return Credentials{}, err
		}
		user = "vp" + hex.EncodeToString(u[:])
		password = hex.EncodeToString(p[:])
		if err := os.WriteFile(path, []byte(user+":"+password+"\n"), 0o600); err != nil {
			return Credentials{}, fmt.Errorf("failed to store credentials in %s: %w", path, err)
		}
	}
	if user == "" || password == "" {
		return Credentials{}, fmt.Errorf("need both -user and -pass (or a readable %s)", path)
	}
	return Credentials{User: user, Password: password}, nil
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
