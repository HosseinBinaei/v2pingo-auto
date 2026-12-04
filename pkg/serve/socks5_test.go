package serve

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// pipeDialer returns the remote end of an in-memory pipe pair and echoes
// everything the relay sends, so the test plays the destination server.
type pipeDialer struct{}

func (pipeDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := server.Read(buf)
			if n > 0 {
				if _, werr := server.Write(buf[:n]); werr != nil {
					_ = server.Close()
					return
				}
			}
			if err != nil {
				_ = server.Close()
				return
			}
		}
	}()
	return client, nil
}

func (pipeDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("ListenPacket is not used by the relay")
}

func mustWrite(t *testing.T, conn net.Conn, data []byte) {
	t.Helper()
	if _, err := conn.Write(data); err != nil {
		t.Fatalf("write %x: %v", data, err)
	}
}

func mustRead(t *testing.T, conn net.Conn, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	// bound the read so a broken handshake fails the test instead of hanging it
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read %x: %v", want, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %x, want %x", got, want)
	}
}

// poolSetWith is the pool set of a one-pool server, the shape every single
// pool test needs.
func poolSetWith(pool *Pool, selector *DestSelector) *PoolSet {
	set := NewPoolSet()
	set.Add(PoolDefault, pool, selector)
	return set
}

// poolWith builds a live pool holding one node with the given dialer.
func poolWith(dialer N.Dialer) *Pool {
	pool := quietPool()
	pool.nodes = []*Node{{display: "n", dialer: dialer}}
	return pool
}

func startServe(t *testing.T, store *UserStore, pool *Pool) net.Conn {
	t.Helper()
	client, serverSide := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeConn(context.Background(), serverSide, store, poolSetWith(pool, nil), 5*time.Second)
	}()
	t.Cleanup(func() {
		_ = client.Close()
		<-done
	})
	return client
}

func handshakeAndConnect(t *testing.T, client net.Conn, user, pass string) {
	t.Helper()
	mustWrite(t, client, []byte{5, 1, 2}) // offer username/password only
	mustRead(t, client, []byte{5, 2})     // server picks it
	mustWrite(t, client, []byte{1, byte(len(user))})
	mustWrite(t, client, append([]byte(user), byte(len(pass))))
	mustWrite(t, client, []byte(pass))
	mustRead(t, client, []byte{1, 0}) // auth ok
	mustWrite(t, client, append(append([]byte{5, 1, 0, 3, 11}, []byte("example.com")...), 0x01, 0xbb))
	mustRead(t, client, []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}) // CONNECT ok
}

func TestServeConn_FullFlowWithAuth(t *testing.T) {
	store := testStore("u", "p")
	pool := quietPool()
	pool.nodes = []*Node{{display: "x", dialer: pipeDialer{}}}
	client := startServe(t, store, pool)

	handshakeAndConnect(t, client, "u", "p")
	mustWrite(t, client, []byte("hello"))
	mustRead(t, client, []byte("hello")) // echoed through the relay
}

func TestServeConn_WrongPasswordRejected(t *testing.T) {
	store := testStore("u", "p")
	pool := quietPool()
	pool.nodes = []*Node{{display: "x", dialer: pipeDialer{}}}
	client, serverSide := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeConn(context.Background(), serverSide, store, poolSetWith(pool, nil), 5*time.Second)
	}()

	mustWrite(t, client, []byte{5, 1, 2})
	mustRead(t, client, []byte{5, 2})
	mustWrite(t, client, []byte{1, 1, 'u', 1, 'x'})
	mustRead(t, client, []byte{1, 1}) // auth failure status
	if err := <-done; err == nil || !strings.Contains(err.Error(), "wrong username or password") {
		t.Fatalf("expected auth failure, got %v", err)
	}
	_ = client.Close()
}

// A user created after the server started must authenticate immediately, and
// a removed user must stop authenticating right away.
func TestServeConn_UserLifecycleFollowsTheStore(t *testing.T) {
	store := testStore("seed", "sp")
	pool := quietPool()
	pool.nodes = []*Node{{display: "x", dialer: pipeDialer{}}}

	if err := store.Add("late", "lp"); err != nil {
		t.Fatalf("add late user: %v", err)
	}
	client := startServe(t, store, pool)
	handshakeAndConnect(t, client, "late", "lp") // the panel-created user works

	if err := store.Remove("late"); err != nil {
		t.Fatalf("remove late user: %v", err)
	}
	// the live connection of the deleted user drops immediately
	buf := make([]byte, 1)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(buf); err == nil {
		t.Fatal("expected the deleted user's connection to be closed")
	}
}

func TestServeConn_NoAuthMethodRejected(t *testing.T) {
	store := testStore("u", "p")
	pool := quietPool()
	client, serverSide := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeConn(context.Background(), serverSide, store, poolSetWith(pool, nil), 5*time.Second)
	}()

	mustWrite(t, client, []byte{5, 1, 0}) // only the no-auth method
	mustRead(t, client, []byte{5, 0xff})  // no acceptable method
	if err := <-done; err == nil || !strings.Contains(err.Error(), "username/password") {
		t.Fatalf("expected no-acceptable-method failure, got %v", err)
	}
	_ = client.Close()
}

func TestServeConn_BindRefused(t *testing.T) {
	store := testStore("u", "p")
	pool := quietPool()
	pool.nodes = []*Node{{display: "x", dialer: pipeDialer{}}}
	client := startServe(t, store, pool)

	handshakeAuthOnly(t, client, "u", "p")
	// The server rejects BIND without reading the rest of the request, so the
	// write must not block on the pipe's unconsumed tail (over TCP this is a
	// plain write that succeeds).
	go func() { _, _ = client.Write([]byte{5, 2, 0, 1, 10, 0, 0, 1, 0, 0}) }()
	mustRead(t, client, []byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0}) // command not supported
}

func handshakeAuthOnly(t *testing.T, client net.Conn, user, pass string) {
	t.Helper()
	mustWrite(t, client, []byte{5, 1, 2})
	mustRead(t, client, []byte{5, 2})
	mustWrite(t, client, []byte{1, byte(len(user))})
	mustWrite(t, client, append([]byte(user), byte(len(pass))))
	mustWrite(t, client, []byte(pass))
	mustRead(t, client, []byte{1, 0})
}

// Every relayed byte is attributed to the authenticated user.
func TestServeConn_AccountsTrafficPerUser(t *testing.T) {
	store := testStore("u", "p")
	pool := quietPool()
	pool.nodes = []*Node{{display: "x", dialer: pipeDialer{}}}
	client, serverSide := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeConn(context.Background(), serverSide, store, poolSetWith(pool, nil), 5*time.Second)
	}()

	handshakeAndConnect(t, client, "u", "p")
	mustWrite(t, client, []byte("hello"))
	mustRead(t, client, []byte("hello"))
	_ = client.Close()
	<-done

	u, ok := store.Authenticate("u", "p")
	if !ok {
		t.Fatal("user vanished")
	}
	if got := u.in.Load(); got < 5 {
		t.Fatalf("upload counter = %d, want at least 5", got)
	}
	if got := u.out.Load(); got < 5 {
		t.Fatalf("download counter = %d, want at least 5", got)
	}
}

// With a selector, a destination whose probe fails falls back to the standard
// pool failover path — here the pool itself serves the connection.
func TestServeConn_SelectorFallbackToPool(t *testing.T) {
	store := testStore("u", "p")
	pool := quietPool()
	pool.nodes = []*Node{{display: "x", dialer: pipeDialer{}}}
	selector := NewDestSelector(pool)
	selector.probeFn = func(context.Context, int, string) (time.Duration, error) {
		return 0, errors.New("probe broken")
	}

	client, serverSide := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeConn(context.Background(), serverSide, store, poolSetWith(pool, selector), 5*time.Second)
	}()

	handshakeAndConnect(t, client, "u", "p")
	mustWrite(t, client, []byte("hello"))
	mustRead(t, client, []byte("hello")) // relay still works through the pool
	_ = client.Close()
	<-done
}

// tagDialer answers every dial with a connection that starts by sending tag,
// so a test can tell which pool's node served the session.
type tagDialer struct{ tag string }

func (d tagDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		if _, err := server.Write([]byte(d.tag)); err != nil {
			return
		}
		buf := make([]byte, 4096)
		for {
			n, err := server.Read(buf)
			if n > 0 {
				if _, werr := server.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return client, nil
}

func (d tagDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("ListenPacket is not used by the relay")
}

// Each account rides the pool it was created for, and two accounts of two
// pools are served at the same time without touching each other.
func TestServeConn_EachUserRidesItsOwnPool(t *testing.T) {
	store := testStore("d", "dp")
	if err := store.AddTo("n", "np", PoolNonUS); err != nil {
		t.Fatalf("add non-US user: %v", err)
	}
	pools := NewPoolSet()
	pools.Add(PoolDefault, poolWith(tagDialer{tag: "D"}), nil)
	pools.Add(PoolNonUS, poolWith(tagDialer{tag: "N"}), nil)

	defaultClient, defaultServer := net.Pipe()
	nonUSClient, nonUSServer := net.Pipe()
	done := make(chan error, 2)
	go func() { done <- ServeConn(context.Background(), defaultServer, store, pools, 5*time.Second) }()
	go func() { done <- ServeConn(context.Background(), nonUSServer, store, pools, 5*time.Second) }()
	t.Cleanup(func() {
		_ = defaultClient.Close()
		_ = nonUSClient.Close()
		<-done
		<-done
	})

	handshakeAndConnect(t, defaultClient, "d", "dp")
	handshakeAndConnect(t, nonUSClient, "n", "np")

	// the first byte each client receives comes from its own pool's node
	mustRead(t, defaultClient, []byte("D"))
	mustRead(t, nonUSClient, []byte("N"))
}

// A user of a pool this server does not serve is refused; it is never
// silently routed through another pool.
func TestServeConn_UnservedPoolIsRefused(t *testing.T) {
	store := testStore("u", "p")
	if err := store.AddTo("n", "np", PoolNonUS); err != nil {
		t.Fatalf("add non-US user: %v", err)
	}
	pools := NewPoolSet()
	pools.Add(PoolDefault, poolWith(tagDialer{tag: "D"}), nil)

	client, serverSide := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeConn(context.Background(), serverSide, store, pools, 5*time.Second)
	}()

	handshakeAuthOnly(t, client, "n", "np")
	mustWrite(t, client, append(append([]byte{5, 1, 0, 3, 11}, []byte("example.com")...), 0x01, 0xbb))
	mustRead(t, client, []byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0}) // general failure
	if err := <-done; err == nil || !strings.Contains(err.Error(), PoolNonUS) {
		t.Fatalf("expected the non-US pool refusal, got %v", err)
	}
	_ = client.Close()
}
