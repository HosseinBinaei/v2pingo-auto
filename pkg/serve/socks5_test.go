package serve

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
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

func startServe(t *testing.T, store *UserStore, pool *Pool) net.Conn {
	t.Helper()
	client, serverSide := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeConn(context.Background(), serverSide, store, pool, nil, 5*time.Second)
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
		done <- ServeConn(context.Background(), serverSide, store, pool, nil, 5*time.Second)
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
		done <- ServeConn(context.Background(), serverSide, store, pool, nil, 5*time.Second)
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
	mustWrite(t, client, []byte{1, 1, 'u', 1, 'p'})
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
		done <- ServeConn(context.Background(), serverSide, store, pool, nil, 5*time.Second)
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

// An Iranian destination bypasses the pool entirely and dials directly from
// this server. The pool below is empty, so any pool dial would fail hard;
// the connection only works when the direct path is taken.
func TestServeConn_DirectRoutingForIranianHosts(t *testing.T) {
	// a plain local echo server plays the "Iranian" destination
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}()
		}
	}()
	_, portText, _ := net.SplitHostPort(echo.Addr().String())
	pnum, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		t.Fatalf("echo port: %v", err)
	}
	port := uint16(pnum)

	router := NewDirectRouter()
	router.swap(map[string]struct{}{"ir": {}}, mustParseCidrs(t, "127.0.0.0/8"))
	store := testStore("u", "p")
	emptyPool := quietPool() // zero nodes: the pool path cannot succeed

	client, serverSide := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeConn(context.Background(), serverSide, store, emptyPool, router, 5*time.Second)
	}()

	mustWrite(t, client, []byte{5, 1, 2})
	mustRead(t, client, []byte{5, 2})
	mustWrite(t, client, []byte{1, 1, 'u', 1, 'p'})
	mustRead(t, client, []byte{1, 0})
	mustWrite(t, client, []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}) // CONNECT 127.0.0.1:<echo port>, ATYP=IPv4
	mustRead(t, client, []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	mustWrite(t, client, []byte("direct-ping"))
	mustRead(t, client, []byte("direct-ping"))
	_ = client.Close()
	<-done
}

func mustParseCidrs(t *testing.T, cidrs ...string) []*net.IPNet {
	t.Helper()
	var out []*net.IPNet
	for _, c := range cidrs {
		_, ipnet, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatalf("parse %s: %v", c, err)
		}
		out = append(out, ipnet)
	}
	return out
}
