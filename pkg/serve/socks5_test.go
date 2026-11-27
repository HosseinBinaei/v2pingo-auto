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

func startServe(t *testing.T, pool *Pool, cred *Credentials) net.Conn {
	t.Helper()
	client, serverSide := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeConn(context.Background(), serverSide, pool, cred, 5*time.Second)
	}()
	t.Cleanup(func() {
		_ = client.Close()
		<-done
	})
	return client
}

func TestServeConn_FullFlowWithAuth(t *testing.T) {
	pool := quietPool()
	pool.nodes = []*Node{{display: "x", dialer: pipeDialer{}}}
	client := startServe(t, pool, &Credentials{User: "u", Password: "p"})

	mustWrite(t, client, []byte{5, 1, 2}) // offer username/password only
	mustRead(t, client, []byte{5, 2})     // server picks it
	mustWrite(t, client, []byte{1, 1, 'u', 1, 'p'})
	mustRead(t, client, []byte{1, 0}) // auth ok
	mustWrite(t, client, append(append([]byte{5, 1, 0, 3, 11}, []byte("example.com")...), 0x01, 0xbb))
	mustRead(t, client, []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}) // CONNECT ok
	mustWrite(t, client, []byte("hello"))
	mustRead(t, client, []byte("hello")) // echoed through the relay
}

func TestServeConn_WrongPasswordRejected(t *testing.T) {
	pool := quietPool()
	pool.nodes = []*Node{{display: "x", dialer: pipeDialer{}}}
	client, serverSide := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeConn(context.Background(), serverSide, pool, &Credentials{User: "u", Password: "p"}, 5*time.Second)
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

func TestServeConn_NoAuthMethodRejected(t *testing.T) {
	pool := quietPool()
	client, serverSide := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeConn(context.Background(), serverSide, pool, &Credentials{User: "u", Password: "p"}, 5*time.Second)
	}()

	mustWrite(t, client, []byte{5, 1, 0}) // only the no-auth method
	mustRead(t, client, []byte{5, 0xff})  // no acceptable method
	if err := <-done; err == nil || !strings.Contains(err.Error(), "username/password") {
		t.Fatalf("expected no-acceptable-method failure, got %v", err)
	}
	_ = client.Close()
}

func TestServeConn_BindRefused(t *testing.T) {
	pool := quietPool()
	pool.nodes = []*Node{{display: "x", dialer: pipeDialer{}}}
	client := startServe(t, pool, &Credentials{User: "u", Password: "p"})

	mustWrite(t, client, []byte{5, 1, 2})
	mustRead(t, client, []byte{5, 2})
	mustWrite(t, client, []byte{1, 1, 'u', 1, 'p'})
	mustRead(t, client, []byte{1, 0})
	// The server rejects BIND without reading the rest of the request, so the
	// write must not block on the pipe's unconsumed tail (over TCP this is a
	// plain write that succeeds).
	go func() { _, _ = client.Write([]byte{5, 2, 0, 1, 10, 0, 0, 1, 0, 0}) }()
	mustRead(t, client, []byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0}) // command not supported
}

func TestCredentials_MatchIsExact(t *testing.T) {
	cred := &Credentials{User: "u", Password: "p"}
	if !cred.match("u", "p") {
		t.Fatal("correct pair must match")
	}
	for _, pair := range [][2]string{{"u", "x"}, {"x", "p"}, {"", ""}} {
		if cred.match(pair[0], pair[1]) {
			t.Fatalf("pair %v must not match", pair)
		}
	}
	var nilCred *Credentials
	if nilCred.match("u", "p") {
		t.Fatal("nil credentials must never match")
	}
}
