package serve

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

const (
	socksVersion           = 5
	authVersion            = 1
	methodNoneAccepted     = 0xff
	methodUsernamePassword = 0x02
	authStatusSuccess      = 0x00
	authStatusFailure      = 0x01

	cmdConnect = 0x01
	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04
)

// SOCKS5 reply codes used by this server.
const (
	replySuccess             = 0x00
	replyGeneralFailure      = 0x01
	replyCommandNotSupported = 0x07
	replyAddressNotSupported = 0x08
)

var (
	errCommandNotSupported = errors.New("command not supported")
	errAddressNotSupported = errors.New("address type not supported")
)

// Credentials are the SOCKS5 username/password pair every client must present.
type Credentials struct {
	User     string
	Password string
}

// match reports whether the presented pair equals the credentials. Both
// compares are constant-time so authentication timing leaks nothing.
func (c *Credentials) match(user, password string) bool {
	if c == nil {
		return false
	}
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(c.User)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(password), []byte(c.Password)) == 1
	return userOK && passOK
}

// ServeConn runs the full SOCKS5 lifecycle for one client connection: method
// negotiation (username/password auth only), RFC 1929 subnegotiation, a
// CONNECT request, and the bidirectional relay through the pool. The
// connection is always closed. Returned errors are one-line reasons suitable
// for the daemon log; a nil return means the relay ended normally.
func ServeConn(ctx context.Context, conn net.Conn, pool *Pool, cred *Credentials, dialTimeout time.Duration) error {
	defer conn.Close()

	if err := negotiateAuth(conn); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	if err := authenticate(conn, cred); err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	host, port, err := readConnectRequest(conn)
	if errors.Is(err, errCommandNotSupported) {
		_ = writeReply(conn, replyCommandNotSupported)
		return err
	}
	if errors.Is(err, errAddressNotSupported) {
		_ = writeReply(conn, replyAddressNotSupported)
		return err
	}
	if err != nil {
		_ = writeReply(conn, replyGeneralFailure)
		return fmt.Errorf("request: %w", err)
	}

	destination := M.ParseSocksaddr(net.JoinHostPort(host, strconv.Itoa(int(port))))
	remote, err := pool.DialContext(ctx, "tcp", destination, dialTimeout)
	if err != nil {
		_ = writeReply(conn, replyGeneralFailure)
		return fmt.Errorf("dial %s:%d: %w", host, port, err)
	}
	defer remote.Close()

	if err := writeReply(conn, replySuccess); err != nil {
		return fmt.Errorf("reply: %w", err)
	}
	relay(conn, remote)
	return nil
}

// negotiateAuth answers the method negotiation, accepting only the
// username/password method (0x02): a client that refuses to authenticate is
// sent no-acceptable-method and dropped.
func negotiateAuth(conn net.Conn) error {
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return err
	}
	if head[0] != socksVersion {
		return fmt.Errorf("unsupported SOCKS version %d", head[0])
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	for _, m := range methods {
		if m == methodUsernamePassword {
			_, err := conn.Write([]byte{socksVersion, methodUsernamePassword})
			return err
		}
	}
	_, err := conn.Write([]byte{socksVersion, methodNoneAccepted})
	if err != nil {
		return err
	}
	return errors.New("client offers no username/password method")
}

// authenticate runs the RFC 1929 username/password subnegotiation. A wrong
// pair answers a failure status and closes the connection.
func authenticate(conn net.Conn, cred *Credentials) error {
	var head [2]byte // VER ULEN
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return err
	}
	if head[0] != authVersion {
		return fmt.Errorf("unsupported auth version %d", head[0])
	}
	user := make([]byte, head[1])
	if _, err := io.ReadFull(conn, user); err != nil {
		return err
	}
	var plen [1]byte
	if _, err := io.ReadFull(conn, plen[:]); err != nil {
		return err
	}
	password := make([]byte, plen[0])
	if _, err := io.ReadFull(conn, password); err != nil {
		return err
	}
	if !cred.match(string(user), string(password)) {
		_, _ = conn.Write([]byte{authVersion, authStatusFailure})
		return errors.New("wrong username or password")
	}
	_, err := conn.Write([]byte{authVersion, authStatusSuccess})
	return err
}

// readConnectRequest parses the client request after auth. Only CONNECT is
// supported; the returned host may be an IP literal or a domain name.
func readConnectRequest(conn net.Conn) (host string, port uint16, err error) {
	var head [4]byte // VER CMD RSV ATYP
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return "", 0, err
	}
	if head[0] != socksVersion {
		return "", 0, fmt.Errorf("unsupported SOCKS version %d", head[0])
	}
	if head[1] != cmdConnect {
		return "", 0, errCommandNotSupported
	}
	switch head[3] {
	case atypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case atypDomain:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return "", 0, err
		}
		domain := make([]byte, l[0])
		if _, err := io.ReadFull(conn, domain); err != nil {
			return "", 0, err
		}
		host = string(domain)
	case atypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", 0, errAddressNotSupported
	}
	var pb [2]byte
	if _, err := io.ReadFull(conn, pb[:]); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(pb[:]), nil
}

// writeReply answers the CONNECT request. BND.ADDR is 0.0.0.0:0, which
// clients ignore for successful relays.
func writeReply(conn net.Conn, code byte) error {
	_, err := conn.Write([]byte{socksVersion, code, 0, atypIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

// relay pumps bytes in both directions until the first side ends, then closes
// both connections so the other side sees the shutdown. ponytail: a
// half-close-aware pump is unnecessary for browser traffic; both-close is the
// ceiling, upgrade if a protocol ever needs a graceful half-close.
func relay(a, b net.Conn) {
	errc := make(chan error, 2)
	pump := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		errc <- err
	}
	go pump(a, b)
	go pump(b, a)
	<-errc
	_ = a.Close()
	_ = b.Close()
	<-errc
}
