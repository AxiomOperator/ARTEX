package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	xproxy "golang.org/x/net/proxy"
)

// DialFunc dials one connection (the shape of net.Dialer.DialContext).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// ConnectRefusedError is an HTTP proxy's non-200 answer to CONNECT.
type ConnectRefusedError struct {
	Target     string
	StatusCode int
	Status     string
}

func (e *ConnectRefusedError) Error() string {
	return fmt.Sprintf("proxy refused CONNECT %s: %s", e.Target, e.Status)
}

// FallbackAllowed reports whether the refusal is the kind a proxy gives for a
// CONNECT to a port it reserves for TLS (Squid's `deny CONNECT !SSL_ports`),
// after which a plain-HTTP request may still be sent in absolute form.
func (e *ConnectRefusedError) FallbackAllowed() bool {
	return e.StatusCode == http.StatusForbidden || e.StatusCode == http.StatusMethodNotAllowed
}

// ProxyHostPort is the address a proxy URL is dialled at, with the scheme's
// default port when the URL names none.
func ProxyHostPort(pu *url.URL) string {
	if pu == nil {
		return ""
	}
	if pu.Port() != "" {
		return pu.Host
	}
	port := "80"
	switch strings.ToLower(pu.Scheme) {
	case "https":
		port = "443"
	case "socks5", "socks5h":
		port = "1080"
	}
	return net.JoinHostPort(pu.Hostname(), port)
}

// ProxyAuthorization is the Proxy-Authorization value for an HTTP(S) proxy URL
// carrying credentials, "" when it carries none.
func ProxyAuthorization(pu *url.URL) string {
	if pu == nil || pu.User == nil {
		return ""
	}
	pass, _ := pu.User.Password()
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(pu.User.Username()+":"+pass))
}

// DialProxy opens the connection to an HTTP or HTTPS proxy itself (TLS to the
// proxy for https://), without asking it for anything yet.
func DialProxy(ctx context.Context, pu *url.URL, dial DialFunc) (net.Conn, error) {
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	conn, err := dial(ctx, "tcp", ProxyHostPort(pu))
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(pu.Scheme, "https") {
		tc := tls.Client(conn, &tls.Config{ServerName: pu.Hostname(), MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, fmt.Errorf("proxy TLS handshake: %w", err)
		}
		conn = tc
	}
	return conn, nil
}

// DialThroughProxy opens a tunnel to target, a literal ip:port, through the
// proxy pu (http, https, socks5 or socks5h): an HTTP CONNECT for the IP, or a
// SOCKS5 CONNECT with the IP address type. The proxy is never given a name, so
// it cannot resolve one again: whatever address the caller checked is the one
// connected to. dial opens the connection to the proxy itself. A non-200 CONNECT
// answer is a *ConnectRefusedError.
func DialThroughProxy(ctx context.Context, pu *url.URL, target string, dial DialFunc) (net.Conn, error) {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("tunnel target %q: %w", target, err)
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return nil, fmt.Errorf("tunnel target %q is not an IP address", target)
	}
	if pu == nil || pu.Host == "" {
		return nil, errors.New("tunnel: no proxy")
	}
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	switch strings.ToLower(pu.Scheme) {
	case "socks5", "socks5h":
		var auth *xproxy.Auth
		if pu.User != nil {
			pass, _ := pu.User.Password()
			auth = &xproxy.Auth{User: pu.User.Username(), Password: pass}
		}
		d, err := xproxy.SOCKS5("tcp", ProxyHostPort(pu), auth, dialFuncDialer(dial))
		if err != nil {
			return nil, err
		}
		// An IP literal goes out with the IPv4 or IPv6 address type.
		return d.(xproxy.ContextDialer).DialContext(ctx, "tcp", target)
	case "http", "https":
		conn, err := DialProxy(ctx, pu, dial)
		if err != nil {
			return nil, err
		}
		return connectTunnel(ctx, conn, target, ProxyAuthorization(pu))
	default:
		return nil, fmt.Errorf("tunnel: unsupported proxy scheme %q", pu.Scheme)
	}
}

func connectTunnel(ctx context.Context, conn net.Conn, target, auth string) (net.Conn, error) {
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: http.Header{},
	}
	if auth != "" {
		req.Header.Set("Proxy-Authorization", auth)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
		defer conn.SetDeadline(time.Time{})
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("proxy CONNECT %s: %w", target, err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, &ConnectRefusedError{Target: target, StatusCode: resp.StatusCode, Status: resp.Status}
	}
	if br.Buffered() > 0 {
		// The tunnelled server spoke first (or the proxy sent extra bytes):
		// hand them to the reader instead of dropping them.
		head, _ := br.Peek(br.Buffered())
		return &prefixConn{Conn: conn, prefix: append([]byte(nil), head...)}, nil
	}
	return conn, nil
}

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

type dialFuncDialer DialFunc

func (d dialFuncDialer) Dial(network, addr string) (net.Conn, error) {
	return d(context.Background(), network, addr)
}

func (d dialFuncDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d(ctx, network, addr)
}

// maxRequestLine bounds the request line AbsFormConn buffers.
const maxRequestLine = 16 << 10

// AbsFormConn is a connection to an HTTP proxy that refused to CONNECT to a
// plain-HTTP port. It rewrites the first request written on it from origin form
// ("GET /p HTTP/1.1") into absolute form aimed at the pinned address
// ("GET http://203.0.113.7:80/p HTTP/1.1") and adds the proxy credentials, so
// the proxy is still given an IP, never a name. The request's own Host header
// keeps the name; note that some proxies rewrite Host from the request URI, in
// which case the server sees the IP. Anything that is not an origin-form
// HTTP/1.x request (a TLS ClientHello, say) fails the write with Refusal: the
// fallback is for plain HTTP only. Only the first request is rewritten; the
// callers send one request per connection.
type AbsFormConn struct {
	net.Conn
	Authority string // pinned ip:port
	Auth      string // Proxy-Authorization value, may be ""
	Refusal   error  // why the tunnel was not used, reported for a non-HTTP write

	mu   sync.Mutex
	buf  []byte
	done bool
	err  error
}

func (c *AbsFormConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return 0, c.err
	}
	if c.done {
		return c.Conn.Write(p)
	}
	c.buf = append(c.buf, p...)
	if len(c.buf) > 0 && !looksLikeHTTPMethodStart(c.buf) {
		c.err = c.refusal("the request is not plain HTTP")
		return 0, c.err
	}
	end := bytes.Index(c.buf, []byte("\r\n"))
	if end < 0 {
		if len(c.buf) > maxRequestLine {
			c.err = c.refusal("request line too long")
			return 0, c.err
		}
		return len(p), nil
	}
	parts := strings.SplitN(string(c.buf[:end]), " ", 3)
	if len(parts) != 3 || !strings.HasPrefix(parts[1], "/") || !strings.HasPrefix(parts[2], "HTTP/1.") {
		c.err = c.refusal("the request is not an origin-form HTTP/1.x request")
		return 0, c.err
	}
	var out bytes.Buffer
	out.WriteString(parts[0] + " http://" + c.Authority + parts[1] + " " + parts[2] + "\r\n")
	if c.Auth != "" {
		out.WriteString("Proxy-Authorization: " + c.Auth + "\r\n")
	}
	out.Write(c.buf[end+2:])
	c.done, c.buf = true, nil
	if _, err := c.Conn.Write(out.Bytes()); err != nil {
		c.err = err
		return 0, err
	}
	return len(p), nil
}

func (c *AbsFormConn) refusal(why string) error {
	if c.Refusal != nil {
		return fmt.Errorf("%w (absolute-form fallback not possible: %s)", c.Refusal, why)
	}
	return errors.New("proxy fallback refused: " + why)
}

// looksLikeHTTPMethodStart reports whether b can begin an HTTP method token.
func looksLikeHTTPMethodStart(b []byte) bool {
	for i, ch := range b {
		if ch == ' ' {
			return i > 0
		}
		if ch < 'A' || ch > 'Z' {
			return false
		}
	}
	return true
}

// DialPinnedViaProxy connects to the pinned address ipPort through the proxy pu:
// a tunnel when the proxy grants one, or, when an HTTP proxy refuses CONNECT
// with 403/405, an AbsFormConn on a fresh proxy connection, which carries a
// plain-HTTP request in absolute form to the same IP. The proxy is never asked
// for a name on either path.
func DialPinnedViaProxy(ctx context.Context, pu *url.URL, ipPort string, dial DialFunc) (net.Conn, error) {
	conn, err := DialThroughProxy(ctx, pu, ipPort, dial)
	if err == nil {
		return conn, nil
	}
	var refused *ConnectRefusedError
	if !errors.As(err, &refused) || !refused.FallbackAllowed() {
		return nil, err
	}
	pc, derr := DialProxy(ctx, pu, dial)
	if derr != nil {
		return nil, fmt.Errorf("%w; fallback dial: %v", err, derr)
	}
	return &AbsFormConn{Conn: pc, Authority: ipPort, Auth: ProxyAuthorization(pu), Refusal: err}, nil
}
