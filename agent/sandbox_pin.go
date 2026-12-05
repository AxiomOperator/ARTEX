package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"

	"github.com/AxiomOperator/ARTEX/egress"
	"github.com/AxiomOperator/ARTEX/sandbox"
)

// maxPinHead bounds the request head a pinConn buffers before it can check it.
const maxPinHead = 64 << 10

// pinConn is a panel connection to ARTEX's own recording proxy in
// ARTEX_SANDBOX=required mode. Through a proxy the sandbox dialer only sees the
// proxy, and the proxy would resolve the target name again, after the policy
// check: a short-TTL in-scope name could answer an allowed address to the check
// and an internal one to the proxy. pinConn closes that gap. It holds back the
// first request head written on the connection (the CONNECT, or a plain-HTTP
// request in absolute form), checks its target against the task's egress
// policy, resolving it exactly once, and adds an egress pin header
// (egress.SignPin) for the address that check approved. The recording proxy
// then connects only to that address (traffic/pin.go). A head that is not a
// proxy request, or whose target the policy refuses, fails the write: nothing
// reaches the proxy. The panel's proxied transports do not keep connections
// alive, so each connection carries one request (the proxy refuses an unpinned
// plain request on a pinned connection, should one ever follow).
type pinConn struct {
	net.Conn
	ctx    context.Context
	policy *sandbox.EgressPolicy
	label  string

	mu   sync.Mutex
	head []byte
	done bool
	err  error
}

func newPinConn(ctx context.Context, c net.Conn, policy *sandbox.EgressPolicy, label string) *pinConn {
	return &pinConn{Conn: c, ctx: context.WithoutCancel(ctx), policy: policy, label: label}
}

func (c *pinConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return 0, c.err
	}
	if c.done {
		return c.Conn.Write(p)
	}
	c.head = append(c.head, p...)
	end := bytes.Index(c.head, []byte("\r\n\r\n"))
	if end < 0 {
		if len(c.head) > maxPinHead {
			c.err = fmt.Errorf("sandbox %s blocked: proxy request head exceeds %d bytes", c.label, maxPinHead)
			return 0, c.err
		}
		return len(p), nil
	}
	out, err := c.pin(c.head[:end+2], c.head[end+2:])
	if err != nil {
		c.err = err
		return 0, err
	}
	c.done, c.head = true, nil
	if _, err := c.Conn.Write(out); err != nil {
		c.err = err
		return 0, err
	}
	return len(p), nil
}

// pin checks the request head (ending with its last header line's CRLF) and
// returns head + pin header + the rest of what was written.
func (c *pinConn) pin(head, rest []byte) ([]byte, error) {
	line, fields, _ := bytes.Cut(head, []byte("\r\n"))
	parts := strings.Fields(string(line))
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/1.") {
		return nil, fmt.Errorf("sandbox %s blocked: not a proxy request", c.label)
	}
	var host, target string
	if parts[0] == "CONNECT" {
		target = egress.PinTarget(parts[1], "")
		h, _, err := net.SplitHostPort(target)
		if err != nil {
			return nil, fmt.Errorf("sandbox %s blocked: invalid CONNECT target %q", c.label, parts[1])
		}
		host = h
	} else {
		u, err := url.Parse(parts[1])
		if err != nil || !strings.EqualFold(u.Scheme, "http") || u.Host == "" {
			return nil, fmt.Errorf("sandbox %s blocked: proxy request is not absolute-form http", c.label)
		}
		target = egress.PinTargetOfURL(u)
		host = u.Hostname()
	}
	if target == "" {
		return nil, fmt.Errorf("sandbox %s blocked: invalid proxy target %q", c.label, parts[1])
	}
	ip, err := c.policy.ResolveAndCheck(c.ctx, host)
	if err != nil {
		return nil, fmt.Errorf("sandbox %s blocked: %w", c.label, err)
	}
	var b bytes.Buffer
	b.Write(line)
	b.WriteString("\r\n")
	// Drop any pin header already present (a custom tool may carry stored
	// headers): the proxy accepts exactly one value, the one signed here.
	for _, h := range bytes.Split(fields, []byte("\r\n")) {
		if len(h) == 0 {
			continue
		}
		name, _, _ := bytes.Cut(h, []byte(":"))
		if strings.EqualFold(strings.TrimSpace(string(name)), egress.PinHeader) {
			continue
		}
		b.Write(h)
		b.WriteString("\r\n")
	}
	b.WriteString(egress.PinHeader + ": " + egress.SignPin(target, ip) + "\r\n")
	b.Write(rest)
	return b.Bytes(), nil
}

// dialRecordingProxy connects to the recording proxy for a sandboxed panel
// tool. The proxy address itself is the panel's own loopback listener, not a
// target, so it is not checked against the task's egress policy; every request
// sent on the connection is, by pinConn, before a byte reaches the proxy.
func dialRecordingProxy(ctx context.Context, label string, policy *sandbox.EgressPolicy, network, addr string,
	baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) (net.Conn, error) {
	if policy == nil {
		return nil, errors.New("sandbox " + label + " blocked: missing task egress policy")
	}
	var conn net.Conn
	var err error
	if baseDial != nil {
		conn, err = baseDial(ctx, network, addr)
	} else {
		var d net.Dialer
		conn, err = d.DialContext(ctx, network, addr)
	}
	if err != nil {
		return nil, err
	}
	return newPinConn(ctx, conn, policy, label), nil
}
