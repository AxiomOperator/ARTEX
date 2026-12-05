package traffic

import (
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/AxiomOperator/ARTEX/egress"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// pinState is the egress pin a client connection presented (egress/pin.go).
type pinState struct {
	ip netip.Addr
	// connect is true for a pinned CONNECT tunnel. Requests inside the tunnel
	// carry no pin of their own: the tunnel's upstream dial is the pinned one.
	connect bool
}

// applyPin honours an egress pin on f (see egress/pin.go for the trust model)
// and reports whether f was refused (f.Response is then set). The header is
// always removed first, so it reaches neither the target nor the recording.
//
//   - CONNECT with a valid pin: the tunnel's upstream dial address is rewritten
//     to the pinned IP. go-mitmproxy dials helper.CanonicalAddr(req.URL) for
//     both the intercepted and the passthrough path, and Requestheaders runs
//     before that dial, so the dial goes to the pinned IP while the CONNECT's
//     Host, the TLS SNI (taken from the client's ClientHello) and every request
//     inside the tunnel keep the name. Through a global upstream proxy the
//     upstream proxy is asked for the IP, so the pin holds there too.
//   - Plain HTTP with a valid pin and a global upstream proxy: refused, since
//     the upstream would be asked for the name (see below).
//   - Plain HTTP with a valid pin: go-mitmproxy offers no hook to change where
//     it dials a plain request without also changing its Host header, so the
//     pin is enforced after the dial instead: ServerConnected closes a server
//     connection whose peer is not the pinned IP before any byte of the request
//     is written, and the request fails. A request that would take go-mitmproxy's
//     separate client (another host on a kept-alive connection) cannot be
//     checked that way and is refused; so is a later unpinned plain request on a
//     connection that was pinned (the panel never sends one: its proxied
//     transports do not keep connections alive).
//   - An invalid pin (forged, copied to another target, or signed by another
//     process) is dropped and the request goes on unpinned, exactly as if it had
//     carried none; on plain HTTP it is refused outright. Neither widens where a
//     request can go.
func (s *sink) applyPin(f *mproxy.Flow) (refused bool) {
	vals := f.Request.Header.Values(egress.PinHeader)
	f.Request.Header.Del(egress.PinHeader)
	if f.ConnContext == nil || f.ConnContext.ClientConn == nil || f.Request.URL == nil {
		return false
	}
	id := f.ConnContext.ClientConn.Id
	if f.Request.Method == http.MethodConnect {
		if len(vals) == 0 {
			return false
		}
		target := egress.PinTarget(f.Request.URL.Host, "443")
		ip, ok := verifyPinValues(target, vals)
		if !ok {
			slog.Warn("[traffic] invalid egress pin on CONNECT ignored", "target", target)
			return false
		}
		_, port, _ := net.SplitHostPort(target)
		f.Request.URL.Host = net.JoinHostPort(ip.String(), port)
		s.pins.Store(id, pinState{ip: ip, connect: true})
		return false
	}
	if f.ConnContext.ClientConn.Tls {
		// A request inside a tunnel: the tunnel's own pin (if any) governs it.
		if len(vals) > 0 {
			slog.Warn("[traffic] egress pin inside a tunnel ignored")
		}
		return false
	}
	prev, hadPin := s.pins.Load(id)
	if len(vals) == 0 {
		if hadPin && !prev.(pinState).connect {
			refusePin(f, "unpinned request on a pinned proxy connection")
			return true
		}
		return false
	}
	target := egress.PinTargetOfURL(f.Request.URL)
	ip, ok := verifyPinValues(target, vals)
	if !ok {
		refusePin(f, "invalid egress pin")
		return true
	}
	if s.t != nil && s.t.upstream.Load() != nil {
		// Through a global upstream proxy, go-mitmproxy asks that proxy for the
		// request URL's host, and the request's Host header is taken from the
		// same URL: aiming the URL at the pinned IP would rewrite Host too. The
		// upstream would resolve the name again, so the request is refused.
		refusePin(f, "a pinned plain-HTTP request cannot be forwarded through the global upstream proxy without handing it the name; use https or clear the global proxy")
		return true
	}
	if otherUpstream(f) {
		refusePin(f, "a pinned request cannot use another upstream connection")
		return true
	}
	if hadPin && f.ConnContext.ServerConn != nil && prev.(pinState).ip != ip {
		// The kept server connection was checked against another address.
		refusePin(f, "pinned address changed on a kept connection")
		return true
	}
	s.pins.Store(id, pinState{ip: ip})
	return false
}

// verifyPinValues accepts exactly one valid pin value.
func verifyPinValues(target string, vals []string) (netip.Addr, bool) {
	if len(vals) != 1 {
		return netip.Addr{}, false
	}
	return egress.VerifyPin(target, vals[0])
}

func refusePin(f *mproxy.Flow, why string) {
	slog.Warn("[traffic] egress pin refused", "reason", why, "host", f.Request.URL.Host)
	f.Response = &mproxy.Response{
		StatusCode: http.StatusForbidden,
		Header:     http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
		Body:       []byte("ARTEX recording proxy: " + why + "\n"),
	}
}

// ServerConnected enforces a plain-HTTP pin after go-mitmproxy dialled
// (applyPin): a server connection whose peer is not the pinned address is
// closed before the request is written. A pinned CONNECT was already dialled at
// its pinned address and is checked the same way. With a global upstream proxy
// the peer is that proxy, so the peer check cannot run: a pinned CONNECT is
// still pinned through it (the proxy is asked for the IP); a pinned plain-HTTP
// request is refused in applyPin, and one whose connection is dialled through an
// upstream set after that check is closed here (docs/SANDBOX.md).
func (s *sink) ServerConnected(c *mproxy.ConnContext) {
	if c == nil || c.ClientConn == nil || c.ServerConn == nil || c.ServerConn.Conn == nil {
		return
	}
	v, ok := s.pins.Load(c.ClientConn.Id)
	if !ok {
		return
	}
	pin := v.(pinState)
	if s.t != nil && s.t.upstream.Load() != nil {
		if !pin.connect {
			slog.Warn("[traffic] pinned plain-HTTP request dialled through the global upstream proxy, connection closed", "pinned", pin.ip.String())
			_ = c.ServerConn.Conn.Close()
		}
		return
	}
	peer, err := netip.ParseAddrPort(c.ServerConn.Conn.RemoteAddr().String())
	if err == nil && peer.Addr().Unmap() == pin.ip {
		return
	}
	slog.Warn("[traffic] egress pin mismatch, upstream connection closed", "pinned", pin.ip.String(), "peer", strings.TrimSpace(c.ServerConn.Conn.RemoteAddr().String()))
	_ = c.ServerConn.Conn.Close()
}
