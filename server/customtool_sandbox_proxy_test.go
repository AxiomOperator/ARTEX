package server

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/AxiomOperator/ARTEX/egress"
	"github.com/AxiomOperator/ARTEX/sandbox"
)

// TestSandboxHTTPTransportTunnelsExternalProxy: in sandbox mode an http tool's
// external proxy is never handed the target name: the transport drops its Proxy
// and the dialer asks the proxy for a tunnel to the checked IP. The recording
// proxy keeps its Proxy (and its header pin).
func TestSandboxHTTPTransportTunnelsExternalProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	asked := make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			req, err := http.ReadRequest(bufio.NewReader(c))
			if err == nil {
				asked <- req.Method + " " + req.RequestURI
			}
			_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			c.Close()
		}
	}()
	pol, err := sandbox.NewEgressPolicy("t", []string{"rebind.test"}, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	}
	policy := func(context.Context) *sandbox.EgressPolicy { return pol }

	pu, _ := url.Parse("http://" + ln.Addr().String())
	tr := sandboxHTTPTransport(&http.Transport{Proxy: http.ProxyURL(pu)}, policy)
	if tr.Proxy != nil {
		t.Fatal("the external proxy was left on the transport: it would be handed the name")
	}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	if resp, err := client.Get("http://rebind.test/"); err == nil {
		resp.Body.Close()
	}
	select {
	case got := <-asked:
		if got != "CONNECT 203.0.113.7:80" {
			t.Fatalf("proxy asked %q, want CONNECT 203.0.113.7:80", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the proxy was never asked")
	}
	if _, err := client.Get("http://evil.test/"); err == nil || !strings.Contains(err.Error(), "egress denied") {
		t.Fatalf("out-of-scope target: %v", err)
	}
	select {
	case got := <-asked:
		t.Fatalf("the proxy was contacted for an out-of-scope target: %q", got)
	default:
	}

	egress.SetRecordingProxyAddr(ln.Addr().String())
	t.Cleanup(func() { egress.SetRecordingProxyAddr("") })
	if tr := sandboxHTTPTransport(&http.Transport{Proxy: http.ProxyURL(pu)}, policy); tr.Proxy == nil {
		t.Fatal("the recording proxy was dropped from the transport")
	}
}

// tunnelProxyHandler makes a stand-in forward proxy whose handler answers
// absolute-form requests also serve the tunnels a sandbox panel request opens
// through an external proxy: a CONNECT is granted (its authority, always the
// checked ip:port, is passed to onConnect) and each request inside the tunnel
// is handed to inner with its URL made absolute from its Host header, so inner
// sees the same URL as for an absolute-form request. Nothing is dialled.
func tunnelProxyHandler(inner http.Handler, onConnect func(authority string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			inner.ServeHTTP(w, r)
			return
		}
		if onConnect != nil {
			onConnect(r.Host)
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
		for {
			req, err := http.ReadRequest(rw.Reader)
			if err != nil {
				return
			}
			req.URL.Scheme, req.URL.Host = "http", req.Host
			rec := httptest.NewRecorder()
			inner.ServeHTTP(rec, req)
			res := rec.Result()
			res.Close = req.Close
			if err := res.Write(conn); err != nil || req.Close {
				return
			}
		}
	})
}
