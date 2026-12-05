package agent

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AxiomOperator/ARTEX/egress"
	"github.com/AxiomOperator/ARTEX/sandbox"
)

// standInProxy is an external HTTP proxy that logs what it is asked for. In
// tunnel mode it grants CONNECT and relays to the literal authority; with
// refuseConnect it answers CONNECT 403 and answers an absolute-form request
// itself, logging its URI, Host and Proxy-Authorization.
type standInProxy struct {
	refuseConnect bool

	accepts atomic.Int32
	mu      sync.Mutex
	asked   []string // "CONNECT authority" or "GET uri host=... auth=..."
}

func (p *standInProxy) log(s string) {
	p.mu.Lock()
	p.asked = append(p.asked, s)
	p.mu.Unlock()
}

func (p *standInProxy) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.asked...)
}

func startStandInProxy(t *testing.T, p *standInProxy) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.accepts.Add(1)
			go p.serve(c)
		}
	}()
	return ln.Addr().String()
}

func (p *standInProxy) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	// Parsed by hand: net/http would replace Host with an absolute URI's host.
	tp := textproto.NewReader(br)
	line, err := tp.ReadLine()
	if err != nil {
		return
	}
	hdr, err := tp.ReadMIMEHeader()
	if err != nil {
		return
	}
	method, uri, _ := strings.Cut(line, " ")
	uri, _, _ = strings.Cut(uri, " ")
	if method != http.MethodConnect {
		p.log(method + " " + uri + " host=" + hdr.Get("Host") + " auth=" + hdr.Get("Proxy-Authorization"))
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nfallback")
		return
	}
	p.log("CONNECT " + uri + " auth=" + hdr.Get("Proxy-Authorization"))
	if p.refuseConnect {
		_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
		return
	}
	up, err := net.Dial("tcp", uri)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer up.Close()
	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	go func() { _, _ = io.Copy(up, br) }()
	_, _ = io.Copy(c, up)
}

// proxyTarget starts the server the policy approved on 127.0.0.2 and records
// the TLS server name and Host header of what reaches it.
func proxyTarget(t *testing.T, useTLS bool) (port string, sni, host *atomic.Value) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 not available: %v", err)
	}
	sni, host = new(atomic.Value), new(atomic.Value)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host.Store(r.Host)
		_, _ = io.WriteString(w, "good")
	}))
	srv.Listener.Close()
	srv.Listener = ln
	if useTLS {
		srv.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			sni.Store(h.ServerName)
			return nil, nil
		}}
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	_, port, _ = net.SplitHostPort(ln.Addr().String())
	return port, sni, host
}

// proxiedPolicy scopes rebind.test and the stand-in proxy on 127.0.0.1;
// rebind.test answers 127.0.0.2 once, then 127.0.0.1 (a rebinding name).
func proxiedPolicy(t *testing.T, lookups *atomic.Int32) *sandbox.EgressPolicy {
	t.Helper()
	pol, err := sandbox.NewEgressPolicy("proxy", []string{"rebind.test"}, []string{"127.0.0.2/32", "127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = rebindingResolver("127.0.0.2", "127.0.0.1", lookups)
	return pol
}

func proxiedClient(pol *sandbox.EgressPolicy, pu *url.URL) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext:       SandboxProxiedDialContext("WebFetch", func(context.Context) *sandbox.EgressPolicy { return pol }, pu, nil),
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // the stand-in cert is not for rebind.test; SNI is what is checked
	}}
}

func fetchBody(t *testing.T, c *http.Client, u string) string {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// TestSandboxExternalProxyIsAskedForTheCheckedIP: through an external HTTP
// proxy, HTTPS and plain HTTP both CONNECT to the checked IP (never the
// name), TLS still names the host in SNI, plain HTTP keeps Host, and the
// rebound second lookup is refused before the proxy is contacted.
func TestSandboxExternalProxyIsAskedForTheCheckedIP(t *testing.T) {
	for _, scheme := range []string{"https", "http"} {
		t.Run(scheme, func(t *testing.T) {
			port, sni, host := proxyTarget(t, scheme == "https")
			px := &standInProxy{}
			pu, _ := url.Parse("http://user:secret@" + startStandInProxy(t, px))
			var lookups atomic.Int32
			pol := proxiedPolicy(t, &lookups)
			c := proxiedClient(pol, pu)

			if got := fetchBody(t, c, scheme+"://rebind.test:"+port+"/"); got != "good" {
				t.Fatalf("body %q", got)
			}
			want := "CONNECT 127.0.0.2:" + port + " auth=" + egress.ProxyAuthorization(pu)
			if got := px.seen(); len(got) != 1 || got[0] != want {
				t.Fatalf("proxy was asked %q, want [%q]", got, want)
			}
			if scheme == "https" {
				if got, _ := sni.Load().(string); got != "rebind.test" {
					t.Fatalf("SNI %q, want rebind.test", got)
				}
			}
			if got, _ := host.Load().(string); got != "rebind.test:"+port {
				t.Fatalf("Host %q, want the name", got)
			}

			// The name now rebinds to 127.0.0.1. With the scope narrowed to the
			// approved address, that is a reserved address the scope does not
			// open: refused at the policy, before any proxy contact.
			pol.CIDRs = []netip.Prefix{netip.MustParsePrefix("127.0.0.2/32")}
			accepts := px.accepts.Load()
			if resp, err := c.Get(scheme + "://rebind.test:" + port + "/"); err == nil {
				resp.Body.Close()
				t.Fatalf("rebound fetch got HTTP %d", resp.StatusCode)
			} else if !strings.Contains(err.Error(), "egress denied") {
				t.Fatalf("want an egress refusal, got %v", err)
			}
			if px.accepts.Load() != accepts {
				t.Fatal("the proxy was contacted for a refused target")
			}
		})
	}
}

// TestSandboxExternalProxyAbsoluteFormFallback: a proxy that refuses CONNECT
// to a plain-HTTP port gets the request in absolute form for the checked IP,
// with Host kept as the name; HTTPS gets no fallback.
func TestSandboxExternalProxyAbsoluteFormFallback(t *testing.T) {
	px := &standInProxy{refuseConnect: true}
	pu, _ := url.Parse("http://user:secret@" + startStandInProxy(t, px))
	var lookups atomic.Int32
	pol := proxiedPolicy(t, &lookups)
	c := proxiedClient(pol, pu)

	if got := fetchBody(t, c, "http://rebind.test:8080/x?y=1"); got != "fallback" {
		t.Fatalf("body %q", got)
	}
	auth := egress.ProxyAuthorization(pu)
	want := []string{
		"CONNECT 127.0.0.2:8080 auth=" + auth,
		"GET http://127.0.0.2:8080/x?y=1 host=rebind.test:8080 auth=" + auth,
	}
	if got := px.seen(); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("proxy saw %q, want %q", got, want)
	}

	lookups.Store(0) // answer the approved address again
	if resp, err := c.Get("https://rebind.test:8443/"); err == nil {
		resp.Body.Close()
		t.Fatal("HTTPS went through the plain-HTTP fallback")
	}
	for _, l := range px.seen() {
		if strings.Contains(l, "rebind.test") && !strings.Contains(l, "host=") {
			t.Fatalf("the proxy was given the name: %q", l)
		}
	}
}

// TestSandboxExternalSOCKS5IsAskedForTheIP: a SOCKS5 proxy gets a CONNECT with
// the IPv4 address type for the checked address.
func TestSandboxExternalSOCKS5IsAskedForTheIP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type ask struct {
		atyp byte
		addr string
	}
	got := make(chan ask, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		methods := make([]byte, hdr[1])
		_, _ = io.ReadFull(c, methods)
		_, _ = c.Write([]byte{5, 0}) // no authentication
		req := make([]byte, 4)
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		var a ask
		a.atyp = req[3]
		switch req[3] {
		case 1:
			b := make([]byte, 4+2)
			_, _ = io.ReadFull(c, b)
			a.addr = net.JoinHostPort(netip.AddrFrom4([4]byte(b[:4])).String(), strconv.Itoa(int(binary.BigEndian.Uint16(b[4:]))))
		case 3:
			l := make([]byte, 1)
			_, _ = io.ReadFull(c, l)
			b := make([]byte, int(l[0])+2)
			_, _ = io.ReadFull(c, b)
			a.addr = string(b[:l[0]])
		}
		got <- a
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0}) // connection refused
	}()
	pu, _ := url.Parse("socks5://" + ln.Addr().String())
	var lookups atomic.Int32
	c := proxiedClient(proxiedPolicy(t, &lookups), pu)
	if resp, err := c.Get("https://rebind.test:8443/"); err == nil {
		resp.Body.Close()
	}
	select {
	case a := <-got:
		if a.atyp != 1 || a.addr != "127.0.0.2:8443" {
			t.Fatalf("SOCKS5 asked for atyp %d %q, want IPv4 127.0.0.2:8443", a.atyp, a.addr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the SOCKS5 proxy was never asked")
	}
}

// TestSandboxExternalProxyRefusesBeforeContact: out-of-scope and never-list
// targets are refused at the policy check; the proxy is never contacted.
func TestSandboxExternalProxyRefusesBeforeContact(t *testing.T) {
	px := &standInProxy{}
	pu, _ := url.Parse("http://" + startStandInProxy(t, px))
	var lookups atomic.Int32
	pol := proxiedPolicy(t, &lookups)
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.2")}, nil
	}
	pol.Never = []netip.Prefix{netip.MustParsePrefix("127.0.0.2/32")}
	c := proxiedClient(pol, pu)
	for _, u := range []string{"https://evil.test/", "http://evil.test/", "https://rebind.test/", "http://rebind.test/"} {
		if resp, err := c.Get(u); err == nil {
			resp.Body.Close()
			t.Fatalf("%s got HTTP %d", u, resp.StatusCode)
		} else if !strings.Contains(err.Error(), "egress denied") {
			t.Fatalf("%s: want an egress refusal, got %v", u, err)
		}
	}
	if n := px.accepts.Load(); n != 0 {
		t.Fatalf("the proxy was contacted %d time(s)", n)
	}
}

// TestExternalSandboxProxyExcludesRecordingProxy: the recording proxy keeps its
// header pin; every other proxy is external.
func TestExternalSandboxProxyExcludesRecordingProxy(t *testing.T) {
	egress.SetRecordingProxyAddr("127.0.0.1:18080")
	t.Cleanup(func() { egress.SetRecordingProxyAddr("") })
	if _, ext := ExternalSandboxProxy("http://127.0.0.1:18080"); ext {
		t.Fatal("the recording proxy was treated as external")
	}
	for _, p := range []string{"http://127.0.0.1:3128", "127.0.0.1:3128", "socks5://u:p@10.0.0.1:1080", "https://proxy.example"} {
		if _, ext := ExternalSandboxProxy(p); !ext {
			t.Fatalf("%s not treated as external", p)
		}
	}
	if _, ext := ExternalSandboxProxy(""); ext {
		t.Fatal("no proxy treated as external")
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
