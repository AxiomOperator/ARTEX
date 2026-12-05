package traffic

import (
	"bufio"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"

	"github.com/AxiomOperator/ARTEX/egress"
)

// upstreamLog is a stand-in global upstream proxy: it records the request line
// of every request it is sent (a CONNECT authority, or an absolute-form URI) and
// refuses it, so nothing goes further.
type upstreamLog struct {
	mu    sync.Mutex
	lines []string
}

func (u *upstreamLog) seen() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.lines...)
}

func startUpstreamLog(t *testing.T) (*upstreamLog, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	u := &upstreamLog{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					return
				}
				line := req.Method + " " + req.RequestURI
				u.mu.Lock()
				u.lines = append(u.lines, line)
				u.mu.Unlock()
				_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			}(c)
		}
	}()
	return u, "http://" + ln.Addr().String()
}

// TestPinnedPlainHTTPThroughUpstreamIsRefused: with a global upstream proxy, a
// pinned plain-HTTP request is refused with 403 before the upstream is asked
// for anything, since go-mitmproxy would hand the upstream the name.
func TestPinnedPlainHTTPThroughUpstreamIsRefused(t *testing.T) {
	up, upURL := startUpstreamLog(t)
	tr, _, proxyURL := startProxy(t)
	if err := tr.SetUpstreamProxy(upURL); err != nil {
		t.Fatal(err)
	}
	client := proxyClient(t, tr, proxyURL)
	client.Transport.(*http.Transport).DisableKeepAlives = true
	target := "rebind.example:80"
	req, _ := http.NewRequest(http.MethodGet, "http://"+target+"/", nil)
	req.Header.Set(egress.PinHeader, egress.SignPin(target, netip.MustParseAddr("192.0.2.10")))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, want 403", resp.StatusCode)
	}
	if got := up.seen(); len(got) != 0 {
		t.Fatalf("the upstream proxy was contacted: %q", got)
	}
}

// TestPinnedConnectThroughUpstreamAsksForTheIP: a pinned CONNECT through the
// global upstream proxy asks the upstream for the pinned IP, never the name.
func TestPinnedConnectThroughUpstreamAsksForTheIP(t *testing.T) {
	up, upURL := startUpstreamLog(t)
	tr, _, proxyURL := startProxy(t)
	if err := tr.SetUpstreamProxy(upURL); err != nil {
		t.Fatal(err)
	}
	client := proxyClient(t, tr, proxyURL)
	target := "rebind.example:443"
	client.Transport.(*http.Transport).ProxyConnectHeader = http.Header{
		egress.PinHeader: {egress.SignPin(target, netip.MustParseAddr("192.0.2.10"))},
	}
	if resp, err := client.Get("https://" + target + "/"); err == nil {
		resp.Body.Close()
	}
	got := up.seen()
	if len(got) == 0 {
		t.Fatal("the upstream proxy was never asked for the tunnel")
	}
	for _, l := range got {
		if l != "CONNECT 192.0.2.10:443" {
			t.Fatalf("upstream was asked %q, want only CONNECT 192.0.2.10:443", l)
		}
	}
}
