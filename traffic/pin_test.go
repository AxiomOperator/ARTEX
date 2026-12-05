package traffic

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/AxiomOperator/ARTEX/egress"
)

// rebindPair starts a "good" server on 127.0.0.2 (the address a policy check
// approved) and a "rebound" server on 127.0.0.1 and [::1] at the same port:
// what the proxy's own lookup of "localhost" answers. A pinned request must
// reach the good server or fail, and the rebound one must see nothing.
func rebindPair(t *testing.T, tlsServer bool) (port string, good, rebound *atomic.Int32) {
	t.Helper()
	good, rebound = new(atomic.Int32), new(atomic.Int32)
	gl, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 not available: %v", err)
	}
	_, port, _ = net.SplitHostPort(gl.Addr().String())
	start := func(ln net.Listener, hits *atomic.Int32, body string) {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = io.WriteString(w, body)
		}))
		srv.Listener.Close()
		srv.Listener = ln
		if tlsServer {
			srv.StartTLS()
		} else {
			srv.Start()
		}
		t.Cleanup(srv.Close)
	}
	start(gl, good, "good")
	for _, a := range []string{"127.0.0.1:" + port, "[::1]:" + port} {
		if ln, err := net.Listen("tcp", a); err == nil {
			start(ln, rebound, "rebound")
		}
	}
	return port, good, rebound
}

func TestPinnedConnectDialsThePinnedAddress(t *testing.T) {
	port, good, rebound := rebindPair(t, true)
	tr, _, proxyURL := startProxy(t)
	target := "localhost:" + port
	// Control: unpinned, the proxy's own lookup lands on the rebound server.
	if resp, err := proxyClient(t, tr, proxyURL).Get("https://" + target + "/"); err == nil {
		resp.Body.Close()
	}
	if rebound.Load() == 0 {
		t.Skip("localhost does not resolve to the rebound listener here")
	}
	rebound.Store(0)
	client := proxyClient(t, tr, proxyURL)
	client.Transport.(*http.Transport).ProxyConnectHeader = http.Header{
		egress.PinHeader: {egress.SignPin(target, netip.MustParseAddr("127.0.0.2"))},
	}
	resp, err := client.Get("https://" + target + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "good" || good.Load() != 1 || rebound.Load() != 0 {
		t.Fatalf("body %q, good %d, rebound %d: the pinned CONNECT must reach only the pinned address", body, good.Load(), rebound.Load())
	}
}

func TestPinnedPlainHTTPNeverReachesAnotherAddress(t *testing.T) {
	port, good, rebound := rebindPair(t, false)
	tr, _, proxyURL := startProxy(t)
	client := proxyClient(t, tr, proxyURL)
	client.Transport.(*http.Transport).DisableKeepAlives = true
	target := "localhost:" + port
	req, _ := http.NewRequest(http.MethodGet, "http://"+target+"/", nil)
	req.Header.Set(egress.PinHeader, egress.SignPin(target, netip.MustParseAddr("127.0.0.2")))
	resp, err := client.Do(req)
	if err == nil {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK && string(body) != "good" {
			t.Fatalf("pinned plain request answered %q", body)
		}
	}
	if rebound.Load() != 0 {
		t.Fatalf("the rebound address received %d request(s)", rebound.Load())
	}
	_ = good // the plain path may fail closed instead of reaching the pin
}

func TestInvalidPlainPinIsRefused(t *testing.T) {
	port, _, rebound := rebindPair(t, false)
	tr, _, proxyURL := startProxy(t)
	client := proxyClient(t, tr, proxyURL)
	target := "localhost:" + port
	for name, val := range map[string]string{
		"forged":       "127.0.0.2;" + strings.Repeat("00", 32),
		"other target": egress.SignPin("example.com:80", netip.MustParseAddr("127.0.0.2")),
		"malformed":    "not-a-pin",
	} {
		req, _ := http.NewRequest(http.MethodGet, "http://"+target+"/", nil)
		req.Header.Set(egress.PinHeader, val)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: status %d, want 403", name, resp.StatusCode)
		}
	}
	if rebound.Load() != 0 {
		t.Fatalf("a refused pin reached the target %d time(s)", rebound.Load())
	}
}

// TestPinHeaderNeverReachesTarget: the proxy strips the header before it
// forwards an unpinned request too.
func TestPinHeaderNeverReachesTarget(t *testing.T) {
	var seen atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Header.Get(egress.PinHeader))
	}))
	defer srv.Close()
	u := srv.Listener.Addr().(*net.TCPAddr)
	tr, _, proxyURL := startProxy(t)
	client := proxyClient(t, tr, proxyURL)
	target := "127.0.0.1:" + strconv.Itoa(u.Port)
	req, _ := http.NewRequest(http.MethodGet, "http://"+target+"/", nil)
	req.Header.Set(egress.PinHeader, egress.SignPin(target, netip.MustParseAddr("127.0.0.1")))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || seen.Load() != "" {
		t.Fatalf("status %d, target saw pin header %q", resp.StatusCode, seen.Load())
	}
}
