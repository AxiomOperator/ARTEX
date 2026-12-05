package agent

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AxiomOperator/ARTEX/egress"
	"github.com/AxiomOperator/ARTEX/sandbox"
	"github.com/AxiomOperator/ARTEX/traffic"
)

// rebindingResolver answers first, then second for every later lookup, and
// counts the lookups: a short-TTL name that rebinds after the first answer.
func rebindingResolver(first, second string, n *atomic.Int32) func(context.Context, string) ([]netip.Addr, error) {
	return func(context.Context, string) ([]netip.Addr, error) {
		if n.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr(first)}, nil
		}
		return []netip.Addr{netip.MustParseAddr(second)}, nil
	}
}

// TestSandboxRecordingProxyPinsTheCheckedAddress runs a real recording proxy:
// a proxied HTTPS fetch of a rebinding name reaches the address the policy
// check approved, with one lookup in all (the proxy never resolves the name:
// rebind.test does not even exist in DNS), and a later fetch whose lookup now
// answers an internal address is refused before anything reaches the proxy.
func TestSandboxRecordingProxyPinsTheCheckedAddress(t *testing.T) {
	gl, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 not available: %v", err)
	}
	var good, rebound atomic.Int32
	serve := func(ln net.Listener, hits *atomic.Int32, body string) {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = io.WriteString(w, body)
		}))
		srv.Listener.Close()
		srv.Listener = ln
		srv.StartTLS()
		t.Cleanup(srv.Close)
	}
	serve(gl, &good, "good")
	_, port, _ := net.SplitHostPort(gl.Addr().String())
	if ln, err := net.Listen("tcp", "127.0.0.1:"+port); err == nil {
		serve(ln, &rebound, "rebound")
	}

	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	paddr := pl.Addr().String()
	pl.Close()
	tr, err := traffic.Open(t.TempDir(), paddr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tr.Start() }()
	t.Cleanup(func() { _ = tr.Close(); egress.SetRecordingProxyAddr("") })
	for deadline := time.Now().Add(5 * time.Second); ; {
		if c, err := net.Dial("tcp", paddr); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("recording proxy did not listen")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !egress.IsRecordingProxyAddr(paddr) {
		t.Fatalf("Start did not register %s as the recording proxy", paddr)
	}

	var lookups atomic.Int32
	pol, err := sandbox.NewEgressPolicy("pin", []string{"rebind.test"}, []string{"127.0.0.2/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = rebindingResolver("127.0.0.2", "127.0.0.1", &lookups)

	pem, err := os.ReadFile(tr.CACertPath())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	proxyURL, _ := url.Parse("http://" + paddr)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		DialContext:       SandboxScopeDialContext("WebFetch", pol, nil),
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{RootCAs: pool},
	}}

	resp, err := client.Get("https://rebind.test:" + port + "/")
	if err != nil {
		t.Fatalf("pinned fetch: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "good" || lookups.Load() != 1 {
		t.Fatalf("body %q after %d lookup(s): want the checked address, looked up once", body, lookups.Load())
	}

	// The name now answers an internal address: refused at the check.
	if resp, err := client.Get("https://rebind.test:" + port + "/"); err == nil {
		resp.Body.Close()
		t.Fatalf("a fetch whose lookup answers 127.0.0.1 got HTTP %d", resp.StatusCode)
	} else if !strings.Contains(err.Error(), "egress denied") {
		t.Fatalf("want an egress refusal, got %v", err)
	}
	if rebound.Load() != 0 || good.Load() != 1 {
		t.Fatalf("good %d, rebound %d", good.Load(), rebound.Load())
	}
}

// TestPinConnRewritesOnlyProxyHeads checks the head rewriting directly.
func TestPinConnRewritesOnlyProxyHeads(t *testing.T) {
	pol, err := sandbox.NewEgressPolicy("pin", []string{"ok.test"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Int32
	pol.Resolver = rebindingResolver("203.0.113.7", "10.0.0.1", &n)

	cases := []struct {
		name, head, target string
		ok                 bool
	}{
		{"connect", "CONNECT ok.test:443 HTTP/1.1\r\nHost: ok.test:443\r\n" + egress.PinHeader + ": forged\r\n\r\n", "ok.test:443", true},
		{"absolute http", "GET http://OK.test/x HTTP/1.1\r\nHost: ok.test\r\n\r\nbody", "ok.test:80", true},
		{"origin form", "GET /x HTTP/1.1\r\nHost: ok.test\r\n\r\n", "", false},
		{"out of scope", "CONNECT evil.test:443 HTTP/1.1\r\nHost: evil.test:443\r\n\r\n", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n.Store(0)
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			pc := newPinConn(context.Background(), a, pol, "WebFetch")
			got := make(chan string, 1)
			go func() {
				r := bufio.NewReader(b)
				var sb strings.Builder
				for {
					line, err := r.ReadString('\n')
					sb.WriteString(line)
					if err != nil || line == "\r\n" {
						break
					}
				}
				got <- sb.String()
			}()
			// Write the head in two pieces: the check must wait for its end.
			mid := len(tc.head) / 2
			_, err1 := pc.Write([]byte(tc.head[:mid]))
			_, err2 := pc.Write([]byte(tc.head[mid:]))
			if !tc.ok {
				if err1 == nil && err2 == nil {
					t.Fatal("write succeeded")
				}
				return
			}
			if err1 != nil || err2 != nil {
				t.Fatalf("write: %v %v", err1, err2)
			}
			head := <-got
			if strings.Count(head, egress.PinHeader) != 1 {
				t.Fatalf("want exactly one pin header:\n%s", head)
			}
			for _, l := range strings.Split(head, "\r\n") {
				if v, ok := strings.CutPrefix(l, egress.PinHeader+": "); ok {
					ip, ok := egress.VerifyPin(tc.target, v)
					if !ok || ip != netip.MustParseAddr("203.0.113.7") {
						t.Fatalf("pin %q does not verify for %s as 203.0.113.7", v, tc.target)
					}
				}
			}
		})
	}
}
