package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

// A broad scope CIDR must not open loopback, the unspecified address or cloud
// metadata, on any backend (the Kubernetes backend used to be the only one
// with a never-list).
func TestBroadScopeDoesNotOpenReservedRanges(t *testing.T) {
	ctx := context.Background()
	p, err := NewEgressPolicy("t", nil, []string{"0.0.0.0/0", "::/0", "169.0.0.0/8", "127.0.0.0/7"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{
		"127.0.0.1", "0.0.0.0", "169.254.169.254", "168.63.129.16", "100.100.100.200",
		"[::1]", "[::]", "[fd00:ec2::254]", "[fe80::1]", "[64:ff9b::a9fe:a9fe]", "[::ffff:169.254.169.254]",
	} {
		if err := p.CheckURL(ctx, "http://"+host+"/"); err == nil {
			t.Errorf("broad scope opened reserved address %s", host)
		}
	}
	// Ordinary addresses inside the broad scope stay reachable.
	for _, host := range []string{"93.184.216.34", "10.1.2.3", "[2001:db8::1]"} {
		if err := p.CheckURL(ctx, "http://"+host+"/"); err != nil {
			t.Errorf("broad scope should allow %s: %v", host, err)
		}
	}
}

// An explicit entry inside a reserved range is an operator's deliberate choice
// and is honoured (local lab services, tests).
func TestExplicitReservedScopeIsHonoured(t *testing.T) {
	ctx := context.Background()
	p, err := NewEgressPolicy("t", nil, []string{"127.0.0.1/32", "169.254.169.254"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"127.0.0.1", "169.254.169.254"} {
		if err := p.CheckURL(ctx, "http://"+host+"/"); err != nil {
			t.Errorf("explicit scope %s denied: %v", host, err)
		}
	}
	if err := p.CheckURL(ctx, "http://127.0.0.2/"); err == nil {
		t.Error("127.0.0.2 is outside the explicit /32 and must stay denied")
	}
}

// Never stays absolute: even an exact scope entry cannot open it.
func TestNeverBeatsExplicitScope(t *testing.T) {
	p, err := NewEgressPolicy("t", nil, []string{"172.20.0.5/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Never = append(p.Never, netip.MustParsePrefix("172.20.0.0/16"))
	if err := p.CheckURL(context.Background(), "http://172.20.0.5/"); err == nil {
		t.Fatal("Never prefix must win over an explicit scope entry")
	}
}

// The Docker backend passes ARTEX's own networks (egress-net, the runner's
// Compose project) and every bridge gateway to the proxy as never-CIDRs, so a
// broad private scope cannot pivot to other tasks' proxies, PostgreSQL or the host.
func TestDockerNeverCIDRsDiscoversArtexNetworks(t *testing.T) {
	host, err := os.Hostname()
	if err != nil {
		t.Skip("no hostname")
	}
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /containers/" + host + "/json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Config":          map[string]any{"Labels": map[string]string{composeProjectLabel: "artex"}},
				"NetworkSettings": map[string]any{"Networks": map[string]any{"artex_runner-net": map[string]any{}}},
			})
		case "GET /networks":
			ipam := func(subnet, gw string) map[string]any {
				return map[string]any{"Config": []map[string]string{{"Subnet": subnet, "Gateway": gw}}}
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"Name": "egress-net", "Driver": "bridge", "IPAM": ipam("172.30.0.0/16", "172.30.0.1")},
				{"Name": "artex_runner-net", "Driver": "bridge", "IPAM": ipam("172.31.0.0/16", "")},
				{"Name": "artex_default", "Driver": "bridge", "Labels": map[string]string{composeProjectLabel: "artex"}, "IPAM": ipam("172.29.0.0/16", "172.29.0.1")},
				{"Name": "lab", "Driver": "bridge", "IPAM": ipam("10.50.0.0/24", "10.50.0.1")},
				{"Name": "host", "Driver": "host", "IPAM": map[string]any{"Config": []any{}}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)
	b := NewDockerBackend(DockerConfig{NeverCIDRs: []string{"192.0.2.7"}})
	tr := b.http.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(tr.CloseIdleConnections)

	got := b.neverCIDRs(context.Background())
	for _, want := range []string{"192.0.2.7/32", "172.30.0.0/16", "172.31.0.0/16", "172.29.0.0/16", "172.31.0.1/32", "10.50.0.1/32"} {
		if !slices.Contains(got, want) {
			t.Errorf("never list %v missing %s", got, want)
		}
	}
	// A third-party network is not ARTEX's: only its host gateway is blocked.
	if slices.Contains(got, "10.50.0.0/24") {
		t.Errorf("unrelated network subnet must stay scopeable: %v", got)
	}
}

func TestRunnerServerRefusesShortToken(t *testing.T) {
	// 24 alphanumerics is what install.sh generated before it moved to 64 hex.
	for _, tok := range []string{"", "   ", "abc", "0123456789abcdef", "abcdefghijklmnopqrstuvwx", strings.Repeat("a", MinRunnerTokenLen-1)} {
		if _, err := NewRunnerServer(tok, "v", newFakeBackend()); err == nil {
			t.Errorf("token %q accepted", tok)
		}
	}
	if _, err := NewRunnerServer(strings.Repeat("a", MinRunnerTokenLen), "v", newFakeBackend()); err != nil {
		t.Errorf("%d-byte token refused: %v", MinRunnerTokenLen, err)
	}
}
