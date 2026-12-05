package sandbox

import (
	"context"
	"net/netip"
	"testing"
)

// "*.x" covers subdomains of x only; a bare "x" covers the apex and every
// subdomain. Both forms may be listed together.
func TestScopeDomainWildcardIsSubdomainOnly(t *testing.T) {
	cases := []struct {
		entry, host string
		want        bool
	}{
		{"*.client.com", "client.com", false},
		{"*.client.com", "a.client.com", true},
		{"*.client.com", "x.y.client.com", true},
		{"*.client.com", "badclient.com", false},
		{"*.Client.COM.", "A.client.com.", true},
		{"client.com", "client.com", true},
		{"client.com", "a.client.com", true},
		{"client.com", "badclient.com", false},
		{".client.com", "client.com", true}, // legacy leading dot: the bare domain
		{"*.", "client.com", false},
	}
	for _, c := range cases {
		if got := ScopeDomainMatches(c.entry, c.host); got != c.want {
			t.Errorf("ScopeDomainMatches(%q, %q) = %v, want %v", c.entry, c.host, got, c.want)
		}
	}
	if got := NormalizeScopeDomain(" *.Client.com. "); got != "*.client.com" {
		t.Errorf("NormalizeScopeDomain = %q, want *.client.com", got)
	}
}

func TestEgressPolicyWildcardDeniesApex(t *testing.T) {
	res := func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	}
	wild, err := NewEgressPolicy("t", []string{"*.client.com"}, []string{"203.0.113.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	wild.Resolver = res
	if _, err := wild.ResolveAndCheck(context.Background(), "client.com"); err == nil {
		t.Error("*.client.com allowed the apex client.com")
	}
	if _, err := wild.ResolveAndCheck(context.Background(), "api.client.com"); err != nil {
		t.Errorf("*.client.com refused api.client.com: %v", err)
	}
	both, err := NewEgressPolicy("t", []string{"*.client.com", "client.com"}, []string{"203.0.113.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	both.Resolver = res
	for _, h := range []string{"client.com", "api.client.com"} {
		if _, err := both.ResolveAndCheck(context.Background(), h); err != nil {
			t.Errorf("bare plus wildcard refused %s: %v", h, err)
		}
	}
}
