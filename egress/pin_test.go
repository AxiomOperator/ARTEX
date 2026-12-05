package egress

import (
	"net/netip"
	"net/url"
	"testing"
)

func TestPinSignVerify(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.7")
	v := SignPin("example.com:443", ip)
	if got, ok := VerifyPin("example.com:443", v); !ok || got != ip {
		t.Fatalf("own pin did not verify: %v %v", got, ok)
	}
	for name, tc := range map[string]struct{ target, value string }{
		"other target":  {"example.com:80", v},
		"other address": {"example.com:443", "203.0.113.8" + v[len("203.0.113.7"):]},
		"no mac":        {"example.com:443", "203.0.113.7"},
		"bad hex":       {"example.com:443", "203.0.113.7;zz"},
		"empty target":  {"", v},
		"zone":          {"example.com:443", "fe80::1%eth0;00"},
	} {
		if _, ok := VerifyPin(tc.target, tc.value); ok {
			t.Errorf("%s: verified", name)
		}
	}
	mapped := SignPin("h:1", netip.MustParseAddr("::ffff:10.0.0.1"))
	if got, ok := VerifyPin("h:1", mapped); !ok || got != netip.MustParseAddr("10.0.0.1") {
		t.Fatalf("mapped address must be signed unmapped: %v %v", got, ok)
	}
}

func TestPinTarget(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"Example.COM:443", ""}:    "example.com:443",
		{"example.com.", "80"}:     "example.com:80",
		{"[2001:db8::1]:8443", ""}: "[2001:db8::1]:8443",
		{"example.com", ""}:        "",
		{"", "80"}:                 "",
	} {
		if got := PinTarget(in[0], in[1]); got != want {
			t.Errorf("PinTarget(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
	u, _ := url.Parse("https://Example.com/x")
	if got := PinTargetOfURL(u); got != "example.com:443" {
		t.Errorf("PinTargetOfURL = %q", got)
	}
}

func TestRecordingProxyAddr(t *testing.T) {
	t.Cleanup(func() { SetRecordingProxyAddr("") })
	SetRecordingProxyAddr("http://127.0.0.1:8788")
	if !IsRecordingProxyAddr("127.0.0.1:8788") || IsRecordingProxyAddr("127.0.0.1:8789") || IsRecordingProxyAddr("10.0.0.1:8788") {
		t.Fatal("recording proxy address match is wrong")
	}
	SetRecordingProxyAddr("")
	if IsRecordingProxyAddr("127.0.0.1:8788") {
		t.Fatal("cleared address still matches")
	}
}
