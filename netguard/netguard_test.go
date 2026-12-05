package netguard

import (
	"net"
	"testing"
)

func TestIsBlockedDialIP(t *testing.T) {
	blocked := []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "169.254.169.254", "0.0.0.0", "::",
		"224.0.0.1", "100.100.100.200", "168.63.129.16", "fd00:ec2::254",
		"64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1", "64:ff9b:1::1", "fe80::1"}
	for _, s := range blocked {
		if !IsBlockedDialIP(net.ParseIP(s)) {
			t.Errorf("%s should be blocked", s)
		}
	}
	allowed := []string{"10.0.0.5", "192.168.1.1", "172.16.0.1", "8.8.8.8", "2001:4860::8888", "64:ff9b::808:808"}
	for _, s := range allowed {
		if IsBlockedDialIP(net.ParseIP(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
	if !IsBlockedDialIP(nil) {
		t.Error("nil must be blocked")
	}
}

func TestDialAllowedLocalOptOutIsLoopbackOnly(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1"} {
		if !DialAllowed(net.ParseIP(s), true) {
			t.Errorf("%s should be allowed with the local opt-out", s)
		}
		if DialAllowed(net.ParseIP(s), false) {
			t.Errorf("%s should be refused without the opt-out", s)
		}
	}
	for _, s := range []string{"169.254.169.254", "100.100.100.200", "168.63.129.16", "fd00:ec2::254", "64:ff9b::a9fe:a9fe"} {
		if DialAllowed(net.ParseIP(s), true) {
			t.Errorf("%s must stay refused with the local opt-out", s)
		}
	}
}
