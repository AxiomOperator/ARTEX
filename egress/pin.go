package egress

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
)

// Egress pins carry an address the panel checked against a task's sandbox
// egress policy to ARTEX's own recording proxy, so the proxy connects to that
// address instead of resolving the name again (a short-TTL name could answer an
// in-scope address to the check and an internal one to the proxy).
//
// The pin travels as a request header (PinHeader) on the CONNECT, or on a
// plain-HTTP request in absolute form, and the proxy strips it before anything
// is forwarded or recorded. Its value is "<ip>;<hex HMAC-SHA256>" over the
// target "host:port" and the ip, keyed by pinKey: a random key drawn once per
// process and never written anywhere (not to the environment, not to disk). The
// panel and the recording proxy run in the same process, so only the panel can
// sign a pin. A command the agent runs (Bash through the recording proxy, a
// custom tool header) can copy the header name but cannot produce a valid
// value; the proxy ignores or refuses an invalid one, so a forged pin never
// points a connection at an address the request could not reach without it.
// A valid pin only ever narrows a connection to an address the panel's policy
// check already approved for that exact target.

// PinHeader is the request header that carries an egress pin.
const PinHeader = "X-Artex-Egress-Pin"

var pinKey = func() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic("egress: cannot draw the pin key: " + err.Error())
	}
	return k
}()

// PinTarget normalizes a proxy request target to "host:port" with a lower-case
// host and no brackets beyond those JoinHostPort adds. defaultPort applies when
// target has none. It returns "" for a target it cannot parse.
func PinTarget(target, defaultPort string) string {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host, port = target, defaultPort
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if host == "" || port == "" {
		return ""
	}
	return net.JoinHostPort(host, port)
}

// PinTargetOfURL is PinTarget for an absolute http(s) URL.
func PinTargetOfURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	def := "80"
	if strings.EqualFold(u.Scheme, "https") {
		def = "443"
	}
	return PinTarget(u.Host, def)
}

func pinMAC(target string, ip netip.Addr) []byte {
	m := hmac.New(sha256.New, pinKey)
	m.Write([]byte(target))
	m.Write([]byte{0})
	m.Write([]byte(ip.String()))
	return m.Sum(nil)
}

// SignPin returns the PinHeader value that pins target ("host:port", see
// PinTarget) to ip.
func SignPin(target string, ip netip.Addr) string {
	ip = ip.Unmap()
	return ip.String() + ";" + hex.EncodeToString(pinMAC(target, ip))
}

// VerifyPin checks a PinHeader value for target and returns the pinned
// address. ok is false for a malformed value, a value signed for another target
// or address, or one this process did not sign.
func VerifyPin(target, value string) (netip.Addr, bool) {
	ipStr, macHex, found := strings.Cut(strings.TrimSpace(value), ";")
	if !found || target == "" {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(ipStr)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	got, err := hex.DecodeString(macHex)
	if err != nil {
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	if !hmac.Equal(got, pinMAC(target, ip)) {
		return netip.Addr{}, false
	}
	return ip, true
}

var recordingProxyAddr atomic.Pointer[string]

// SetRecordingProxyAddr registers the "host:port" (or proxy URL) the
// recording proxy of this process listens on; "" clears it.
func SetRecordingProxyAddr(addr string) {
	if u, err := url.Parse(addr); err == nil && u.Host != "" {
		addr = u.Host
	}
	addr = PinTarget(addr, "")
	recordingProxyAddr.Store(&addr)
}

// IsRecordingProxyAddr reports whether addr ("host:port", as a dialer receives
// it) is this process's recording proxy, which honours egress pins.
func IsRecordingProxyAddr(addr string) bool {
	p := recordingProxyAddr.Load()
	if p == nil || *p == "" {
		return false
	}
	return PinTarget(addr, "") == *p
}
