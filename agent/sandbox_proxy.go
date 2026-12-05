package agent

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"errors"
	"github.com/AxiomOperator/ARTEX/egress"
	"github.com/AxiomOperator/ARTEX/sandbox"
	"golang.org/x/net/http/httpproxy"
)

// ExternalSandboxProxy parses proxy and reports whether it is a proxy other
// than ARTEX's own recording proxy (the global proxy while capture is off, or a
// custom tool's own proxy). In ARTEX_SANDBOX=required mode such a proxy must not
// be handed a target name: it would resolve the name again after the task's
// egress policy checked it. SandboxProxiedDialContext tunnels through it to the
// checked address instead. The recording proxy is pinned by header
// (sandbox_pin.go) and is not external.
func ExternalSandboxProxy(proxy string) (*url.URL, bool) {
	proxy = strings.TrimSpace(proxy)
	if proxy == "" {
		return nil, false
	}
	if !strings.Contains(proxy, "://") {
		proxy = "http://" + proxy
	}
	pu, err := url.Parse(proxy)
	if err != nil || pu.Host == "" {
		return nil, false
	}
	switch strings.ToLower(pu.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, false
	}
	if egress.IsRecordingProxyAddr(egress.ProxyHostPort(pu)) {
		return nil, false
	}
	return pu, true
}

// SandboxProxiedDialContext is the sandbox dialer for a panel request sent
// through the external proxy pu. The transport using it must have no Proxy of
// its own: it dials the target address (name:port) as if it were direct, so TLS
// keeps the name as its server name and plain HTTP is written in origin form
// with Host set to the name. For each connection the dialer:
//
//  1. checks the target host against the task's egress policy, resolving it
//     once (ResolveAndCheck: scope, never and reserved lists); a refusal fails
//     the dial before the proxy is contacted;
//  2. connects to the proxy, a hop checked like any other sandbox dial;
//  3. asks the proxy for a tunnel to the checked IP and port (HTTP CONNECT
//     ip:port, or SOCKS5 with the IP address type), never for the name.
//
// An HTTP proxy that refuses CONNECT to the port with 403/405 (Squid only allows
// CONNECT to TLS ports by default) gets plain HTTP in absolute form aimed at the
// same IP instead (egress.AbsFormConn); HTTPS then fails. No path sends the name.
func SandboxProxiedDialContext(label string, policyFn func(context.Context) *sandbox.EgressPolicy, pu *url.URL,
	baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	proxyHop := sandboxScopeDialContextDynamic(label, policyFn, baseDial)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		var policy *sandbox.EgressPolicy
		if policyFn != nil {
			policy = policyFn(ctx)
		}
		if policy == nil {
			return nil, fmt.Errorf("sandbox %s blocked: missing task egress policy", label)
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("sandbox %s blocked invalid target %q: %w", label, addr, err)
		}
		if port, err := strconv.Atoi(portStr); err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("sandbox %s blocked invalid port %q", label, portStr)
		}
		ip, err := policy.ResolveAndCheck(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("sandbox %s blocked: %w", label, err)
		}
		conn, err := egress.DialPinnedViaProxy(ctx, pu, net.JoinHostPort(ip.String(), portStr), proxyHop)
		if err != nil {
			return nil, fmt.Errorf("sandbox %s via proxy: %w", label, err)
		}
		return conn, nil
	}
}

// panelEnvProxySet reports whether the panel process has an HTTP(S)_PROXY
// environment variable that Go's default transport would apply to a request.
func panelEnvProxySet() bool {
	cfg := httpproxy.FromEnvironment()
	return strings.TrimSpace(cfg.HTTPProxy) != "" || strings.TrimSpace(cfg.HTTPSProxy) != ""
}

// errEnvProxySandbox explains the refusal of refuseEnvProxyDial.
var errEnvProxySandbox = errors.New("sandbox WebFetch blocked: HTTP_PROXY/HTTPS_PROXY is set in the panel environment, and a proxy taken from the environment would resolve the target name again after the egress check (ARTEX_SANDBOX=required); set the proxy in ARTEX's settings instead, where requests through it are pinned to the checked address, or unset the variable")

// refuseEnvProxyDial is the WebFetch dialer while an environment proxy is set.
func refuseEnvProxyDial(context.Context, string, string) (net.Conn, error) {
	return nil, errEnvProxySandbox
}
