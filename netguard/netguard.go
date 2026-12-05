// Package netguard holds the dial-time address policy shared by the outbound
// clients an operator configures by URL (notification channels, remote MCP
// servers). It is defence in depth, not a privilege boundary: a configured URL
// must not silently reach loopback, link-local or a cloud metadata service.
package netguard

import "net"

// Cloud metadata services outside link-local: Alibaba Cloud (100.100.100.200),
// the Azure WireServer (168.63.129.16) and the AWS IMDS IPv6 endpoint
// (fd00:ec2::254, a unique-local address).
var (
	metadataIPs = []net.IP{
		net.IPv4(100, 100, 100, 200),
		net.IPv4(168, 63, 129, 16),
		net.ParseIP("fd00:ec2::254"),
	}
	_, nat64Prefix, _ = net.ParseCIDR("64:ff9b::/96")
	// RFC 8215 local-use NAT64 prefix. The operator chooses where the IPv4
	// address sits inside it, so the whole prefix is refused.
	_, nat64LocalPrefix, _ = net.ParseCIDR("64:ff9b:1::/48")
)

// IsBlockedDialIP reports whether ip is an address an operator-configured
// outbound client must not dial by default: loopback, link-local (including
// 169.254.169.254), unspecified, multicast, the cloud metadata addresses above,
// and NAT64 forms of any of them. RFC1918 ranges are deliberately allowed:
// LAN relays and servers are normal deployments.
func IsBlockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	// IPv4-mapped IPv6 must be converted back or it bypasses the IPv4 checks.
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	} else if len(ip) == net.IPv6len && nat64Prefix.Contains(ip) {
		// Check the IPv4 address embedded in the RFC 6052 well-known prefix.
		return IsBlockedDialIP(net.IPv4(ip[12], ip[13], ip[14], ip[15]))
	}
	if nat64LocalPrefix.Contains(ip) {
		return true
	}
	for _, m := range metadataIPs {
		if ip.Equal(m) {
			return true
		}
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// DialAllowed applies the guard to one dialled IP. allowLocal is an operator
// opt-out for a service on the same host: it exempts loopback (127.0.0.0/8,
// ::1 and their IPv4-mapped forms) and nothing else, so metadata and
// link-local addresses stay refused.
func DialAllowed(ip net.IP, allowLocal bool) bool {
	if allowLocal && ip != nil && ip.IsLoopback() {
		return true
	}
	return !IsBlockedDialIP(ip)
}
