package agent

import "net/netip"

var documentationPrefixes = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("3fff::/20"),
}

func documentationAddress(ip netip.Addr) bool {
	for _, prefix := range documentationPrefixes {
		if prefix.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}
