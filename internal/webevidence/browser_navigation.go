package webevidence

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

// BrowserURLAllowed authorizes only the fixed host's original origin or an
// HTTP->HTTPS upgrade at the same port (or 80->443). ConnectIP is independently
// validated and pinned by the Agent/dialer. Callers also keep a monotonic HTTPS
// lock: this static predicate alone must never authorize a later downgrade.
func BrowserURLAllowed(base, next *url.URL) bool {
	if base == nil || next == nil {
		return false
	}
	host := func(u *url.URL) string {
		name := strings.ToLower(u.Hostname())
		if ip := net.ParseIP(name); ip != nil {
			return ip.String()
		}
		return name
	}
	port := func(u *url.URL) int {
		if u.Port() == "" {
			if u.Scheme == "https" {
				return 443
			}
			return 80
		}
		n, _ := strconv.Atoi(u.Port())
		return n
	}
	for _, u := range []*url.URL{base, next} {
		if u.User != nil || u.Opaque != "" || (u.Scheme != "http" && u.Scheme != "https") || port(u) < 1 || port(u) > 65535 {
			return false
		}
	}
	name := host(base)
	if name == "" || name != host(next) {
		return false
	}
	return base.Scheme == next.Scheme && port(base) == port(next) || base.Scheme == "http" && next.Scheme == "https" &&
		(port(base) == port(next) || port(base) == 80 && port(next) == 443)
}
