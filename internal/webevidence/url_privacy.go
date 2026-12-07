package webevidence

import (
	"net/url"
	"strings"
)

// SecretKey is shared with result-summary exports. URL provenance never needs
// credentials; ordinary routing queries and fragments remain useful evidence.
func SecretKey(key string) bool {
	key = strings.ReplaceAll(strings.ToLower(key), "-", "_")
	return strings.Contains(key, "token") || strings.Contains(key, "secret") || strings.Contains(key, "password") || strings.Contains(key, "api_key") || strings.Contains(key, "apikey") || strings.Contains(key, "access_key") || key == "authorization" || key == "cookie" || key == "set_cookie"
}

func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	u.User = nil
	redactQuery := func(raw string) string {
		q, err := url.ParseQuery(raw)
		if err != nil {
			return "" // malformed query is not safe provenance
		}
		changed := false
		for name := range q {
			if SecretKey(name) {
				q.Set(name, "[REDACTED]")
				changed = true
			}
		}
		if changed {
			return q.Encode()
		}
		return raw
	}
	u.RawQuery = redactQuery(u.RawQuery)
	// Fragments can be SPA routes or OAuth-style parameter lists. Retain a
	// plain document marker, but apply the same key policy to either form.
	if route, query, ok := strings.Cut(u.Fragment, "?"); ok {
		u.Fragment = route + "?" + redactQuery(query)
		u.RawFragment = ""
	} else if strings.Contains(u.Fragment, "=") {
		u.Fragment = redactQuery(u.Fragment)
		u.RawFragment = ""
	}
	return u.String()
}
