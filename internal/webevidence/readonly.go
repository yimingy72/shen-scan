package webevidence

import (
	"net/http"
	"strings"
)

// ReadOnlyResponse rejects response state and explicit cache prohibitions even
// when the original request carried no Cookie/Authorization. The transport must
// additionally prove method, request headers, full body and execution identity.
func ReadOnlyResponse(h http.Header) bool {
	for name, values := range h {
		switch http.CanonicalHeaderKey(name) {
		case "Set-Cookie":
			if len(values) != 0 {
				return false
			}
		case "Vary":
			for _, value := range values {
				for _, field := range strings.Split(value, ",") {
					if strings.TrimSpace(field) == "*" {
						return false
					}
				}
			}
		case "Cache-Control":
			for _, value := range values {
				for _, directive := range strings.Split(strings.ToLower(value), ",") {
					switch strings.TrimSpace(strings.SplitN(directive, "=", 2)[0]) {
					case "no-store", "private", "no-cache":
						return false
					}
				}
			}
		}
	}
	return true
}
