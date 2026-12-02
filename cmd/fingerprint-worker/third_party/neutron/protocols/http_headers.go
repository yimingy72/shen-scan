package protocols

import (
	"sort"
	"strings"
)

// HTTPHeaderBlock is the shared active/passive profile representation of parsed
// headers: preserve name/value case and repeated values, sort names, use CRLF.
// It excludes the status line. Only matcher flags may change case sensitivity.
func HTTPHeaderBlock(headers map[string][]string) string {
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out strings.Builder
	for _, key := range keys {
		for _, value := range headers[key] {
			out.WriteString(key + ": " + value + "\r\n")
		}
	}
	return out.String()
}
