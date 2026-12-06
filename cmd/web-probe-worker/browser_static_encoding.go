package main

import (
	"bytes"
	"mime"
	"strings"
	"unicode/utf8"

	"scanplatform/internal/webevidence"
)

const browserUTF8BOM = "\xef\xbb\xbf"

func staticUTF8Label(label string) bool {
	return strings.EqualFold(strings.Trim(label, " \t\r\n\f"), "utf-8")
}

// This is an optimization proof, not a content eligibility decision. In
// particular XML/XHTML must keep its native parser and ordinary settle window.
// Valid UTF-8 bytes alone do not establish Chrome's chosen decoding; require an
// explicit UTF-8 HTTP charset or BOM and never rely on a meta prescan guess.
func staticUTF8HTML(response webevidence.Response) bool {
	if response.Completeness != "full" || response.DecodedBytes != len(response.Body) || response.BodySHA256 != webevidence.SHA256(response.Body) || !utf8.Valid(response.Body) || bytes.IndexByte(response.Body, 0) >= 0 {
		return false
	}
	// UTF-16/32 and other binary BOMs fail UTF-8 validity or the NUL check.
	// UTF-7's ASCII BOM-like prefix needs an explicit conservative rejection.
	if bytes.HasPrefix(response.Body, []byte("+/v")) {
		return false
	}
	var contentType string
	fields := 0
	for name, values := range response.Headers {
		if strings.EqualFold(name, "Content-Type") {
			for _, value := range values {
				contentType = value
				fields++
			}
		}
	}
	if fields != 1 || strings.Contains(contentType, "*") {
		// Do not accept ambiguous duplicate fields or RFC 2231 charset* forms
		// that mime.ParseMediaType may decode differently from browser HTML.
		return false
	}
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType != "text/html" {
		return false
	}
	if label, declared := params["charset"]; declared {
		return staticUTF8Label(label)
	}
	return bytes.HasPrefix(response.Body, []byte(browserUTF8BOM))
}
