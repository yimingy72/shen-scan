package webevidence

import (
	"fmt"
	"net/http"
	"testing"
)

func TestRenderSkipConservative(t *testing.T) {
	for _, tc := range []struct {
		status                      int
		media, body, complete, want string
	}{
		{200, "application/json", `{"ok":true}`, "full", "non-html-content-type"},
		{200, "text/plain", "ok", "full", "non-html-content-type"},
		{404, "text/html", "not found", "full", "plain-error-page"},
		{403, "text/html", "<script>challenge()</script>", "full", ""},
		{200, "text/html", "", "full", "empty-response"},
		{200, "text/html", "", "partial", ""},
		{302, "text/plain", "", "full", ""},
		{200, "", "<h1>unknown MIME HTML</h1>", "full", ""},
	} {
		r := Response{StatusCode: tc.status, Headers: http.Header{"Content-Type": {tc.media}}, Body: []byte(tc.body), DecodedBytes: len(tc.body), Completeness: tc.complete, BodySHA256: SHA256([]byte(tc.body))}
		if got := RenderSkipReason(r); got != tc.want {
			t.Fatalf("%+v got=%s", tc, got)
		}
	}
	if got := RenderSkipReason(Response{StatusCode: 200, Completeness: "full", Headers: http.Header{"Content-Type": {"text/html"}}}); got != "" {
		t.Fatal("missing body metadata was treated as proof of an empty response")
	}
}

func TestRenderSkipRefreshRemainsEligible(t *testing.T) {
	for _, name := range []string{"Refresh", "refresh", "rEfReSh"} {
		for _, tc := range []struct {
			status      int
			media, body string
		}{
			{200, "text/html", ""},
			{403, "text/html", "Forbidden"},
			{404, "text/html", "Not found"},
			{200, "text/plain", "plain content"},
			{200, "application/json", `{"ok":true}`},
		} {
			t.Run(fmt.Sprintf("%s/%d/%s", name, tc.status, tc.media), func(t *testing.T) {
				body := []byte(tc.body)
				r := Response{StatusCode: tc.status, Headers: http.Header{"Content-Type": {tc.media}, name: {"", " 0; url=/ready "}}, Body: body, DecodedBytes: len(body), Completeness: "full", BodySHA256: SHA256(body)}
				if reason := RenderSkipReason(r); reason != "" {
					t.Fatalf("Refresh navigation was skipped: %s", reason)
				}
			})
		}
	}
	for _, values := range [][]string{nil, {""}, {" \t"}} {
		r := Response{StatusCode: 200, Headers: http.Header{"Refresh": values}, Completeness: "full", BodySHA256: SHA256(nil)}
		if reason := RenderSkipReason(r); reason != "empty-response" {
			t.Fatalf("empty Refresh changed the proven empty-response skip: %q", reason)
		}
	}
}
