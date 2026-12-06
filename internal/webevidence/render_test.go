package webevidence

import (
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
