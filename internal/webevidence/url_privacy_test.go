package webevidence

import (
	"net/url"
	"strings"
	"testing"
)

func TestDocumentURLPrivacy(t *testing.T) {
	for _, fragment := range []string{"actual-fragment", "/captured?access_token=secret-value&tab=ready", "id_token=secret-value&state=ready"} {
		raw := "https://user:password@fixture.test/captured?api_key=secret-value&tab=ready#" + fragment
		got := RedactURL(raw)
		u, err := url.Parse(got)
		if err != nil || u.User != nil || strings.Contains(got, "secret-value") || u.Query().Get("api_key") != "[REDACTED]" || u.Query().Get("tab") != "ready" {
			t.Fatal("unsafe URL provenance", got, err)
		}
		if fragment == "actual-fragment" && u.Fragment != fragment {
			t.Fatal("document fragment lost", got)
		}
		if RedactURL(got) != got {
			t.Fatal("redaction is not idempotent", got)
		}
	}
}
