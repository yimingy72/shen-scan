package webevidence

import (
	"net/url"
	"testing"
)

func TestBrowserFixedHTTPSUpgradePolicy(t *testing.T) {
	for _, tc := range []struct {
		from, to string
		allowed  bool
	}{
		{"http://fixture.test:80/", "https://FIXTURE.test/", true},
		{"http://fixture.test:8080/", "https://fixture.test:8080/", true},
		{"https://fixture.test/", "https://fixture.test:443/path", true},
		{"http://[::1]/", "https://[::1]/", true},
		{"http://fixture.test/", "https://fixture.test:8443/", false},
		{"https://fixture.test/", "http://fixture.test/", false},
		{"http://fixture.test/", "https://login.other.example/", false},
		{"http://127.0.0.1/", "https://127.0.0.2/", false},
		{"http://fixture.test/", "https://fixture.test.evil.example/", false},
		{"http://fixture.test/", "https://user@fixture.test/", false},
		{"http://fixture.test/", "https://fixture.test:0/", false},
		{"http://fixture.test/", "https://fixture.test:65536/", false},
	} {
		t.Run(tc.from+"->"+tc.to, func(t *testing.T) {
			a, _ := url.Parse(tc.from)
			b, _ := url.Parse(tc.to)
			if got := BrowserURLAllowed(a, b); got != tc.allowed {
				t.Fatalf("allowed=%v want=%v", got, tc.allowed)
			}
		})
	}
}
