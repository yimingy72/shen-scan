package control

import (
	"net/http"
	"net/url"
	"testing"

	"scanplatform/internal/webevidence"
)

func TestBrowserHTTPSUpgradeDispatchAndMergeScope(t *testing.T) {
	for _, raw := range []string{"http://fixture.test:80/", "http://fixture.test:8080/", "https://fixture.test/"} {
		base, _ := url.Parse(raw)
		for _, dest := range []string{"https://fixture.test/", "https://fixture.test:8080/", "https://other.example/", "http://fixture.test/"} {
			u, _ := url.Parse(dest)
			want := webevidence.BrowserURLAllowed(base, u)
			_, blocked := browserCrossOriginRedirect(base, webevidence.Response{StatusCode: 302, Headers: http.Header{"Location": {dest}}})
			if blocked == want {
				t.Fatalf("dispatch disagrees with fixed upgrade policy: %s -> %s", raw, dest)
			}
		}
	}
	p := webevidence.BrowserAssignment{BrowserURL: "http://fixture.test:80/", BrowserConnectIP: "127.0.0.1", BrowserHost: "fixture.test:80"}
	first := webevidence.Response{URL: p.BrowserURL, ConnectIP: p.BrowserConnectIP, Host: p.BrowserHost, Completeness: "full"}
	secure := webevidence.Response{URL: "https://fixture.test/", ConnectIP: p.BrowserConnectIP, Host: "fixture.test", Completeness: "full"}
	if ok, err := validateBrowserNetwork(p, webevidence.BrowserResult{Attempts: []webevidence.Response{first, secure}}); !ok || err != nil {
		t.Fatal("valid fixed-IP upgrade rejected", err)
	}
	for _, variant := range []string{"downgrade", "different-ip", "third-party", "different-port", "changed-host", "waf-scope"} {
		t.Run(variant, func(t *testing.T) {
			b := webevidence.BrowserResult{Attempts: []webevidence.Response{first, secure}}
			switch variant {
			case "downgrade":
				b.Attempts = append(b.Attempts, first)
			case "different-ip":
				b.Attempts[1].ConnectIP = "127.0.0.2"
			case "third-party":
				b.Attempts[1].URL = "https://other.example/"
			case "different-port":
				b.Attempts[1].URL = "https://fixture.test:8443/"
			case "changed-host":
				b.Attempts[1].Host = "other.example"
			case "waf-scope":
				b.WAF = &webevidence.WAFEvidence{URL: "https://other.example/", Blocked: true}
			}
			if _, err := validateBrowserNetwork(p, b); err == nil {
				t.Fatal("invalid browser network scope accepted")
			}
		})
	}
	for _, document := range []string{"https://other.example/captured#page", "https://fixture.test:8443/captured", "http://fixture.test/captured", "https://user:pass@fixture.test/captured"} {
		if _, err := validateBrowserNetwork(p, webevidence.BrowserResult{Attempts: []webevidence.Response{first, secure}, FinalURL: document}); err == nil {
			t.Fatal("out-of-scope final document accepted", document)
		}
	}
	if _, err := validateBrowserNetwork(p, webevidence.BrowserResult{Attempts: []webevidence.Response{first, secure}, FinalURL: "https://fixture.test/captured#actual-fragment"}); err != nil {
		t.Fatal("same scope fragment rejected", err)
	}
}
