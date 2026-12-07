package main

import (
	"context"
	"net/url"
	"reflect"
	"testing"

	"scanplatform/internal/webevidence"
)

func TestBrowserUpgradeOriginsAndHTTPSLock(t *testing.T) {
	base, _ := url.Parse("http://fixture.test/")
	origins := browserOrigins(base)
	if !reflect.DeepEqual(origins, []string{"http://fixture.test", "https://fixture.test:80", "https://fixture.test"}) {
		t.Fatal("incorrect upgraded document origins", origins)
	}
	c := &browserCapture{target: base}
	secure, _ := url.Parse("https://fixture.test/")
	if reason := c.authorize(secure); reason != "" {
		t.Fatal("80->443/HSTS upgrade denied", reason)
	}
	if reason := c.authorize(base); reason != "tls_downgrade_blocked" {
		t.Fatal("HTTPS lock regressed", reason)
	}
	if got := c.origins(origins); !reflect.DeepEqual(got, origins[1:]) {
		t.Fatal("DOM still accepts HTTP after upgrade", got)
	}
	outside, _ := url.Parse("https://login.other.example/")
	if reason := c.authorize(outside); reason != "outside_fixed_origin" {
		t.Fatal("third-party host admitted", reason)
	}
	// A hostile renderer cannot bypass URL authorization by calling a dialer
	// with a different hostname/port. These cases fail before permit or DNS.
	c.input = webevidence.ProbeRequest{ConnectIP: "127.0.0.1"}
	transport := c.transport("fixture.test")
	for _, address := range []string{"other.example:443", "fixture.test:8443", "127.0.0.2:443"} {
		if conn, err := transport.DialContext(context.Background(), "tcp", address); conn != nil || err == nil {
			if conn != nil {
				conn.Close()
			}
			t.Fatalf("invalid dial accepted: %s %v", address, err)
		}
	}
}
