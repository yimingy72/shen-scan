package webevidence

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestBrowserIdentityAndAccountingAreIndependent(t *testing.T) {
	identity := ExecutionIdentity{TaskID: "child", AttemptNo: 2, EntryID: "entry", RulesRef: "run:http"}
	parent := BrowserParentIdentity{TaskID: "parent", AttemptNo: 1, CompletionID: "accepted"}
	grants, actual := 4, 2
	b := BrowserResult{ID: "render", Protocol: Protocol, Profile: BrowserProfile, Identity: identity, Parent: parent, CFFSHA256: "frozen", Requests: 3, PermitGrants: &grants, JSDOM: &WebStage{State: "complete"}, Screenshot: &BrowserScreenshot{WebStage: WebStage{State: "complete"}, PNG: []byte("trusted pixels")}}
	a := BrowserAccounting{ActualSent: &actual}
	a.Reconcile(b, 5, 96) // settle/ACK snapshots differ by one reservation
	if err := ValidateBrowserIdentity(b, identity, parent, "frozen"); err != nil || !a.Mismatch || a.ControlCharged != 5 || b.Screenshot.State != "complete" || string(b.Screenshot.PNG) != "trusted pixels" || b.JSDOM.State != "complete" {
		t.Fatal("accounting drift invalidated trusted evidence", a, err)
	}
	raw, _ := json.Marshal(BrowserCollection{BrowserResult: b, Accounting: &a})
	var roundTrip BrowserCollection
	if err := json.Unmarshal(raw, &roundTrip); err != nil || roundTrip.Accounting == nil || roundTrip.Accounting.ActualSent == nil || *roundTrip.Accounting.ActualSent != actual || roundTrip.Accounting.LogicalAttempts != 3 {
		t.Fatal("lost distinct wire accounting", err, string(raw))
	}
	b.Identity.AttemptNo++
	if err := ValidateBrowserIdentity(b, identity, parent, "frozen"); err == nil || !strings.Contains(err.Error(), "identity.attempt_no mismatch") {
		t.Fatal("stale identity was accepted or lost field-level reason", err)
	}
	var legacy BrowserAccounting
	legacy.Reconcile(BrowserResult{Requests: 1}, 5, 96)
	if legacy.ActualSent != nil || legacy.Mismatch {
		t.Fatal("legacy unknown sends fabricated or reservation treated as logical work", legacy)
	}
}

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
