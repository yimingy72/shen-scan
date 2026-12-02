package main

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/chainreactors/fingers/goby"
	"github.com/chainreactors/utils/encode"
	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/webevidence"
)

func TestPassivePreservesRequestScopeCaseAndNegative(t *testing.T) {
	hub := `[{"id":"scoped","http":[{"method":"GET","path":["{{BaseURL}}/login"],"matchers-condition":"and","matchers":[{"type":"regex","regex":["TOKEN[A-Z]{2}"]},{"type":"status","status":[200]},{"type":"word","words":["Denied"],"negative":true}]}]}]`
	engine := fixtureEngine(t, `[]`, hub, `{"fingerprint":[]}`)
	input := webevidence.MatchRequest{Identity: webevidence.ExecutionIdentity{EntryURL: "http://fixture.invalid"}, Response: webevidence.Response{URL: "http://fixture.invalid/", StatusCode: 200, Completeness: "full", Body: []byte("TOKENAB")}}
	for _, tt := range []struct {
		url, body    string
		status, want int
	}{
		{"/", "TOKENAB", 200, 0}, {"/login", "TOKENAB", 200, 1}, {"/login", "tokenab", 200, 0}, {"/login", "TOKENAB Denied", 200, 0}, {"/login", "TOKENAB denied", 200, 1}, {"/login", "TOKENAB", 404, 0}, {"/login/", "TOKENAB", 200, 0},
	} {
		input.Response.URL = "http://fixture.invalid" + tt.url
		input.Response.Body = []byte(tt.body)
		input.Response.StatusCode = tt.status
		got, err := match(engine, input)
		if err != nil || len(got) != tt.want {
			t.Fatalf("%+v: got %v %v", tt, got, err)
		}
	}
}
func TestEHoleRegexEscapeAndNativeIconPath(t *testing.T) {
	icon := []byte("fixture-icon")
	hash := encode.Md5Hash(icon)
	native := fmt.Sprintf(`[{"name":"nested","rule":[{"regexps":{"favicon":{"md5":[%q]}}}]},{"name":"path-icon","rule":[{"favicon":{"md5":[%q],"path":"/app/icon.ico"}}]}]`, hash, hash)
	engine := fixtureEngine(t, native, `[]`, `{"fingerprint":[{"cms":"non-digit","method":"regular","location":"body","keyword":["Acme\\D+"]}]}`)
	input := webevidence.MatchRequest{Response: webevidence.Response{URL: "http://fixture.invalid/", StatusCode: 200, Completeness: "full", Body: []byte("AcmeABC")}, Icons: []webevidence.Response{{URL: "http://fixture.invalid/wrong.ico", StatusCode: 200, Completeness: "full", Body: icon}}}
	got, err := match(engine, input)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, m := range got {
		seen[m.Name] = true
	}
	if !seen["nested"] || !seen["non-digit"] || seen["path-icon"] {
		t.Fatalf("%+v", got)
	}
	input.Icons[0].URL = "http://fixture.invalid/app/icon.ico"
	input.Response.Body = []byte("Acme123")
	got, err = match(engine, input)
	if err != nil {
		t.Fatal(err)
	}
	seen = map[string]bool{}
	for _, m := range got {
		seen[m.Name] = true
	}
	if !seen["path-icon"] || seen["non-digit"] {
		t.Fatalf("%+v", got)
	}
}
func TestActiveNativeDecodedBodyHeaderAndExactDuplicate(t *testing.T) {
	var requests atomic.Int32
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("X-Product", "Acme")
		z := gzip.NewWriter(w)
		fmt.Fprint(z, "active-token")
		z.Close()
	})
	n := `{"name":"acme","send_data":"GET /login HTTP/1.1\r\nHost: fixture.invalid\r\nAccept-Encoding: gzip\r\n\r\n","rule":[{"regexps":{"body":["active-token"]}}]}`
	h := `[{"id":"header","http":[{"method":"GET","path":["{{BaseURL}}/login"],"matchers":[{"type":"word","part":"header","words":["X-Product: Acme"]}]}]}]`
	engine := fixtureEngine(t, "["+n+","+n+"]", h, `{"fingerprint":[]}`)
	got, out, err := executeActive(engine, input)
	if err != nil || !out.Complete || len(got) != 3 || len(out.CompletedRuleIDs) != 3 || out.Rules[1].Requests != 0 {
		t.Fatalf("matches=%+v out=%+v err=%v", got, out, err)
	}
	// Native and Neutron use different default headers; only exact requests share responses.
	if requests.Load() > 2 {
		t.Fatalf("duplicate requests=%d", requests.Load())
	}
	for _, m := range got {
		if m.RuleID == "" {
			t.Fatal("missing source rule identity")
		}
	}
}

const nucleiIdentityFixture = `id: acme-detect
info:
  name: Acme detector
  author: fixture
  severity: high
  tags: tech
  metadata:
    product: acme
http:
  - method: GET
    path: ["{{BaseURL}}/login"]
    matchers-condition: and
    matchers:
      - type: word
        words: ["Acme Portal"]
      - type: word
        words: ["Denied"]
        negative: true
      - type: status
        status: [200]
`

func TestNucleiFingerprintConsumptionUsesControlledTransport(t *testing.T) {
	var requests atomic.Int32
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/login" {
			t.Errorf("wrong path %s", r.URL.Path)
		}
		fmt.Fprint(w, "Acme Portal")
	})
	input.Templates = []webevidence.FingerprintTemplate{{ID: "fixture", Template: nucleiIdentityFixture, SHA256: webevidence.SHA256([]byte(nucleiIdentityFixture)), Source: "fixture"}}
	engine := fixtureEngine(t, `[]`, `[]`, `{"fingerprint":[]}`)
	input.Response.Body = []byte("Acme Portal")
	got, err := match(engine, input)
	if err != nil || len(got) != 0 || requests.Load() != 0 {
		t.Fatalf("wrong-path passive %v %v", got, err)
	}
	input.Response.URL = input.Active.EntryURL + "/login"
	got, err = match(engine, input)
	if err != nil || len(got) != 1 || requests.Load() != 0 {
		t.Fatalf("passive reissued request: %v %v", got, err)
	}
	got, out, err := executeActive(engine, input)
	if err != nil || !out.Complete || out.Requests != 1 || requests.Load() != 1 || len(got) != 1 || got[0].Engine != "nuclei" || got[0].Name != "acme" {
		t.Fatalf("%+v %+v %v", got, out, err)
	}
	input.Templates[0].Template = strings.Replace(nucleiIdentityFixture, "method: GET", "method: GET\n    unsafe: true", 1)
	input.Templates[0].SHA256 = webevidence.SHA256([]byte(input.Templates[0].Template))
	if _, _, err = executeActive(engine, input); err == nil || requests.Load() != 1 {
		t.Fatalf("unsupported semantics sent requests: %v", err)
	}
}
func TestStrictSourceValidationReportsDroppedFields(t *testing.T) {
	for _, tt := range []struct{ path, record string }{
		{"resources/fingers_http.json.gz", `{"name":"broken","rule":[{"regexps":{"body":["foo"]},"unknown":true}]}`},
		{"resources/fingerprinthub_web.json.gz", `{"id":"broken","flow":"http(1)","http":[{"path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["foo"]}]}]}`},
		{"resources/goby.json.gz", `{"name":"broken","logic":"a && b","rule":[{"label":"a","feature":"foo","is_equal":true}]}`},
	} {
		if err := validateResource(tt.path, []byte("["+tt.record+"]")); err == nil || !strings.Contains(err.Error(), "rejected=1") {
			t.Fatalf("silent loss %s: %v", tt.path, err)
		}
	}
	raw, _ := json.Marshal(webevidence.Match{RuleID: "source:id", Name: "same-name", Engine: "nuclei"})
	if !strings.Contains(string(raw), "rule_id") {
		t.Fatal("source ID lost")
	}
}

func TestNucleiRedirectsHeadersExtractorsAndStopAtFirstMatch(t *testing.T) {
	var requests atomic.Int32
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("User-Agent") != "fixture" {
			t.Error("request headers lost")
		}
		switch r.URL.Path {
		case "/login":
			http.Redirect(w, r, "/version", 302)
		case "/version":
			fmt.Fprint(w, "Acme Portal v1.2")
		default:
			t.Errorf("stop-at-first-match ignored: %s", r.URL.Path)
		}
	})
	template := strings.Replace(nucleiIdentityFixture, `path: ["{{BaseURL}}/login"]`, `path: ["{{BaseURL}}/login", "{{BaseURL}}/never"]
    host-redirects: true
    max-redirects: 2
    stop-at-first-match: true
    headers:
      User-Agent: fixture
    extractors:
      - type: regex
        part: body
        group: 1
        regex: ['Acme Portal v([0-9.]+)']`, 1)
	input.Templates = []webevidence.FingerprintTemplate{{ID: "fixture", Template: template, SHA256: webevidence.SHA256([]byte(template))}}
	engine := fixtureEngine(t, `[]`, `[]`, `{"fingerprint":[]}`)
	got, out, err := executeActive(engine, input)
	if err != nil || !out.Complete || len(got) != 1 || out.Requests != 2 || requests.Load() != 2 || !strings.Contains(string(got[0].Evidence), "1.2") {
		t.Fatalf("%+v %+v %v", got, out, err)
	}
}

func TestMatchesRetainDistinctSourceRecords(t *testing.T) {
	icon := []byte("same-name-fixture")
	natives := []string{`{"name":"shared","rule":[{"regexps":{"body":["alpha"]}}]}`, `{"name":"shared","rule":[{"regexps":{"body":["beta"]}}]}`}
	hubs := []string{`{"id":"shared","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["alpha"]}]}]}`, `{"id":"shared","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["beta"]}]}]}`}
	eholes := []string{`{"cms":"shared","method":"keyword","location":"body","keyword":["alpha"]}`, `{"cms":"shared","method":"keyword","location":"body","keyword":["beta"]}`, fmt.Sprintf(`{"cms":"shared","method":"faviconhash","keyword":[%q]}`, encode.Mmh3Hash32(icon))}
	gobies := []string{`{"name":"shared","logic":"a","rule":[{"label":"a","feature":"alpha","is_equal":true}]}`, `{"name":"shared","logic":"a && !b","rule":[{"label":"a","feature":"beta","is_equal":true},{"label":"b","feature":"absent","is_equal":true}]}`}
	array := func(records []string) string {
		return "[" + strings.Join(append(append([]string{}, records...), records[0]), ",") + "]"
	}
	engine := fixtureEngine(t, array(natives), array(hubs), `{"fingerprint":`+array(eholes)+`}`)
	gb, err := goby.NewGobyEngine([]byte(array(gobies)))
	if err != nil {
		t.Fatal(err)
	}
	engine.Register(gb)
	input := webevidence.MatchRequest{Response: webevidence.Response{URL: "http://fixture.invalid/", StatusCode: 200, Completeness: "full", Body: []byte("alpha beta")}, Icons: []webevidence.Response{{URL: "http://fixture.invalid/favicon.ico", StatusCode: 200, Completeness: "full", Body: icon}}}
	got, err := match(engine, input)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	for kind, records := range map[string][]string{"fingers": natives, "fingerprinthub": hubs, "ehole": eholes, "goby": gobies} {
		resource := "resources/" + kind + ".json.gz"
		if kind == "fingers" {
			resource = "resources/fingers_http.json.gz"
		}
		if kind == "fingerprinthub" {
			resource = "resources/fingerprinthub_web.json.gz"
		}
		for _, raw := range records {
			canonical, _ := fb.CanonicalRecord([]byte(raw))
			want[fb.StableRecordID(kind, resource, fb.Digest(canonical))] = true
		}
	}
	if len(got) != len(want) {
		t.Fatalf("name-based deletion or duplicate results: got=%+v want=%v", got, want)
	}
	for _, hit := range got {
		if !want[hit.RuleID] || hit.Source != fb.Repository {
			t.Fatalf("hit cannot resolve to original: %+v", hit)
		}
		delete(want, hit.RuleID)
	}
	if len(want) != 0 {
		t.Fatalf("lost source identities: %v", want)
	}
}

func TestActiveNativeIconPathCannotMatchOtherPayload(t *testing.T) {
	icon := []byte("icon-at-wrong-path")
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			w.Write(icon)
		} else {
			fmt.Fprint(w, "not-the-icon")
		}
	})
	rule := fmt.Sprintf(`[{"name":"scoped-icon","send_data":"/login","rule":[{"favicon":{"path":"/app/icon.ico","md5":[%q]}}]}]`, encode.Md5Hash(icon))
	engine := fixtureEngine(t, rule, `[]`, `{"fingerprint":[]}`)
	got, out, err := executeActive(engine, input)
	if err != nil || !out.Complete || len(got) != 0 || out.Requests != 2 {
		t.Fatalf("wrong icon path: %v %+v %v", got, out, err)
	}
}

func TestPassiveDoesNotEraseRequestConstraints(t *testing.T) {
	for _, tt := range []struct{ name, requests, body string }{
		{"different path", `[{"method":"GET","path":["{{BaseURL}}/login"],"matchers":[{"type":"word","words":["Acme"]}]}]`, "Acme"},
		{"different method", `[{"method":"POST","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["Acme"]}]}]`, "Acme"},
		{"custom request header", `[{"method":"GET","path":["{{BaseURL}}/"],"headers":{"X-Tenant":"Acme"},"matchers":[{"type":"word","words":["Acme"]}]}]`, "Acme"},
		{"request chain", `[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["Acme"]}]},{"method":"GET","path":["{{BaseURL}}/login"],"matchers":[{"type":"word","words":["Acme"]}]}]`, "Acme"},
		{"case sensitive word", `[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["Acme"],"case-insensitive":false}]}]`, "acme"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			engine := fixtureEngine(t, `[]`, `[{"id":"scoped","http":`+tt.requests+`}]`, `{"fingerprint":[]}`)
			got, err := match(engine, webevidence.MatchRequest{Response: webevidence.Response{URL: "http://fixture.invalid/", StatusCode: 200, Completeness: "full", Body: []byte(tt.body)}})
			if err != nil || len(got) != 0 {
				t.Fatalf("unrelated evidence satisfied request: matches=%d err=%v", len(got), err)
			}
		})
	}
}
