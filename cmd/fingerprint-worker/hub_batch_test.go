package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httputil"
	"reflect"
	"testing"

	"github.com/chainreactors/fingers/common"
	"github.com/chainreactors/fingers/fingerprinthub"
	"github.com/chainreactors/neutron/protocols"
	"github.com/chainreactors/neutron/templates"
	"github.com/chainreactors/utils/encode"
	"gopkg.in/yaml.v3"
	"scanplatform/internal/webevidence"
)

func TestHubBatchCompressedCharsetAndHeaders(t *testing.T) {
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	z.Write([]byte{'C', 'a', 'f', 0xe9})
	z.Close()
	hubJSON := fmt.Sprintf(`[{"id":"charset","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers-condition":"and","matchers":[{"type":"word","words":["Café"]},{"type":"word","part":"header","words":["Content-Encoding: gzip","Content-Length: %d"],"condition":"and"}]}]}]`, compressed.Len())
	engine := fixtureEngine(t, `[]`, hubJSON, `{"fingerprint":[]}`)
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=iso-8859-1")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", fmt.Sprint(compressed.Len()))
		w.Write(compressed.Bytes())
	})
	matches, out, err := executeActive(engine, input)
	if err != nil || !out.Complete || len(matches) != 1 {
		t.Fatalf("compressed charset/header batch: matches=%v result=%+v err=%v", matches, out, err)
	}
	input.Active.Responses = out.Responses
	matches, out, err = executeActive(engine, input)
	if err != nil || !out.Complete || len(matches) != 1 || out.Requests != 0 {
		t.Fatalf("retained compressed event: matches=%v result=%+v err=%v", matches, out, err)
	}
}

type iconReplay struct {
	fingerprintReplay
	hashes string
}

func (r iconReplay) FaviconHashEvidence() string { return r.hashes }

func TestHubBatchNeutronParity(t *testing.T) {
	icon := []byte("parity-icon")
	hash := encode.Mmh3Hash32(icon)
	cases := []struct {
		name, matchers, condition string
		want                      bool
	}{
		{"word", `[{"type":"word","words":["PageToken"]}]`, "", true},
		{"yaml-scalar-coercion", `[{"type":"word","words":[123]}]`, "", true},
		{"yaml-uppercase-condition-ignored", `[{"type":"word","Condition":"and","words":["PageToken","absent"]}]`, "", true},
		{"yaml-unicode-field-ignored", `[{"type":"status","ſtatus":[201],"negative":true}]`, "", true},
		{"case-sensitive-miss", `[{"type":"word","words":["pagetoken"]}]`, "", false},
		{"case-insensitive", `[{"type":"word","case-insensitive":true,"words":["pagetoken"]}]`, "", true},
		{"word-and", `[{"type":"word","condition":"and","words":["PageToken","second"]}]`, "", true},
		{"word-or-short", `[{"type":"word","words":["missing-long-word","xy"]}]`, "", true},
		{"negative-word", `[{"type":"word","negative":true,"words":["absent"]}]`, "", true},
		{"negative-word-miss", `[{"type":"word","negative":true,"words":["PageToken"]}]`, "", false},
		{"regex", `[{"type":"regex","regex":["Page(Tok.n)"]}]`, "", true},
		{"regex-alternative", `[{"type":"regex","regex":["missing|PageToken"]}]`, "", true},
		{"regex-optional", `[{"type":"regex","regex":["(missing)?PageToken"]}]`, "", true},
		{"regex-negative", `[{"type":"regex","negative":true,"regex":["missing"]}]`, "", true},
		{"header", `[{"type":"word","part":"header","words":["X-Product: TestProduct"]}]`, "", true},
		{"header-case", `[{"type":"word","part":"all_headers","case-insensitive":true,"words":["x-product: testproduct"]}]`, "", true},
		{"all", `[{"type":"word","part":"all","words":["TestProduct"]}]`, "", true},
		{"status", `[{"type":"status","status":[201]}]`, "", true},
		{"status-miss", `[{"type":"status","status":[404]}]`, "", false},
		{"status-negative", `[{"type":"status","negative":true,"status":[404]}]`, "", true},
		{"favicon", fmt.Sprintf(`[{"type":"favicon","hash":[%q]}]`, hash), "", true},
		{"favicon-negative", `[{"type":"favicon","negative":true,"hash":["absent"]}]`, "", true},
		{"favicon-and", fmt.Sprintf(`[{"type":"word","words":["PageToken"]},{"type":"favicon","hash":[%q]}]`, hash), "and", true},
		{"favicon-and-miss", fmt.Sprintf(`[{"type":"word","words":["absent"]},{"type":"favicon","hash":[%q]}]`, hash), "and", false},
		{"favicon-or", fmt.Sprintf(`[{"type":"word","words":["absent"]},{"type":"favicon","hash":[%q]}]`, hash), "or", true},
		{"and-status-header", `[{"type":"status","status":[201]},{"type":"word","part":"header","words":["TestProduct"]}]`, "and", true},
	}
	var raw []map[string]any
	for _, c := range cases {
		var matchers []any
		if err := json.Unmarshal([]byte(c.matchers), &matchers); err != nil {
			t.Fatal(err)
		}
		request := map[string]any{"method": "GET", "path": []string{"{{BaseURL}}/"}, "matchers": matchers, "matchers-condition": c.condition}
		raw = append(raw, map[string]any{"id": c.name, "info": map[string]any{"name": "product-" + c.name, "metadata": map[string]any{"vendor": "test", "product": "product"}}, "http": []any{request}})
	}
	data, _ := json.Marshal(raw)
	hub, err := fingerprinthub.NewFingerPrintHubEngine(data, []byte("[]"))
	if err != nil {
		t.Fatal(err)
	}
	wanted := map[string]bool{}
	for i, u := range hub.HTTPTemplates() {
		canonical, _ := json.Marshal(raw[i])
		hash := common.SourceRecordHash(canonical)
		want := fingerprinthub.HTTPTemplate{ID: common.SourceUnitID("fingerprinthub", fmt.Sprintf("resources/fingerprinthub_web.json.gz#/%d", i), cases[i].name, hash), Name: "product-" + cases[i].name, ContentHash: hash, Requests: 1}
		if u != want {
			t.Fatalf("metadata changed: %+v != %+v", u, want)
		}
		if !hub.IsSimpleRootTemplate(u.ID) {
			t.Fatalf("simple template compiled actively: %s", u.ID)
		}
		wanted[u.ID] = true
	}
	evidence := webevidence.Response{URL: "http://parity.invalid/", StatusCode: 201, Completeness: "full", Headers: http.Header{"X-Product": {"TestProduct"}}, Body: []byte("PageToken second xy 123")}
	request, _ := http.NewRequest(http.MethodGet, evidence.URL, nil)
	response, _ := (fingerprintReplay{evidence}).RoundTrip(request)
	content, _ := httputil.DumpResponse(response, true)
	response.Body.Close()
	matched, err := hub.MatchSimpleRootTemplates(content, [][]byte{icon}, evidence.URL, evidence.URL, wanted)
	if err != nil {
		t.Fatal(err)
	}
	for i, u := range hub.HTTPTemplates() {
		t.Run(cases[i].name, func(t *testing.T) {
			encoded, _ := yaml.Marshal(raw[i])
			ref := &templates.Template{}
			if err := yaml.Unmarshal(encoded, ref); err != nil {
				t.Fatal(err)
			}
			if err := ref.Compile(&protocols.ExecuterOptions{Options: &protocols.Options{Timeout: 1}}); err != nil {
				t.Fatal(err)
			}
			result, err := ref.ExecuteWithContextAndTransport(context.Background(), evidence.URL, nil, iconReplay{fingerprintReplay{evidence}, hash + " " + encode.Md5Hash(icon)})
			if err != nil {
				t.Fatal(err)
			}
			neutronMatched := result != nil && result.Matched
			if got := matched[u.ID] != nil; got != neutronMatched || got != cases[i].want {
				t.Fatalf("batch=%v neutron=%v expected=%v", got, neutronMatched, cases[i].want)
			}
			if f := matched[u.ID]; f != nil {
				if f.Name != u.Name || f.Attributes.Vendor != "test" || f.Attributes.Product != "product" || !reflect.DeepEqual(f.MatchDetail, &common.MatchDetail{MatcherType: "template", MatcherValue: cases[i].name}) {
					t.Fatalf("framework details changed: %+v", f)
				}
			}
		})
	}
	// A requested subset must never return other index candidates.
	id := hub.HTTPTemplates()[0].ID
	subset, err := hub.MatchSimpleRootTemplates(content, nil, evidence.URL, evidence.URL, map[string]bool{id: true})
	if err != nil || len(subset) != 1 || subset[id] == nil {
		t.Fatalf("subset=%v %v", subset, err)
	}
	noIcons, err := hub.MatchSimpleRootTemplates(content, nil, evidence.URL, evidence.URL, wanted)
	if err != nil {
		t.Fatal(err)
	}
	for i, u := range hub.HTTPTemplates() {
		encoded, _ := yaml.Marshal(raw[i])
		ref := &templates.Template{}
		yaml.Unmarshal(encoded, ref)
		if err := ref.Compile(&protocols.ExecuterOptions{Options: &protocols.Options{Timeout: 1}}); err != nil {
			t.Fatal(err)
		}
		result, err := ref.ExecuteWithContextAndTransport(context.Background(), evidence.URL, nil, iconReplay{fingerprintReplay{evidence}, ""})
		if err != nil {
			t.Fatal(err)
		}
		if (noIcons[u.ID] != nil) != (result != nil && result.Matched) {
			t.Errorf("no-icon parity failed for %s", cases[i].name)
		}
	}
}

func TestHubRootClassification(t *testing.T) {
	data := `[
{"id":"empty","requests":[{"path":["{{BaseURL}}"],"matchers":[{"type":"word","words":["token"]}]}]},
{"id":"lower","http":[{"method":"get","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["token"]}]}]},
{"id":"headers","http":[{"method":"GET","headers":{"X-Test":"one"},"path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["token"]}]}]},
{"id":"redirects","http":[{"method":"GET","redirects":true,"path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["token"]}]}]},
{"id":"post","http":[{"method":"POST","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["token"]}]}]},
{"id":"other","http":[{"method":"GET","path":["{{BaseURL}}/admin"],"matchers":[{"type":"word","words":["token"]}]}]}
]`
	hub, err := fingerprinthub.NewFingerPrintHubEngine([]byte(data), []byte("[]"))
	if err != nil {
		t.Fatal(err)
	}
	for i, u := range hub.HTTPTemplates() {
		if got := hub.IsSimpleRootTemplate(u.ID); got != (i < 2) {
			t.Fatalf("classification %d = %v", i, got)
		}
	}
}
