package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/chainreactors/fingers/common"
	"github.com/chainreactors/neutron/protocols"
	neutronhttp "github.com/chainreactors/neutron/protocols/http"
	"github.com/chainreactors/utils/encode"
	fb "scanplatform/internal/fingerprintbundle"
	ir "scanplatform/internal/httpfpir"
	"scanplatform/internal/webevidence"
)

func TestHTTPIRReviewRegressionParity(t *testing.T) {
	icon1, icon2 := []byte("independent-icon-one"), []byte("independent-icon-two")
	hash1, hash2, md5 := encode.Mmh3Hash32(icon1), encode.Mmh3Hash32(icon2), encode.Md5Hash(icon1)
	native := `[{"name":"fixture-first-capture","rule":[{"version":"9.8.7","regexps":{"regexp":["(a*)"]}}]}]`
	hub := fmt.Sprintf(`[
	{"id":"fixture-empty-before-nonempty","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"regex","regex":["a*"]}]}]},
	{"id":"fixture-regex-case","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"regex","regex":["^TOKEN[A-Z]+$"]}]}]},
	{"id":"fixture-body-headers-order","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"word","part":"all","words":["tokenX-Test: marker\r\n"]}]}]},
	{"id":"fixture-split-icon-and","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"favicon","condition":"and","hash":[%q,%q]}]}]},
	{"id":"fixture-single-icon-and","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"favicon","condition":"and","hash":[%q,%q]}]}]}
	]`, hash1, hash2, hash1, md5)
	ehole := fmt.Sprintf(`{"fingerprint":[{"cms":"fixture-title","method":"keyword","location":"title","keyword":["unique-title"]},{"cms":"fixture-icon-one","method":"faviconhash","location":"body","keyword":[%q]},{"cms":"fixture-icon-two","method":"faviconhash","location":"body","keyword":[%q]}]}`, hash1, hash1)
	raw := fb.RawInput{SourceRevision: fb.EngineRevision, Files: map[string][]byte{"resources/aliases.yaml": []byte("[]")}}
	for path, text := range map[string]string{"resources/fingers_http.json.gz": native, "resources/fingerprinthub_web.json.gz": hub, "resources/ehole.json.gz": ehole, "resources/goby.json.gz": "[]"} {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		_, _ = z.Write([]byte(text))
		_ = z.Close()
		raw.Files[path] = b.Bytes()
	}
	p, err := prepareBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := ir.ConvertBundle(p)
	if err != nil {
		t.Fatal(err)
	}
	engine := fixtureEngine(t, native, hub, ehole)
	type row struct {
		ID, Body string
		Icons    [][]byte
	}
	inputs := []row{{"empty-before-nonempty", " ba", nil}, {"all-empty-matches", "bbb", nil}, {"empty-body", "", nil}, {"nonempty-regex", "aaaa", nil}, {"regex-positive", "TOKENAB", nil}, {"regex-negative", "tokenab", nil}, {"body-headers-boundary", "token", nil}, {"single-icon", "<title>unique-title</title>", [][]byte{icon1}}, {"negative-icon", "no title", [][]byte{icon2}}, {"split-icons", "no title", [][]byte{icon1, icon2}}, {"repeated-icons", "no title", [][]byte{icon1, icon1}}}
	type result struct {
		Input       webevidence.MatchRequest
		InputSHA256 string
		Legacy, IR  []string
		Equal       bool
	}
	var records []result
	for _, row := range inputs {
		input := webevidence.MatchRequest{ID: row.ID, Response: webevidence.Response{URL: "http://fixture.invalid/", Proto: "HTTP/1.1", StatusCode: 200, Completeness: "full", Headers: http.Header{"X-Test": {"marker"}}, Body: []byte(row.Body)}}
		for i, icon := range row.Icons {
			input.Icons = append(input.Icons, webevidence.Response{URL: fmt.Sprintf("http://fixture.invalid/icon-%d.ico", i), StatusCode: 200, Completeness: "full", Body: icon})
		}
		old, err := matchEvidence(engine, input, false, false)
		if err != nil {
			t.Fatal(err)
		}
		want, got := sortedMatches(old), sortedMatches(offlineMatches(engine, stage, input))
		equal := reflect.DeepEqual(want, got)
		if !equal {
			t.Errorf("%s full Match differs: old=%v IR=%v", row.ID, want, got)
		}
		records = append(records, result{input, fb.Digest(mustIRJSON(input)), want, got, equal})
	}
	writeIRReport(t, "review-regression-parity.json", map[string]any{"paired_input_sets": len(inputs), "paired_source_result_decisions": len(inputs) * len(stage.Bindings), "single_sided_assertions": 0, "records": records, "source_bindings": stage.Bindings, "physical_target_requests": 0})
}

func TestHTTPIRNucleiViewParity(t *testing.T) {
	var records []ir.Comparison
	type viewCheck struct {
		CaseID, View string
		Legacy, IR   []byte
		Equal        bool
	}
	var views []viewCheck
	for _, rule := range []struct{ Name, Part, Needle string }{
		{"encoding-removed", "header", "Content-Encoding: gzip"}, {"transfer-removed", "header", "Transfer-Encoding: chunked"}, {"length-removed", "header", "Content-Length: 9999"},
		{"surviving-header", "header", "X-Product: Acme"}, {"negative-header", "header", "X-Product: Other"}, {"all-order", "all", "Acme PortalX-Product: Acme\r\n"},
	} {
		raw := []byte(fmt.Sprintf("id: acme-%s\ninfo:\n  name: Acme detector\n  author: fixture\n  severity: info\n  tags: tech\n  metadata:\n    product: acme\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/']\n    matchers-condition: and\n    matchers:\n      - type: word\n        part: body\n        words: ['Acme Portal']\n      - type: word\n        part: %s\n        words: [%q]\n", rule.Name, rule.Part, rule.Needle))
		stage := ir.NewStage()
		c := ir.Container{Source: "nuclei", Path: "http/technologies/fixture-" + rule.Name + ".yaml", SHA256: fb.Digest(raw)}
		if err := stage.AddNuclei(c, raw, false, "fixture-"+rule.Name); err != nil || len(stage.Bindings) != 1 {
			t.Fatalf("compile IR %s: %v status=%s reason=%s", rule.Name, err, stage.Items[0].Status, stage.Items[0].Reason)
		}
		binding := stage.Bindings[0]
		item := stage.Items[0]
		p := stage.Programs[binding.ProgramID]
		units, err := nucleiUnits(webevidence.MatchRequest{Templates: []webevidence.FingerprintTemplate{{ID: "fixture-" + rule.Name, Template: string(raw), SHA256: fb.Digest(raw)}}})
		if err != nil {
			t.Fatal(err)
		}
		for i, r := range []webevidence.Response{
			{URL: "http://fixture.invalid/", StatusCode: 200, Proto: "HTTP/2", Completeness: "full", Headers: http.Header{"Content-Encoding": {"gzip"}, "Transfer-Encoding": {"chunked"}, "Content-Length": {"9999"}, "X-Product": {"Acme"}}, Body: []byte("Acme Portal")},
			{URL: "http://fixture.invalid/", StatusCode: 200, Proto: "HTTP/1.1", Completeness: "full", Headers: http.Header{"X-Product": {"Acme"}}, Body: []byte("Acme Portal")},
			{URL: "http://fixture.invalid/", StatusCode: 200, Proto: "HTTP/1.1", Completeness: "full", Headers: http.Header{}, Body: []byte("Acme Portal")},
			{URL: "http://fixture.invalid/", StatusCode: 200, Proto: "HTTP/1.1", Completeness: "full", Headers: http.Header{"X-Product": {"Acme"}}, Body: []byte("not a product")},
		} {
			caseID := fmt.Sprintf("%s:%d", rule.Name, i)
			old, err := executeNucleiUnit(context.Background(), units[0], "http://fixture.invalid", fingerprintReplay{r})
			if err != nil {
				t.Fatal(err)
			}
			evidence := offlineViews(webevidence.MatchRequest{ID: caseID, Response: r, Identity: webevidence.ExecutionIdentity{EntryURL: "http://fixture.invalid"}})
			if rule.Name == "encoding-removed" {
				req, _ := http.NewRequest(http.MethodGet, r.URL, nil)
				response, err := (fingerprintReplay{r}).RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				event := neutronhttp.ResponseMatchEvent(req, response, "fixture.invalid", r.URL, r.Body)
				resolver := protocols.HTTPPartResolver(event)
				for _, part := range []string{"body", "all_headers", "all", "raw", "response", "status"} {
					legacy := ""
					if part == "status" {
						legacy = strconv.Itoa(event["status_code"].(int))
					} else {
						legacy, _ = resolver(part)
					}
					actual := evidence.Parts["nuclei."+part]
					equal := bytes.Equal([]byte(legacy), actual)
					if !equal {
						t.Errorf("%s view %s differs from old replay event", caseID, part)
					}
					views = append(views, viewCheck{caseID, "nuclei." + part, []byte(legacy), actual, equal})
				}
			}
			got := ir.Evaluate(p, evidence)
			var frame *common.Framework
			oldMatches, newMatches := []webevidence.Match{}, []webevidence.Match{}
			if old != nil {
				oldMatches = append(oldMatches, webevidence.Match{RuleID: units[0].id, Name: old.Name, Engine: "nuclei", Evidence: mustIRJSON(old)})
			}
			if got.State == ir.Matched {
				frame = common.NewFramework("acme", common.FrameFromFingerprintHub)
				frame.MatchDetail = &common.MatchDetail{MatcherType: "template", MatcherValue: item.UpstreamID + ": "}
				newMatches = append(newMatches, webevidence.Match{RuleID: binding.ResultID, Name: frame.Name, Engine: "nuclei", Evidence: mustIRJSON(frame)})
			}
			state := ir.NotMatched
			if old != nil {
				state = ir.Matched
			}
			equal := got.State == state && reflect.DeepEqual(oldMatches, newMatches)
			if !equal {
				t.Errorf("%s old=%s IR=%s outcome=%+v", caseID, mustIRJSON(oldMatches), mustIRJSON(newMatches), got)
			}
			input := mustIRJSON(r)
			for key := range evidence.Parts {
				if !strings.HasPrefix(key, "nuclei.") {
					delete(evidence.Parts, key)
				}
			}
			records = append(records, ir.Comparison{CaseID: caseID, Cohort: "independent-header-and-raw-regression", ItemID: item.ID, BindingID: binding.ID, ProgramID: binding.ProgramID, ResultID: binding.ResultID, SourceRawSHA256: item.RawSHA256, InputSHA256: fb.Digest(input), Input: input, Legacy: mustIRJSON(map[string]any{"frame": old, "matches": oldMatches}), IR: mustIRJSON(map[string]any{"outcome": got, "frame": frame, "matches": newMatches, "evidence": evidence}), Equal: equal})
		}
	}
	writeIRReport(t, "nuclei-view-parity.json", map[string]any{"paired_decisions": len(records), "paired_view_checks": len(views), "single_sided_assertions": 0, "records": records, "view_checks": views, "physical_target_requests": 0})
}
