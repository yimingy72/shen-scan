package httpfpir

import (
	"encoding/json"
	"strings"
	"testing"

	fb "scanplatform/internal/fingerprintbundle"
)

func TestOfflineContractBoundaries(t *testing.T) {
	for _, raw := range []string{`{"op":"const","op":"atom"}`, `{"op":"const","unknown":true}`, `{"op":"const"} {}`, `{"op":"const","value":"` + string([]byte{255}) + `"}`} {
		var x Expr
		if StrictJSON([]byte(raw), &x) == nil {
			t.Fatalf("accepted ambiguous JSON: %q", raw)
		}
	}
	for _, raw := range []string{
		`{"cms":"x","method":"keyword","location":"body","keyword":["x"],"unknown":true}`,
		`{"cms":"x","method":"keyword","location":"body","keyword":[""]}`,
	} {
		if _, status, _ := Convert("ehole", []byte(raw)); status != Rejected {
			t.Fatalf("not staged as rejected: %s", raw)
		}
	}
	for _, raw := range []string{
		`{"name":"x","logic":"a && b","rule":[{"label":"a","feature":"x","is_equal":true}]}`,
		`{"name":"x","logic":"a","rule":[{"label":"a","feature":"x","is_equal":true},{"label":"a","feature":"y","is_equal":true}]}`,
		`{"name":"x","logic":"a trailing","rule":[{"label":"a","feature":"x","is_equal":true}]}`,
		`{"name":"x","logic":"a","rule":[{"label":"a","Feature":"x","is_equal":true}]}`,
	} {
		if _, status, _ := Convert("goby", []byte(raw)); status != Rejected {
			t.Fatalf("accepted invalid Goby: %s", raw)
		}
	}
	if ID("program", []string{"ab", "c"}) == ID("program", []string{"a", "bc"}) || ID("binding", "") == ID("program", "") {
		t.Fatal("unframed identity")
	}
	if ID("program", []string{"a", "b"}) == ID("program", []string{"b", "a"}) {
		t.Fatal("observable order sorted away")
	}
}

func TestNegativeStatusDetailAndIncompleteRaw(t *testing.T) {
	p, status, _ := Convert("fingerprinthub", []byte(`{"id":"negative-status","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"status","status":[404],"negative":true}]}]}`))
	if status != Equivalent {
		t.Fatal(status)
	}
	e := Evidence{Version: ViewVersion, Complete: true, EntryURL: "http://fixture.invalid", FinalURL: "http://fixture.invalid/", Parts: map[string][]byte{"hub.status": []byte("200")}}
	r := Evaluate(*p, e)
	if r.State != Matched || r.Detail == nil || r.Detail.Value != "200" {
		t.Fatalf("negative status lost observed-code snippet: %+v", r)
	}
	g, _, _ := Convert("goby", []byte(`{"name":"negative","logic":"!a","rule":[{"label":"a","feature":"absent","is_equal":true}]}`))
	if Evaluate(*g, e).State != Unknown {
		t.Fatal("missing raw observation was negated into true")
	}
}

func TestSharedProgramKeepsBindingsAndRawOccurrences(t *testing.T) {
	s := NewStage()
	for i, name := range []string{"Product A", "Product B"} {
		raw, _ := json.Marshal(map[string]any{"cms": name, "method": "keyword", "location": "body", "keyword": []string{"token"}})
		p, status, reason := Convert("ehole", raw)
		key := name + ":" + string(rune('0'+i))
		s.Add(SourceItem{Container: Container{Source: "ehole", Repository: "https://example.org/" + key, Path: "source.json", SHA256: fb.Digest(raw)}, Selector: "/" + key, Raw: raw, CanonicalSHA256: fb.Digest(raw), Status: status, Reason: reason}, SourceUnit{UnitKey: key, ResultID: key, LegacyExecutable: true}, Binding{UnitKey: key, ResultID: key, Engine: "ehole", Name: name, Output: raw}, p)
	}
	if len(s.Programs) != 1 || len(s.Bindings) != 2 || len(s.Units) != 2 || s.Bindings[0].ID == s.Bindings[1].ID {
		t.Fatal("program sharing collapsed source or output")
	}
	b, e := Encode(s)
	if e != nil {
		t.Fatal(e)
	}
	round, e := Decode(b)
	if e != nil || len(round.Bindings) != 2 {
		t.Fatal(e)
	}
	round.Units[0].BindingIDs, round.Units[1].BindingIDs = round.Units[1].BindingIDs, round.Units[0].BindingIDs
	if round.Validate() == nil {
		t.Fatal("binding obligations could be swapped between source units")
	}
	round.Units[0].BindingIDs, round.Units[1].BindingIDs = round.Units[1].BindingIDs, round.Units[0].BindingIDs
	round.Items[0].Raw[0] = '!'
	if round.Validate() == nil {
		t.Fatal("raw source tamper undetected")
	}
	for id, p := range s.Programs {
		p.Rules[0].Atom.Values[0] = "changed"
		s.Programs[id] = p
	}
	if s.Validate() == nil {
		t.Fatal("program tamper undetected")
	}
}

func TestMissingEmptyNegativeAndCaseViews(t *testing.T) {
	raw := []byte(`{"id":"fixture","http":[{"method":"GET","path":["{{BaseURL}}/login"],"matchers-condition":"and","matchers":[{"type":"word","part":"all","words":["bodyX-Test: token\r\n"]},{"type":"word","part":"body","words":["blocked"],"negative":true}]}]}`)
	p, status, reason := Convert("fingerprinthub", raw)
	if status != Equivalent {
		t.Fatalf("%s %s", status, reason)
	}
	e := Evidence{Version: ViewVersion, Complete: true, EntryURL: "http://fixture.invalid", FinalURL: "http://fixture.invalid/login", Parts: map[string][]byte{"hub.all": []byte("bodyX-Test: token\r\n")}}
	if Evaluate(*p, e).State != Unknown {
		t.Fatal("missing required body was counted as an observed negative")
	}
	e.Parts["hub.body"] = []byte("")
	if Evaluate(*p, e).State != Matched {
		t.Fatal("present empty part treated as absent")
	}
	e.Parts["hub.all"] = []byte("X-Test: token\r\nbody")
	if Evaluate(*p, e).State != NotMatched {
		t.Fatal("all view lost body/header boundary order")
	}
	e.Complete = false
	if Evaluate(*p, e).State != Unknown {
		t.Fatal("partial interpreted as false")
	}
	x, _, _ := Convert("ehole", []byte(`{"cms":"x","method":"regular","location":"body","keyword":["Acme\\D+"]}`))
	e.Complete = true
	e.Parts["ehole.body"] = []byte("aCMEabc")
	if Evaluate(*x, e).State != Matched {
		t.Fatal("case folding changed regex escape")
	}
	e.Parts["ehole.body"] = []byte("Acme123")
	if Evaluate(*x, e).State != NotMatched {
		t.Fatal("\\D became \\d")
	}
}

func TestFaviconPerIconVersusAggregate(t *testing.T) {
	p, status, _ := Convert("fingerprinthub", []byte(`{"id":"hashes","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"favicon","hash":["1","2"],"condition":"and"}]}]}`))
	if status != Equivalent {
		t.Fatal(status)
	}
	e := Evidence{Version: ViewVersion, Complete: true, EntryURL: "http://fixture.invalid", FinalURL: "http://fixture.invalid/", Parts: map[string][]byte{}, Icons: []Icon{{MMH3: "1"}, {MMH3: "2"}}}
	if Evaluate(*p, e).State != NotMatched {
		t.Fatal("passive silently aggregated different icon observations")
	}
	// Explicit active-event projection is a separate semantic input. It is
	// never synthesized from Icons by the passive evaluator.
	e.Icons = nil
	e.Parts["hub.favicon_hash"] = []byte("1 2")
	if eval(p.Rules[0], e).State != Matched {
		t.Fatal("explicit aggregate event membership broken")
	}
	if Evaluate(*p, e).State != NotMatched {
		t.Fatal("aggregate event impersonated passive icon evidence")
	}
	negative := *p
	negative.Rules = append([]Expr(nil), p.Rules...)
	negative.Rules[0].Children = append([]Expr(nil), p.Rules[0].Children...)
	a := *negative.Rules[0].Children[0].Atom
	a.Negative = true
	negative.Rules[0].Children[0].Atom = &a
	delete(e.Parts, "hub.favicon_hash")
	if Evaluate(negative, e).State != NotMatched {
		t.Fatal("missing icon became negative match")
	}
}

func TestEvidenceBinaryRoundTrip(t *testing.T) {
	e := Evidence{Version: ViewVersion, Parts: map[string][]byte{"hub.body": {0, 255, 128, 'x'}}}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var round Evidence
	if err = StrictJSON(b, &round); err != nil {
		t.Fatal(err)
	}
	if string(round.Parts["hub.body"]) != string(e.Parts["hub.body"]) {
		t.Fatal("binary response view changed during serialization")
	}
}

func TestCatalogOnlyNeverPromotedAndBindingsKeepOutput(t *testing.T) {
	raw := []byte("id: fixture-detect\ninfo:\n  name: Acme detector\n  author: fixture\n  severity: info\n  metadata:\n    product: acme\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/']\n    matchers:\n      - type: word\n        words: ['Acme Portal']\n")
	c := Container{Source: "nuclei", Path: "http/technologies/fixture.yaml", SHA256: fb.Digest(raw)}
	s := NewStage()
	if e := s.AddNuclei(c, raw, true, "frozen-rule-id"); e != nil {
		t.Fatal(e)
	}
	if s.Items[0].Status != CatalogOnly || len(s.Programs) != 0 || len(s.Bindings) != 0 || s.Units[0].LegacyExecutable {
		t.Fatal("CatalogOnly acquired execution")
	}
	if e := s.Validate(); e != nil {
		t.Fatal(e)
	}
	if !strings.HasPrefix(s.Units[0].UnitKey, "nuclei:frozen-rule-id:") {
		t.Fatal("old rule ID lost")
	}
}
