package httpfpir

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStrictJSONExactContractFieldNames(t *testing.T) {
	for _, raw := range []string{`{"Op":"const"}`, `{"op":"const","OP":"atom"}`, `{"op":"atom","atom":{"kind":"word","View":"ehole.body"}}`} {
		var x Expr
		if err := StrictJSON([]byte(raw), &x); err == nil {
			t.Fatalf("accepted field alias: %s", raw)
		}
	}
	for _, raw := range []string{`{"Complete":true}`, `{"complete":false,"COMPLETE":true}`, `{"ſample_kind":"synthetic"}`, `{"icons":[{"URL":"http://fixture.invalid/icon.ico"}]}`} {
		var x Evidence
		if err := StrictJSON([]byte(raw), &x); err == nil {
			t.Fatalf("accepted evidence alias: %s", raw)
		}
	}
	s := NewStage()
	s.Programs["synthetic"] = *program("ehole-v2", atom("word", "ehole.body", []string{"token"}, "and", "word", 0))
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{`"programs":`, `"Programs":`}, {`"ordered_rules":`, `"ORDERED_RULES":`}, {`"op":`, `"Op":`}, {`"view":`, `"View":`}} {
		var decoded Stage
		if err := StrictJSON([]byte(strings.Replace(string(data), pair[0], pair[1], 1)), &decoded); err == nil {
			t.Fatalf("accepted nested Stage alias %s", pair[1])
		}
	}
	// Open data keys are case sensitive observations, not struct aliases.
	var e Evidence
	if err := StrictJSON([]byte(`{"parts":{"Op":"eA==","op":"eQ=="},"complete":true}`), &e); err != nil || string(e.Parts["Op"]) != "x" || string(e.Parts["op"]) != "y" {
		t.Fatalf("open map keys changed: %+v %v", e, err)
	}
}

func TestRequiredViewsMissingVersusObservedEmpty(t *testing.T) {
	for _, view := range []string{"ehole.body", "ehole.header", "ehole.title", "fingers.body", "fingers.header", "fingers.raw", "hub.body", "hub.all_headers", "hub.all", "hub.raw", "hub.response", "hub.status", "nuclei.body", "nuclei.all_headers", "nuclei.all", "nuclei.raw", "nuclei.response", "nuclei.status"} {
		t.Run(view, func(t *testing.T) {
			x := atom("word", view, []string{"token"}, "and", "word", 0)
			p := program("ehole-v2", x)
			e := Evidence{Version: ViewVersion, Complete: true, Parts: map[string][]byte{}}
			if r := Evaluate(*p, e); r.State != Unknown || !strings.Contains(r.Diagnostic, view) {
				t.Fatalf("missing required view: %+v", r)
			}
			e.Parts[view] = []byte{}
			if r := Evaluate(*p, e); r.State != NotMatched {
				t.Fatalf("observed empty: %+v", r)
			}
			e.Parts[view] = []byte("token")
			if r := Evaluate(*p, e); r.State != Matched {
				t.Fatalf("observed token: %+v", r)
			}
			e.Parts = nil
			x.Atom.Negative = true
			p.Rules = []Expr{{Op: "or", Children: []Expr{{Op: "const", Value: true}, x}}}
			if r := Evaluate(*p, e); r.State != Unknown {
				t.Fatalf("short circuit hid missing view: %+v", r)
			}
		})
	}
	for _, view := range []string{"wapp.header:server", "hub.favicon_hash"} {
		x := atom("word", view, []string{"token"}, "and", "word", 0)
		x.Atom.Negative = true
		if r := Evaluate(*program("ehole-v2", x), Evidence{Version: ViewVersion, Complete: true}); r.State != NotMatched {
			t.Fatalf("optional miss was negated: %s %+v", view, r)
		}
	}
}

func TestOldEvidenceViewRevisionIsUnsupported(t *testing.T) {
	p := program("ehole-v2", atom("word", "ehole.body", []string{"token"}, "and", "word", 0))
	if r := Evaluate(*p, Evidence{Version: "http-offline-views-v1", Complete: true, Parts: map[string][]byte{"ehole.body": []byte("token")}}); r.State != Unsupported {
		t.Fatal("old view revision silently reinterpreted")
	}
}
