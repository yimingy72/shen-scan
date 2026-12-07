package browserfp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp/syntax"
	"strings"
	"testing"

	wapp "github.com/projectdiscovery/wappalyzergo"
	ir "scanplatform/internal/httpfpir"
)

// A deterministic witness is a synthetic input, never a captured real page.
func regexWitness(t *testing.T, pattern string) string {
	t.Helper()
	re, e := syntax.Parse(pattern, syntax.Perl)
	if e != nil {
		t.Fatal(e)
	}
	var walk func(*syntax.Regexp) string
	walk = func(r *syntax.Regexp) string {
		switch r.Op {
		case syntax.OpLiteral:
			return string(r.Rune)
		case syntax.OpCharClass:
			return string(r.Rune[0])
		case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
			return "x"
		case syntax.OpCapture:
			return walk(r.Sub[0])
		case syntax.OpConcat:
			var b strings.Builder
			for _, s := range r.Sub {
				b.WriteString(walk(s))
			}
			return b.String()
		case syntax.OpAlternate:
			return walk(r.Sub[0])
		case syntax.OpPlus:
			return walk(r.Sub[0])
		case syntax.OpRepeat:
			if r.Min > 100 {
				t.Fatal("witness repeat budget")
			}
			return strings.Repeat(walk(r.Sub[0]), r.Min)
		default:
			return ""
		}
	}
	return walk(re)
}

func TestHTTPIRWappParity(t *testing.T) {
	var bindings []ir.Binding
	programs := map[string]ir.Program{}
	if path := os.Getenv("HTTP_IR_STAGE"); path != "" {
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		stage, e := ir.Decode(b)
		if e != nil {
			t.Fatal(e)
		}
		for _, b := range stage.Bindings {
			if b.Engine == "wappalyzer" {
				bindings = append(bindings, b)
			}
		}
		programs = stage.Programs
	} else {
		s := ir.NewStage()
		c := ir.Container{Source: "wappalyzer", Path: "fingerprints_data.json", SHA256: "local-fixture"}
		if e := s.AddWapp(c, []byte(`{"apps":{"Single":{"cats":[1],"headers":{"server":"^Acme$"}}}}`)); e != nil {
			t.Fatal(e)
		}
		bindings = s.Bindings
		programs = s.Programs
	}
	oracle, e := wapp.New()
	if e != nil {
		t.Fatal(e)
	}
	decisions, hits := 0, 0
	for _, b := range bindings {
		p := programs[b.ProgramID]
		a := p.Rules[0].Atom
		key := strings.TrimPrefix(a.View, "wapp.header:")
		// NewFromFile uses the exact source slice and the real pinned Wapp
		// loader. This also tests that no other application's implies can make
		// a nonmatching rule look positive.
		path := filepath.Join(t.TempDir(), "one.json")
		raw, _ := json.Marshal(map[string]any{"apps": map[string]json.RawMessage{b.Name: b.Output}})
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
		one, e := wapp.NewFromFile(path, false, false)
		if e != nil {
			t.Fatal(e)
		}
		for _, value := range []string{"", "not a product", regexWitness(t, a.Values[0]), strings.ToUpper(regexWitness(t, a.Values[0]))} {
			parts := map[string][]byte{a.View: []byte(strings.ToLower(value))}
			got := ir.Evaluate(p, ir.Evidence{Version: ir.ViewVersion, Complete: true, Parts: parts})
			old := one.Fingerprint(map[string][]string{key: {value}}, nil)
			_, matched := old[b.Name]
			decisions++
			if matched != (got.State == ir.Matched) {
				t.Fatalf("%s header %q: old=%v new=%+v", b.Name, value, old, got)
			}
			if matched {
				hits++
			}
			if b.Name != "Single" {
				all := oracle.Fingerprint(map[string][]string{key: {value}}, nil)
				if _, ok := all[b.Name]; ok != matched {
					t.Fatalf("full corpus/isolated app discrepancy: %s", b.Name)
				}
			}
		}
		if got := ir.Evaluate(p, ir.Evidence{Version: ir.ViewVersion, Complete: true, Parts: map[string][]byte{}}); got.State != ir.NotMatched {
			t.Fatal("missing header matched")
		}
		decisions++
	}
	if len(bindings) == 0 || hits == 0 {
		t.Fatal("empty Wapp parity coverage")
	}
	report := map[string]any{"converted_bindings": len(bindings), "decisions": decisions, "positive_decisions": hits, "differences": 0, "sample_kind": "synthetic header regex witnesses, upper case, empty and missing headers", "physical_target_requests": 0, "output_policy": "single signal; no version; default confidence 100; original app name and metadata preserved", "retained": "all JS/DOM, tokenizer, implies, version and confidence aggregation policies stay in the existing engines"}
	if dir := os.Getenv("HTTP_IR_REPORT_DIR"); dir != "" {
		raw, _ := json.MarshalIndent(report, "", "  ")
		if e = os.WriteFile(filepath.Join(dir, "wapp-parity.json"), append(raw, '\n'), 0600); e != nil {
			t.Fatal(e)
		}
	}
	t.Logf("Wapp bindings=%d decisions=%d positives=%d differences=0", len(bindings), decisions, hits)
}
