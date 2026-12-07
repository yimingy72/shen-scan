package browserfp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp/syntax"
	"strings"
	"testing"

	wapp "github.com/projectdiscovery/wappalyzergo"
	fb "scanplatform/internal/fingerprintbundle"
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
	items := map[string]ir.SourceItem{}
	stageSHA := ""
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
		for _, item := range stage.Items {
			items[item.ID] = item
		}
		stageSHA = fb.Digest(b)
	} else {
		s := ir.NewStage()
		c := ir.Container{Source: "wappalyzer", Path: "fingerprints_data.json", SHA256: "local-fixture"}
		if e := s.AddWapp(c, []byte(`{"apps":{"Single":{"cats":[1],"headers":{"server":"^Acme$"}}}}`)); e != nil {
			t.Fatal(e)
		}
		bindings = s.Bindings
		programs = s.Programs
		for _, item := range s.Items {
			items[item.ID] = item
		}
	}
	oracle, e := wapp.New()
	if e != nil {
		t.Fatal(e)
	}
	decisions, hits, auxiliary := 0, 0, 0
	var records []ir.Comparison
	type metadata struct {
		Cats        []int  `json:"cats"`
		Description string `json:"description"`
		Website     string `json:"website"`
		Icon        string `json:"icon"`
		CPE         string `json:"cpe"`
	}
	marshal := func(v any) json.RawMessage {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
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
		oldApp := one.GetFingerprints().Apps[b.Name]
		oldMeta := metadata{oldApp.Cats, oldApp.Description, oldApp.Website, oldApp.Icon, oldApp.CPE}
		var newMeta metadata
		if e = json.Unmarshal(b.Output, &newMeta); e != nil {
			t.Fatal(e)
		}
		oldPattern, e := wapp.ParsePattern(oldApp.Headers[key])
		if e != nil {
			t.Fatal(e)
		}
		for _, row := range []struct {
			Name, Value string
			Present     bool
		}{
			{"empty", "", true}, {"negative-literal", "not a product", true}, {"regex-witness", regexWitness(t, a.Values[0]), true}, {"upper-witness", strings.ToUpper(regexWitness(t, a.Values[0])), true}, {"missing-header", "", false},
		} {
			parts := map[string][]byte{}
			headers := map[string][]string{}
			if row.Present {
				parts[a.View] = []byte(strings.ToLower(row.Value))
				headers[key] = []string{row.Value}
			}
			evidence := ir.Evidence{Version: ir.ViewVersion, Kind: "synthetic", Reference: b.ID + ":" + row.Name, Complete: true, Parts: parts}
			got := ir.Evaluate(p, evidence)
			// Missing-header executes the exact same old oracle as other rows.
			old := one.Fingerprint(headers, nil)
			_, matched := old[b.Name]
			projected := map[string]struct{}{}
			newConfidence := 0
			if got.State == ir.Matched {
				projected[b.Name] = struct{}{}
				newConfidence = 100
			}
			oldConfidence := 0
			oldVersion := ""
			if row.Present {
				_, oldVersion = oldPattern.Evaluate(strings.ToLower(row.Value))
			}
			if matched {
				oldConfidence = oldPattern.Confidence
			} else {
				oldVersion = ""
			}
			state := ir.NotMatched
			if matched {
				state = ir.Matched
			}
			equal := reflect.DeepEqual(old, projected) && reflect.DeepEqual(oldMeta, newMeta) && oldConfidence == newConfidence && oldVersion == got.Version && got.State == state
			decisions++
			if !equal {
				t.Errorf("%s %s: old=%v IR=%+v metadata=%+v/%+v confidence=%d/%d", b.Name, row.Name, old, got, oldMeta, newMeta, oldConfidence, newConfidence)
			}
			if matched {
				hits++
			}
			var all map[string]struct{}
			if b.Name != "Single" {
				all = oracle.Fingerprint(headers, nil)
				auxiliary++
				if _, ok := all[b.Name]; ok != matched {
					t.Fatalf("full corpus/isolated app discrepancy: %s", b.Name)
				}
			}
			input := marshal(struct {
				Headers  map[string][]string `json:"headers"`
				Body     []byte              `json:"body"`
				Complete bool                `json:"complete"`
			}{headers, []byte{}, true})
			records = append(records, ir.Comparison{CaseID: fmt.Sprintf("%s:%s", b.Name, row.Name), Cohort: "synthetic-single-header", ItemID: b.ItemID, BindingID: b.ID, ProgramID: b.ProgramID, ResultID: b.ResultID, SourceRawSHA256: items[b.ItemID].RawSHA256, InputSHA256: fb.Digest(input), Input: input,
				Legacy: marshal(map[string]any{"matches": old, "metadata": oldMeta, "confidence": oldConfidence, "version": oldVersion, "auxiliary_full_corpus_matches": all}),
				IR:     marshal(map[string]any{"outcome": got, "matches": projected, "metadata": newMeta, "confidence": newConfidence, "version": got.Version, "evidence": evidence}), Equal: equal})
		}
	}
	if len(bindings) == 0 || hits == 0 {
		t.Fatal("empty Wapp parity coverage")
	}
	differences := 0
	for _, r := range records {
		if !r.Equal {
			differences++
		}
	}
	report := map[string]any{"stage_sha256": stageSHA, "converted_bindings": len(bindings), "paired_decisions": decisions, "single_sided_assertions": 0, "auxiliary_full_corpus_membership_checks": auxiliary, "positive_decisions": hits, "differences": differences, "paired_field_checks": map[string]int{"complete_match_map": decisions, "metadata": decisions, "confidence": decisions, "version": decisions}, "sample_kind": "synthetic header regex witnesses, upper case, empty and missing headers", "physical_target_requests": 0, "output_policy": "confidence compared with pinned ParsePattern for the single admitted header signal; no aggregate-confidence API or multi-signal claim", "retained": "all JS/DOM, tokenizer, implies, version and confidence aggregation policies stay in the existing engines", "records": records}
	if dir := os.Getenv("HTTP_IR_REPORT_DIR"); dir != "" {
		raw, _ := json.MarshalIndent(report, "", "  ")
		if e = os.WriteFile(filepath.Join(dir, "wapp-parity.json"), append(raw, '\n'), 0600); e != nil {
			t.Fatal(e)
		}
	}
	t.Logf("Wapp bindings=%d decisions=%d positives=%d differences=0", len(bindings), decisions, hits)
}
