package httpfpir

import (
	"encoding/json"
	"reflect"
	"sync"
	"testing"

	fb "scanplatform/internal/fingerprintbundle"
)

func addPassiveFixture(s *Stage, name, source, status string, p *Program) {
	raw, _ := json.Marshal(map[string]string{"fixture": name})
	u := SourceUnit{UnitKey: source + ":" + name, ResultID: "result:" + name, LegacyCapabilities: []string{"passive_static"}, LegacyExecutable: status == Equivalent || status == Retained}
	s.Add(SourceItem{Container: Container{Source: source, Repository: "https://fixture.invalid/" + source, Revision: "synthetic-v1", Path: "fixtures.json", SHA256: fb.Digest(raw), DecodedSHA256: fb.Digest(raw), Notice: "synthetic fixture"}, Selector: "/" + name, Raw: raw, CanonicalSHA256: fb.Digest(raw), Status: status, Reason: "synthetic " + status}, u,
		Binding{UnitKey: u.UnitKey, ResultID: u.ResultID, Engine: source, Name: name, Output: raw}, p)
}

func passiveKernelFixture() (*Stage, Evidence) {
	s := NewStage()
	word := func(view, value string) Expr { return atom("word", view, []string{value}, "or", "word", 2) }
	add := func(name string, p *Program) { addPassiveFixture(s, name, "ehole", Equivalent, p) }
	fold := word("ehole.body", "TOKEN")
	fold.Atom.Fold = true
	add("fold", program("ehole-v2", fold))
	addPassiveFixture(s, "shared-other-source", "fingers", Equivalent, program("ehole-v2", fold))
	add("case", program("neutron-http-local-v1", word("hub.body", "Needle")))
	add("binary", program("ehole-v2", word("ehole.body", "\x00\xff")))
	add("prefix", program("ehole-v2", word("ehole.body", "foo")))
	add("overlap", program("ehole-v2", word("ehole.body", "foobar")))
	negative := word("ehole.body", "blocked")
	negative.Atom.Negative = true
	add("and-negative", program("ehole-v2", Expr{Op: "and", Children: []Expr{fold, negative}}))
	add("or-negative", program("ehole-v2", Expr{Op: "or", Children: []Expr{fold, negative}}))
	add("empty-word", program("ehole-v2", atom("word", "ehole.body", []string{"", "absent"}, "or", "word", 0)))
	add("goby-not", program("goby-bool-v1", Expr{Op: "not", Children: []Expr{word("goby.raw", "blocked")}}))
	version := atom("regex", "ehole.body", []string{`Acme/([0-9]+)`}, "or", "regex", 7)
	version.Atom.Capture = 1
	add("version", program("ehole-v2", word("ehole.body", "missing"), version))
	add("same-regex", program("neutron-http-local-v1", atom("regex", "hub.body", []string{`Acme/([0-9]+)`}, "or", "regex", 0)))
	add("empty-regex", program("neutron-http-local-v1", atom("regex", "hub.body", []string{"^"}, "or", "regex", 0)))
	path := program("neutron-http-local-v1", word("hub.all", "bodyX-Test: token"))
	path.Paths = []string{"{{BaseURL}}/login?x=1"}
	add("url-all", path)
	add("icons-each", program("ehole-v2", atom("set", "icons.each.mmh3", []string{"1", "2"}, "or", "favicon", 3)))
	add("hub-icons", program("neutron-http-local-v1", atom("set", "hub.favicon_hash", []string{"1", "2"}, "and", "favicon", 0)))
	add("nuclei-icons", program("neutron-http-replay-v1", atom("set", "nuclei.favicon_hash", []string{"1", "2"}, "and", "favicon", 0)))
	wapp := word("wapp.header:server", "blocked")
	wapp.Atom.Negative = true
	add("optional-header", program("wappalyzer-v0.2.96-header-single", wapp))
	for _, status := range []string{Retained, CatalogOnly, Rejected} {
		addPassiveFixture(s, status, "nuclei", status, nil)
	}
	e := Evidence{Version: ViewVersion, Kind: "synthetic", Complete: true, EntryURL: "http://fixture.invalid", FinalURL: "http://fixture.invalid/login?x=1", Parts: map[string][]byte{
		"ehole.body": []byte("TOKEN Acme/42 foobar\x00\xff"), "hub.body": []byte("Needle Acme/42"), "goby.raw": []byte("anything"), "hub.all": []byte("bodyX-Test: token"), "hub.favicon_hash": []byte("1 2"), "nuclei.favicon_hash": []byte("1 2"),
	}, Icons: []Icon{{URL: "http://fixture.invalid/a.ico", MMH3: "1"}, {URL: "http://fixture.invalid/b.ico", MMH3: "2"}}}
	return s, e
}

func assertPassiveReference(t *testing.T, s *Stage, idx *PassiveIndex, e Evidence) PassiveEvaluation {
	t.Helper()
	got := idx.Match(e)
	if got.StageID != idx.StageID() || len(got.Results) != len(s.Units) {
		t.Fatal("lost frozen Stage/unit identity")
	}
	bindings := map[string]Binding{}
	for _, b := range s.Bindings {
		bindings[b.ID] = b
	}
	for i, row := range got.Results {
		item, unit := s.Items[i], s.Units[i]
		if row.ItemID != item.ID || row.Source != item.Container || row.Selector != item.Selector || row.RawSHA256 != item.RawSHA256 || row.Status != item.Status || row.Reason != item.Reason || !reflect.DeepEqual(row.Unit, unit) {
			t.Fatalf("lost provenance/legacy unit %d", i)
		}
		want := Outcome{State: Unsupported, Diagnostic: item.Status + ": " + item.Reason}
		if item.Status == Equivalent {
			binding := bindings[unit.BindingIDs[0]]
			if row.Binding == nil || !reflect.DeepEqual(*row.Binding, binding) {
				t.Fatal("binding/output identity changed")
			}
			want = Evaluate(s.Programs[binding.ProgramID], e)
		} else if row.Binding != nil {
			t.Fatal("nonconverted item acquired binding")
		}
		if !reflect.DeepEqual(row.Outcome, want) {
			t.Fatalf("%s: got %+v, reference %+v", unit.UnitKey, row.Outcome, want)
		}
	}
	if got.Stats.ProgramsBoundary+got.Stats.ProgramsEvaluated+got.Stats.ProgramsFiltered != len(s.Programs) {
		t.Fatal("program work denominator does not reconcile")
	}
	return got
}

func TestPassiveCompiledParityAndBoundaries(t *testing.T) {
	s, full := passiveKernelFixture()
	idx, err := CompilePassive(s)
	if err != nil {
		t.Fatal(err)
	}
	if stats := idx.Stats(); stats.Programs != len(s.Programs) || stats.Bindings != 18 || stats.RegexCompiles != 2 || stats.IndexedPrograms == 0 || stats.FallbackPrograms == 0 || stats.ACStates == 0 {
		t.Fatalf("compiler did not share exact programs/regex: %+v", stats)
	}
	inputs := []Evidence{full}
	empty := full
	empty.Parts = map[string][]byte{}
	for key := range full.Parts {
		empty.Parts[key] = nil
	}
	inputs = append(inputs, empty)
	missing := full
	missing.Parts = nil
	inputs = append(inputs, missing)
	wrong := full
	wrong.Version = "old-view"
	inputs = append(inputs, wrong)
	partial := full
	partial.Complete = false
	inputs = append(inputs, partial)
	url := full
	url.FinalURL = "http://fixture.invalid/login?x=2"
	inputs = append(inputs, url)
	icons := full
	icons.Icons = nil
	inputs = append(inputs, icons)
	one := full
	one.Icons = []Icon{{MMH3: "1", MD5: "2"}}
	inputs = append(inputs, one)
	for _, e := range inputs {
		assertPassiveReference(t, s, idx, e)
	}
	result := idx.Match(full)
	if result.Results[10].Outcome.Version != "42" || result.Results[10].Outcome.RuleIndex != 1 || result.Results[15].Outcome.State != NotMatched || result.Results[16].Outcome.State != Matched {
		t.Fatal("capture/rule order or per-icon/aggregate semantics changed")
	}
	if idx.Match(missing).Results[0].Outcome.State != Unknown {
		t.Fatal("candidate filter hid missing evidence")
	}
}

func TestPassiveCompiledIsolationAndConcurrentReads(t *testing.T) {
	s, e := passiveKernelFixture()
	idx, err := CompilePassive(s)
	if err != nil {
		t.Fatal(err)
	}
	want := idx.Match(e)
	// Caller mutation after compile must not alter programs, output bytes, source
	// bytes, paths, binding obligations, or the returned provenance of any call.
	for id, p := range s.Programs {
		p.Rules[0] = Expr{Op: "const", Value: false}
		s.Programs[id] = p
	}
	s.Items[0].Raw[0] = '!'
	s.Units[0].BindingIDs[0] = "changed"
	s.Bindings[0].Output[0] = '!'
	if !reflect.DeepEqual(idx.Match(e), want) {
		t.Fatal("caller changed immutable compiler state")
	}
	item, ok := idx.SourceItem(want.Results[0].ItemID)
	if !ok || fb.Digest(item.Raw) != item.RawSHA256 {
		t.Fatal("source raw bytes not traceable")
	}
	item.Raw[0] = '!'
	mutated := idx.Match(e)
	mutated.Results[0].Binding.Output[0] = '!'
	mutated.Results[0].Unit.BindingIDs[0] = "changed"
	mutated.Results[0].Outcome.Detail.Value = "changed"
	if !reflect.DeepEqual(idx.Match(e), want) {
		t.Fatal("returned result aliases compiled state")
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 3; j++ {
				if !reflect.DeepEqual(idx.Match(e), want) {
					t.Error("concurrent read differs")
				}
			}
		}()
	}
	wg.Wait()
}

func TestPassiveCompiledRejectsInvalidProgramAndEveryBinding(t *testing.T) {
	for _, bad := range []*Program{program("ehole-v2", atom("regex", "ehole.body", []string{"["}, "or", "regex", 0)), program("ehole-v2", Expr{Op: "atom"})} {
		s := NewStage()
		addPassiveFixture(s, "bad", "ehole", Equivalent, bad)
		if s.Validate() == nil {
			t.Fatal("public validation accepted invalid program")
		}
		if idx, err := CompilePassive(s); idx != nil || err == nil {
			t.Fatal("compiler accepted invalid program")
		}
	}
	s, _ := passiveKernelFixture()
	s.Bindings[1].UnitKey = "wrong"
	if idx, err := CompilePassive(s); idx != nil || err == nil {
		t.Fatal("shared program skipped binding validation")
	}
}
