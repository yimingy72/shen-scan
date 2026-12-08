package httpfpir

import (
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestPassiveCompactRuntimeParity(t *testing.T) {
	stage, evidence := passiveKernelFixture()
	full, err := CompilePassive(stage)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := CompilePassiveRuntime(stage)
	if err != nil {
		t.Fatal(err)
	}
	if compact.StageID() != full.StageID() {
		t.Fatal("compact compilation changed frozen identity")
	}
	for _, item := range compact.stage.Items {
		if item.Raw != nil {
			t.Fatal("runtime retained source JSON")
		}
	}
	for _, b := range compact.stage.Bindings {
		if b.Output != nil {
			t.Fatal("runtime retained full output JSON")
		}
	}
	left, right := full.Match(evidence), compact.Match(evidence)
	for i := range left.Results {
		if left.Results[i].Binding != nil {
			left.Results[i].Binding.Output = nil
		}
	}
	if !reflect.DeepEqual(left, right) {
		t.Fatal("compact matcher changed outcomes or source identities")
	}
	if len(stage.Items[0].Raw) == 0 || len(stage.Bindings[0].Output) == 0 {
		t.Fatal("compilation mutated the audit Stage")
	}
}

func TestPassiveSparseBoundedHits(t *testing.T) {
	s, e := passiveKernelFixture()
	index, err := CompilePassive(s)
	if err != nil {
		t.Fatal(err)
	}
	e.Parts["ehole.body"] = []byte(strings.Repeat("foobar", (2<<20)/6))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got := index.Match(e, PassiveMatchOptions{MatchedOnly: true})
	runtime.ReadMemStats(&after)
	if after.TotalAlloc-before.TotalAlloc > 32<<20 {
		t.Fatal("bounded high-hit response materialized an occurrence list")
	}
	if len(got.Results) == 0 || len(got.Results) >= len(s.Units) {
		t.Fatal("sparse runtime result did not filter before copying output plans")
	}
	for _, row := range got.Results {
		if row.Outcome.State != Matched || row.Status != Equivalent {
			t.Fatal("sparse mode promoted an unknown/boundary")
		}
	}
	missing := index.Match(Evidence{Version: ViewVersion, Complete: true}, PassiveMatchOptions{MatchedOnly: true})
	if missing.Stats.UnknownPrograms == 0 {
		t.Fatal("sparse mode turned missing views into negative")
	}
	for _, row := range got.Results {
		if out := index.EvaluateProgram(row.Binding.ProgramID, e); out.State != Matched {
			t.Fatal("cached per-event evaluation differs")
		}
	}
}
