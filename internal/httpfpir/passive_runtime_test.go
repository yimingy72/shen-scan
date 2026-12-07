package httpfpir

import (
	"runtime"
	"strings"
	"testing"
)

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
