package goby

import (
	"sort"

	"github.com/chainreactors/words/logic"
)

type candidateIndex struct {
	featurePrefixes [5]map[string][]int
	absentMatches   []int
}

func newCandidateIndex(fingers []*GobyFinger) *candidateIndex {
	index := &candidateIndex{}
	for i, finger := range fingers {
		// Expressions true with every feature absent need a fallback. This
		// handles negations and is_equal=false without rewriting the formula.
		absent := make(map[string]bool, len(finger.Rule))
		fallback := false
		prefixes := map[string]bool{}
		for _, rule := range finger.Rule {
			absent[rule.Label] = !rule.IsEquel
			if rule.Feature == "" {
				fallback = true
			} else {
				n := len(rule.Feature)
				if n > 4 {
					n = 4
				}
				prefixes[rule.Feature[:n]] = true
			}
		}
		if fallback || logic.EvalLogic(finger.logicExpr, absent) {
			index.absentMatches = append(index.absentMatches, i)
			continue
		}
		for prefix := range prefixes {
			n := len(prefix)
			if index.featurePrefixes[n] == nil {
				index.featurePrefixes[n] = map[string][]int{}
			}
			index.featurePrefixes[n][prefix] = append(index.featurePrefixes[n][prefix], i)
		}
	}
	return index
}

// Candidates preserves source order; every returned finger still runs Match.
// raw has the same lowercase representation used by MatchRaw and the worker.
func (engine *GobyEngine) Candidates(raw string) []*GobyFinger {
	if engine.index == nil {
		return engine.Fingers
	}
	// Four-byte prefixes bound memory even for very long features. Short
	// words retain their exact lengths; byte windows include overlapping hits.
	set := make(map[int]bool, len(engine.index.absentMatches))
	for _, i := range engine.index.absentMatches {
		set[i] = true
	}
	for n, prefixes := range engine.index.featurePrefixes {
		if len(prefixes) == 0 {
			continue
		}
		for offset := 0; offset+n <= len(raw); offset++ {
			for _, i := range prefixes[raw[offset:offset+n]] {
				set[i] = true
			}
		}
	}
	order := make([]int, 0, len(set))
	for i := range set {
		order = append(order, i)
	}
	sort.Ints(order)
	result := make([]*GobyFinger, 0, len(order))
	for _, i := range order {
		result = append(result, engine.Fingers[i])
	}
	return result
}
