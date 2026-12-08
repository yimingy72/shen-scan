package httpfpir

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/chainreactors/utils/ahocorasick"
)

type PassiveCompileStats struct {
	Programs, Bindings, Units, RegexCompiles                          int
	IndexedPrograms, FallbackPrograms, ACTables, ACPatterns, ACStates int
}

type PassiveMatchStats struct {
	ProgramsEvaluated, ProgramsFiltered, ProgramsBoundary                     int
	FallbackEvaluated, RegexSearches, ACScans, ACBytes, ACHits                int
	MatchedPrograms, NotMatchedPrograms, UnknownPrograms, UnsupportedPrograms int
}

type PassiveMatchOptions struct{ MatchedOnly bool }

// BoundOutcome preserves one source-unit obligation, including nonconverted
// boundaries. Binding.Output is the original output plan, not a normalized
// product claim. SourceItemID resolves exact source bytes through SourceItem.
type BoundOutcome struct {
	ItemID    string     `json:"source_item_id"`
	Source    Container  `json:"source"`
	Selector  string     `json:"selector"`
	RawSHA256 string     `json:"source_raw_sha256"`
	Status    string     `json:"conversion_status"`
	Reason    string     `json:"conversion_reason"`
	Unit      SourceUnit `json:"source_unit"`
	Binding   *Binding   `json:"binding,omitempty"`
	Outcome   Outcome    `json:"outcome"`
}

type PassiveEvaluation struct {
	StageID string            `json:"stage_id"`
	Results []BoundOutcome    `json:"results"`
	Stats   PassiveMatchStats `json:"stats"`
}

type viewKey struct {
	view string
	fold bool
}
type literalAnchor struct {
	viewKey
	word string
}
type passiveViewIndex struct {
	key viewKey
	ac  *ahocorasick.KeywordIndex
}

// PassiveIndex owns an immutable Stage copy and compiled regex/AC data. It has
// no transport, browser, active-template or runtime-publication interface.
// Concurrent Match calls are read-only; callers own their evidence for a call.
type PassiveIndex struct {
	id       string
	stage    *Stage
	ids      []string
	programs []Program
	fallback []bool
	views    []passiveViewIndex
	regex    map[string]*regexp.Regexp
	bindings map[string]Binding
	stats    PassiveCompileStats
}

func CompilePassive(s *Stage) (*PassiveIndex, error) {
	return compilePassiveIndex(s, false)
}

// CompilePassiveRuntime retains provenance and executable programs, but leaves
// source packets and output JSON in the frozen bundle. Runtime callers project
// their small output metadata once, before releasing that bundle.
func CompilePassiveRuntime(s *Stage) (*PassiveIndex, error) {
	return compilePassiveIndex(s, true)
}

func compilePassiveIndex(s *Stage, compact bool) (*PassiveIndex, error) {
	if s == nil {
		return nil, fmt.Errorf("nil passive Stage")
	}
	idx := &PassiveIndex{regex: map[string]*regexp.Regexp{}}
	validated := map[string]bool{}
	// The same Stage validator still checks EVERY binding. Only the already
	// validated program and identical regex strings share compiler work.
	err := s.validate(func(p Program) error {
		id := ID("program", p)
		if validated[id] {
			return nil
		}
		err := validateProgram(p, func(pattern string) (*regexp.Regexp, error) {
			if re := idx.regex[pattern]; re != nil {
				return re, nil
			}
			idx.stats.RegexCompiles++
			re, err := regexp.Compile(pattern)
			if err == nil {
				idx.regex[pattern] = re
			}
			return re, err
		})
		if err == nil {
			validated[id] = true
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	idx.id = ID("passive-stage-v1", s)
	if compact {
		copy := *s
		copy.Items = slices.Clone(s.Items)
		copy.Bindings = slices.Clone(s.Bindings)
		for i := range copy.Items {
			copy.Items[i].Raw = nil
		}
		for i := range copy.Bindings {
			copy.Bindings[i].Output = nil
		}
		idx.stage = cloneValidatedStage(&copy)
	} else {
		idx.stage = cloneValidatedStage(s)
	}
	idx.bindings = make(map[string]Binding, len(idx.stage.Bindings))
	for _, binding := range idx.stage.Bindings {
		idx.bindings[binding.ID] = binding
	}
	idx.ids = SortedKeys(idx.stage.Programs)
	idx.stats.Programs, idx.stats.Bindings, idx.stats.Units = len(idx.ids), len(s.Bindings), len(s.Units)
	buckets := map[viewKey]map[string][]int{}
	for i, id := range idx.ids {
		p := idx.stage.Programs[id]
		idx.programs = append(idx.programs, p)
		anchors, safe := programAnchors(p)
		idx.fallback = append(idx.fallback, !safe)
		if !safe {
			idx.stats.FallbackPrograms++
			continue
		}
		idx.stats.IndexedPrograms++
		seen := map[literalAnchor]bool{}
		for _, a := range anchors {
			if seen[a] {
				continue
			}
			seen[a] = true
			if buckets[a.viewKey] == nil {
				buckets[a.viewKey] = map[string][]int{}
			}
			buckets[a.viewKey][a.word] = append(buckets[a.viewKey][a.word], i)
		}
	}
	keys := make([]viewKey, 0, len(buckets))
	for key := range buckets {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b viewKey) int {
		if order := strings.Compare(a.view, b.view); order != 0 {
			return order
		}
		if a.fold == b.fold {
			return 0
		}
		if a.fold {
			return 1
		}
		return -1
	})
	for _, key := range keys {
		words := SortedKeys(buckets[key])
		builder := ahocorasick.NewKeywordIndexBuilder().SetOverlapping(true)
		for _, word := range words {
			for _, i := range buckets[key][word] {
				builder.AddKeyword(word, i)
			}
		}
		idx.views = append(idx.views, passiveViewIndex{key: key, ac: builder.Build()})
		idx.stats.ACTables++
		idx.stats.ACPatterns += len(words)
	}
	// The existing streaming KeywordIndex does not expose its state count.
	// -1 is unavailable, never an invented zero; old offline evidence is retained.
	idx.stats.ACStates = -1
	return idx, nil
}

func (idx *PassiveIndex) StageID() string            { return idx.id }
func (idx *PassiveIndex) Stats() PassiveCompileStats { return idx.stats }

func (idx *PassiveIndex) GobyCandidate(id, raw string) string {
	return GobyCandidate(idx.stage.Programs[id], raw)
}

func (idx *PassiveIndex) SourceItem(id string) (SourceItem, bool) {
	for _, item := range idx.stage.Items {
		if item.ID == id {
			item.Raw = slices.Clone(item.Raw)
			return item, true
		}
	}
	return SourceItem{}, false
}

func (idx *PassiveIndex) Match(e Evidence, options ...PassiveMatchOptions) PassiveEvaluation {
	batch := PassiveEvaluation{StageID: idx.id}
	matchedOnly := len(options) > 0 && options[0].MatchedOnly
	candidates := map[int]bool{}
	if e.Version == ViewVersion && e.Complete {
		for _, view := range idx.views {
			raw, present := e.Parts[view.key.view]
			if !present {
				continue
			}
			if view.key.fold {
				raw = []byte(strings.ToLower(string(raw)))
			}
			batch.Stats.ACScans++
			batch.Stats.ACBytes += len(raw)
			// Overlapping hits are required: a shorter/longer keyword must not
			// suppress another program. AC hits never replace AST evaluation.
			before := len(candidates)
			view.ac.MatchSourcesInto(raw, candidates)
			// Distinct candidate additions, not a materialized occurrence list.
			batch.Stats.ACHits += len(candidates) - before
		}
	}
	outcomes := make(map[string]Outcome, len(idx.ids))
	lookup := func(pattern string) (*regexp.Regexp, error) {
		if re := idx.regex[pattern]; re != nil {
			return re, nil
		}
		return nil, fmt.Errorf("missing compiled passive regex")
	}
	for i, p := range idx.programs {
		var result Outcome
		if boundary, stop := programBoundary(p, e); stop {
			result = boundary
			batch.Stats.ProgramsBoundary++
		} else if !idx.fallback[i] && !candidates[i] {
			result = Outcome{State: NotMatched}
			batch.Stats.ProgramsFiltered++
		} else {
			batch.Stats.ProgramsEvaluated++
			if idx.fallback[i] {
				batch.Stats.FallbackEvaluated++
			}
			result = evaluateRules(p, e, lookup, &batch.Stats.RegexSearches)
		}
		outcomes[idx.ids[i]] = result
		switch result.State {
		case Matched:
			batch.Stats.MatchedPrograms++
		case NotMatched:
			batch.Stats.NotMatchedPrograms++
		case Unknown:
			batch.Stats.UnknownPrograms++
		default:
			batch.Stats.UnsupportedPrograms++
		}
	}
	for i, item := range idx.stage.Items {
		if matchedOnly && (item.Status != Equivalent || outcomes[idx.bindings[idx.stage.Units[i].BindingIDs[0]].ProgramID].State != Matched) {
			continue
		}
		unit := cloneUnit(idx.stage.Units[i])
		row := BoundOutcome{ItemID: item.ID, Source: item.Container, Selector: item.Selector, RawSHA256: item.RawSHA256, Status: item.Status, Reason: item.Reason, Unit: unit,
			Outcome: Outcome{State: Unsupported, Diagnostic: item.Status + ": " + item.Reason}}
		if item.Status == Equivalent {
			b := idx.bindings[unit.BindingIDs[0]]
			b.Output = slices.Clone(b.Output)
			row.Binding = &b
			row.Outcome = outcomes[b.ProgramID]
			if row.Outcome.Detail != nil {
				copy := *row.Outcome.Detail
				row.Outcome.Detail = &copy
			}
		}
		batch.Results = append(batch.Results, row)
	}
	return batch
}

// EvaluateProgram is for a source's additional evidence events (EHole emits
// once per successful icon). It shares the compiled program, not a new Stage.
func (idx *PassiveIndex) EvaluateProgram(id string, e Evidence) Outcome {
	p, ok := idx.stage.Programs[id]
	if !ok {
		return Outcome{State: Unsupported, Diagnostic: "unknown passive program"}
	}
	if r, stop := programBoundary(p, e); stop {
		return r
	}
	return evaluateRules(p, e, func(pattern string) (*regexp.Regexp, error) {
		if re := idx.regex[pattern]; re != nil {
			return re, nil
		}
		return nil, fmt.Errorf("missing compiled passive regex")
	}, nil)
}

// Conservative necessary-positive anchors. Every OR/rule alternative needs
// one; an AND may use any guaranteed positive child. No regex heuristics,
// negation, empty literals, status/hash or favicon event flattening.
func programAnchors(p Program) ([]literalAnchor, bool) {
	var result []literalAnchor
	for _, rule := range p.Rules {
		anchors, safe := expressionAnchors(rule)
		if !safe {
			return nil, false
		}
		result = append(result, anchors...)
	}
	return result, len(result) > 0
}

func expressionAnchors(x Expr) ([]literalAnchor, bool) {
	if x.Op == "atom" {
		a := x.Atom
		if a.Kind != "word" || a.Negative || a.View == "icons.each.mmh3" || a.View == "hub.favicon_hash" || a.View == "nuclei.favicon_hash" {
			return nil, false
		}
		var result []literalAnchor
		for _, word := range a.Values {
			if a.Fold {
				word = strings.ToLower(word)
			}
			if word == "" {
				if a.Condition == "or" {
					return nil, false
				}
				continue
			}
			result = append(result, literalAnchor{viewKey{a.View, a.Fold}, word})
		}
		return result, len(result) > 0
	}
	if x.Op != "and" && x.Op != "or" {
		return nil, false
	}
	var result []literalAnchor
	for _, child := range x.Children {
		anchors, safe := expressionAnchors(child)
		if x.Op == "and" && safe {
			return anchors, true
		}
		if x.Op == "or" && !safe {
			return nil, false
		}
		result = append(result, anchors...)
	}
	return result, x.Op == "or" && len(result) > 0
}

func cloneUnit(u SourceUnit) SourceUnit {
	u.BindingIDs = slices.Clone(u.BindingIDs)
	u.LegacyCapabilities = slices.Clone(u.LegacyCapabilities)
	u.RetainedCapabilities = slices.Clone(u.RetainedCapabilities)
	return u
}

func cloneValidatedStage(s *Stage) *Stage {
	copy := *s
	copy.Items = slices.Clone(s.Items)
	copy.Units = slices.Clone(s.Units)
	copy.Bindings = slices.Clone(s.Bindings)
	copy.Programs = make(map[string]Program, len(s.Programs))
	var expr func(Expr) Expr
	expr = func(x Expr) Expr {
		if x.Atom != nil {
			a := *x.Atom
			a.Values = slices.Clone(a.Values)
			x.Atom = &a
		}
		x.Children = slices.Clone(x.Children)
		for i := range x.Children {
			x.Children[i] = expr(x.Children[i])
		}
		return x
	}
	for id, p := range s.Programs {
		p.Paths, p.Rules = slices.Clone(p.Paths), slices.Clone(p.Rules)
		for i := range p.Rules {
			p.Rules[i] = expr(p.Rules[i])
		}
		copy.Programs[id] = p
	}
	for i := range copy.Items {
		copy.Items[i].Raw = slices.Clone(copy.Items[i].Raw)
		copy.Units[i] = cloneUnit(copy.Units[i])
	}
	for i := range copy.Bindings {
		copy.Bindings[i].Output = slices.Clone(copy.Bindings[i].Output)
	}
	return &copy
}
