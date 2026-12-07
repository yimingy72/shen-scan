package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	fingers "github.com/chainreactors/fingers"
	"github.com/chainreactors/fingers/common"
	"github.com/chainreactors/fingers/ehole"
	"github.com/chainreactors/fingers/fingerprinthub"
	native "github.com/chainreactors/fingers/fingers"
	"github.com/chainreactors/fingers/goby"
	fb "scanplatform/internal/fingerprintbundle"
	ir "scanplatform/internal/httpfpir"
	"scanplatform/internal/webevidence"
)

type passiveOutputPlan struct {
	b                     ir.Binding
	native                *native.Finger
	goby                  *goby.GobyFinger
	name, vendor, product string
	iconOnly              bool
}

// One instance belongs to the helper's single immutable package. Historical
// requests use matchEvidence; only an explicitly frozen new profile uses this.
// The IPC loop serializes SDK projections; the index itself is read-only.
type passiveRuntime struct {
	index          *ir.PassiveIndex
	plans          map[string]*passiveOutputPlan
	retainedNative []*native.Finger
	retainedGoby   []*goby.GobyFinger
	retainedEHole  []*ehole.Fingerprint
	retainedHub    *fingerprinthub.FingerPrintHubEngine
	calls          int
}

func newPassiveRuntime(p fb.Package, engine *fingers.Engine) (*passiveRuntime, error) {
	if p.Legacy() {
		return nil, fmt.Errorf("passive IR requires a current frozen package")
	}
	stage, err := ir.ConvertBundle(p)
	if err != nil {
		return nil, err
	}
	index, err := ir.CompilePassive(stage)
	if err != nil {
		return nil, err
	}
	r := &passiveRuntime{index: index, plans: map[string]*passiveOutputPlan{}}
	natives := map[string]*native.Finger{}
	for _, f := range engine.Fingers().HTTPFingers {
		natives[f.SourceHash] = f
	}
	gobys := map[string]*goby.GobyFinger{}
	for _, f := range engine.Goby().Fingers {
		gobys[f.SourceHash] = f
	}
	items := map[string]ir.SourceItem{}
	retained := map[string]map[string]bool{}
	var hubRaw []json.RawMessage
	for i, item := range stage.Items {
		items[item.ID] = item
		if item.Status != ir.Retained || !stage.Units[i].LegacyExecutable {
			continue
		}
		if retained[item.Container.Source] == nil {
			retained[item.Container.Source] = map[string]bool{}
		}
		retained[item.Container.Source][item.CanonicalSHA256] = true
		if item.Container.Source == fingers.FingerPrintEngine {
			hubRaw = append(hubRaw, item.Raw)
		}
	}
	for _, b := range stage.Bindings {
		item := items[b.ItemID]
		plan := &passiveOutputPlan{b: b, name: b.Name, native: natives[item.CanonicalSHA256], goby: gobys[item.CanonicalSHA256]}
		program := stage.Programs[b.ProgramID]
		plan.iconOnly = len(program.Rules) == 1 && program.Rules[0].Atom != nil && program.Rules[0].Atom.View == "icons.each.mmh3"
		if b.Engine == fingers.FingersEngine && plan.native == nil || b.Engine == fingers.GobyEngine && plan.goby == nil {
			return nil, fmt.Errorf("missing frozen SDK output plan: %s", b.ID)
		}
		if b.Engine == fingers.FingerPrintEngine {
			var meta struct {
				ID   string `json:"id"`
				Info struct {
					Name     string         `json:"name"`
					Metadata map[string]any `json:"metadata"`
				} `json:"info"`
			}
			if err := json.Unmarshal(b.Output, &meta); err != nil {
				return nil, err
			}
			plan.name = meta.Info.Name
			if plan.name == "" {
				plan.name = meta.ID
			}
			plan.vendor, _ = meta.Info.Metadata["vendor"].(string)
			plan.product, _ = meta.Info.Metadata["product"].(string)
		}
		r.plans[b.ID] = plan
	}
	seen := map[string]bool{}
	for _, f := range engine.Fingers().HTTPFingers {
		if retained[fingers.FingersEngine][f.SourceHash] && !seen[f.SourceHash] {
			r.retainedNative = append(r.retainedNative, f)
			seen[f.SourceHash] = true
		}
	}
	seen = map[string]bool{}
	for _, f := range engine.Goby().Fingers {
		if retained[fingers.GobyEngine][f.SourceHash] && !seen[f.SourceHash] {
			r.retainedGoby = append(r.retainedGoby, f)
			seen[f.SourceHash] = true
		}
	}
	seen = map[string]bool{}
	for _, f := range engine.EHole().Fingerprints {
		if retained[fingers.EHoleEngine][f.SourceHash] && !seen[f.SourceHash] {
			r.retainedEHole = append(r.retainedEHole, f)
			seen[f.SourceHash] = true
		}
	}
	if len(hubRaw) > 0 {
		data, _ := json.Marshal(hubRaw)
		r.retainedHub, err = fingerprinthub.NewFingerPrintHubEngine(data, []byte("[]"))
		if err != nil {
			return nil, err
		}
		r.retainedHub.MatchDetailEnabled = true
	}
	return r, nil
}

func passiveSelectionHash(options *webevidence.WebScanOptions) string {
	selection := webevidence.FullProfile + "|" + fb.SelectionProfile + "|" + fb.EngineRevision
	if options != nil {
		raw, _ := json.Marshal(options)
		selection += "|" + string(raw)
	}
	return fb.Digest([]byte(selection))
}

func validatePassiveAssignment(input webevidence.MatchRequest, bundle string, legacy bool) error {
	if input.WebScanOptions == nil {
		return nil
	}
	profile := input.WebScanOptions.PassiveMatcherProfile
	if !webevidence.ValidPassiveMatcherProfile(profile) {
		return fmt.Errorf("unsupported passive matcher profile")
	}
	if profile == "" {
		return nil
	}
	if legacy || input.ExecutionProfile != webevidence.FullProfile || input.ExpectedBundle != bundle || input.Identity.ManifestHash == "" || input.Identity.SelectionProfileHash != passiveSelectionHash(input.WebScanOptions) {
		return fmt.Errorf("passive IR requires the frozen current package/profile/selection identity")
	}
	return nil
}

func (p *passiveOutputPlan) frame(outcome ir.Outcome, raw string) (*common.Framework, string) {
	if outcome.State != ir.Matched {
		return nil, ""
	}
	var detail *common.MatchDetail
	if outcome.Detail != nil {
		detail = &common.MatchDetail{RuleIndex: outcome.RuleIndex, MatcherType: outcome.Detail.Type, MatcherIndex: outcome.Detail.Index, MatcherValue: outcome.Detail.Value}
	}
	var frame *common.Framework
	reason := ""
	switch p.b.Engine {
	case fingers.FingersEngine:
		frame, _ = p.native.ToResult(true, false, outcome.Version, outcome.RuleIndex)
		frame.IsFocus = p.native.Focus
		for _, tag := range p.native.Tags {
			frame.AddTag(tag)
		}
		if detail == nil {
			detail = &common.MatchDetail{RuleIndex: outcome.RuleIndex}
		}
	case fingers.FingerPrintEngine:
		frame = common.NewFramework(p.name, common.FrameFromFingerprintHub)
		frame.Vendor, frame.Product = p.vendor, p.product
	case fingers.EHoleEngine:
		frame = common.NewFramework(p.name, common.FrameFromEhole)
	case fingers.GobyEngine:
		frame = common.NewFramework(p.name, common.FrameFromGoby)
		detail = nil
		for i, feature := range p.goby.Rule {
			if feature.IsEquel && strings.Contains(raw, feature.Feature) {
				detail = &common.MatchDetail{MatcherType: "word", MatcherIndex: i, MatcherValue: feature.Feature}
				break
			}
		}
		reason = p.goby.CandidateReason(raw)
	}
	if frame != nil {
		frame.MatchDetail = detail
	}
	return frame, reason
}

func (r *passiveRuntime) match(engine *fingers.Engine, input webevidence.MatchRequest) ([]webevidence.Match, *webevidence.PassiveExecution, error) {
	r.calls++
	trace := &webevidence.PassiveExecution{Profile: webevidence.PassiveIRProfile, StageID: r.index.StageID(), IndexBuilds: 1, Calls: r.calls, State: "complete"}
	v, err := runtimePassiveViews(input)
	if err != nil {
		trace.State = "error"
		return nil, trace, err
	}
	if !v.evidence.Complete {
		trace.State = "unknown"
		trace.UnknownPrograms = r.index.Stats().Programs
		return nil, trace, nil
	}
	batch := r.index.Match(v.evidence, ir.PassiveMatchOptions{MatchedOnly: true})
	trace.ProgramsEvaluated, trace.ProgramsFiltered, trace.UnknownPrograms = batch.Stats.ProgramsEvaluated, batch.Stats.ProgramsFiltered, batch.Stats.UnknownPrograms
	type hit struct {
		engine, id string
		frame      *common.Framework
		reason     string
		row        *ir.BoundOutcome
	}
	var hits []hit
	seen := map[string]bool{}
	raw := string(v.evidence.Parts["goby.raw"])
	for i := range batch.Results {
		row := &batch.Results[i]
		plan := r.plans[row.Binding.ID]
		if seen[plan.b.ResultID] {
			continue
		}
		seen[plan.b.ResultID] = true
		if plan.iconOnly {
			for _, icon := range v.evidence.Icons {
				one := v.evidence
				one.Icons = []ir.Icon{icon}
				trace.IconEvaluations++
				outcome := r.index.EvaluateProgram(plan.b.ProgramID, one)
				if frame, reason := plan.frame(outcome, raw); frame != nil {
					hits = append(hits, hit{plan.b.Engine, plan.b.ResultID, frame, reason, row})
				}
			}
		} else if frame, reason := plan.frame(row.Outcome, raw); frame != nil {
			hits = append(hits, hit{plan.b.Engine, plan.b.ResultID, frame, reason, row})
		}
	}
	for _, f := range r.retainedNative {
		trace.RetainedEvaluations++
		if frame, _, ok := f.PassiveMatch(v.content); ok {
			hits = append(hits, hit{engine: fingers.FingersEngine, id: fb.StableRecordID(fingers.FingersEngine, "resources/fingers_http.json.gz", f.SourceHash), frame: frame})
		}
	}
	for _, f := range r.retainedGoby {
		trace.RetainedEvaluations++
		if frame := f.Match(raw); frame != nil {
			hits = append(hits, hit{engine: fingers.GobyEngine, id: fb.StableRecordID(fingers.GobyEngine, "resources/goby.json.gz", f.SourceHash), frame: frame, reason: f.CandidateReason(raw)})
		}
	}
	if r.retainedHub != nil {
		trace.RetainedHubCalls++
		r.retainedHub.WebMatchWithIconsAtURL(v.hubRaw, v.icons, matchEntryURL(input), input.Response.URL, func(hash string, frame *common.Framework) {
			id := fb.StableRecordID(fingers.FingerPrintEngine, "resources/fingerprinthub_web.json.gz", hash)
			if seen[id] {
				return
			}
			seen[id] = true
			hits = append(hits, hit{engine: fingers.FingerPrintEngine, id: id, frame: frame})
		})
	}
	header, body, _ := bytes.Cut(v.raw, []byte("\r\n\r\n"))
	for _, f := range r.retainedEHole {
		trace.RetainedEvaluations++
		if frame := f.Match(string(header), string(body)); frame != nil {
			hits = append(hits, hit{engine: fingers.EHoleEngine, id: fb.StableRecordID(fingers.EHoleEngine, "resources/ehole.json.gz", f.SourceHash), frame: frame})
		}
	}
	supported := map[string]bool{}
	reasons := map[string]string{}
	for _, h := range hits {
		if h.engine == fingers.GobyEngine {
			key := strings.ToLower(h.frame.Name)
			supported[key] = supported[key] || h.reason == ""
			if h.reason != "" {
				reasons[key] = h.reason
			}
		}
	}
	var output []webevidence.Match
	for _, h := range hits {
		if h.engine == fingers.GobyEngine {
			h.reason = ""
			if !supported[strings.ToLower(h.frame.Name)] {
				h.reason = reasons[strings.ToLower(h.frame.Name)]
			}
		}
		frames := engine.MergeFrameworks(make(common.Frameworks), common.Frameworks{h.frame.Name: h.frame})
		for _, name := range ir.SortedKeys(frames) {
			frame := frames[name]
			detail, _ := json.Marshal(frame)
			version := ""
			if frame.Attributes != nil {
				version = frame.Version
			}
			output = append(output, webevidence.Match{RuleID: h.id, Source: fb.Repository, Engine: h.engine, Name: frame.Name, Version: version, Evidence: detail, Candidate: h.reason != "", CandidateReason: h.reason})
			if h.row != nil {
				trace.Bindings = append(trace.Bindings, webevidence.PassiveBindingExecution{RuleID: h.id, ProgramID: h.row.Binding.ProgramID, BindingID: h.row.Binding.ID, SourceItemID: h.row.ItemID, UnitKey: h.row.Unit.UnitKey})
			}
		}
	}
	if err := appendPassiveNuclei(input, &output); err != nil {
		return nil, trace, err
	}
	return output, trace, nil
}

// Nuclei remains on its admitted original replay path; no template receives
// execution permission because a four-source conversion was unsupported.
func appendPassiveNuclei(input webevidence.MatchRequest, output *[]webevidence.Match) error {
	units, err := nucleiUnits(input)
	if err != nil {
		return err
	}
	for _, u := range units {
		if !u.independent || !u.reusable {
			continue
		}
		frame, err := executeNucleiUnit(context.Background(), u, matchEntryURL(input), fingerprintReplay{input.Response})
		if err == nil && frame != nil {
			detail, _ := json.Marshal(frame)
			*output = append(*output, webevidence.Match{RuleID: u.id, Source: u.source, Name: frame.Name, Engine: "nuclei", Evidence: detail})
		}
	}
	return nil
}
