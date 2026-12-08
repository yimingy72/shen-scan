package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/chainreactors/fingers/alias"
	"gopkg.in/yaml.v3"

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
	native                *native.Finger // output metadata only; no matchers
	gobyFeatures          []ir.GobyFeature
	name, vendor, product string
	iconOnly              bool
}

// One instance belongs to the helper's single immutable package. Historical
// requests use matchEvidence; only an explicitly frozen new profile uses this.
// The index and output projections are read-only across local matches.
type passiveRuntime struct {
	index          *ir.PassiveIndex
	plans          map[string]*passiveOutputPlan
	retainedNative []*native.Finger
	retainedGoby   []*goby.GobyFinger
	retainedEHole  []*ehole.Fingerprint
	retainedHub    *fingerprinthub.FingerPrintHubEngine
	calls          atomic.Int64
	projector      *fingers.Engine
}

func newPassiveRuntime(p fb.Package) (*passiveRuntime, error) {
	if p.Legacy() {
		return nil, fmt.Errorf("passive IR requires a current frozen package")
	}
	stage, err := ir.ConvertBundle(p)
	if err != nil {
		return nil, err
	}
	index, err := ir.CompilePassiveRuntime(stage)
	if err != nil {
		return nil, err
	}
	r := &passiveRuntime{index: index, plans: map[string]*passiveOutputPlan{}}
	var origins []*alias.Alias
	var natives native.Fingers
	if err := json.Unmarshal(p.Files["resources/fingers_http.json.gz"].Effective, &natives); err != nil {
		return nil, err
	}
	for _, f := range natives {
		origins = append(origins, &alias.Alias{Name: f.Name, Attributes: f.Attributes, AliasMap: map[string][]string{"fingers": {f.Name}}})
	}
	var frozen []*alias.Alias
	if err := yaml.Unmarshal(p.Files["resources/aliases.yaml"].Effective, &frozen); err != nil {
		return nil, err
	}
	aliases := &alias.Aliases{Aliases: map[string]*alias.Alias{}, Map: map[string]map[string]string{}}
	if err := aliases.Compile(append(origins, frozen...)); err != nil {
		return nil, err
	}
	r.projector = &fingers.Engine{Aliases: aliases}
	var hubRaw []json.RawMessage
	seen := map[string]bool{}
	for i, item := range stage.Items {
		key := item.Container.Source + item.CanonicalSHA256
		if item.Status != ir.Retained || !stage.Units[i].LegacyExecutable || seen[key] {
			continue
		}
		seen[key] = true
		switch item.Container.Source {
		case fingers.FingersEngine:
			var f native.Finger
			if err := json.Unmarshal(item.Raw, &f); err != nil {
				return nil, err
			}
			passive := false
			for _, rule := range f.Rules {
				passive = passive || rule.ActiveSendDataStr(f.SendDataStr) == ""
			}
			// PassiveMatch skips every path-bound rule. Their full original
			// active execution remains in the separately loaded active SDK.
			if !passive {
				continue
			}
			if err := f.Compile(false); err != nil {
				return nil, err
			}
			f.SourceHash, f.EnableMatchDetail = item.CanonicalSHA256, true
			r.retainedNative = append(r.retainedNative, &f)
		case fingers.GobyEngine:
			var f goby.GobyFinger
			if err := json.Unmarshal(item.Raw, &f); err != nil {
				return nil, err
			}
			if err := f.Compile(); err != nil {
				return nil, err
			}
			f.SourceHash = item.CanonicalSHA256
			r.retainedGoby = append(r.retainedGoby, &f)
		case fingers.EHoleEngine:
			data, _ := json.Marshal(struct {
				Fingerprint []json.RawMessage `json:"fingerprint"`
			}{[]json.RawMessage{item.Raw}})
			engine, err := ehole.NewEHoleEngine(data)
			if err != nil {
				return nil, err
			}
			r.retainedEHole = append(r.retainedEHole, engine.Fingerprints...)
		case fingers.FingerPrintEngine:
			hubRaw = append(hubRaw, item.Raw)
		}
	}
	for _, b := range stage.Bindings {
		plan := &passiveOutputPlan{b: b, name: b.Name}
		plan.b.Output = nil
		program := stage.Programs[b.ProgramID]
		plan.iconOnly = len(program.Rules) == 1 && program.Rules[0].Atom != nil && program.Rules[0].Atom.View == "icons.each.mmh3"
		switch b.Engine {
		case fingers.FingersEngine:
			var meta native.Finger
			if err := json.Unmarshal(b.Output, &meta); err != nil {
				return nil, err
			}
			// ToResult needs only versions, vendor/product, focus and tags.
			f := &native.Finger{Name: meta.Name, Attributes: meta.Attributes, Focus: meta.Focus, Tags: meta.Tags}
			for _, rule := range meta.Rules {
				version := rule.Version
				if version == "" {
					version = "_"
				}
				f.Rules = append(f.Rules, &native.Rule{Version: version})
			}
			plan.native = f
		case fingers.GobyEngine:
			var meta ir.GobyRule
			if err := json.Unmarshal(b.Output, &meta); err != nil {
				return nil, err
			}
			for i := range meta.Rules {
				meta.Rules[i].Feature = strings.ToLower(meta.Rules[i].Feature)
				meta.Rules[i].Label = ""
			}
			plan.gobyFeatures = meta.Rules
		case fingers.FingerPrintEngine:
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
	if len(hubRaw) > 0 {
		data, _ := json.Marshal(hubRaw)
		r.retainedHub, err = fingerprinthub.NewPassiveEngine(data)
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

func (p *passiveOutputPlan) frame(outcome ir.Outcome, raw, candidate string) (*common.Framework, string) {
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
		for i, feature := range p.gobyFeatures {
			if feature.Equal && strings.Contains(raw, feature.Feature) {
				detail = &common.MatchDetail{MatcherType: "word", MatcherIndex: i, MatcherValue: feature.Feature}
				break
			}
		}
		reason = candidate
	}
	if frame != nil {
		frame.MatchDetail = detail
	}
	return frame, reason
}

func (r *passiveRuntime) match(input webevidence.MatchRequest) ([]webevidence.Match, *webevidence.PassiveExecution, error) {
	calls := r.calls.Add(1)
	trace := &webevidence.PassiveExecution{Profile: webevidence.PassiveIRProfile, StageID: r.index.StageID(), IndexBuilds: 1, Calls: int(calls), State: "complete"}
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
				if frame, reason := plan.frame(outcome, raw, ""); frame != nil {
					hits = append(hits, hit{plan.b.Engine, plan.b.ResultID, frame, reason, row})
				}
			}
		} else {
			reason := ""
			if plan.b.Engine == fingers.GobyEngine {
				reason = r.index.GobyCandidate(plan.b.ProgramID, raw)
			}
			if frame, reason := plan.frame(row.Outcome, raw, reason); frame != nil {
				hits = append(hits, hit{plan.b.Engine, plan.b.ResultID, frame, reason, row})
			}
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
		frames := r.projector.MergeFrameworks(make(common.Frameworks), common.Frameworks{h.frame.Name: h.frame})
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
