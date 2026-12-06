package main

import (
	"strings"

	fingers "github.com/chainreactors/fingers"
	"github.com/chainreactors/fingers/common"
)

// Preserve every original Goby match and its evidence. A separate assessment
// marks only an rdp-inside-another-word dependency as candidate. Independent
// support from another original rule for the same product prevents downgrade.
func gobyMatches(engine *fingers.Engine, raw string, callbacks ...func(string, *common.Framework, string)) (common.Frameworks, map[*common.Framework]string) {
	raw = strings.ToLower(raw)
	frames := make(common.Frameworks)
	supported := map[string]bool{}
	type hit struct {
		hash  string
		frame *common.Framework
	}
	var hits []hit
	seen := map[string]bool{}
	reasons := map[string]string{}
	for _, finger := range engine.Goby().Candidates(raw) {
		if seen[finger.SourceHash] {
			continue
		}
		seen[finger.SourceHash] = true
		frame := finger.Match(raw)
		if frame == nil {
			continue
		}
		reason := finger.CandidateReason(raw)
		key := strings.ToLower(frame.Name)
		supported[key] = supported[key] || reason == ""
		if reason != "" {
			reasons[key] = reason
		}
		frames.Add(frame)
		hits = append(hits, hit{finger.SourceHash, frame})
	}
	for _, h := range hits {
		reason := ""
		key := strings.ToLower(h.frame.Name)
		if !supported[key] {
			reason = reasons[key]
		}
		for _, callback := range callbacks {
			callback(h.hash, h.frame, reason)
		}
	}
	assessment := map[*common.Framework]string{}
	for _, frame := range frames {
		if !supported[frame.Name] {
			assessment[frame] = reasons[frame.Name]
		}
	}
	return engine.MergeFrameworks(make(common.Frameworks), frames), assessment
}
