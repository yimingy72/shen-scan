package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"

	fingers "github.com/chainreactors/fingers"
	"github.com/chainreactors/fingers/common"
	native "github.com/chainreactors/fingers/fingers"
	"github.com/chainreactors/neutron/templates"
	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/productcatalog"
	"scanplatform/internal/webevidence"
)

type activeUnit struct {
	hash     string
	template *templates.Template
	source   string
	reusable bool

	independent bool
	id, name    string
	finger      *native.Finger
}

func activeUnits(engine *fingers.Engine) []activeUnit {
	var units []activeUnit
	for i, f := range engine.Fingers().HTTPFingers {
		if f.IsActive {
			units = append(units, activeUnit{id: fb.UnitKey("fingers", fmt.Sprintf("resources/fingers_http.json.gz#/%d", i), f.Name, f.SourceHash), name: f.Name, hash: f.SourceHash, finger: f, independent: true})
		}
	}
	for _, t := range engine.FingerPrintHub().HTTPTemplates() {
		units = append(units, activeUnit{id: t.ID, name: t.Name, hash: t.ContentHash, independent: engine.FingerPrintHub().IsIndependentHTTPTemplate(t.ID)})
	}
	return units
}

func executeActive(engine *fingers.Engine, input webevidence.MatchRequest) ([]webevidence.Match, *webevidence.ActiveResult, error) {
	return executeActivePlan(engine, input, nil)
}

func executeActivePlan(engine *fingers.Engine, input webevidence.MatchRequest, compiled []activeUnit) ([]webevidence.Match, *webevidence.ActiveResult, error) {
	return executeActivePlanWithProof(engine, input, compiled, nil, newActiveTransport)
}

func executeActivePlanWithProof(engine *fingers.Engine, input webevidence.MatchRequest, compiled []activeUnit, closed *bool, create func(context.Context, webevidence.MatchRequest, *url.URL) (*activeTransport, error)) ([]webevidence.Match, *webevidence.ActiveResult, error) {
	if closed != nil {
		*closed = true // No transport or target socket exists yet.
	}
	a := input.Active
	if _, err := fingerprintMode(input); err != nil {
		return nil, nil, err
	}
	out := &webevidence.ActiveResult{}
	if input.WebScanOptions != nil && !input.WebScanOptions.Active {
		out.Complete = true
		out.StopReason = "active-disabled"
		return nil, out, nil
	}
	if a == nil {
		return nil, out, nil
	}
	if input.ExecutionProfile != webevidence.FullProfile {
		return nil, out, fmt.Errorf("active execution requires %s", webevidence.FullProfile)
	}
	target, err := url.Parse(a.EntryURL)
	if err != nil || target.Host == "" || target.User != nil || (target.Scheme != "http" && target.Scheme != "https") || net.ParseIP(a.ConnectIP) == nil {
		return nil, out, fmt.Errorf("invalid active HTTP target")
	}
	if a.Deadline.IsZero() || a.MaxRequests <= 0 || a.SegmentMaxRequests <= 0 || a.RequestsUsed < 0 {
		return nil, out, fmt.Errorf("active execution requires fixed deadline and request budgets")
	}
	deadline := a.Deadline
	segmentBoundary := !a.SegmentDeadline.IsZero() && a.SegmentDeadline.Before(deadline)
	if segmentBoundary {
		deadline = a.SegmentDeadline
	}
	deadlineReason := "deadline"
	if segmentBoundary {
		deadlineReason = "segment_deadline"
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	if compiled == nil {
		compiled = activeUnits(engine)
	}
	units := append([]activeUnit(nil), compiled...)
	nuclei, err := nucleiUnits(input)
	if err != nil {
		return nil, out, err
	}
	units = append(units, nuclei...)
	known := map[string]bool{}
	for _, u := range units {
		known[u.id] = true
	}
	done := map[string]bool{}
	for _, id := range a.CompletedRuleIDs {
		if !known[id] {
			return nil, out, fmt.Errorf("unknown completed template %s", id)
		}
		done[id] = true
	}
	selected := map[string]bool{}
	for _, id := range a.RemainingRuleIDs {
		if !known[id] {
			return nil, out, fmt.Errorf("unknown remaining template %s", id)
		}
		selected[id] = true
	}
	pending := make([]activeUnit, 0, len(units))
	for _, u := range units {
		if !done[u.id] && (len(selected) == 0 || selected[u.id]) {
			pending = append(pending, u)
		}
	}
	priority := map[string]bool{}
	for _, p := range a.CandidateProducts {
		priority[productcatalog.ID(p)] = true
	}
	sort.SliceStable(pending, func(i, j int) bool {
		return priority[productcatalog.ID(pending[i].name)] && !priority[productcatalog.ID(pending[j].name)]
	})
	transport, err := create(ctx, input, target)
	if err != nil {
		return nil, out, err
	}

	if closed != nil {
		*closed = false
	}
	defer func() {
		quiescent := transport.close()
		if closed != nil {
			*closed = quiescent
		}
	}()
	var matches []webevidence.Match
	type unitResult struct {
		frame    *common.Framework
		err      error
		requests int
		soft404  bool
	}
	results := make(map[string]unitResult, len(pending))
	var simple, independent, stateful []activeUnit
	for _, u := range pending {
		if engine.FingerPrintHub().IsSharedResponseTemplate(u.id) {
			simple = append(simple, u)
		} else if u.independent {
			independent = append(independent, u)
		} else {
			stateful = append(stateful, u)
		}
	}

	// Only templates expanding to the same request URL share an HTTP event.
	var groupURLs []string
	responseGroups := make(map[string][]activeUnit)
	requestsByURL := make(map[string]*http.Request)
	for _, u := range simple {
		request, e := engine.FingerPrintHub().SimpleRootRequest(ctx, u.id, a.EntryURL)
		if e != nil {
			results[u.id] = unitResult{err: e}
			continue
		}
		key := normalizedResponseURL(request.URL.String())
		if requestsByURL[key] == nil {
			groupURLs = append(groupURLs, key)
			requestsByURL[key] = request
		}
		responseGroups[key] = append(responseGroups[key], u)
	}
	circuit := detectSoft404(ctx, transport, len(groupURLs))
	var resultMu sync.Mutex
	runGroup := func(key string) {
		if ctx.Err() != nil {
			return
		}
		group, request := responseGroups[key], requestsByURL[key]
		wanted := make(map[string]bool, len(group))
		for _, u := range group {
			wanted[u.id] = true
		}
		unitTransport := &activeUnitTransport{activeTransport: transport, cacheEnabled: true}
		raw := transport.retainedResponseEvent(request)
		var e error
		if raw == nil {
			var response *http.Response
			response, e = unitTransport.RoundTrip(request)
			if e == nil {
				raw, e = rawSimpleRootResponse(response)
				response.Body.Close()
			}
		}
		var frames map[string]*common.Framework
		if e == nil {
			frames, e = engine.FingerPrintHub().MatchSimpleRootTemplates(raw, validActiveIcons(input), a.EntryURL, request.URL.String(), wanted)
		}
		var equivalent map[string]bool
		if e == nil && circuit.possible(raw, request.URL.String(), a.EntryURL) {
			equivalent = engine.FingerPrintHub().EquivalentSimpleResponseTemplates(raw, circuit.controls, a.EntryURL, request.URL.String(), wanted)
		}
		resultMu.Lock()
		defer resultMu.Unlock()
		for i, u := range group {
			n := 0
			if i == 0 {
				n = unitTransport.requests
			}
			results[u.id] = unitResult{frame: frames[u.id], err: e, requests: n, soft404: equivalent[u.id]}
		}
	}

	pathJobs := make(chan string)
	var pathWorkers sync.WaitGroup
	for i := 0; i < 4; i++ {
		pathWorkers.Add(1)
		go func() {
			defer pathWorkers.Done()
			for key := range pathJobs {
				runGroup(key)
			}
		}()
	}
	for _, key := range groupURLs {
		if ctx.Err() != nil || transport.stopError() != nil {
			break
		}
		pathJobs <- key
	}
	close(pathJobs)
	pathWorkers.Wait()

	execute := func(u activeUnit) unitResult {
		t := &activeUnitTransport{activeTransport: transport, cacheEnabled: u.independent}
		var frame *common.Framework
		var e error
		if u.template != nil {
			frame, e = executeNucleiUnit(ctx, u, a.EntryURL, t)
		} else if u.finger != nil {
			frame, _, _ = u.finger.ActiveMatch(5, t.sender(target))
		} else {
			frame, e = engine.FingerPrintHub().HTTPTemplateMatch(ctx, u.id, a.EntryURL, t)
		}
		if e == nil {
			e = t.lastError()
		}
		// These engines return an aggregate template/finger result, without a
		// reliable link to the exact response that matched. An unrelated weak
		// response in the chain cannot prove this product is a wildcard.
		return unitResult{frame: frame, err: e, requests: t.requests}
	}
	// Group identical source records before dispatch so a duplicate is never
	// evaluated concurrently or assigned a different result after a budget stop.
	var groups [][]activeUnit
	groupIndex := map[string]int{}
	for _, u := range independent {
		key := strings.SplitN(u.id, ":", 2)[0] + ":" + u.hash
		if i, ok := groupIndex[key]; u.hash != "" && ok {
			groups[i] = append(groups[i], u)
		} else {
			groupIndex[key] = len(groups)
			groups = append(groups, []activeUnit{u})
		}
	}
	jobs := make(chan []activeUnit)
	var workers sync.WaitGroup
	for i := 0; i < 4; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for group := range jobs {
				if ctx.Err() != nil || transport.stopError() != nil {
					continue
				}
				r := execute(group[0])
				resultMu.Lock()
				for i, u := range group {
					copy := r
					if i > 0 {
						copy.requests = 0
					}
					results[u.id] = copy
				}
				resultMu.Unlock()
			}
		}()
	}
	for _, group := range groups {
		if ctx.Err() != nil || transport.stopError() != nil {
			break
		}
		jobs <- group
	}
	close(jobs)
	workers.Wait()
	for _, u := range stateful {
		if ctx.Err() != nil || transport.stopError() != nil {
			break
		}
		results[u.id] = execute(u)
	}
	for _, u := range pending {
		r, ran := results[u.id]
		if !ran {
			continue
		}
		status, unitErr := "not_matched", ""
		if r.err != nil {
			status = "failed"
			unitErr = r.err.Error()
			out.Errors = append(out.Errors, u.id+": "+unitErr)
		} else if r.frame != nil {
			status = "matched"
		}
		if errors.Is(r.err, errActiveBudget) || errors.Is(r.err, errActiveEvidenceBudget) || errors.Is(r.err, context.DeadlineExceeded) || errors.Is(r.err, context.Canceled) || errors.Is(r.err, errTargetUnreachable) || errors.Is(r.err, errTargetBlocked) {
			status = "partial"
		}
		if status == "matched" || status == "not_matched" {
			done[u.id] = true
			out.CompletedRuleIDs = append(out.CompletedRuleIDs, u.id)
		}
		out.Rules = append(out.Rules, webevidence.RuleExecution{RuleID: u.id, Status: status, Requests: r.requests, Error: unitErr})
		if r.frame != nil && r.err == nil {
			// Merge serially: alias normalization mutates the returned framework.
			frameCopy := *r.frame
			frames := engine.MergeFrameworks(make(common.Frameworks), common.Frameworks{frameCopy.Name: &frameCopy})
			for _, f := range frames {
				detail, _ := json.Marshal(f)
				name := fingers.FingerPrintEngine
				if u.template != nil {
					name = "nuclei"
				}
				if u.finger != nil {
					name = fingers.FingersEngine
				}
				version := ""
				if f.Attributes != nil {
					version = f.Version
				}
				ruleID, source := u.id, u.source
				if u.template == nil {
					resource := "resources/fingerprinthub_web.json.gz"
					if u.finger != nil {
						resource = "resources/fingers_http.json.gz"
					}
					ruleID = fb.StableRecordID(name, resource, u.hash)
					source = fb.Repository
				}
				matches = append(matches, webevidence.Match{RuleID: ruleID, Source: source, Name: f.Name, Version: version, Engine: name, Evidence: detail, Candidate: r.soft404, CandidateReason: soft404Reason(r.soft404)})
			}
		}
	}
	if ctx.Err() != nil {
		out.StopReason = deadlineReason
	} else if e := transport.stopError(); e != nil {
		switch {
		case errors.Is(e, errTargetUnreachable):
			out.StopReason = "target_unreachable"
		case errors.Is(e, errTargetBlocked):
			out.StopReason = "target_blocked"
		case errors.Is(e, errActiveEvidenceBudget):
			out.StopReason = "evidence_budget"
		case errors.Is(e, errActiveBudget):
			out.StopReason = "request_budget"
		}
	}
	sort.Slice(out.Rules, func(i, j int) bool { return out.Rules[i].RuleID < out.Rules[j].RuleID })
	sort.Strings(out.CompletedRuleIDs)
	sort.Slice(matches, func(i, j int) bool {
		a, b := matches[i], matches[j]
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return string(a.Evidence) < string(b.Evidence)
	})

	for _, u := range pending {
		if !done[u.id] {
			out.RemainingRuleIDs = append(out.RemainingRuleIDs, u.id)
		}
	}
	out.Requests, out.Responses = transport.snapshot()
	transport.mu.Lock()
	reused := transport.reused
	transport.mu.Unlock()
	out.ReusedRequests = &reused
	out.Complete = len(out.RemainingRuleIDs) == 0
	if out.StopReason == "" && !out.Complete {
		out.StopReason = "execution_errors"
	}
	return matches, out, nil
}
