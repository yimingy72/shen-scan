package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"

	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/httpcredit"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
)

// The HTTP task remains the scheduling unit. Segments only checkpoint whole
// template progress through the existing result batch and completion fence.
func (a *Agent) runWebFull(ctx context.Context, task Task, payload httpPayload, binary string, emit func(Observation) error) error {
	if payload.WebExecutionProfile != webevidence.FullProfile || (payload.FingerprintBundleSchema != fb.Schema && !(payload.FingerprintBundleSchema == "" && payload.FingerprintBundle == fb.EmbeddedBundle)) || payload.HTTPProgress == nil || len(payload.Endpoints) != 1 {
		return &TaskError{Reason: "full HTTP requires a v2 bundle and initialized single-entry progress", Retryable: false}
	}
	ep := payload.Endpoints[0]
	progress := *payload.HTTPProgress
	progress.CompletedRuleIDs = append([]string(nil), progress.CompletedRuleIDs...)
	progress.Matches = append([]webevidence.Match(nil), progress.Matches...)
	failure := func(err error) Observation {
		a.log.Warn("full HTTP collection incomplete", "task_id", task.ID, "error", err)
		obs := fullWebFailure(ep, progress, err)
		obs.WebScanOptions = payload.WebScanOptions
		return obs
	}

	targets, err := prepareHTTPXTargets(ctx, a, []Endpoint{ep})
	if err != nil {
		return emit(failure(err))
	}
	parsed := targets[0].url
	// A protocol-free assignment still fixes its port. Keep explicit default
	// ports here; the shared PoC/HTTPX canonicalizer may otherwise erase them.
	assigned, _ := endpointURL(ep)
	if original, err := url.Parse(assigned); err == nil && original.Port() != "" {
		parsed.Host = net.JoinHostPort(parsed.Hostname(), original.Port())
	}
	raw := parsed.String()
	ip, err := a.httpDialHost(ctx, parsed.Hostname(), urlPort(parsed), ep.IP, parsed.Hostname())
	if err != nil {
		return emit(failure(err))
	}
	release, err := a.acquireHelperHTTPTarget(ctx, ip)
	if err != nil {
		return err
	}
	release = onceRelease(release)
	defer release()
	var releaseNetwork func()
	var releaseEndpoint func()
	select {
	case a.endpointSlots <- struct{}{}:
		releaseEndpoint = onceRelease(func() { <-a.endpointSlots })
		defer releaseEndpoint()
	case <-ctx.Done():
		return context.Cause(ctx)
	}
	networkSlots := a.httpxSlots
	if a.concurrentProbe(ctx, binary) {
		networkSlots = a.probeSlots
	}
	select {
	case networkSlots <- struct{}{}:
		released := false
		releaseNetwork = func() {
			if !released {
				released = true
				<-networkSlots
			}
		}
		defer releaseNetwork()
	case <-ctx.Done():
		return context.Cause(ctx)
	}
	cff, cached := a.ruleSets.cff(payload.RulesRef)
	if !cached {
		cff, err = buildHTTPXCFF(payload.Rules)
		if err != nil {
			return emit(failure(err))
		}
	}
	probeOptions := fullProbeWebScanOptions(payload.WebScanOptions, cff)
	entryID := ep.WorkKey
	if entryID == "" {
		entryID = webevidence.SHA256([]byte(raw))
	}
	budget := &webEntryBudget{used: progress.RequestsUsed, maximum: progress.RequestsUsed + progress.SegmentRequestLimit - progress.SegmentRequestsUsed}
	if progress.Segment > progress.MaxSegments || progress.RequestsUsed >= progress.MaxRequests || progress.SegmentRequestLimit <= 0 {
		progress.StopReason = "cumulative_limit"
		return emit(failure(fmt.Errorf("full HTTP cumulative execution limit reached")))
	}
	segmentCtx := context.WithValue(ctx, httpFullSegmentKey{}, progress.Segment)
	identity := webevidence.ExecutionIdentity{EntryURL: progress.EntryURL, RulesRef: progress.RulesRef, SelectionProfileHash: progress.SelectionProfileHash, ManifestHash: progress.ManifestHash, TaskID: task.ID, AttemptNo: task.AttemptNo, EntryID: entryID, Segment: progress.Segment}
	id, err := RandomID()
	if err != nil {
		return err
	}
	defer a.warmHTTPFingerprint(ctx, task, payload, id+"/initialize")()
	input := webevidence.ProbeRequest{WebScanOptions: probeOptions, ID: id, Protocol: webevidence.Protocol, Profile: webevidence.FullProfile, ExecutionProfile: webevidence.FullProfile, Identity: identity, URL: raw, ConnectIP: ip, Host: parsed.Host, HTTPHost: parsed.Host, SNI: parsed.Hostname(), TLSSNI: parsed.Hostname(), AlternateScheme: ep.URL == "", TimeoutMillis: int(minDuration(boundedTimeout(payload.TimeoutSeconds, 8*time.Second), 20*time.Second) / time.Millisecond), EntryTimeoutMillis: 90000, MaxRequests: progress.SegmentRequestLimit - progress.SegmentRequestsUsed, CFF: cff, CFFSHA256: webevidence.SHA256(cff)}
	netTimeout := time.Duration(input.TimeoutMillis) * time.Millisecond
	if input.AlternateScheme && netTimeout > 5*time.Second {
		netTimeout = 5 * time.Second
	}
	closeAdmission, err := startWebFetch(segmentCtx, &input, parsed, &webAdmissionLimit{entry: budget, maxRequests: input.MaxRequests, networkTimeout: netTimeout})
	if err != nil {
		return emit(failure(err))
	}
	probeStarted := time.Now()
	output, probeErr := a.runWebHelper(segmentCtx, binary, input)
	a.log.Info("full HTTP probe finished", "task_id", task.ID, "seconds", time.Since(probeStarted).Seconds(), "error", probeErr)
	if closeErr := closeAdmission(); closeErr != nil {
		return emit(failure(closeErr))
	}
	// Matching uses its own helper pool. The physical Web helper has finished;
	// retain the actual-IP guard for active traffic without starving other IPs.
	releaseNetwork()
	if payload.WebScanOptions != nil && !payload.WebScanOptions.Active {
		releaseEndpoint()
		release()
	}
	var probe webevidence.ProbeResult
	if probeErr == nil {
		probeErr = json.Unmarshal(output, &probe)
	}
	if probeErr == nil {
		probeErr = validateFullWebResult(input, probe)
	}
	if probeErr == nil && probe.Requests > budget.count()-progress.RequestsUsed {
		probeErr = fmt.Errorf("full probe made unadmitted requests")
	}
	if permits, ok := ctx.Value(httpBudgetKey{}).(*httpTaskBudget); ok && permits.reservation != nil {
		budget.consumeAtLeast(permits.reservation.RequestsUsed + int(permits.grants.Load()))
	}
	progress.SegmentRequestsUsed += budget.count() - progress.RequestsUsed
	progress.RequestsUsed = budget.count()
	if probeErr != nil {
		return emit(failure(probeErr))
	}
	activeEntry, err := parseWebURL(probe.Response.URL)
	if err != nil {
		return emit(failure(err))
	}
	rulesForPassive := payload.Rules
	if payload.WebScanOptions != nil && !payload.WebScanOptions.Passive {
		rulesForPassive = nil
	}
	obs := webProbeObservation(ep, probe, rulesForPassive)
	obs.WebScanOptions = payload.WebScanOptions
	if payload.WebScanOptions != nil && !payload.WebScanOptions.Passive {
		obs.Technologies = nil
	}
	for _, technology := range obs.Technologies {
		progress.Matches = mergeFullMatches(progress.Matches, []webevidence.Match{{Candidate: technology.Candidate, CandidateReason: technology.CandidateReason, Name: technology.Name, Version: technology.Version, Engine: "httpx", Evidence: json.RawMessage(strconv.Quote(technology.Evidence))}})
	}
	var match webevidence.MatchResult
	if payload.WebScanOptions != nil && !payload.WebScanOptions.Active {
		match = webevidence.MatchResult{Protocol: webevidence.Protocol, ExecutionProfile: webevidence.FullProfile, Identity: identity, Bundle: payload.FingerprintBundle}
		if payload.WebScanOptions.Passive && probe.Response.StatusCode > 0 && probe.Response.Completeness == "full" {
			matchID, e := RandomID()
			if e != nil {
				return e
			}
			request := webevidence.MatchRequest{Templates: httpFingerprintTemplates(payload.Rules), WebScanOptions: payload.WebScanOptions, Protocol: webevidence.Protocol, ID: matchID, ExecutionProfile: webevidence.FullProfile, Identity: identity, ExpectedBundle: payload.FingerprintBundle, Response: probe.Response, Icons: probe.Icons}
			resolve := func(c context.Context) (string, error) {
				return a.fingerprints.cache.get(c, a.client, a.workerID, a.cfg.SessionID, task, payload.FingerprintBundle)
			}
			matchStarted := time.Now()
			match, err = a.matchProfiledHTTPBundle(ctx, request, payload.FingerprintBundleSchema, resolve)
			a.log.Info("passive matcher finished", "task_id", task.ID, "seconds", time.Since(matchStarted).Seconds(), "error", err)
			if err != nil {
				obs.Error = joinWebError(obs.Error, err.Error())
			} else if match.ExecutionProfile != webevidence.FullProfile || match.Identity != identity {
				obs.Error = joinWebError(obs.Error, "passive matcher changed execution identity")
			}
		}
		progress.Matches = mergeFullMatches(progress.Matches, match.Matches)
		progress.Complete = obs.Error == "" && probe.Response.Completeness == "full"
		progress.StopReason = "active-disabled"
		match.Active = &webevidence.ActiveResult{Complete: progress.Complete, StopReason: "active-disabled"}
		return emit(fullWebObservation(obs, probe, match, payload, progress))
	}
	// Attempt-local only: no response can cross task/attempt reassignment. Keep
	// original request packets, not URL-only entries, so engines can select an
	// exact Host/SNI/header variant on the next segment.
	responses := retainedFullResponses(nil, append([]webevidence.Response{probe.Response}, probe.Attempts...))
	for {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if !time.Now().Before(progress.Deadline) {
			progress.StopReason = "deadline"
			break
		}
		identity.Segment = progress.Segment
		matchID, err := RandomID()
		if err != nil {
			return err
		}
		remaining := progress.SegmentRequestLimit - progress.SegmentRequestsUsed
		if remaining <= 0 || progress.Segment > progress.MaxSegments {
			progress.StopReason = "cumulative_limit"
			break
		}
		segmentCtx = context.WithValue(ctx, httpFullSegmentKey{}, progress.Segment)
		// The helper returns its explicit partial state before this context expires.
		segmentDeadline := time.Now().Add(45 * time.Second)
		if segmentDeadline.After(progress.Deadline) {
			segmentDeadline = progress.Deadline
		}
		activeInput := webevidence.ProbeRequest{ID: matchID, Identity: identity, URL: activeEntry.String(), ConnectIP: ip, Host: activeEntry.Host, SNI: activeEntry.Hostname()}
		originResponded := hasVerifiedActiveOriginResponse(activeEntry, ip, probe.Response, responses)
		closeAdmission, err = startWebFetch(segmentCtx, &activeInput, activeEntry, &webAdmissionLimit{entry: budget, maxRequests: min(1024, remaining), permitPort: urlPort(parsed), responded: originResponded})
		if err != nil {
			return err
		}
		products := append([]string(nil), probe.Technologies...)
		for _, m := range progress.Matches {
			products = append(products, m.Name)
		}
		request := webevidence.MatchRequest{Templates: httpFingerprintTemplates(payload.Rules), WebScanOptions: payload.WebScanOptions, Protocol: webevidence.Protocol, ID: matchID, ExecutionProfile: webevidence.FullProfile, Identity: identity, ExpectedBundle: payload.FingerprintBundle, Response: probe.Response, Icons: probe.Icons, Active: &webevidence.ActiveRequest{FetchEndpoint: activeInput.FetchEndpoint, EntryURL: activeEntry.String(), ConnectIP: ip, Host: activeEntry.Host, SNI: activeEntry.Hostname(), Responses: responses, CompletedRuleIDs: progress.CompletedRuleIDs, RemainingRuleIDs: progress.RemainingRuleIDs, CandidateProducts: products, RequestsUsed: budget.count(), MaxRequests: progress.MaxRequests, SegmentMaxRequests: min(1024, remaining), Deadline: progress.Deadline, SegmentDeadline: segmentDeadline, AdmissionURL: activeInput.AdmissionURL, AdmissionToken: activeInput.AdmissionToken, TimeoutMillis: input.TimeoutMillis}}
		resolve := func(ctx context.Context) (string, error) {
			return a.fingerprints.cache.get(ctx, a.client, a.workerID, a.cfg.SessionID, task, payload.FingerprintBundle)
		}
		beforeMatch := budget.count()
		matchStarted := time.Now()
		match, err = a.matchProfiledHTTPBundle(segmentCtx, request, payload.FingerprintBundleSchema, resolve)
		if localHTTPFetch(ctx) && err == nil && match.Identity == identity && match.Active != nil && match.Active.ReusedRequests != nil && *match.Active.ReusedRequests >= 0 {
			permits := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
			permits.fetchMu.Lock()
			if permits.fetchCounts == nil {
				permits.fetchCounts = make(map[string]httpcredit.FetchCheckpoint)
			}
			c := permits.fetchCounts[ip]
			reused := *match.Active.ReusedRequests
			if c.ReusedRequests != nil {
				reused += *c.ReusedRequests
			}
			c.ReusedRequests = &reused
			permits.fetchCounts[ip] = c
			permits.fetchMu.Unlock()
		}
		a.log.Info("active matcher finished", "task_id", task.ID, "seconds", time.Since(matchStarted).Seconds(), "error", err)
		if closeErr := closeAdmission(); closeErr != nil {
			return emit(failure(closeErr))
		}
		progress.SegmentRequestsUsed += budget.count() - progress.RequestsUsed
		progress.RequestsUsed = budget.count()
		if match.Active != nil {
			if err := validateFullActiveResponses(activeEntry, ip, match.Active.Responses); err != nil {
				progress.StopReason = "invalid_active_response"
				return emit(failure(err))
			}
			responses = retainedFullResponses(responses, match.Active.Responses)
		}
		progress.Matches = mergeFullMatches(progress.Matches, match.Matches)
		if err != nil {
			progress.StopReason = "matcher_failed"
			obs.Error = joinWebError(obs.Error, err.Error())
			break
		}
		if match.Active != nil && match.Active.Requests > budget.count()-beforeMatch {
			progress.StopReason = "unadmitted_active_requests"
			obs.Error = joinWebError(obs.Error, "active matcher made unadmitted requests")
			break
		}
		if match.ExecutionProfile != webevidence.FullProfile || match.Identity != identity || match.Active == nil {
			progress.StopReason = "invalid_matcher_progress"
			obs.Error = joinWebError(obs.Error, "full matcher omitted execution identity/progress")
			break
		}
		completed := len(progress.CompletedRuleIDs)
		progress.CompletedRuleIDs = mergeFullIDs(progress.CompletedRuleIDs, match.Active.CompletedRuleIDs)
		progress.RemainingRuleIDs = match.Active.RemainingRuleIDs
		progress.Complete = match.Active.Complete
		progress.StopReason = match.Active.StopReason
		checkpoint := fullWebObservation(obs, probe, match, payload, progress)
		if progress.StopReason == "target_unreachable" && hasVerifiedActiveOriginResponse(activeEntry, ip, probe.Response, append(append([]webevidence.Response(nil), responses...), match.Active.Responses...)) {
			progress.StopReason = "active_partial_errors"
			checkpoint = fullWebObservation(obs, probe, match, payload, progress)
		}
		if progress.Complete || progress.StopReason == "target_unreachable" || progress.StopReason == "target_blocked" || progress.Segment >= progress.MaxSegments || progress.ReservedRequests >= progress.MaxRequests {
			return emit(checkpoint)
		}
		if len(progress.CompletedRuleIDs) == completed && match.Active.Requests == 0 {
			progress.StopReason = "no_progress"
			break
		}
		if !localHTTPFetch(ctx) {
			if err = emit(checkpoint); err != nil {
				return err
			}
		}
		progress.Segment++
		progress.SegmentRequestLimit = max(0, min(1024, progress.MaxRequests-progress.ReservedRequests))
		progress.ReservedRequests += progress.SegmentRequestLimit
		progress.ReservedSegment = progress.Segment
		progress.SegmentRequestsUsed = 0
		budget.maximum = budget.count() + progress.SegmentRequestLimit
		if localHTTPFetch(ctx) {
			// Commit the next existing segment reservation before fetching its
			// allowance. The close checkpoint above already fenced its sockets.
			if err = emit(fullWebObservation(obs, probe, match, payload, progress)); err != nil {
				return err
			}
			permits := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
			permits.fetchMu.Lock()
			permits.fetchLimitKnown = false
			permits.fetchMu.Unlock()
		}
	}
	return emit(fullWebObservation(obs, probe, match, payload, progress))
}

func retainedFullResponses(old, next []webevidence.Response) []webevidence.Response {
	var retained []webevidence.Response
	seen := map[string]bool{}
	bytes := 0
	// Newest observations win, but never replace another request variant.
	all := append(append([]webevidence.Response(nil), old...), next...)
	for i := len(all) - 1; i >= 0; i-- {
		r := all[i]
		if r.Completeness != "full" || r.StatusCode == 0 || r.BodyStorage == "hash_only" || r.RequestRaw == "" {
			continue
		}
		sni := ""
		if r.TLS != nil {
			sni = r.TLS.ServerName
		}
		key := r.ConnectIP + "\x00" + r.Host + "\x00" + sni + "\x00" + r.URL + "\x00" + r.RequestRaw
		if seen[key] {
			continue
		}
		seen[key] = true
		encoded, err := json.Marshal(r)
		if err != nil || bytes+len(encoded) > webevidence.MaxMessage/3 {
			continue
		}
		bytes += len(encoded)
		retained = append(retained, r)
	}
	return retained
}

func hasVerifiedActiveOriginResponse(entry *url.URL, fixedIP string, probe webevidence.Response, responses []webevidence.Response) bool {
	check := func(r webevidence.Response) bool {
		if r.StatusCode < 100 || r.StatusCode > 599 || entry == nil {
			return false
		}
		u, err := parseWebURL(r.URL)
		return err == nil && r.ConnectIP == fixedIP && u.Scheme == entry.Scheme && sameAuthority(entry, u)
	}
	if check(probe) {
		return true
	}
	for _, r := range responses {
		if check(r) {
			return true
		}
	}
	return false
}

func validateFullActiveResponses(entry *url.URL, fixedIP string, responses []webevidence.Response) error {
	for _, response := range responses {
		u, err := parseWebURL(response.URL)
		if err != nil || response.ConnectIP != fixedIP || u.Scheme != entry.Scheme || !sameAuthority(entry, u) {
			return fmt.Errorf("full active response escaped verified navigation origin")
		}
	}
	return nil
}

func fullWebFailure(ep Endpoint, p webevidence.EntryProgress, err error) Observation {
	obs := webFailure(ep, err)
	obs.ExecutionProfile = webevidence.FullProfile
	obs.HTTPProgress = &p
	for _, m := range p.Matches {
		ruleID := m.RuleID
		if ruleID == "" {
			ruleID = "fingers:" + m.Engine + ":" + m.Name
		}
		obs.Technologies = append(obs.Technologies, Technology{Candidate: m.Candidate, CandidateReason: m.CandidateReason, Name: m.Name, Version: m.Version, RuleID: ruleID, Evidence: string(m.Evidence)})
	}
	return obs
}
func fullWebObservation(base Observation, probe webevidence.ProbeResult, match webevidence.MatchResult, payload httpPayload, progress webevidence.EntryProgress) Observation {
	base.ExecutionProfile = webevidence.FullProfile
	base.WebScanOptions = payload.WebScanOptions
	options := payload.WebScanOptions
	browserSelected := options == nil || options.JSDOM
	hasBrowserGap := false
	for _, gap := range probe.CapabilityGaps {
		if gap == "wappalyzer-browser-js-dom" {
			hasBrowserGap = true
		}
	}
	skipRender := webevidence.RenderSkipReason(probe.Response)
	applicable := webevidence.BrowserApplicable(probe.Response) && skipRender == ""
	if hasBrowserGap && (!browserSelected || !applicable) {
		filtered := []string{}
		for _, gap := range probe.CapabilityGaps {
			if gap != "wappalyzer-browser-js-dom" {
				filtered = append(filtered, gap)
			}
		}
		probe.CapabilityGaps = filtered
	}
	if payload.WebBrowserProfile == webevidence.BrowserProfile && browserSelected && hasBrowserGap {
		state := "pending"
		if !applicable {
			state = "not_applicable"
		}
		base.Browser = &webevidence.BrowserStage{Profile: webevidence.BrowserProfile, State: state}
	}
	if options != nil && options.Screenshot && probe.Response.StatusCode > 0 {
		base.Screenshot = &webevidence.ScreenshotMetadata{WebStage: webevidence.WebStage{State: "pending"}}
		if skipRender != "" {
			base.Screenshot.WebStage = webevidence.WebStage{State: "not_applicable", StopReason: skipRender}
		}
	}
	base.HTTPProgress = &progress
	var additional []Technology
	for _, m := range progress.Matches {
		ruleID := m.RuleID
		if ruleID == "" {
			ruleID = "fingers:" + m.Engine + ":" + m.Name
		}
		additional = append(additional, Technology{Candidate: m.Candidate, CandidateReason: m.CandidateReason, Name: m.Name, Version: m.Version, RuleID: ruleID, Evidence: string(m.Evidence)})
	}
	base.Technologies = mergeTechnologies(base.Technologies, additional)
	if !progress.Complete || base.Error != "" || hasRequiredWebCapabilityGap(probe.CapabilityGaps) {
		base.Coverage = "partial"
		base.Outcome = "incomplete"
	}
	var rules []webevidence.RuleExecution
	if match.Active != nil {
		rules = match.Active.Rules
	}
	for _, r := range rules {
		if r.Status == "failed" || r.Status == "partial" {
			base.Coverage = "partial"
			base.Outcome = "incomplete"
		}
	}
	evidence := webEvidenceEnvelope{Probe: compactProbe(probe), Fingerprint: compactFullMatch(match), AssignedBundle: payload.FingerprintBundle, BundleSchema: payload.FingerprintBundleSchema, RequestsBudgetUsed: progress.RequestsUsed}
	storeFullWebEvidence(&base, &evidence)
	return base
}

func storeFullWebEvidence(obs *Observation, evidence *webEvidenceEnvelope) {
	storeWebEvidence(obs, evidence, false)
	enforceObservationBatchLimit(obs, evidence)
}
func mergeFullIDs(old, next []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(old)+len(next))
	for _, list := range [][]string{old, next} {
		for _, id := range list {
			if id != "" && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}
func mergeFullMatches(old, next []webevidence.Match) []webevidence.Match {
	seen := map[string]bool{}
	var out []webevidence.Match
	for _, list := range [][]webevidence.Match{old, next} {
		for _, m := range list {
			key := m.RuleID + "\x00" + m.Source + "\x00" + m.Engine + "\x00" + m.Name + "\x00" + m.Version + "\x00" + strconv.FormatBool(m.Candidate) + "\x00" + m.CandidateReason + "\x00" + webevidence.SHA256(m.Evidence)
			if !seen[key] {
				seen[key] = true
				out = append(out, m)
			}
		}
	}
	return out
}

// fullProbeWebScanOptions disables Wappalyzer passive detection in the web
// probe helper when no enabled httpx-cff snapshot exists, while keeping the
// task's passive setting intact for native rules and fingerprint-worker.
func fullProbeWebScanOptions(options *webevidence.WebScanOptions, cff []byte) *webevidence.WebScanOptions {
	if len(cff) > 0 || (options != nil && !options.Passive) {
		return options
	}
	var copied webevidence.WebScanOptions
	if options != nil {
		copied = *options
	}
	copied.Passive = false
	return &copied
}

func validateFullWebResult(input webevidence.ProbeRequest, result webevidence.ProbeResult) error {
	if input.WebScanOptions != nil && (result.WebScanOptions == nil || *input.WebScanOptions != *result.WebScanOptions) {
		return fmt.Errorf("full helper did not attest selected scan options")
	}
	if result.ID != input.ID || result.Protocol != input.Protocol || result.CFFSHA256 != input.CFFSHA256 || result.ExecutionProfile != webevidence.FullProfile || result.Identity != input.Identity || result.Profile != webevidence.FullProfile {
		return fmt.Errorf("full web helper identity/profile mismatch")
	}
	if result.Requests < 1 || result.Requests > input.MaxRequests {
		return fmt.Errorf("full web helper request budget mismatch")
	}
	base, _ := url.Parse(input.URL)
	httpsLocked := base != nil && base.Scheme == "https" && !input.AlternateScheme
	checkResponse := func(r webevidence.Response, updateLock bool) error {
		u, err := parseWebURL(r.URL)
		if err != nil || r.ConnectIP != input.ConnectIP || !allowedWebEntryURL(base, u, input.AlternateScheme) {
			return fmt.Errorf("full web helper response escaped assigned entry")
		}
		if httpsLocked && u.Scheme == "http" {
			return fmt.Errorf("full web helper downgraded from https to http")
		}
		if updateLock && u.Scheme == "https" && (r.StatusCode > 0 || !input.AlternateScheme) {
			httpsLocked = true
		}
		if r.Completeness == "full" && (len(r.Body) > webevidence.MaxBody || r.DecodedBytes != len(r.Body) || webevidence.SHA256(r.Body) != r.BodySHA256) {
			return fmt.Errorf("full response body integrity mismatch")
		}
		return nil
	}
	for _, r := range result.Attempts {
		if err := checkResponse(r, true); err != nil {
			return err
		}
	}
	if err := checkResponse(result.Response, true); err != nil {
		return err
	}
	for _, r := range result.Icons {
		if err := checkResponse(r, false); err != nil {
			return err
		}
	}
	for _, step := range result.Redirects {
		if step.AttemptIndex < 0 || step.AttemptIndex >= len(result.Attempts) {
			return fmt.Errorf("full web helper redirect index out of range")
		}
		fromURL, fromErr := parseWebURL(step.FromURL)
		if step.Outcome == "followed" {
			toURL, toErr := parseWebURL(step.ToURL)
			if fromErr != nil || toErr != nil || !sameOriginOrHTTPSUpgrade(fromURL, toURL) {
				return fmt.Errorf("full web helper followed disallowed redirect")
			}
		}
		if (step.Outcome == "blocked_downgrade" || step.Outcome == "blocked_cross_origin") && step.ToURL != "" {
			for _, later := range result.Attempts[step.AttemptIndex+1:] {
				if sameWebURL(later.URL, step.ToURL) {
					return fmt.Errorf("full web helper fetched blocked redirect destination")
				}
			}
		}
	}
	return nil
}

func compactFullMatch(match webevidence.MatchResult) webevidence.MatchResult {
	if match.Active == nil {
		return match
	}
	active := *match.Active
	active.Responses = compactInlineResponses(active.Responses, 16<<10, 64<<10)
	for i := range active.Responses {
		active.Responses[i].RequestRaw, _ = truncateBytes([]byte(active.Responses[i].RequestRaw), 16<<10)
		active.Responses[i].HeaderRaw, _ = truncateBytes([]byte(active.Responses[i].HeaderRaw), 16<<10)
		active.Responses[i].TLS = nil
	}
	match.Active = &active
	return match
}

func hasRequiredWebCapabilityGap(gaps []string) bool {
	for _, gap := range gaps {
		switch gap {
		case "http2-probe", "unsafe", "ztls", "headless":
			continue
		default:
			return true
		}
	}
	return false
}

func httpFingerprintTemplates(rules []rulelib.Rule) []webevidence.FingerprintTemplate {
	var out []webevidence.FingerprintTemplate
	for _, r := range rules {
		if !r.Enabled || r.Nuclei == nil || r.Nuclei.ExecutionProfile != rulelib.NucleiExecutionProfileFingerprint {
			continue
		}
		t := webevidence.FingerprintTemplate{ID: r.ID, Template: r.Template, SHA256: r.Nuclei.ContentSHA256, Source: r.Source}
		if r.Upstream != nil {
			t.Path = r.Upstream.Path
		}
		out = append(out, t)
	}
	return out
}

// Initialize only the first task-assigned snapshot in each fixed matcher lane
// while the collector waits for its network response. Empty evidence yields no
// matches and Active=nil executes no template or target request. Normal calls
// still match the complete real evidence and enforce its frozen identity.
func (a *Agent) warmHTTPFingerprint(ctx context.Context, task Task, payload httpPayload, id string) func() {
	if payload.WebScanOptions != nil && !payload.WebScanOptions.Passive && !payload.WebScanOptions.Active {
		return func() {}
	}
	process, once := &a.fingerprints, &a.passiveWarm
	if payload.WebScanOptions == nil || payload.WebScanOptions.Active {
		process, once = &a.activeFingerprints, &a.activeWarm
	}
	end := func() {}
	once.Do(func() {
		warmCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			a.httpHelpers.RLock()
			defer a.httpHelpers.RUnlock()
			resolve := func(c context.Context) (string, error) {
				return a.fingerprints.cache.get(c, a.client, a.workerID, a.cfg.SessionID, task, payload.FingerprintBundle)
			}
			request := webevidence.MatchRequest{Protocol: webevidence.Protocol, ID: id, ExpectedBundle: payload.FingerprintBundle}
			if payload.WebScanOptions != nil && payload.WebScanOptions.PassiveMatcherProfile != "" && payload.HTTPProgress != nil {
				request.WebScanOptions = payload.WebScanOptions
				request.ExecutionProfile = webevidence.FullProfile
				request.Identity.ManifestHash = payload.HTTPProgress.ManifestHash
				request.Identity.SelectionProfileHash = payload.HTTPProgress.SelectionProfileHash
			}
			_, _ = process.matchBundle(warmCtx, request, payload.FingerprintBundleSchema, resolve)
		}()
		end = func() { cancel(); <-done }
	})
	return end
}
