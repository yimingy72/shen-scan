package control

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"
	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/httpcredit"
	"scanplatform/internal/webevidence"
)

type fullHTTPPayload struct {
	WebScanOptions *webevidence.WebScanOptions `json:"web_scan_options,omitempty"`
	RulesRef       string                      `json:"rules_ref"`
	Bundle         string                      `json:"fingerprint_bundle"`
	Profile        string                      `json:"web_execution_profile"`
	Endpoints      []taskEndpoint              `json:"endpoints"`
	Progress       *webevidence.EntryProgress  `json:"http_progress,omitempty"`
}

// Reserve once per task attempt, not per request. Full HTTP already freezes a
// segment reservation at claim; a lost attempt burns that segment. Browser's
// remaining allowance is reserved up front for the same crash semantics, while
// http_fetch_checkpoints records its separate actual-send high water mark.
func reserveHTTPFetchBudget(ctx context.Context, tx pgx.Tx, taskID string, attempt int, payload []byte) (int, error) {
	var p struct {
		Attempt     int                        `json:"http_fetch_attempt"`
		Limit       int                        `json:"http_fetch_request_limit"`
		Maximum     int                        `json:"max_requests"`
		Phase       string                     `json:"phase"`
		BrowserUsed int                        `json:"browser_requests_used"`
		Progress    *webevidence.EntryProgress `json:"http_progress"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return 0, err
	}
	if p.Attempt == attempt {
		return p.Limit, nil
	}
	limit := 64
	if p.Maximum > 0 {
		limit = min(16384, p.Maximum)
	}
	fields := map[string]any{"http_fetch_attempt": attempt}
	if p.Phase == "browser" {
		limit = max(0, browserMaxRequests-p.BrowserUsed)
		fields["browser_requests_used"] = browserMaxRequests
	} else if p.Progress != nil {
		limit = max(0, min(p.Progress.MaxRequests-p.Progress.RequestsUsed, p.Progress.SegmentRequestLimit-p.Progress.SegmentRequestsUsed))
	}
	fields["http_fetch_request_limit"] = limit
	raw, _ := json.Marshal(fields)
	_, err := tx.Exec(ctx, `UPDATE tasks SET payload=payload||$2::jsonb WHERE id=$1`, taskID, raw)
	return limit, err
}

func initializeHTTPProgress(ctx context.Context, tx pgx.Tx, taskID string, payload []byte) ([]byte, error) {
	var p fullHTTPPayload
	if json.Unmarshal(payload, &p) != nil || p.Profile != webevidence.FullProfile {
		return payload, nil
	}
	if len(p.Endpoints) != 1 {
		return nil, errors.New("full HTTP requires one stable entry per task")
	}

	if p.RulesRef == "" {
		if err := tx.QueryRow(ctx, `SELECT run_id||':http' FROM tasks WHERE id=$1`, taskID).Scan(&p.RulesRef); err != nil {
			return nil, err
		}
	}
	var progress webevidence.EntryProgress
	if p.Progress != nil {
		progress = *p.Progress
	} else {
		var started time.Time
		if err := tx.QueryRow(ctx, `SELECT first_started_at FROM tasks WHERE id=$1`, taskID).Scan(&started); err != nil {
			return nil, err
		}
		entry, err := endpointBaseURL(p.Endpoints[0])
		if err != nil {
			return nil, err
		}
		manifestHash := webevidence.EmbeddedManifestHash
		if p.Bundle != fb.EmbeddedBundle {
			// A refreshed default carries the projection verified at publication.
			// Historical runs on other digests retain the immutable stored identity;
			// existing progress never enters this branch.
			if err = tx.QueryRow(ctx, `SELECT COALESCE(NULLIF(d.manifest_hash,''),b.manifest_hash)
				FROM fingerprint_bundles b LEFT JOIN fingerprint_bundle_default d ON d.digest=b.digest AND d.singleton
				WHERE b.digest=$1`, p.Bundle).Scan(&manifestHash); err != nil {
				return nil, err
			}
			if len(manifestHash) != 64 {
				return nil, errors.New("assigned full HTTP package has no frozen manifest hash")
			}
		}
		selection := webevidence.FullProfile + "|" + fb.SelectionProfile + "|" + fb.EngineRevision
		if p.WebScanOptions != nil {
			options, _ := json.Marshal(p.WebScanOptions)
			selection += "|" + string(options)
		}
		progress = webevidence.EntryProgress{EntryURL: entry.String(), RulesRef: p.RulesRef, SelectionProfileHash: webevidence.SHA256([]byte(selection)), ManifestHash: manifestHash, Deadline: started.Add(20 * time.Minute), MaxRequests: 16384, MaxSegments: 32}
	}
	// Reserve the whole next segment before handing its lease to a Worker. A
	// stopped or lost attempt never refunds unknown request consumption.
	progress.Segment = max(progress.Segment, progress.ReservedSegment) + 1
	reserveHTTPFullSegment(&progress, progress.Segment)
	raw, _ := json.Marshal(progress)
	if _, err := tx.Exec(ctx, `UPDATE tasks SET payload=jsonb_set(payload,'{http_progress}',$2::jsonb) WHERE id=$1`, taskID, raw); err != nil {
		return nil, err
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(payload, &result); err != nil {
		return nil, err
	}
	result["http_progress"] = raw
	return json.Marshal(result)
}

// Batch identity, lease and cancellation have already been fenced and locked.
// Keep one current asset per HTTP entry; immutable task_batches retain every
// checkpoint's digest and submitted bytes for replay and completion manifests.
func acceptHTTPProgress(ctx context.Context, tx pgx.Tx, taskID string, attempt int, payload []byte, items []Observation) error {
	var p fullHTTPPayload
	if json.Unmarshal(payload, &p) != nil || p.Profile != webevidence.FullProfile {
		return nil
	}
	if p.Progress == nil || len(p.Endpoints) != 1 || len(items) != 1 {
		return errors.New("full HTTP requires one initialized entry checkpoint")
	}
	next := items[0].HTTPProgress
	if next == nil {
		return nil
	} // Explicit setup errors still have a terminal outcome.
	if err := validateHTTPProgress(*p.Progress, *next); err != nil {
		return err
	}
	// The admission transaction charges every grant, including requests lost in a
	// crash. An Agent checkpoint can never lower this cumulative authoritative count.
	next.RequestsUsed = max(next.RequestsUsed, p.Progress.RequestsUsed)
	next.ReservedRequests = p.Progress.ReservedRequests
	next.ReservedSegment = p.Progress.ReservedSegment
	next.SegmentRequestLimit = p.Progress.SegmentRequestLimit
	var fetch struct {
		Profile string `json:"http_fetch_profile"`
		Limit   int    `json:"http_fetch_request_limit"`
	}
	_ = json.Unmarshal(payload, &fetch)
	if fetch.Profile == webevidence.FetchProfile {
		if next.Segment > p.Progress.ReservedSegment {
			reserveHTTPFullSegment(next, next.Segment)
			fetch.Limit += next.ReservedRequests - p.Progress.ReservedRequests
			if _, err := tx.Exec(ctx, `UPDATE tasks SET payload=jsonb_set(payload,'{http_fetch_request_limit}',to_jsonb($2::int)) WHERE id=$1`, taskID, fetch.Limit); err != nil {
				return err
			}
		} else if next.SegmentRequestsUsed < 0 || next.SegmentRequestsUsed > p.Progress.SegmentRequestLimit {
			return errors.New("fetch checkpoint exceeded its pre-reserved segment")
		}
	} else if reservation := httpcredit.PassiveReservation(payload); reservation != nil {
		if next.Segment != p.Progress.Segment || next.SegmentRequestsUsed < 0 || next.SegmentRequestsUsed > p.Progress.SegmentRequestLimit || next.RequestsUsed > reservation.RequestsUsed+reservation.Remaining {
			return errors.New("passive checkpoint exceeded its pre-reserved segment")
		}
		next.SegmentRequestsUsed = max(next.SegmentRequestsUsed, p.Progress.SegmentRequestsUsed)
	} else {
		next.SegmentRequestsUsed = p.Progress.SegmentRequestsUsed
	}
	raw, _ := json.Marshal(next)
	if _, err := tx.Exec(ctx, `UPDATE tasks SET payload=jsonb_set(payload,'{http_progress}',$2::jsonb) WHERE id=$1`, taskID, raw); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM assets WHERE task_id=$1 AND observation->>'kind'='http'`, taskID)
	return err
}

func validateHTTPProgress(previous, next webevidence.EntryProgress) error {
	if next.EntryURL != previous.EntryURL || next.RulesRef != previous.RulesRef || next.SelectionProfileHash != previous.SelectionProfileHash || next.ManifestHash != previous.ManifestHash {
		return errors.New("HTTP checkpoint changed immutable entry or manifest identity")
	}
	if !next.Deadline.Equal(previous.Deadline) || next.MaxRequests != previous.MaxRequests || next.MaxSegments != previous.MaxSegments || next.Segment < previous.Segment || next.Segment > next.MaxSegments || next.RequestsUsed < 0 || next.RequestsUsed > next.MaxRequests {
		return errors.New("HTTP checkpoint reset its fixed deadline, budget or segment bounds")
	}
	completed := map[string]bool{}
	for _, id := range next.CompletedRuleIDs {
		if id == "" || completed[id] {
			return errors.New("duplicate or empty completed HTTP rule")
		}
		completed[id] = true
	}
	for _, id := range previous.CompletedRuleIDs {
		if !completed[id] {
			return errors.New("HTTP checkpoint lost a completed rule")
		}
	}
	for _, id := range next.RemainingRuleIDs {
		if id == "" || completed[id] {
			return errors.New("HTTP remaining rules overlap completed rules")
		}
	}
	if next.Complete && len(next.RemainingRuleIDs) > 0 {
		return errors.New("HTTP checkpoint claims complete with remaining rules")
	}
	priorMatches := map[string]bool{}
	for _, m := range next.Matches {
		priorMatches[m.Engine+"\x00"+m.Name+"\x00"+m.Version] = true
	}
	for _, m := range previous.Matches {
		if !priorMatches[m.Engine+"\x00"+m.Name+"\x00"+m.Version] {
			return errors.New("HTTP checkpoint lost a prior positive match")
		}
	}
	return nil
}

// Full collection already authorizes this pinned-host upgrade in the Agent's
// admission callback and helper. Legacy enrichment/browser origins stay strict.
func fullHTTPURLAllowed(endpoint taskEndpoint, raw string) bool {
	if _, ok := observedEndpoint(endpoint, raw); ok {
		return true
	}
	base, err := endpointBaseURL(endpoint)
	u, ok := httpEvidenceURL(raw)
	return err == nil && ok && base.Scheme == "http" && u.Scheme == "https" && canonicalTarget(base.Hostname()) == canonicalTarget(u.Hostname()) &&
		(urlPortNumber(base) == urlPortNumber(u) || urlPortNumber(base) == 80 && urlPortNumber(u) == 443)
}

func sameHTTPPath(a, b *url.URL) bool {
	// Compare only path/query, retaining sameHTTPEntry's empty-root and
	// escaped-path semantics. Callers separately validate the origin/port.
	copy := *b
	copy.Scheme, copy.Host = a.Scheme, a.Host
	return sameHTTPEntry(a.String(), copy.String())
}

// Main navigation is sequential. A matching resource fetched later does not
// establish that the next navigation hop was followed.
func fullHTTPRedirectFollowed(p *webevidence.ProbeResult, index int) bool {
	if index+1 >= len(p.Attempts) {
		return false
	}
	from, next := p.Attempts[index], p.Attempts[index+1]
	source, ok := httpEvidenceURL(from.URL)
	location, err := url.Parse(from.Headers.Get("Location"))
	if !ok || err != nil || location.String() == "" || !fullHTTPURLAllowed(taskEndpoint{URL: from.URL}, next.URL) ||
		(from.StatusCode != 301 && from.StatusCode != 302 && from.StatusCode != 303 && from.StatusCode != 307 && from.StatusCode != 308) {
		return false
	}
	for _, step := range p.Redirects {
		if step.Outcome == "followed" && step.AttemptIndex == index && step.StatusCode == from.StatusCode &&
			sameHTTPEntry(step.FromURL, from.URL) && sameHTTPEntry(step.ToURL, next.URL) &&
			sameHTTPEntry(source.ResolveReference(location).String(), next.URL) {
			return true
		}
	}
	return false
}

func validateFullHTTPUpgrade(endpoint taskEndpoint, p *webevidence.ProbeResult) error {
	input, valid := httpEvidenceURL(p.InputURL)
	if !valid {
		return errors.New("invalid full HTTP input URL")
	}
	locked := input.Scheme == "https" && endpoint.URL != ""
	upgraded, finalObserved := false, false
	for i, r := range p.Attempts {
		u, ok := httpEvidenceURL(r.URL)
		if !ok {
			return errors.New("invalid full HTTP attempt URL")
		}
		if locked && u.Scheme == "http" {
			return errors.New("full HTTP evidence downgraded HTTPS")
		}
		if input.Scheme == "http" && u.Scheme == "https" && !locked {
			// An IP:port assignment has no prescribed protocol. The SDK may
			// confirm TLS first on that same port; this is not a URL redirect.
			directConfirmation := endpoint.URL == "" && i == 0 && urlPortNumber(input) == urlPortNumber(u) && sameHTTPPath(input, u)
			if i == 0 && !directConfirmation {
				return errors.New("HTTPS upgrade omitted original HTTP attempt")
			}
			if directConfirmation {
				if r.StatusCode > 0 {
					upgraded = true
					locked = true
				}
			} else {
				if endpoint.URL != "" && !sameHTTPEntry(p.Attempts[0].URL, p.InputURL) {
					return errors.New("HTTPS upgrade changed original HTTP attempt")
				}
				previous := p.Attempts[i-1]
				from, ok := httpEvidenceURL(previous.URL)
				if !ok {
					return errors.New("invalid HTTPS upgrade source")
				}
				// The pinned implicit endpoint may confirm TLS after a connection
				// failure or the SDK's plaintext-to-TLS 400 response. The attempt
				// evidence remains required, within the same permitted port scope.
				fallback := endpoint.URL == "" && (previous.StatusCode == 0 && previous.Error != "" || previous.StatusCode == 400) && sameHTTPPath(from, u)
				if !fullHTTPRedirectFollowed(p, i-1) && !fallback {
					return errors.New("HTTPS upgrade lacks bound redirect evidence")
				}
				upgraded = true
			}
		}
		if u.Scheme == "https" && (r.StatusCode > 0 || endpoint.URL != "") {
			locked = true
		}
		if sameHTTPEntry(r.URL, p.Response.URL) && r.StatusCode == p.Response.StatusCode {
			finalObserved = true
		}
	}
	final, _ := httpEvidenceURL(p.Response.URL)
	if locked && final.Scheme == "http" {
		return errors.New("full HTTP final response downgraded HTTPS")
	}
	if input.Scheme == "http" && final.Scheme == "https" && (!upgraded || !finalObserved) {
		return errors.New("HTTPS final response lacks observed upgrade chain")
	}
	if endpoint.URL != "" && input.Scheme == "http" && final.Scheme == "https" {
		// The trusted explicit entry must reach the primary response through
		// every hop, including those before and after the HTTPS upgrade. Stop
		// at the first terminal response; favicon/resource chains stay nested.
		terminal := 0
		for fullHTTPRedirectFollowed(p, terminal) {
			terminal++
		}
		response := p.Attempts[terminal] // upgraded above requires an observed attempt
		if !sameHTTPEntry(response.URL, p.Response.URL) || response.StatusCode != p.Response.StatusCode ||
			!response.ObservedAt.Equal(p.Response.ObservedAt) || response.BodySHA256 != p.Response.BodySHA256 {
			return errors.New("full HTTP primary response is not the navigation terminal")
		}
	}
	return nil
}

func validateFullHTTPEvidence(endpoint taskEndpoint, item *Observation) error {
	var envelope struct {
		Probe       *webevidence.ProbeResult `json:"probe"`
		Fingerprint *webevidence.MatchResult `json:"fingerprint"`
	}
	if json.Unmarshal([]byte(item.Evidence), &envelope) != nil || envelope.Probe == nil {
		if item.StatusCode == 0 && item.Error != "" && item.Outcome == "error" {
			return nil
		}
		return errors.New("full HTTP observation requires primary probe evidence")
	}
	p := envelope.Probe
	if p.ExecutionProfile != webevidence.FullProfile || p.Profile != webevidence.FullProfile || p.Protocol != webevidence.Protocol || item.ExecutionProfile != webevidence.FullProfile {
		return errors.New("full HTTP evidence profile mismatch")
	}
	if endpoint.URL != "" && !sameHTTPEntry(endpoint.URL, p.InputURL) {
		return errors.New("full HTTP input changed assigned entry")
	}
	if _, ok := observedEndpoint(endpoint, p.InputURL); !ok {
		return errors.New("full HTTP input escaped assigned endpoint")
	}
	if !sameHTTPEntry(item.URL, p.Response.URL) {
		return errors.New("full HTTP primary result changed response URL")
	}
	if p.Requests < 1 || p.Requests > 16384 {
		return errors.New("invalid full HTTP probe request count")
	}
	responses := append([]webevidence.Response{p.Response}, p.Attempts...)
	responses = append(responses, p.Icons...)
	if envelope.Fingerprint != nil && envelope.Fingerprint.Active != nil {
		responses = append(responses, envelope.Fingerprint.Active.Responses...)
	}
	for _, r := range responses {
		if _, ok := httpEvidenceURL(r.URL); !ok {
			return errors.New("invalid full HTTP response URL")
		}
		if !fullHTTPURLAllowed(endpoint, r.URL) {
			return errors.New("full HTTP response escaped assigned endpoint")
		}
		if endpoint.IP != "" && canonicalTarget(r.ConnectIP) != canonicalTarget(endpoint.IP) {
			return errors.New("full HTTP response changed assigned connect IP")
		}
		if r.ConnectIP != "" && canonicalTarget(r.ConnectIP) != canonicalTarget(item.IP) {
			return errors.New("full HTTP response changed connect IP")
		}
	}
	if err := validateFullHTTPUpgrade(endpoint, p); err != nil {
		return err
	}
	if final, _ := httpEvidenceURL(p.Response.URL); final.Scheme == "https" {
		for _, icon := range p.Icons {
			if u, _ := httpEvidenceURL(icon.URL); u.Scheme != "https" && icon.BodyStorage != "inline-favicon-data-url" {
				return errors.New("full HTTP icon downgraded HTTPS")
			}
		}
		if envelope.Fingerprint != nil && envelope.Fingerprint.Active != nil {
			for _, response := range envelope.Fingerprint.Active.Responses {
				if u, _ := httpEvidenceURL(response.URL); u.Scheme != "https" {
					return errors.New("full HTTP active response downgraded HTTPS")
				}
			}
		}
	}
	for _, gap := range p.CapabilityGaps {
		switch gap {
		case "http2-probe", "unsafe", "ztls", "headless":
		case "wappalyzer-browser-js-dom":
			if item.Coverage == "complete" && (item.WebScanOptions == nil || item.WebScanOptions.JSDOM) && (item.Browser == nil || item.Browser.State == "pending") {
				return errors.New("HTTP result claims complete with missing rule evidence capability")
			}
		default:
			if item.Coverage == "complete" {
				return errors.New("HTTP result claims complete with missing rule evidence capability")
			}
		}
	}
	if item.HTTPProgress == nil {
		return errors.New("full HTTP result omitted execution progress")
	}
	if !item.HTTPProgress.Complete && item.Coverage == "complete" {
		return errors.New("unfinished full HTTP result claims complete coverage")
	}
	if item.HTTPProgress.Complete && (envelope.Fingerprint == nil || envelope.Fingerprint.Active == nil || !envelope.Fingerprint.Active.Complete) {
		return errors.New("full HTTP completion omitted complete matcher attestation")
	}
	return nil
}

// reconcileFullHTTPObservation normalizes terminal full-HTTP observations
// where the primary response succeeded and no remaining active rules exist,
// and avoids labeling healthy responded pages as outcome="incomplete" when
// active execution stopped solely due to no_progress.
func reconcileFullHTTPObservation(payload []byte, item *Observation) {
	if item == nil || item.ExecutionProfile != webevidence.FullProfile || item.HTTPProgress == nil || item.StatusCode <= 0 || item.Error != "" {
		return
	}
	var config struct {
		WebScanOptions *webevidence.WebScanOptions `json:"web_scan_options"`
	}
	_ = json.Unmarshal(payload, &config)
	options := item.WebScanOptions
	if options == nil {
		options = config.WebScanOptions
	}
	var rawEnvelope map[string]json.RawMessage
	if json.Unmarshal([]byte(item.Evidence), &rawEnvelope) != nil {
		return
	}
	var probe webevidence.ProbeResult
	if rawProbe, ok := rawEnvelope["probe"]; !ok || json.Unmarshal(rawProbe, &probe) != nil || probe.Response.Completeness != "full" {
		return
	}
	var fp *webevidence.MatchResult
	if rawFP, ok := rawEnvelope["fingerprint"]; ok && len(rawFP) > 0 && string(rawFP) != "null" {
		var parsed webevidence.MatchResult
		if json.Unmarshal(rawFP, &parsed) == nil {
			fp = &parsed
		}
	}
	activeDisabled := options != nil && !options.Active
	hasFailedActiveRule := false
	if fp != nil && fp.Active != nil {
		for _, r := range fp.Active.Rules {
			if r.Status == "failed" || r.Status == "partial" {
				hasFailedActiveRule = true
				break
			}
		}
	}
	noRemainingRules := len(item.HTTPProgress.RemainingRuleIDs) == 0 && (fp == nil || fp.Active == nil || len(fp.Active.RemainingRuleIDs) == 0)
	if activeDisabled || (noRemainingRules && !hasFailedActiveRule && (item.HTTPProgress.StopReason == "no_progress" || (fp != nil && fp.Active != nil && fp.Active.Complete))) {
		if !item.HTTPProgress.Complete {
			item.HTTPProgress.Complete = true
		}
		if item.HTTPProgress.StopReason == "no_progress" {
			item.HTTPProgress.StopReason = ""
		}
		if fp == nil {
			fp = &webevidence.MatchResult{Protocol: webevidence.Protocol, ExecutionProfile: webevidence.FullProfile, Identity: probe.Identity}
		}
		if fp.Active == nil {
			fp.Active = &webevidence.ActiveResult{Complete: true}
		}
		if !fp.Active.Complete {
			fp.Active.Complete = true
		}
		if fp.Active.StopReason == "no_progress" {
			fp.Active.StopReason = ""
		}
		if encodedFP, err := json.Marshal(fp); err == nil {
			rawEnvelope["fingerprint"] = encodedFP
			if updated, err := json.Marshal(rawEnvelope); err == nil {
				item.Evidence = string(updated)
			}
		}
	}
	pendingBrowser := (item.Browser != nil && item.Browser.State == "pending") || (item.Screenshot != nil && item.Screenshot.State == "pending")
	if item.HTTPProgress.Complete && !pendingBrowser && !hasMissingFullCapabilityGap(options, item.Browser, probe.CapabilityGaps) {
		if item.Coverage == "partial" || item.Coverage == "" {
			item.Coverage = "complete"
		}
		if item.Outcome == "incomplete" || item.Outcome == "" {
			if len(item.Technologies) > 0 {
				item.Outcome = "identified"
			} else {
				item.Outcome = "processed"
			}
		}
		return
	}
	if item.HTTPProgress.StopReason == "no_progress" && !pendingBrowser && item.Outcome == "incomplete" {
		if len(item.Technologies) > 0 {
			item.Outcome = "identified"
		} else {
			item.Outcome = "processed"
		}
	}
}

func hasMissingFullCapabilityGap(options *webevidence.WebScanOptions, browser *webevidence.BrowserStage, gaps []string) bool {
	for _, gap := range gaps {
		switch gap {
		case "http2-probe", "unsafe", "ztls", "headless":
		case "wappalyzer-browser-js-dom":
			if (options == nil || options.JSDOM) && (browser == nil || browser.State == "pending") {
				return true
			}
		default:
			return true
		}
	}
	return false
}

func fullHTTPRunLive(ctx context.Context, tx pgx.Tx, runID string, payload []byte) bool {
	var p fullHTTPPayload
	if json.Unmarshal(payload, &p) != nil || p.Profile != webevidence.FullProfile && !browserTaskPayload(payload) {
		return true
	}
	var live bool
	return tx.QueryRow(ctx, `SELECT status IN('pending','running') FROM runs WHERE id=$1`, runID).Scan(&live) == nil && live
}

// A failed recollection after restart cannot erase a previously accepted HTTP
// response or its positive technologies. The entry remains explicitly partial.
func preserveFullHTTPPositive(ctx context.Context, tx pgx.Tx, taskID string, payload []byte, item *Observation) error {
	var p fullHTTPPayload
	if json.Unmarshal(payload, &p) == nil && p.Profile == webevidence.FullProfile && p.Progress != nil && item.HTTPProgress != nil {
		item.HTTPProgress.RequestsUsed = max(item.HTTPProgress.RequestsUsed, p.Progress.RequestsUsed)
		item.HTTPProgress.ReservedRequests = p.Progress.ReservedRequests
		item.HTTPProgress.ReservedSegment = p.Progress.ReservedSegment
		item.HTTPProgress.SegmentRequestLimit = p.Progress.SegmentRequestLimit
		if httpcredit.PassiveReservation(payload) != nil {
			item.HTTPProgress.SegmentRequestsUsed = max(item.HTTPProgress.SegmentRequestsUsed, p.Progress.SegmentRequestsUsed)
		} else {
			item.HTTPProgress.SegmentRequestsUsed = p.Progress.SegmentRequestsUsed
		}
	}
	if json.Unmarshal(payload, &p) != nil || p.Profile != webevidence.FullProfile || item.StatusCode > 0 {
		return nil
	}
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT observation FROM assets WHERE task_id=$1 AND observation->>'kind'='http' ORDER BY attempt_no DESC,batch_seq DESC,item_index DESC LIMIT 1`, taskID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var prior Observation
	if err = json.Unmarshal(raw, &prior); err != nil {
		return err
	}
	if prior.StatusCode == 0 {
		return nil
	}
	prior.Error = item.Error
	prior.Coverage = "partial"
	prior.Outcome = "incomplete"
	prior.HTTPProgress = item.HTTPProgress
	// The retained probe is evidence from its original fenced attempt, not a new
	// successful collection. Keep its identity intact and mark the recovery error.
	var evidence map[string]json.RawMessage
	if json.Unmarshal([]byte(prior.Evidence), &evidence) == nil {
		failure, _ := json.Marshal(map[string]any{"error": item.Error, "retained_prior_evidence": true})
		evidence["recovery"] = failure
		updated, _ := json.Marshal(evidence)
		prior.Evidence = string(updated)
	}
	*item = prior
	return nil
}

func validateFullHTTPIdentity(item Observation, taskID string, attempt int, payload []byte) error {
	if item.ExecutionProfile != webevidence.FullProfile {
		return nil
	}
	var assignment fullHTTPPayload
	if json.Unmarshal(payload, &assignment) != nil || assignment.Profile != webevidence.FullProfile || assignment.Progress == nil {
		return errors.New("full HTTP identity missing assigned progress")
	}
	if assignment.WebScanOptions != nil && (item.WebScanOptions == nil || *item.WebScanOptions != *assignment.WebScanOptions) {
		return errors.New("HTTP result changed frozen scan options")
	}
	var identity struct {
		Probe       *webevidence.ProbeResult `json:"probe"`
		Fingerprint *webevidence.MatchResult `json:"fingerprint"`
	}
	if json.Unmarshal([]byte(item.Evidence), &identity) == nil && identity.Probe != nil {
		p := assignment.Progress
		bound := func(i webevidence.ExecutionIdentity) bool {
			return i.TaskID == taskID && i.AttemptNo == attempt && i.EntryURL == p.EntryURL && i.RulesRef == p.RulesRef && i.ManifestHash == p.ManifestHash && i.SelectionProfileHash == p.SelectionProfileHash
		}
		if !bound(identity.Probe.Identity) {
			return errors.New("full probe has stale execution identity")
		}
		if identity.Fingerprint != nil && identity.Fingerprint.ID != "" && !bound(identity.Fingerprint.Identity) {
			return errors.New("full matcher has stale execution identity")
		}
	}

	return nil
}

func reserveHTTPFullSegment(progress *webevidence.EntryProgress, segment int) {
	if segment <= progress.ReservedSegment {
		return
	}
	progress.SegmentRequestLimit = max(0, min(1024, progress.MaxRequests-progress.ReservedRequests))
	progress.ReservedRequests += progress.SegmentRequestLimit
	progress.ReservedSegment = segment
	progress.SegmentRequestsUsed = 0
}
