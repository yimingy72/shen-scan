package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"scanplatform/internal/webevidence"
)

func browserTaskPayload(payload []byte) bool {
	var p webevidence.BrowserAssignment
	return json.Unmarshal(payload, &p) == nil && p.Phase == "browser"
}

func initializeBrowserAssignment(ctx context.Context, tx pgx.Tx, taskID string, payload []byte) ([]byte, error) {
	if !browserTaskPayload(payload) {
		return payload, nil
	}
	if err := validateBrowserParent(ctx, tx, payload); err != nil {
		return nil, err
	}
	var deadlineJSON []byte
	err := tx.QueryRow(ctx, `UPDATE tasks SET payload=jsonb_set(payload,'{browser_deadline}',to_jsonb(CASE WHEN NULLIF(payload->>'browser_deadline','')::timestamptz>'1970-01-01'::timestamptz THEN (payload->>'browser_deadline')::timestamptz ELSE first_started_at+interval '60 seconds' END)) WHERE id=$1 RETURNING payload->'browser_deadline'`, taskID).Scan(&deadlineJSON)
	if err != nil {
		return nil, err
	}
	// Rule declarations are attached to this claim response only. Never replace
	// them with the persisted task payload or persist a second rule snapshot.
	var response map[string]json.RawMessage
	if err = json.Unmarshal(payload, &response); err != nil {
		return nil, err
	}
	response["browser_deadline"] = deadlineJSON
	return json.Marshal(response)
}

func browserCFF(snapshot ruleSnapshot) ([]byte, bool, error) {
	apps := map[string]json.RawMessage{}
	needed := false
	for _, r := range snapshot.HTTP {
		if r.Engine != "httpx-cff" || !r.Enabled {
			continue
		}
		if _, exists := apps[r.Definition.Product]; exists {
			return nil, false, errors.New("duplicate frozen CFF product")
		}
		apps[r.Definition.Product] = r.Fingerprint
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(r.Fingerprint, &fields); err != nil {
			return nil, false, err
		}
		for _, key := range []string{"js", "dom"} {
			v := strings.TrimSpace(string(fields[key]))
			if v != "" && v != "null" && v != "{}" && v != "[]" && v != `""` {
				needed = true
			}
		}
	}
	if len(apps) == 0 {
		return nil, false, nil
	}
	raw, err := json.Marshal(struct {
		Apps map[string]json.RawMessage `json:"apps"`
	}{apps})
	return raw, needed, err
}

// Freeze once at run creation; later parent completions read just these small
// immutable selection facts rather than decoding/marshalling the whole CFF.
func freezeBrowserMetadata(snapshot *ruleSnapshot) error {
	cff, needed, err := browserCFF(*snapshot)
	if err != nil {
		return err
	}
	snapshot.BrowserCFFSHA256 = webevidence.SHA256(cff)
	snapshot.BrowserRulesRequired = &needed
	return nil
}

func loadBrowserMetadata(ctx context.Context, tx pgx.Tx, runID string) (string, bool, error) {
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT jsonb_build_object('profile',rules_snapshot->'web_browser_profile','sha256',rules_snapshot->'browser_cff_sha256','required',rules_snapshot->'browser_rules_required') FROM runs WHERE id=$1`, runID).Scan(&raw); err != nil {
		return "", false, err
	}
	var metadata struct {
		Profile  string `json:"profile"`
		SHA256   string `json:"sha256"`
		Required *bool  `json:"required"`
	}
	if err := json.Unmarshal(raw, &metadata); err != nil {
		return "", false, err
	}
	if metadata.Profile != "" && metadata.Profile != webevidence.BrowserProfile {
		return "", false, errors.New("browser metadata profile mismatch")
	}
	if len(metadata.SHA256) == 64 && metadata.Required != nil {
		return metadata.SHA256, *metadata.Required, nil
	}
	// Only pre-metadata opted-in runs/fixtures enter this compatibility path. Seal
	// its deterministic result so subsequent entries do not repeat the large read.
	if err := tx.QueryRow(ctx, `SELECT rules_snapshot FROM runs WHERE id=$1`, runID).Scan(&raw); err != nil {
		return "", false, err
	}
	var snapshot ruleSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return "", false, err
	}
	if err := freezeBrowserMetadata(&snapshot); err != nil {
		return "", false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE runs SET rules_snapshot=rules_snapshot||jsonb_build_object('browser_cff_sha256',$2::text,'browser_rules_required',$3::boolean) WHERE id=$1`, runID, snapshot.BrowserCFFSHA256, *snapshot.BrowserRulesRequired); err != nil {
		return "", false, err
	}
	return snapshot.BrowserCFFSHA256, *snapshot.BrowserRulesRequired, nil
}

func deriveBrowserTasks(ctx context.Context, tx pgx.Tx, parentID, runID string, attempt int, completionID string, payload []byte) error {
	var parent webevidence.BrowserAssignment
	if json.Unmarshal(payload, &parent) != nil || parent.WebBrowserProfile != webevidence.BrowserProfile {
		return nil
	}
	wantJS := parent.WebScanOptions == nil || parent.WebScanOptions.JSDOM
	wantScreenshot := parent.WebScanOptions != nil && parent.WebScanOptions.Screenshot
	if !wantJS && !wantScreenshot {
		return nil
	}
	digest, needed := "", false
	var err error
	if wantJS {
		digest, needed, err = loadBrowserMetadata(ctx, tx, runID)
		if err != nil {
			return err
		}
	}
	rows, err := tx.Query(ctx, `SELECT id,observation,target_key FROM assets WHERE task_id=$1 AND attempt_no=$2 AND observation->>'kind'='http' ORDER BY batch_seq DESC,item_index DESC`, parentID, attempt)
	if err != nil {
		return err
	}
	type record struct {
		id, target string
		raw        []byte
	}
	var records []record
	for rows.Next() {
		var r record
		if err = rows.Scan(&r.id, &r.raw, &r.target); err != nil {
			rows.Close()
			return err
		}
		records = append(records, r)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, r := range records {
		var base Observation
		var evidence struct {
			Probe webevidence.ProbeResult `json:"probe"`
		}
		if json.Unmarshal(r.raw, &base) != nil || json.Unmarshal([]byte(base.Evidence), &evidence) != nil {
			continue
		}
		probe := evidence.Probe
		filterResponse := probe.Response
		filterBody := []byte(base.BodyExcerpt)
		if len(filterBody) == filterResponse.DecodedBytes && webevidence.SHA256(filterBody) == filterResponse.BodySHA256 {
			filterResponse.Body = filterBody
		}
		if reason := webevidence.RenderSkipReason(filterResponse); reason != "" {
			if err := markBrowserNotApplicable(ctx, tx, r.id, base, wantJS, wantScreenshot, reason, ""); err != nil {
				return err
			}
			continue
		}
		jsRequired := wantJS && needed && webevidence.BrowserApplicable(probe.Response)
		if probe.Response.StatusCode <= 0 || seen[base.WorkKey+"\x00"+base.URL] {
			continue
		}
		if !jsRequired && !wantScreenshot {
			seen[base.WorkKey+"\x00"+base.URL] = true
			reason, redirectTo := "no-browser-rules-required", ""
			if u, parseErr := url.Parse(probe.Response.URL); parseErr == nil {
				if dest, crossOrigin := browserCrossOriginRedirect(u, probe.Response); crossOrigin {
					reason, redirectTo = "cross-origin-redirect", dest
					if next, _ := url.Parse(dest); next != nil && u.Scheme == "https" && next.Scheme == "http" {
						reason = "tls-downgrade-blocked"
					}
				} else if !webevidence.BrowserApplicable(probe.Response) {
					reason = "non-html-content-type"
				}
			}
			if err := markBrowserNotApplicable(ctx, tx, r.id, base, wantJS, wantScreenshot, reason, redirectTo); err != nil {
				return err
			}
			continue
		}
		seen[base.WorkKey+"\x00"+base.URL] = true
		if jsRequired && probe.CFFSHA256 != digest || net.ParseIP(probe.Response.ConnectIP) == nil {
			return errors.New("browser parent CFF or fixed connect IP mismatch")
		}
		u, err := url.Parse(probe.Response.URL)
		if err != nil || u.Hostname() == "" {
			return errors.New("invalid browser parent URL")
		}
		if redirectTo, crossOrigin := browserCrossOriginRedirect(u, probe.Response); crossOrigin {
			reason := "cross-origin-redirect"
			if next, _ := url.Parse(redirectTo); next != nil && u.Scheme == "https" && next.Scheme == "http" {
				reason = "tls-downgrade-blocked"
			}
			if err := markBrowserNotApplicable(ctx, tx, r.id, base, wantJS, wantScreenshot, reason, redirectTo); err != nil {
				return err
			}
			continue
		}
		host := probe.Response.Host
		if host == "" {
			host = u.Host
		}
		sni := u.Hostname()
		if probe.Response.TLS != nil && probe.Response.TLS.ServerName != "" {
			sni = probe.Response.TLS.ServerName
		}
		binding := webevidence.BrowserParentIdentity{TaskID: parentID, AttemptNo: attempt, CompletionID: completionID, ObservationID: r.id, ObservationSHA256: webevidence.SHA256(r.raw), Identity: probe.Identity}
		assignment := webevidence.BrowserAssignment{WebScanOptions: parent.WebScanOptions, BrowserJSDOMRequired: &jsRequired, Phase: "browser", WebBrowserProfile: webevidence.BrowserProfile, BrowserParent: binding, BrowserURL: u.String(), BrowserConnectIP: probe.Response.ConnectIP, BrowserHost: host, BrowserSNI: sni, BrowserCFFSHA256: probe.CFFSHA256}
		// The excerpt is a seed only when it is provably the entire decoded body.
		body := []byte(base.BodyExcerpt)
		if len(body) <= 32<<10 && len(body) == probe.Response.DecodedBytes && probe.Response.Completeness == "full" && webevidence.SHA256(body) == probe.Response.BodySHA256 {
			seed := probe.Response
			seed.Body = body
			seed.BodyStorage = "inline"
			assignment.BrowserSeed = &seed
		}
		child, _ := json.Marshal(assignment)
		var p map[string]any
		_ = json.Unmarshal(child, &p)
		p["endpoints"] = []taskEndpoint{{IP: assignment.BrowserConnectIP, URL: assignment.BrowserURL, WorkKey: base.WorkKey}}
		p["source_task_id"], p["source_attempt_no"], p["source_completion_id"] = parentID, attempt, completionID
		p["execution_timeout_seconds"], p["max_requests"] = 25, browserMaxRequests
		if wantScreenshot {
			p["execution_timeout_seconds"] = 35
		}
		child, _ = json.Marshal(p)
		id := newID()
		result, err := tx.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,derived_key,target_key) VALUES($1,$2,'http',$3,$4,$5) ON CONFLICT(run_id,derived_key) DO NOTHING`, id, runID, child, fmt.Sprintf("browser:%s:%d:%s", parentID, attempt, r.id), r.target)
		if err != nil {
			return err
		}
		if result.RowsAffected() > 0 {
			if _, err = tx.Exec(ctx, `INSERT INTO task_targets(task_id,target_key) VALUES($1,$2)`, id, r.target); err != nil {
				return err
			}
		}
	}
	return nil
}

func loadBrowserParent(ctx context.Context, tx pgx.Tx, p webevidence.BrowserAssignment) (Observation, error) {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT a.observation FROM assets a JOIN tasks t ON t.id=a.task_id WHERE a.id=$1 AND a.task_id=$2 AND a.attempt_no=$3 AND t.state='completed' AND t.accepted_attempt_no=$3 AND t.completion_id=$4`, p.BrowserParent.ObservationID, p.BrowserParent.TaskID, p.BrowserParent.AttemptNo, p.BrowserParent.CompletionID).Scan(&raw)
	if err != nil {
		return Observation{}, errors.New("browser source execution is no longer accepted")
	}
	if webevidence.SHA256(raw) != p.BrowserParent.ObservationSHA256 {
		return Observation{}, errors.New("browser source observation changed")
	}
	var base Observation
	if err = json.Unmarshal(raw, &base); err != nil {
		return base, err
	}
	if p.WebScanOptions != nil && (base.WebScanOptions == nil || *p.WebScanOptions != *base.WebScanOptions) {
		return base, errors.New("browser child changed frozen scan options")
	}
	var e struct {
		Probe webevidence.ProbeResult `json:"probe"`
	}
	if json.Unmarshal([]byte(base.Evidence), &e) != nil || e.Probe.Identity != p.BrowserParent.Identity || e.Probe.CFFSHA256 != p.BrowserCFFSHA256 || e.Probe.Response.URL != p.BrowserURL || e.Probe.Response.ConnectIP != p.BrowserConnectIP {
		return base, errors.New("browser source evidence binding changed")
	}
	return base, nil
}

func validateBrowserParent(ctx context.Context, tx pgx.Tx, payload []byte) error {
	var p webevidence.BrowserAssignment
	if json.Unmarshal(payload, &p) != nil || p.Phase != "browser" || p.WebBrowserProfile != webevidence.BrowserProfile {
		return errors.New("invalid browser assignment")
	}
	_, err := loadBrowserParent(ctx, tx, p)
	return err
}

func mergeBrowserObservation(ctx context.Context, tx pgx.Tx, taskID string, attempt int, payload []byte, item *Observation) error {
	var p webevidence.BrowserAssignment
	_ = json.Unmarshal(payload, &p)
	base, err := loadBrowserParent(ctx, tx, p)
	if err != nil {
		return err
	}
	var e struct {
		Browser    webevidence.BrowserResult     `json:"browser"`
		Accounting webevidence.BrowserAccounting `json:"browser_accounting"`
	}
	if json.Unmarshal([]byte(item.Evidence), &e) != nil {
		return errors.New("invalid browser result evidence")
	}
	b := e.Browser
	expected := p.BrowserParent.Identity
	expected.TaskID = taskID
	expected.AttemptNo = attempt
	expected.Segment = 0
	if err := webevidence.ValidateBrowserIdentity(b, expected, p.BrowserParent, p.BrowserCFFSHA256); err != nil {
		return err
	}
	// The payload is Control's charged high-water mark. Never refund it from a
	// result or require equality with an Agent's settle/ACK snapshot to keep DOM
	// and pixels. A mismatch limits aggregate coverage, not evidence validity.
	e.Accounting.Reconcile(b, p.BrowserRequestsUsed, browserMaxRequests)
	if err := validateRenderSource(ctx, tx, p, b); err != nil {
		return err
	}
	if b.Screenshot != nil && b.Screenshot.ReferenceOnly && (b.RenderSource == nil || len(b.Screenshot.PNG) > 0) {
		return errors.New("invalid screenshot reference envelope")
	}
	jsSelected := p.WebScanOptions == nil || p.WebScanOptions.JSDOM
	jsRequired := jsSelected && (p.BrowserJSDOMRequired == nil || *p.BrowserJSDOMRequired)
	screenshotSelected := p.WebScanOptions != nil && p.WebScanOptions.Screenshot
	enabled := jsRequired
	b.JSDOMEnabled = &enabled
	jsStage := webevidence.WebStage{State: "not_applicable"}
	networkComplete, err := validateBrowserNetwork(p, b)
	if err != nil {
		return err
	}
	b.FinalURL = webevidence.RedactURL(b.FinalURL)
	terminalComplete := b.Complete && b.Error == ""
	if b.JSDOM != nil {
		terminalComplete = b.JSDOM.State == "complete" && b.JSDOM.Error == ""
		jsStage = *b.JSDOM
	}
	jsComplete := !jsRequired
	if jsRequired {
		if b.JSDOM != nil && b.JSDOM.State == "not_applicable" && b.JSDOM.Error == "" && b.Complete && b.Error == "" {
			jsComplete = true
			jsStage = *b.JSDOM
		} else {
			jsComplete = terminalComplete && (b.JSDOM != nil || networkComplete) && len(b.PlanSHA256) == 64 && b.TotalRules > 0 && b.EvaluatedRules+b.UnsupportedRules == b.TotalRules && b.IncompleteRules == 0
			for _, r := range b.Rules {
				if r.Status != "matched" && r.Status != "not_matched" && r.Status != "not_applicable" {
					jsComplete = false
				}
			}
			jsStage.State = "partial"
			if jsComplete {
				jsStage.State = "complete"
			}
			if jsStage.StopReason == "" && (b.JSDOM == nil || !jsComplete) {
				jsStage.StopReason = b.StopReason
			}
			if jsStage.Error == "" && !jsComplete && b.JSDOM == nil {
				jsStage.Error = b.Error
			}
		}
	}
	if b.WAF != nil && b.WAF.Blocked {
		b.Complete, b.StopReason = false, "waf-blocked"
		if jsRequired {
			jsComplete = false
			jsStage.State, jsStage.StopReason = "partial", "waf-blocked"
		}
	}
	if p.BrowserDeadline.IsZero() {
		return errors.New("browser assignment has no fixed deadline")
	}
	if time.Now().After(p.BrowserDeadline) {
		if jsRequired {
			jsComplete = false
			jsStage.State = "partial"
			jsStage.StopReason = "cumulative_deadline"
		}
		if b.Screenshot != nil {
			b.Screenshot.State = "partial"
			b.Screenshot.StopReason = "cumulative_deadline"
		}
	}
	var screenshot *webevidence.ScreenshotMetadata
	screenshotComplete := true
	if screenshotSelected {
		if b.Screenshot != nil && b.Screenshot.State == "not_applicable" && len(b.Screenshot.PNG) == 0 {
			screenshot = &webevidence.ScreenshotMetadata{WebStage: b.Screenshot.WebStage}
			screenshotComplete = true
		} else {
			screenshot, err = storeBrowserScreenshot(ctx, tx, taskID, attempt, p, b.Screenshot)
			if err != nil {
				return err
			}
			screenshotComplete = screenshot.State == "complete"
		}
		screenshot.URL = b.FinalURL
	} else {
		b.Screenshot = nil
	}
	if !jsRequired {
		b.Matches = nil
		b.Rules = nil
	}
	var original struct {
		Probe       webevidence.ProbeResult `json:"probe"`
		Fingerprint webevidence.MatchResult `json:"fingerprint"`
	}
	if json.Unmarshal([]byte(base.Evidence), &original) != nil {
		return errors.New("invalid frozen browser base")
	}
	baseComplete := httpBaseComplete(base, original.Probe, original.Fingerprint)
	for _, m := range b.Matches {
		if m.Name == "" || b.Engine == "" || m.Engine == "" || (m.Engine != b.Engine && !strings.HasPrefix(b.Engine, m.Engine+"+")) {
			return errors.New("invalid browser technology match")
		}
		t := Technology{Candidate: m.Candidate, CandidateReason: m.CandidateReason, Name: m.Name, Version: m.Version, RuleID: "httpx-browser:" + m.Name, Evidence: string(m.Evidence)}
		found := false
		for _, old := range base.Technologies {
			if old.Name == t.Name && old.Version == t.Version && old.Candidate == t.Candidate {
				found = true
				break
			}
		}
		if !found {
			base.Technologies = append(base.Technologies, t)
		}
	}
	base.Coverage, base.Outcome = "partial", "incomplete"
	state := "partial"
	if jsComplete {
		state = "complete"
	}
	if jsStage.State == "not_applicable" {
		state = "not_applicable"
	}
	if jsComplete && screenshotComplete && !e.Accounting.Mismatch && (b.WAF == nil || !b.WAF.Blocked) {
		if baseComplete {
			base.Coverage, base.Outcome = "complete", "identified"
		} else if base.Error == "" && original.Probe.Response.Completeness == "full" && base.HTTPProgress != nil && base.HTTPProgress.StopReason == "no_progress" {
			base.Outcome = "identified"
		}
	}
	base.Browser = nil
	if jsSelected {
		if !jsRequired {
			state = "not_applicable"
		}
		base.Browser = &webevidence.BrowserStage{Profile: webevidence.BrowserProfile, State: state, StopReason: jsStage.StopReason, Requests: max(b.Requests, p.BrowserRequestsUsed), JSDOM: &jsStage}
		if b.PermitGrants != nil {
			base.Browser.Requests, base.Browser.PermitGrants = b.Requests, b.PermitGrants
		}
	}
	base.Screenshot = screenshot
	if jsSelected {
		b.JSDOM = &jsStage
	}
	if p.WebScanOptions != nil {
		base.WebScanOptions = p.WebScanOptions
	}
	var envelope map[string]json.RawMessage
	_ = json.Unmarshal([]byte(base.Evidence), &envelope)
	// Evidence is kept separate; the original probe's execution identity is intact.
	raw, _ := json.Marshal(b)
	envelope["browser"] = raw
	envelope["browser_accounting"], _ = json.Marshal(e.Accounting)
	network := webevidence.WebStage{State: "complete"}
	if !networkComplete {
		network.State, network.StopReason = "partial", "browser-network-partial"
	} else if b.Error != "" && len(b.Attempts) == 0 {
		network.State, network.StopReason = "unknown", "network-not-observed"
	}
	envelope["network_coverage"], _ = json.Marshal(network)
	envelope["js_dom_coverage"], _ = json.Marshal(jsStage)
	if screenshot != nil {
		envelope["screenshot_quality"], _ = json.Marshal(screenshot.WebStage)
	}
	raw, _ = json.Marshal(envelope)
	base.Evidence = string(raw)
	*item = base
	return nil
}

func validateBrowserNetwork(p webevidence.BrowserAssignment, b webevidence.BrowserResult) (bool, error) {
	base, err := url.Parse(p.BrowserURL)
	if err != nil || !webevidence.BrowserURLAllowed(base, base) {
		return false, errors.New("invalid fixed browser URL")
	}
	complete := len(b.Blocked) == 0 && b.BlockedCount == 0
	httpsLocked := base.Scheme == "https"
	for _, r := range b.Attempts {
		u, err := url.Parse(r.URL)
		host := p.BrowserHost
		if err == nil && base.Scheme == "http" && urlPortNumber(base) == 80 && u.Scheme == "https" && urlPortNumber(u) == 443 {
			if h, port, splitErr := net.SplitHostPort(host); splitErr == nil && port == "80" {
				host = h
			}
		}
		if err != nil || !webevidence.BrowserURLAllowed(base, u) || httpsLocked && u.Scheme == "http" || r.ConnectIP != p.BrowserConnectIP || r.Host != host {
			return false, errors.New("browser response escaped fixed origin, IP, Host or HTTPS lock")
		}
		if u.Scheme == "https" {
			httpsLocked = true
		}
		if r.Completeness != "full" || r.Error != "" {
			complete = false
		}
	}
	if b.WAF != nil {
		u, err := url.Parse(b.WAF.URL)
		if err != nil || !webevidence.BrowserURLAllowed(base, u) || len(b.WAF.DOM) > 64<<10 || len(b.WAF.ResponseHTML) > 64<<10 {
			return false, errors.New("invalid WAF evidence scope or size")
		}
	}
	// Reused pixels are attributed to the actual accepted source document;
	// validateRenderSource checks that document against its own frozen scope.
	if b.RenderSource == nil {
		if err := validateBrowserDocumentURL(p.BrowserURL, b.FinalURL, httpsLocked); err != nil {
			return false, err
		}
	}
	return complete, nil
}

func validateBrowserDocumentURL(baseURL, documentURL string, httpsLocked bool) error {
	if documentURL == "" { // legacy collectors did not record document identity
		return nil
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return errors.New("invalid document base URL")
	}
	u, err := url.Parse(documentURL)
	if err != nil || len(documentURL) > 4096 || !webevidence.BrowserURLAllowed(base, u) || httpsLocked && u.Scheme == "http" {
		return errors.New("browser document escaped fixed scope or HTTPS lock")
	}
	return nil
}

func browserCrossOriginRedirect(base *url.URL, response webevidence.Response) (string, bool) {
	if base == nil || response.StatusCode < 300 || response.StatusCode >= 400 {
		return "", false
	}
	loc := strings.TrimSpace(response.Headers.Get("Location"))
	if loc == "" {
		return "", false
	}
	dest, err := base.Parse(loc)
	if err != nil || dest.Hostname() == "" || (dest.Scheme != "http" && dest.Scheme != "https") {
		return loc, true
	}
	if !webevidence.BrowserURLAllowed(base, dest) {
		return dest.String(), true
	}
	return "", false
}

func markBrowserCrossOriginNotApplicable(ctx context.Context, tx pgx.Tx, assetID string, base Observation, wantJS, wantScreenshot bool, redirectTo string) error {
	return markBrowserNotApplicable(ctx, tx, assetID, base, wantJS, wantScreenshot, "cross-origin-redirect", redirectTo)
}

func markBrowserNotApplicable(ctx context.Context, tx pgx.Tx, assetID string, base Observation, wantJS, wantScreenshot bool, stopReason, redirectTo string) error {
	if wantScreenshot {
		base.Screenshot = &webevidence.ScreenshotMetadata{
			WebStage: webevidence.WebStage{State: "not_applicable", StopReason: stopReason},
			URL:      redirectTo,
		}
	}
	if wantJS {
		stageReason := stopReason
		if redirectTo != "" {
			stageReason += ": " + redirectTo
		}
		jsStage := webevidence.WebStage{State: "not_applicable", StopReason: stageReason}
		base.Browser = &webevidence.BrowserStage{
			Profile:    webevidence.BrowserProfile,
			State:      "not_applicable",
			StopReason: stageReason,
			JSDOM:      &jsStage,
		}
	}
	var original struct {
		Probe       webevidence.ProbeResult `json:"probe"`
		Fingerprint webevidence.MatchResult `json:"fingerprint"`
	}
	if json.Unmarshal([]byte(base.Evidence), &original) == nil {
		response := original.Probe.Response
		body := []byte(base.BodyExcerpt)
		if len(body) == response.DecodedBytes && webevidence.SHA256(body) == response.BodySHA256 {
			response.Body = body
		}
		if waf := webevidence.DetectWAF(response); waf != nil {
			// Rendering applicability is independent of site coverage: even an
			// empty/JSON challenge is an observed block, not a successful scan.
			base.Coverage, base.Outcome = "partial", "incomplete"
			if base.Browser == nil {
				base.Browser = &webevidence.BrowserStage{Profile: webevidence.BrowserProfile, State: "not_applicable"}
			}
			base.Browser.StopReason = "waf-blocked"
			var envelope map[string]json.RawMessage
			_ = json.Unmarshal([]byte(base.Evidence), &envelope)
			b := webevidence.BrowserResult{WAF: waf, StopReason: "waf-blocked", JSDOMEnabled: &wantJS, JSDOM: base.Browser.JSDOM}
			if base.Screenshot != nil {
				b.Screenshot = &webevidence.BrowserScreenshot{WebStage: base.Screenshot.WebStage}
			}
			envelope["browser"], _ = json.Marshal(b)
			raw, _ := json.Marshal(envelope)
			base.Evidence = string(raw)
		} else {
			if httpBaseComplete(base, original.Probe, original.Fingerprint) {
				base.Coverage, base.Outcome = "complete", "identified"
			} else if base.Error == "" && original.Probe.Response.Completeness == "full" && base.HTTPProgress != nil && base.HTTPProgress.StopReason == "no_progress" {
				base.Outcome = "identified"
			}
		}
	}
	raw, err := json.Marshal(base)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE assets SET observation=$2 WHERE id=$1`, assetID, raw)
	return err
}

func httpBaseComplete(base Observation, probe webevidence.ProbeResult, fp webevidence.MatchResult) bool {
	if base.Error != "" || probe.Response.Completeness != "full" {
		return false
	}
	for _, gap := range probe.CapabilityGaps {
		switch gap {
		case "wappalyzer-browser-js-dom", "http2-probe", "unsafe", "ztls", "headless":
		default:
			return false
		}
	}
	if base.WebScanOptions != nil && !base.WebScanOptions.Active {
		return base.HTTPProgress == nil || base.HTTPProgress.Complete || base.HTTPProgress.StopReason == "active-disabled"
	}
	if base.HTTPProgress == nil || !base.HTTPProgress.Complete || fp.Active == nil || !fp.Active.Complete {
		return false
	}
	for _, r := range fp.Active.Rules {
		if r.Status == "failed" || r.Status == "partial" {
			return false
		}
	}
	return true
}
