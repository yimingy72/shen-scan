package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"scanplatform/internal/httpadmission"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
)

const (
	maxHTTPBody       = 1 << 20
	maxRawRequest     = 64 << 10
	maxRawResponse    = 192 << 10
	maxBodyExcerpt    = 32 << 10
	maxWebRawResponse = 512 << 10
	maxWebBodyExcerpt = 128 << 10
)

var titlePattern = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

type httpPayload struct {
	webevidence.BrowserAssignment
	WebExecutionProfile     string                     `json:"web_execution_profile,omitempty"`
	HTTPProgress            *webevidence.EntryProgress `json:"http_progress,omitempty"`
	WebEnrichmentProfile    string                     `json:"web_enrichment_profile,omitempty"`
	Endpoints               []Endpoint                 `json:"endpoints"`
	TimeoutSeconds          int                        `json:"timeout_seconds"`
	Rules                   []rulelib.Rule             `json:"rules"`
	RulesRef                string                     `json:"rules_ref,omitempty"`
	FingerprintBundle       string                     `json:"fingerprint_bundle,omitempty"`
	FingerprintBundleSchema string                     `json:"fingerprint_bundle_schema,omitempty"`
}

type targetSlots struct {
	changed       chan struct{}
	users, active int
	exclusive     bool
}

func (a *Agent) runHTTP(ctx context.Context, task Task, emit func(Observation) error) (runErr error) {
	if browserTask(task.Payload) {
		return a.runBrowserTask(ctx, task, emit)
	}
	ctx = a.withHTTPBudget(ctx, task)
	defer finishHTTPFetchBudget(ctx, &runErr)
	defer settleHTTPBudget(ctx)
	defer finishHTTPOwnershipBudget(ctx)
	originalEmit := emit
	emit = func(obs Observation) error {
		if obs.HTTPProgress != nil {
			settleHTTPBudget(ctx)
		}
		return originalEmit(obs)
	}
	var payload httpPayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return &TaskError{Reason: "invalid http payload: " + err.Error()}
	}
	if len(payload.Endpoints) == 0 {
		return &TaskError{Reason: "http task has no endpoints"}
	}
	rules, err := a.resolveTaskRules(ctx, task, payload.RulesRef, payload.Rules, "http")
	if err != nil {
		return err
	}
	payload.Rules = rules
	if len(httpFingerprintTemplates(rules)) > 0 && payload.WebExecutionProfile != webevidence.FullProfile {
		return &TaskError{Reason: "Nuclei identification templates require the full fingerprint-worker profile", Retryable: false}
	}
	binary, helper := webProbeBinary()
	if payload.WebExecutionProfile != "" && (payload.WebExecutionProfile != webevidence.FullProfile || !helper) {
		return &TaskError{Reason: "unsupported full web execution profile/helper", Retryable: false}
	}
	if payload.WebEnrichmentProfile != "" && (payload.WebEnrichmentProfile != webevidence.EnrichmentProfile || !helper) {
		return &TaskError{Reason: "unsupported web enrichment profile/helper", Retryable: false}
	}
	cffEnabled := hasEnabledHTTPXCFF(payload.Rules)
	a.updateHTTPReservation(task.ID, len(payload.Endpoints), helper, cffEnabled)
	if helper {
		return a.runWebProbe(ctx, task, payload, binary, emit)
	}
	if payload.FingerprintBundle != "" || payload.FingerprintBundleSchema != "" {
		return &TaskError{Reason: "this task requires web-probe-worker and its assigned fingerprint bundle", Retryable: false}
	}
	timeout := minDuration(boundedTimeout(payload.TimeoutSeconds, 12*time.Second), 12*time.Second)
	if cffEnabled {
		cff, ok := a.ruleSets.cff(payload.RulesRef)
		if !ok {
			cff, err = buildHTTPXCFF(payload.Rules)
			if err != nil {
				return &TaskError{Reason: "build httpx fingerprint snapshot: " + err.Error(), Retryable: false}
			}
		}
		return a.runHTTPX(ctx, payload.Endpoints, payload.Rules, cff, timeout, emit)
	}
	return runEndpointsWithLimit(ctx, payload.Endpoints, a.endpointSlots, 2, func(ctx context.Context, ep Endpoint) Observation {
		obs := a.fetchHTTP(ctx, ep, timeout)
		if payload.Rules != nil && obs.StatusCode > 0 {
			obs.Technologies = matchHTTPRules(payload.Rules, obs)
		}
		obs.httpBody, obs.httpHeader = "", ""
		return obs
	}, emit)
}

func validateTaskRules(rules []rulelib.Rule, kind string) error {
	for i, rule := range rules {
		if rule.Kind != kind {
			return fmt.Errorf("rule %d must be a %s rule", i+1, kind)
		}
		if rule.Engine != "native" && !(kind == "http" && (rule.Engine == "httpx-cff" || rule.Engine == "nuclei" && rule.Nuclei != nil && rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileFingerprint)) {
			return fmt.Errorf("rule %d uses unsupported %s engine %q", i+1, kind, rule.Engine)
		}
		if err := rulelib.Validate(rule); err != nil {
			return fmt.Errorf("rule %q: %w", rule.ID, err)
		}
	}
	if kind == "http" {
		if _, err := buildHTTPXCFF(rules); err != nil {
			return err
		}
	}
	return nil
}

func matchHTTPRules(rules []rulelib.Rule, obs Observation) []Technology {
	if obs.StatusCode == 0 {
		return nil
	}
	input := rulelib.Input{Body: obs.httpBody, Header: obs.httpHeader, Title: obs.Title, Status: obs.StatusCode}
	technologies := make([]Technology, 0, len(rules))
	seen := make(map[string]int)
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		incompleteNegative := false
		if obs.Truncated || obs.Error != "" {
			for _, matcher := range rule.Definition.Matchers {
				if matcher.Negative && (matcher.Part == "body" || matcher.Part == "title") {
					incompleteNegative = true
				}
			}
		}
		if incompleteNegative {
			continue
		}
		match, ok := rulelib.Match(rule, input)
		if !ok {
			continue
		}
		name := match.Product
		if name == "" {
			name = match.Service
		}
		if name == "" {
			name = rule.Name
		}
		technology := Technology{
			Name: name, Version: match.Version, Evidence: match.Evidence,
			RuleID: rule.ID, RuleRevision: rule.Revision,
		}
		key := strings.ToLower(name)
		if index, exists := seen[key]; exists {
			if technologies[index].Version == "" && technology.Version != "" {
				technologies[index] = technology
			}
		} else {
			seen[key] = len(technologies)
			technologies = append(technologies, technology)
		}
	}
	return technologies
}

func (a *Agent) acquireHTTPTarget(ctx context.Context, key string) (func(), error) {
	return a.acquireHTTPTargetLimit(ctx, key, func() int { return 1 })
}

func (a *Agent) acquireHTTPTargetLimit(ctx context.Context, key string, capacity func() int) (func(), error) {
	a.httpTargetMu.Lock()
	limit := a.httpTargetSlots[key]
	if limit == nil {
		limit = &targetSlots{changed: make(chan struct{})}
		a.httpTargetSlots[key] = limit
	}
	limit.users++
	for {
		maximum := capacity()
		if ctx.Err() == nil && !limit.exclusive && limit.active < maximum {
			limit.active++
			limit.exclusive = maximum == 1
			a.httpTargetMu.Unlock()
			return onceRelease(func() {
				a.httpTargetMu.Lock()
				limit.active--
				limit.exclusive = false
				limit.users--
				close(limit.changed)
				limit.changed = make(chan struct{})
				if limit.users == 0 {
					delete(a.httpTargetSlots, key)
				}
				a.httpTargetMu.Unlock()
			}), nil
		}
		changed := limit.changed
		a.httpTargetMu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
		}
		a.httpTargetMu.Lock()
		if ctx.Err() == nil {
			continue
		}
		limit.users--
		if limit.users == 0 {
			delete(a.httpTargetSlots, key)
		}
		a.httpTargetMu.Unlock()
		return nil, context.Cause(ctx)
	}
}

func (a *Agent) fetchHTTP(ctx context.Context, ep Endpoint, timeout time.Duration) Observation {
	endpointCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	firstTimeout := timeout
	if ep.URL == "" && timeout > time.Nanosecond {
		firstTimeout = timeout / 2
	}
	obs := a.fetchHTTPOnce(endpointCtx, ep, firstTimeout)
	if ep.URL != "" || obs.Error == "" || obs.StatusCode != 0 {
		return obs
	}
	firstError := obs.Error
	alternate := ep
	scheme := "https"
	if strings.HasPrefix(obs.URL, "https://") {
		scheme = "http"
	}
	alternate.URL, _ = endpointURLWithScheme(ep, scheme)
	// Protocol fallback consumes the other half of the endpoint's network budget;
	// shared-admission wait remains outside each transport's network timeout.
	remaining := timeout - firstTimeout
	if remaining <= 0 {
		return obs
	}
	alt := a.fetchHTTPOnce(endpointCtx, alternate, remaining)
	if alt.Error == "" || alt.StatusCode != 0 {
		return alt
	}
	obs.Error = firstError + "; alternate protocol: " + alt.Error
	return obs
}

func (a *Agent) fetchHTTPOnce(ctx context.Context, ep Endpoint, timeout time.Duration) Observation {
	targetURL, err := endpointURL(ep)
	obs := Observation{Kind: "http", WorkKey: ep.WorkKey, Target: endpointTarget(ep)}
	if err != nil {
		obs.Error = err.Error()
		return obs
	}
	u, err := url.Parse(targetURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		obs.Error = "invalid HTTP endpoint URL"
		return obs
	}
	setObservationURL(&obs, u)

	requestCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var remoteMu sync.Mutex
	remoteIP := ""

	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		obs.Error = err.Error()
		return obs
	}
	req.Header.Set("User-Agent", "scanplatform-agent/1")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	req.Header.Set("Accept-Encoding", "identity")

	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := a.safeDialer(ep.IP, u.Hostname())(ctx, network, address)
			if err == nil {
				remoteMu.Lock()
				remoteIP = remoteHost(conn.RemoteAddr())
				remoteMu.Unlock()
			}
			return conn, err
		},
		TLSClientConfig:        &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}, // scanner records self-signed and legacy endpoints
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  minDuration(timeout, 20*time.Second),
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 32 << 10,
	}
	client := &http.Client{Transport: budgetHTTPTransport{transport: transport, timeout: timeout}}
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("too many redirects")
		}
		_, err := a.httpDialHost(next.Context(), next.URL.Hostname(), urlPort(next.URL), ep.IP, u.Hostname())
		return err
	}
	resp, err := client.Do(req)
	remoteMu.Lock()
	obs.IP = remoteIP
	remoteMu.Unlock()
	if localHTTPFetch(ctx) && resp != nil {
		obs.IP = resp.Request.RemoteAddr
	}
	if err != nil {
		reqRaw := rawHTTPRequest(req)
		obs.RequestRaw, obs.Truncated = truncateBytes(reqRaw, maxRawRequest)
		obs.Error = err.Error()
		return obs
	}
	defer resp.Body.Close()
	setObservationURL(&obs, resp.Request.URL)
	reqRaw := rawHTTPRequest(resp.Request)
	var reqTruncated bool
	obs.RequestRaw, reqTruncated = truncateBytes(reqRaw, maxRawRequest)
	obs.Truncated = reqTruncated
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBody+1))
	if len(body) > maxHTTPBody {
		body = body[:maxHTTPBody]
		obs.Truncated = true
	}
	if readErr != nil {
		obs.Error = readErr.Error()
	}
	respRaw := rawHTTPResponse(resp, body)
	obs.ResponseRaw, reqTruncated = truncateBytes(respRaw, maxWebRawResponse)
	obs.Truncated = obs.Truncated || reqTruncated
	obs.StatusCode = resp.StatusCode
	obs.Headers = resp.Header.Clone()
	var header bytes.Buffer
	_ = resp.Header.Write(&header)
	obs.httpBody, obs.httpHeader = string(body), header.String()
	obs.Server = resp.Header.Get("Server")
	obs.BodyExcerpt, _ = truncateBytes(body, maxWebBodyExcerpt)
	obs.Title = htmlTitle(body)
	obs.Technologies = detectTechnologies(resp.Header, body)
	enforceObservationBatchLimit(&obs, nil)
	return obs
}

func (a *Agent) safeDialer(fixedIP string, fixedHost ...string) func(context.Context, string, string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	boundHost := ""
	if len(fixedHost) > 0 {
		boundHost = fixedHost[0]
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx = httpadmission.RequestContext(ctx)
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		dialHost, err := a.httpDialHost(ctx, host, port, fixedIP, boundHost)
		if err != nil {
			return nil, err
		}
		ctx, err = httpadmission.BeforeDial(ctx, dialHost, host, port)
		if err != nil {
			return nil, err
		}
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(dialHost, port))
		return httpadmission.AfterDial(ctx, conn, err)
	}
}

func (a *Agent) httpDialHost(ctx context.Context, host, port, fixedIP, fixedHost string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := a.policy.validateEndpoint(ctx, host, port); err != nil {
		return "", err
	}
	if fixedIP != "" && (fixedHost == "" || equalHost(host, fixedHost)) {
		if err := a.policy.validateEndpoint(ctx, fixedIP, port); err != nil {
			return "", err
		}
		if _, err := a.policy.resolve(ctx, fixedIP); err != nil {
			return "", err
		}
		return fixedIP, nil
	}
	ips, err := a.policy.resolve(ctx, host)
	if err != nil {
		return "", err
	}
	return ips[0].String(), nil
}

func equalHost(left, right string) bool {
	return strings.EqualFold(strings.TrimSuffix(left, "."), strings.TrimSuffix(right, "."))
}

func urlPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

func setObservationURL(obs *Observation, u *url.URL) {
	obs.URL, obs.Protocol = u.String(), u.Scheme
	obs.Port, _ = strconv.Atoi(urlPort(u))
}

func remoteHost(address net.Addr) string {
	if address == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(address.String())
	if err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(address.String(), "[]")
}

func rawHTTPRequest(req *http.Request) []byte {
	copy := req.Clone(context.Background())
	data, _ := httputil.DumpRequestOut(copy, true)
	return data
}

func httpTargetKey(ep Endpoint) string {
	if ip, err := netip.ParseAddr(ep.IP); err == nil {
		return ip.Unmap().String()
	}
	if ep.Host != "" {
		return strings.ToLower(ep.Host)
	}
	if ep.URL != "" {
		if u, err := url.Parse(ep.URL); err == nil {
			return strings.ToLower(u.Hostname())
		}
	}
	return ep.IP
}

func endpointURL(ep Endpoint) (string, error) {
	if ep.URL != "" {
		return ep.URL, nil
	}
	scheme := "http"
	if ep.Port == 443 || ep.Port == 8443 || ep.Port == 9443 {
		scheme = "https"
	}
	return endpointURLWithScheme(ep, scheme)
}

func endpointURLWithScheme(ep Endpoint, scheme string) (string, error) {
	host := ep.Host
	if host == "" {
		host = ep.IP
	}
	if host == "" {
		return "", fmt.Errorf("endpoint has no host")
	}
	if ep.Port != 0 {
		host = net.JoinHostPort(host, strconv.Itoa(ep.Port))
	}
	return scheme + "://" + host + "/", nil
}

func endpointTarget(ep Endpoint) string {
	if ep.URL != "" {
		return ep.URL
	}
	if ep.Host != "" {
		return ep.Host
	}
	return ep.IP
}

func htmlTitle(body []byte) string {
	m := titlePattern.FindSubmatch(body)
	if len(m) != 2 {
		return ""
	}
	return strings.Join(strings.Fields(string(m[1])), " ")
}

func rawHTTPResponse(resp *http.Response, body []byte) []byte {
	var out bytes.Buffer
	fmt.Fprintf(&out, "HTTP/%d.%d %s\r\n", resp.ProtoMajor, resp.ProtoMinor, resp.Status)
	_ = resp.Header.Write(&out)
	out.WriteString("\r\n")
	out.Write(body)
	return out.Bytes()
}

// truncateUTF8Bytes caps in to at most limit bytes. For valid UTF-8 input, it
// aligns the cut point backward to utf8.RuneStart (at most 3 bytes) so multi-byte
// runes are never split and no U+FFFD replacement character is introduced.
func truncateUTF8Bytes(in []byte, limit int) ([]byte, bool) {
	if limit <= 0 {
		return nil, len(in) > 0
	}
	if len(in) <= limit {
		return in, false
	}
	cut := limit
	if !utf8.RuneStart(in[cut]) {
		minCut := cut - 3
		if minCut < 0 {
			minCut = 0
		}
		for cut > minCut && !utf8.RuneStart(in[cut]) {
			cut--
		}
		if !utf8.RuneStart(in[cut]) {
			cut = limit
		}
	}
	return in[:cut], true
}

// truncateBytes returns a UTF-8-safe prefix of in within limit bytes. When in
// is valid UTF-8, the returned string is guaranteed valid UTF-8 without U+FFFD.
func truncateBytes(in []byte, limit int) (string, bool) {
	kept, truncated := truncateUTF8Bytes(in, limit)
	return string(kept), truncated
}

const observationBatchLimit = maxBatchBytes - 8192

func jsonStringBytes(s string) int {
	enc, err := json.Marshal(s)
	if err != nil {
		return len(s)
	}
	return len(enc)
}

// truncateJSONString returns the longest UTF-8-safe prefix of s whose JSON
// encoding (including quotes and \u00XX escapes) is at most maxJSONBytes.
func truncateJSONString(s string, maxJSONBytes int) (string, bool) {
	if maxJSONBytes <= 2 {
		return "", len(s) > 0
	}
	if jsonStringBytes(s) <= maxJSONBytes {
		return s, false
	}
	raw := []byte(s)
	lo, hi := 0, len(raw)
	best := ""
	for lo <= hi {
		mid := lo + (hi-lo)/2
		candidate, _ := truncateBytes(raw, mid)
		if jsonStringBytes(candidate) <= maxJSONBytes {
			best = candidate
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return best, len(best) < len(s)
}

func observationEncodedBytes(obs *Observation) int {
	raw, err := json.Marshal(obs)
	if err != nil {
		return 0
	}
	return len(raw)
}

// enforceObservationBatchLimit guarantees len(json.Marshal(obs))+2 stays
// strictly within maxBatchBytes-4096 even under worst-case JSON escaping (e.g.
// 6x expansion on control bytes). Non-primary evidence bodies/headers are shed
// first (setting Truncated=true), followed by UTF-8-safe truncation of
// ResponseRaw before BodyExcerpt and RequestRaw so oversized ResponseRaw does
// not wipe normal RequestRaw/BodyExcerpt tabs, and finally redundant header or
// secondary evidence fields while preserving primary identity and fingerprints.
func enforceObservationBatchLimit(obs *Observation, evidence *webEvidenceEnvelope) {
	const limit = observationBatchLimit
	if observationEncodedBytes(obs) <= limit {
		return
	}
	reencodeEvidence := func() bool {
		if evidence == nil {
			return observationEncodedBytes(obs) <= limit
		}
		encoded, _ := json.Marshal(evidence)
		obs.Evidence = string(encoded)
		return observationEncodedBytes(obs) <= limit
	}
	stripResponseHeaders := func(r *webevidence.Response) bool {
		if r.Headers == nil && r.HeaderRaw == "" && r.RequestRaw == "" && r.TLS == nil {
			return false
		}
		r.Headers = nil
		r.HeaderRaw = ""
		r.RequestRaw = ""
		r.TLS = nil
		return true
	}

	// Stage 1: shed non-primary attempt/icon/active bodies and headers in evidence.
	if evidence != nil {
		if evidence.Fingerprint.Active != nil {
			changed := false
			for i := len(evidence.Fingerprint.Active.Responses) - 1; i >= 0; i-- {
				if len(evidence.Fingerprint.Active.Responses[i].Body) > 0 {
					evidence.Fingerprint.Active.Responses[i].Body = nil
					evidence.Fingerprint.Active.Responses[i].BodyStorage = "hash_only"
					changed = true
				}
			}
			if changed {
				obs.Truncated = true
				if reencodeEvidence() {
					return
				}
			}
		}
		for i := len(evidence.Probe.Attempts) - 1; i >= 0; i-- {
			if len(evidence.Probe.Attempts[i].Body) > 0 {
				evidence.Probe.Attempts[i].Body = nil
				evidence.Probe.Attempts[i].BodyStorage = "hash_only"
				obs.Truncated = true
				if reencodeEvidence() {
					return
				}
			}
		}
		changed := false
		for i := range evidence.Probe.Icons {
			if len(evidence.Probe.Icons[i].Body) > 0 {
				evidence.Probe.Icons[i].Body = nil
				evidence.Probe.Icons[i].BodyStorage = "hash_only"
				changed = true
			}
			if stripResponseHeaders(&evidence.Probe.Icons[i]) {
				changed = true
			}
		}
		if changed {
			obs.Truncated = true
			if reencodeEvidence() {
				return
			}
		}
		changed = false
		for i := range evidence.Probe.Attempts {
			if stripResponseHeaders(&evidence.Probe.Attempts[i]) {
				changed = true
			}
		}
		if evidence.Fingerprint.Active != nil {
			for i := range evidence.Fingerprint.Active.Responses {
				if stripResponseHeaders(&evidence.Fingerprint.Active.Responses[i]) {
					changed = true
				}
			}
		}
		if changed {
			obs.Truncated = true
			if reencodeEvidence() {
				return
			}
		}
		if len(evidence.Probe.SDKResult) > 0 {
			evidence.Probe.SDKResult = nil
			obs.Truncated = true
			if reencodeEvidence() {
				return
			}
		}
		if stripResponseHeaders(&evidence.Probe.Response) {
			obs.Truncated = true
			if reencodeEvidence() {
				return
			}
		}
	} else if obs.Evidence != "" {
		var probe webevidence.ProbeResult
		if json.Unmarshal([]byte(obs.Evidence), &probe) == nil && probe.Protocol != "" {
			changed := false
			for i := len(probe.Attempts) - 1; i >= 0; i-- {
				if len(probe.Attempts[i].Body) > 0 {
					probe.Attempts[i].Body = nil
					probe.Attempts[i].BodyStorage = "hash_only"
					changed = true
				}
			}
			if changed {
				obs.Truncated = true
				if encoded, err := json.Marshal(probe); err == nil {
					obs.Evidence = string(encoded)
					if observationEncodedBytes(obs) <= limit {
						return
					}
				}
			}
			changed = false
			for i := range probe.Icons {
				if stripResponseHeaders(&probe.Icons[i]) {
					changed = true
				}
			}
			for i := range probe.Attempts {
				if stripResponseHeaders(&probe.Attempts[i]) {
					changed = true
				}
			}
			if stripResponseHeaders(&probe.Response) {
				changed = true
			}
			if len(probe.SDKResult) > 0 {
				probe.SDKResult = nil
				changed = true
			}
			if changed {
				obs.Truncated = true
				if encoded, err := json.Marshal(probe); err == nil {
					obs.Evidence = string(encoded)
					if observationEncodedBytes(obs) <= limit {
						return
					}
				}
			}
		}
	}

	// Stage 2: shrink oversized ResponseRaw first so normal RequestRaw and
	// BodyExcerpt tabs remain intact; only trim BodyExcerpt/RequestRaw if needed.
	shrinkField := func(field *string) bool {
		if *field == "" {
			return false
		}
		total := observationEncodedBytes(obs)
		if total <= limit {
			return true
		}
		excess := total - limit
		curJSON := jsonStringBytes(*field)
		targetJSON := curJSON - excess
		if targetJSON < 2 {
			targetJSON = 2
		}
		shrunk, cut := truncateJSONString(*field, targetJSON)
		if cut {
			*field = shrunk
			obs.Truncated = true
		}
		return observationEncodedBytes(obs) <= limit
	}

	if shrinkField(&obs.ResponseRaw) {
		return
	}
	if shrinkField(&obs.BodyExcerpt) {
		return
	}
	if shrinkField(&obs.RequestRaw) {
		return
	}

	// Stage 3: drop redundant headers and secondary evidence payloads if still over limit.
	if len(obs.Headers) > 0 {
		obs.Headers = nil
		obs.Truncated = true
		if observationEncodedBytes(obs) <= limit {
			return
		}
	}
	if evidence != nil {
		if len(evidence.Supplements) > 0 {
			evidence.Supplements = nil
			obs.Truncated = true
			if reencodeEvidence() {
				return
			}
		}
		if evidence.Fingerprint.Active != nil && (len(evidence.Fingerprint.Active.Rules) > 0 || len(evidence.Fingerprint.Active.Responses) > 0) {
			evidence.Fingerprint.Active.Rules = nil
			evidence.Fingerprint.Active.Responses = nil
			obs.Truncated = true
			if reencodeEvidence() {
				return
			}
		}
	}
	if obs.Evidence != "" && observationEncodedBytes(obs) > limit {
		obs.Evidence = ""
		obs.Truncated = true
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func runEndpointsWithLimit(ctx context.Context, endpoints []Endpoint, slots chan struct{}, limit int, run func(context.Context, Endpoint) Observation, emit func(Observation) error) error {
	concurrency := cap(slots)
	if limit > 0 && limit < concurrency {
		concurrency = limit
	}
	if concurrency < 1 {
		concurrency = 1
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan Endpoint)
	results := make(chan Observation)
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ep := range jobs {
				select {
				case slots <- struct{}{}:
				case <-ctx.Done():
					return
				}
				obs := run(ctx, ep)
				<-slots
				select {
				case results <- obs:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	go func() {
		defer close(results)
		defer wg.Wait()
		for _, ep := range endpoints {
			select {
			case jobs <- ep:
			case <-ctx.Done():
				close(jobs)
				return
			}
		}
		close(jobs)
	}()
	for obs := range results {
		if err := emit(obs); err != nil {
			cancel()
			// Joining results also joins all endpoint workers. In particular a
			// task-level ownership scope cannot close while their sockets live.
			for range results {
			}
			return err
		}
	}
	return ctx.Err()
}

func boundedTimeout(seconds int, fallback time.Duration) time.Duration {
	if seconds <= 0 {
		return fallback
	}
	d := time.Duration(seconds) * time.Second
	if d > 10*time.Minute {
		return 10 * time.Minute
	}
	return d
}
