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
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"scanplatform/internal/rulelib"
)

const (
	maxNativePoCExecution = 60 * time.Second
	maxNucleiPoCExecution = 90 * time.Second
)

type pocRuleTrigger struct {
	MatchedProducts []string `json:"matched_products,omitempty"`
	TriggerReason   string   `json:"trigger_reason,omitempty"`
}

type pocPayload struct {
	SourceTaskID    string                    `json:"source_task_id,omitempty"`
	SourceAttemptNo int                       `json:"source_attempt_no,omitempty"`
	Endpoint        Endpoint                  `json:"endpoint"`
	Rules           []rulelib.Rule            `json:"rules"`
	BatchProfile    string                    `json:"nuclei_batch_profile,omitempty"`
	MatchedProducts []string                  `json:"matched_products,omitempty"`
	RuleTriggers    map[string]pocRuleTrigger `json:"rule_triggers,omitempty"`
}

func applyPOCMatchedProducts(obs *Observation, payload pocPayload) {
	if obs == nil {
		return
	}
	products := payload.MatchedProducts
	if trigger, ok := payload.RuleTriggers[obs.RuleID]; ok && len(trigger.MatchedProducts) > 0 {
		products = trigger.MatchedProducts
	}
	if len(products) > 0 && len(obs.MatchedProducts) == 0 {
		obs.MatchedProducts = append([]string(nil), products...)
	}
	if obs.MatchedProduct == "" && len(obs.MatchedProducts) > 0 {
		obs.MatchedProduct = obs.MatchedProducts[0]
	}
}

func (a *Agent) runPoC(ctx context.Context, task Task, emit func(Observation) error) (runErr error) {
	ctx = a.withHTTPBudget(ctx, task)
	defer finishHTTPFetchBudget(ctx, &runErr)
	defer settleHTTPBudget(ctx)
	defer finishHTTPOwnershipBudget(ctx)
	var payload pocPayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return &TaskError{Reason: "invalid poc payload: " + err.Error(), Retryable: false}
	}
	emitWithProducts := func(obs Observation) error {
		applyPOCMatchedProducts(&obs, payload)
		return emit(obs)
	}
	// This scope can only read the original HTTP evidence. Fresh PoC responses
	// remain within this execution's proxy and never enter the source cache.
	ctx = context.WithValue(ctx, nucleiCacheScopeKey{}, nucleiCacheScope{task.RunID, payload.SourceTaskID, a.workerID, a.cfg.SessionID, payload.SourceAttemptNo})
	if payload.BatchProfile != "" {
		if rulelib.NucleiBatchLimit(payload.BatchProfile) == 0 {
			return &TaskError{Reason: "unknown Nuclei batch profile"}
		}
		pocCtx, cancel := context.WithTimeout(ctx, maxNucleiPoCExecution)
		defer cancel()
		return a.runNucleiBatchProfile(pocCtx, payload.Endpoint, payload.Rules, payload.BatchProfile, emitWithProducts)
	}
	if len(payload.Rules) != 1 {
		return &TaskError{Reason: "poc task must contain exactly one rule", Retryable: false}
	}
	rule := payload.Rules[0]
	if rule.Kind != "poc" || !rule.Enabled {
		return &TaskError{Reason: "poc task rule must be an enabled poc rule", Retryable: false}
	}
	if err := rulelib.Validate(rule); err != nil {
		return &TaskError{Reason: "invalid poc rule: " + err.Error(), Retryable: false}
	}
	if isTCPNucleiRule(rule) {
		tcpHost, tcpPort, tcpURL, err := pocTCPEndpoint(payload.Endpoint)
		if err != nil {
			return &TaskError{Reason: "invalid tcp poc endpoint: " + err.Error(), Retryable: false}
		}
		obs := newScopedPoCObservation(payload.Endpoint, tcpHost, tcpPort, "tcp", tcpURL, rule)
		pocCtx, cancel := context.WithTimeout(ctx, maxNucleiPoCExecution)
		obs = a.runNucleiTCPPoC(pocCtx, payload.Endpoint, tcpHost, tcpPort, rule, obs)
		cancel()
		return emitWithProducts(obs)
	}
	if isSSLNucleiRule(rule) {
		sslHost, sslPort, sslURL, err := pocSSLEndpoint(payload.Endpoint)
		if err != nil {
			return &TaskError{Reason: "invalid ssl poc endpoint: " + err.Error(), Retryable: false}
		}
		obs := newScopedPoCObservation(payload.Endpoint, sslHost, sslPort, "ssl", sslURL, rule)
		pocCtx, cancel := context.WithTimeout(ctx, maxNucleiPoCExecution)
		obs = a.runNucleiSSLPoC(pocCtx, payload.Endpoint, sslHost, sslPort, rule, obs)
		cancel()
		return emitWithProducts(obs)
	}
	if isDNSNucleiRule(rule) {
		dnsDomain, dnsURL, err := pocDNSEndpoint(payload.Endpoint)
		if err != nil {
			return &TaskError{Reason: "invalid dns poc endpoint: " + err.Error(), Retryable: false}
		}
		obs := newScopedPoCObservation(payload.Endpoint, dnsDomain, 0, "dns", dnsURL, rule)
		pocCtx, cancel := context.WithTimeout(ctx, maxNucleiPoCExecution)
		obs = a.runNucleiDNSPoC(pocCtx, payload.Endpoint, dnsDomain, rule, obs)
		cancel()
		return emitWithProducts(obs)
	}
	base, err := pocBaseURL(payload.Endpoint)
	if isOriginalNucleiRule(rule) {
		base, err = pocOriginalBaseURL(payload.Endpoint)
	}
	if err != nil {
		return &TaskError{Reason: "invalid poc endpoint: " + err.Error(), Retryable: false}
	}
	obs := newPoCObservation(payload.Endpoint, base, rule)
	if rule.Engine == "native" {
		pocCtx, cancel := context.WithTimeout(ctx, maxNativePoCExecution)
		obs = a.runNativePoC(pocCtx, payload.Endpoint, base, rule, obs)
		cancel()
	} else {
		pocCtx, cancel := context.WithTimeout(ctx, maxNucleiPoCExecution)
		obs = a.runNucleiPoC(pocCtx, payload.Endpoint, base, rule, obs)
		cancel()
	}
	return emitWithProducts(obs)
}

func pocBaseURL(ep Endpoint) (*url.URL, error) {
	raw, err := endpointURL(ep)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return nil, fmt.Errorf("endpoint must be an HTTP(S) URL without userinfo")
	}
	u.Path, u.RawPath, u.RawQuery, u.Fragment = "", "", "", ""
	u.Host = canonicalURLHost(u)
	return u, nil
}

func isOriginalNucleiRule(rule rulelib.Rule) bool {
	return rule.Nuclei != nil && rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileHTTPBasic
}

func isTCPNucleiRule(rule rulelib.Rule) bool {
	return rule.Nuclei != nil && rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileTCPBasicV1
}

func isSSLNucleiRule(rule rulelib.Rule) bool {
	return rule.Nuclei != nil && rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileSSLBasicV1
}

func isDNSNucleiRule(rule rulelib.Rule) bool {
	return rule.Nuclei != nil && rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileDNSBasicV1
}

func pocTCPEndpoint(ep Endpoint) (string, int, string, error) {
	return pocSocketEndpoint(ep, "tcp", false)
}

func pocSSLEndpoint(ep Endpoint) (string, int, string, error) {
	return pocSocketEndpoint(ep, "ssl", true)
}

func pocSocketEndpoint(ep Endpoint, scheme string, inferHTTPSPort bool) (string, int, string, error) {
	port := ep.Port
	var parsedHost string
	if raw := strings.TrimSpace(ep.URL); raw != "" {
		if u, err := url.Parse(raw); err == nil {
			parsedHost = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
			if port == 0 {
				if pStr := u.Port(); pStr != "" {
					if p, pErr := strconv.Atoi(pStr); pErr == nil {
						port = p
					}
				} else if inferHTTPSPort && (u.Scheme == "https" || u.Scheme == "ssl" || u.Scheme == "tls") {
					port = 443
				}
			}
		}
	}
	if port < 1 || port > 65535 {
		return "", 0, "", fmt.Errorf("%s port %d out of range", scheme, port)
	}
	if ep.IP != "" {
		addr, err := netip.ParseAddr(strings.TrimSpace(ep.IP))
		if err != nil {
			return "", 0, "", fmt.Errorf("invalid endpoint ip %q", ep.IP)
		}
		ep.IP = addr.Unmap().String()
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ep.Host), "."))
	if host == "" {
		host = parsedHost
	}
	if host == "" {
		host = ep.IP
	}
	if host == "" {
		return "", 0, "", fmt.Errorf("%s endpoint requires host or ip", scheme)
	}
	return host, port, scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func pocDNSEndpoint(ep Endpoint) (string, string, error) {
	rawHost := strings.TrimSpace(ep.Host)
	if rawHost == "" && strings.TrimSpace(ep.URL) != "" {
		rawURL := strings.TrimSpace(ep.URL)
		if !strings.Contains(rawURL, "://") {
			rawHost = rawURL
		} else if u, err := url.Parse(rawURL); err == nil {
			rawHost = u.Hostname()
		}
	}
	domain, err := validatePublicDNSDomain(rawHost)
	if err != nil {
		return "", "", err
	}
	return domain, "dns://" + domain, nil
}

func newTCPPoCObservation(ep Endpoint, host string, port int, tcpURL string, rule rulelib.Rule) Observation {
	return newScopedPoCObservation(ep, host, port, "tcp", tcpURL, rule)
}

func newScopedPoCObservation(ep Endpoint, host string, port int, protocol, rawURL string, rule rulelib.Rule) Observation {
	target := endpointTarget(ep)
	if target == "" {
		target = host
	}
	observation := Observation{
		Kind: "poc", Target: target, IP: ep.IP, Port: port, Protocol: protocol, URL: rawURL,
		RuleID: rule.ID, RuleName: rule.Name, RuleRevision: rule.Revision,
		Engine: rule.Engine, Severity: rule.Severity,
	}
	if rule.Nuclei != nil {
		observation.TemplateID = rule.Nuclei.TemplateID
		observation.ExecutionProfile = rule.Nuclei.ExecutionProfile
		observation.ContentSHA256 = rule.Nuclei.ContentSHA256
	}
	return observation
}

// pocOriginalBaseURL preserves the endpoint path because Nuclei's BaseURL is
// path-sensitive. A trailing slash is trimmed so {{BaseURL}}/path does not
// produce a doubled separator.
func pocOriginalBaseURL(ep Endpoint) (*url.URL, error) {
	if _, err := pocBaseURL(ep); err != nil {
		return nil, err
	}
	raw, err := endpointURL(ep)
	if err != nil {
		return nil, err
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil {
		return nil, fmt.Errorf("endpoint must be an HTTP(S) URL without userinfo")
	}
	parsed.RawQuery, parsed.Fragment, parsed.ForceQuery = "", "", false
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawPath = strings.TrimRight(parsed.RawPath, "/")
	parsed.Host = canonicalURLHost(parsed)
	return parsed, nil
}

func canonicalURLHost(u *url.URL) string {
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	port := urlPort(u)
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}

func newPoCObservation(ep Endpoint, base *url.URL, rule rulelib.Rule) Observation {
	port, _ := strconv.Atoi(urlPort(base))
	observation := Observation{
		Kind: "poc", Target: endpointTarget(ep), IP: ep.IP, Port: port, Protocol: base.Scheme, URL: base.String(),
		RuleID: rule.ID, RuleName: rule.Name, RuleRevision: rule.Revision,
		Engine: rule.Engine, Severity: rule.Severity,
	}
	if rule.Nuclei != nil {
		observation.TemplateID = rule.Nuclei.TemplateID
		observation.ExecutionProfile = rule.Nuclei.ExecutionProfile
		observation.ContentSHA256 = rule.Nuclei.ContentSHA256
	}
	return observation
}

func (a *Agent) runNativePoC(ctx context.Context, ep Endpoint, base *url.URL, rule rulelib.Rule, obs Observation) Observation {
	inputs := make([]rulelib.Input, 0, len(rule.Definition.Requests))
	var requests, responses bytes.Buffer
	for _, definition := range rule.Definition.Requests {
		input, requestRaw, responseRaw, truncated, err := a.nativePoCRequest(ctx, ep, base, definition)
		appendBounded(&requests, requestRaw, maxRawRequest)
		appendBounded(&responses, responseRaw, maxRawResponse)
		obs.Truncated = obs.Truncated || truncated || requests.Len() >= maxRawRequest || responses.Len() >= maxRawResponse
		if err != nil {
			obs.FindingStatus, obs.Error = "error", err.Error()
			obs.Evidence = fmt.Sprintf("%s %s did not produce a complete response", definition.Method, definition.Path)
			obs.RequestRaw, obs.ResponseRaw = requests.String(), responses.String()
			return obs
		}
		inputs = append(inputs, input)
		obs.Checks = append(obs.Checks, rulelib.CheckEvidence{RequestRaw: requestRaw, ResponseRaw: responseRaw})
	}
	obs.RequestRaw, obs.ResponseRaw = requests.String(), responses.String()
	if rule.Purpose == "verification" && (obs.Truncated || len(obs.Checks) != len(rule.Definition.Requests) || incompleteChecks(obs.Checks)) {
		obs.FindingStatus, obs.Error = "error", "verification evidence is incomplete or truncated"
		obs.Evidence = obs.Error
		return obs
	}
	match, ok := rulelib.NativePoCMatch(rule, inputs)
	if ok {
		obs.FindingStatus, obs.Evidence = "matched", match.Evidence
		obs.MatchedAt, obs.Host = obs.URL, base.Host
		obs.Service, obs.Product, obs.Version = match.Service, match.Product, match.Version
	} else {
		obs.CanProveNoMatch = !obs.Truncated && len(inputs) == len(rule.Definition.Requests) && !incompleteChecks(obs.Checks)
		obs.EvidenceProfile = "native-http-matcher-v1"
		obs.EngineVersion = a.cfg.AgentVersion
		if !obs.CanProveNoMatch {
			obs.FindingStatus, obs.Evidence = "incomplete", "native matcher coverage could not be proved from complete responses"
			return obs
		}
		obs.FindingStatus = "not_matched"
		obs.Evidence = fmt.Sprintf("completed %d read-only request(s); matchers did not match", len(inputs))
	}
	return obs
}

func incompleteChecks(checks []rulelib.CheckEvidence) bool {
	for _, check := range checks {
		if check.RequestRaw == "" || check.ResponseRaw == "" {
			return true
		}
	}
	return false
}

func (a *Agent) nativePoCRequest(ctx context.Context, ep Endpoint, base *url.URL, definition rulelib.Request) (rulelib.Input, string, string, bool, error) {
	requestURL, err := nativeRequestURL(base, definition.Path)
	if err != nil {
		return rulelib.Input{}, "", "", false, err
	}
	requestCtx, cancel := context.WithTimeout(ctx, maxNativePoCExecution)
	defer cancel()
	req, err := http.NewRequestWithContext(requestCtx, definition.Method, requestURL.String(), nil)
	if err != nil {
		return rulelib.Input{}, "", "", false, err
	}
	if req.URL.Scheme != base.Scheme || !sameAuthority(req.URL, base) {
		return rulelib.Input{}, "", "", false, fmt.Errorf("native request URI escaped the endpoint origin")
	}
	req.Header.Set("User-Agent", "scanplatform-agent/1")
	req.Header.Set("Accept-Encoding", "identity")
	for name, value := range definition.Headers {
		req.Header.Set(name, value)
	}
	transport := &http.Transport{
		Proxy: nil, DialContext: a.safeDialer(ep.IP, base.Hostname()),
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10},
		TLSHandshakeTimeout: 8 * time.Second, ResponseHeaderTimeout: 8 * time.Second,
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32 << 10,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: budgetHTTPTransport{transport: transport, timeout: 8 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	requestRaw := string(rawHTTPRequest(req))
	resp, err := client.Do(req)
	if err != nil {
		return rulelib.Input{}, requestRaw, "", false, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBody+1))
	truncated := len(body) > maxHTTPBody
	if truncated {
		body = body[:maxHTTPBody]
	}
	responseRaw := string(rawHTTPResponse(resp, body))
	if truncated {
		return rulelib.Input{}, requestRaw, responseRaw, true, fmt.Errorf("response exceeded %d-byte read limit", maxHTTPBody)
	}
	if err != nil {
		return rulelib.Input{}, requestRaw, responseRaw, truncated, err
	}
	var headers bytes.Buffer
	_ = resp.Header.Write(&headers)
	return rulelib.Input{Body: string(body), Header: headers.String(), Title: htmlTitle(body), Status: resp.StatusCode}, requestRaw, responseRaw, truncated, nil
}

func nativeRequestURL(base *url.URL, requestURI string) (*url.URL, error) {
	parsed, err := url.ParseRequestURI(requestURI)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" || parsed.User != nil || parsed.Fragment != "" || !strings.HasPrefix(requestURI, "/") {
		return nil, fmt.Errorf("invalid reviewed request URI %q", requestURI)
	}
	requestURL := *base
	requestURL.Path = parsed.Path
	requestURL.RawPath = parsed.RawPath
	requestURL.RawQuery = parsed.RawQuery
	requestURL.ForceQuery = parsed.ForceQuery
	requestURL.Fragment = ""
	requestURL.RawFragment = ""
	if requestURL.Scheme != base.Scheme || !sameAuthority(&requestURL, base) {
		return nil, fmt.Errorf("reviewed request URI escaped the endpoint origin")
	}
	return &requestURL, nil
}

func appendBounded(dst *bytes.Buffer, value string, limit int) {
	if value == "" || dst.Len() >= limit {
		return
	}
	if dst.Len() > 0 {
		separator := "\n\n"
		remaining := limit - dst.Len()
		if remaining < len(separator) {
			dst.WriteString(separator[:remaining])
			return
		}
		dst.WriteString(separator)
	}
	remaining := limit - dst.Len()
	if len(value) > remaining {
		value = value[:remaining]
	}
	dst.WriteString(value)
}
