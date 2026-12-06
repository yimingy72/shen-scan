//go:build !passive_only
// +build !passive_only

package fingerprinthub

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/chainreactors/fingers/common"
	"github.com/chainreactors/neutron/protocols"
	neutronhttp "github.com/chainreactors/neutron/protocols/http"
	"github.com/chainreactors/neutron/templates"
	"github.com/chainreactors/utils/encode"
	"github.com/chainreactors/utils/httputils"
	"gopkg.in/yaml.v3"
)

type activeState struct {
	webTemplates     []*activeHTTPTemplate
	byID             map[string]*activeHTTPTemplate
	serviceTemplates []*templates.Template
	executerOptions  *protocols.ExecuterOptions
}

func init() {
	activeLoader = func(engine *FingerPrintHubEngine, webRaw, serviceRaw []map[string]interface{}) error {
		engine.active = &activeState{
			executerOptions: &protocols.ExecuterOptions{
				Options: &protocols.Options{Timeout: 10},
			},
		}

		engine.active.byID = make(map[string]*activeHTTPTemplate, len(webRaw))
		passiveIndices := make(map[int]int, len(engine.webTemplates))
		for i, pt := range engine.webTemplates {
			passiveIndices[pt.sourceIndex] = i
		}
		for i, raw := range webRaw {
			sanitizeTemplateForTinyGo(raw)
			pi, hasPassive := passiveIndices[i]
			var pt *passiveTemplate
			if hasPassive {
				pt = engine.webTemplates[pi]
			}
			entry := &activeHTTPTemplate{passiveIndex: -1}
			if pt != nil && simpleResponseTemplate(raw, pt) {
				entry.passiveIndex = pi
				entry.originalID = pt.id
				entry.HTTPTemplate = HTTPTemplate{Name: pt.name, ContentHash: pt.sourceHash, Requests: 1}
			} else {
				yamlBytes, err := yaml.Marshal(raw)
				if err != nil {
					return fmt.Errorf("FingerprintHub template %v: %w", raw["id"], err)
				}
				tmpl := &templates.Template{}
				if err := yaml.Unmarshal(yamlBytes, tmpl); err != nil {
					return fmt.Errorf("FingerprintHub template %v: %w", raw["id"], err)
				}
				if engine.CaseInsensitive {
					for _, req := range tmpl.GetRequests() {
						for _, matcher := range req.Matchers {
							if matcher.Type == "word" {
								matcher.CaseInsensitive = true
							}
						}
					}
				}
				if err := tmpl.Compile(engine.active.executerOptions); err != nil {
					return fmt.Errorf("FingerprintHub template %v: %w", raw["id"], err)
				}
				entry.compiled = tmpl
				entry.originalID = tmpl.Id
				canonical, _ := json.Marshal(raw)
				entry.HTTPTemplate = HTTPTemplate{Name: tmpl.Info.Name, ContentHash: common.SourceRecordHash(canonical), Requests: tmpl.TotalRequests}
			}
			entry.ID = common.SourceUnitID("fingerprinthub", fmt.Sprintf("resources/fingerprinthub_web.json.gz#/%d", i), entry.originalID, entry.ContentHash)
			engine.active.webTemplates = append(engine.active.webTemplates, entry)
			engine.active.byID[entry.ID] = entry
		}

		for _, raw := range serviceRaw {
			sanitizeTemplateForTinyGo(raw)
			yamlBytes, err := yaml.Marshal(raw)
			if err != nil {
				return fmt.Errorf("FingerprintHub template %v: %w", raw["id"], err)
			}
			tmpl := &templates.Template{}
			if err := yaml.Unmarshal(yamlBytes, tmpl); err != nil {
				return fmt.Errorf("FingerprintHub template %v: %w", raw["id"], err)
			}
			if err := tmpl.Compile(engine.active.executerOptions); err != nil {
				return fmt.Errorf("FingerprintHub template %v: %w", raw["id"], err)
			}
			for _, netReq := range tmpl.RequestsNetwork {
				for _, input := range netReq.Inputs {
					if input.Read == 0 {
						input.Read = 1024
					}
				}
				if netReq.ReadSize == 0 {
					netReq.ReadSize = 1024
				}
			}
			engine.active.serviceTemplates = append(engine.active.serviceTemplates, tmpl)
		}
		return nil
	}
}

// HTTPActiveMatch performs active HTTP fingerprinting using a provided transport.
func (engine *FingerPrintHubEngine) HTTPActiveMatch(baseURL string, level int, transport http.RoundTripper, callback func(*common.Framework, *common.Vuln)) (common.Frameworks, common.Vulns) {
	if baseURL == "" || transport == nil || engine.active == nil {
		return nil, nil
	}

	allFrameworks := make(common.Frameworks)
	allVulns := make(common.Vulns)

	for _, tmpl := range engine.active.webTemplates {
		frame, err := engine.HTTPTemplateMatch(context.Background(), tmpl.ID, baseURL, transport)
		if err == nil && frame != nil {
			allFrameworks.Add(frame)
			if callback != nil {
				callback(frame, nil)
			}
		}
	}

	return allFrameworks, allVulns
}

// ServiceMatch performs service fingerprinting via network probes.
func (engine *FingerPrintHubEngine) ServiceMatch(host string, portStr string, level int, sender common.ServiceSender, callback common.ServiceCallback) *common.ServiceResult {
	if engine.active == nil {
		return nil
	}

	target := fmt.Sprintf("%s:%s", host, portStr)
	scanCtx := &protocols.ScanContext{Input: target}

	for _, tmpl := range engine.active.serviceTemplates {
		if len(tmpl.RequestsNetwork) == 0 {
			continue
		}
		for _, networkReq := range tmpl.RequestsNetwork {
			var matched bool
			networkReq.ExecuteWithResults(scanCtx, make(map[string]interface{}), make(map[string]interface{}), func(event *protocols.InternalWrappedEvent) {
				if event.OperatorsResult != nil {
					if event.OperatorsResult.Matched || len(event.OperatorsResult.OutputExtracts()) > 0 {
						matched = true
						name := tmpl.Info.Name
						if name == "" {
							name = tmpl.Id
						}
						frame := common.NewFramework(name, common.FrameFromFingerprintHub)
						if tmpl.Info.Metadata != nil {
							if vendor, ok := tmpl.Info.Metadata["vendor"].(string); ok {
								frame.Attributes.Vendor = vendor
							}
							if product, ok := tmpl.Info.Metadata["product"].(string); ok {
								frame.Attributes.Product = product
							}
						}
						if callback != nil {
							callback(&common.ServiceResult{Framework: frame})
						}
					}
				}
			})
			_ = matched
		}
	}

	return nil
}

// HTTPTemplate identifies a complete original neutron request chain.
type HTTPTemplate struct {
	ID, Name    string
	ContentHash string
	Requests    int
}

func (engine *FingerPrintHubEngine) HTTPTemplates() []HTTPTemplate {
	var out []HTTPTemplate
	if engine.active == nil {
		return out
	}
	for _, t := range engine.active.webTemplates {
		out = append(out, t.HTTPTemplate)
	}
	return out
}
func (engine *FingerPrintHubEngine) HTTPTemplateMatch(ctx context.Context, id, baseURL string, transport http.RoundTripper) (*common.Framework, error) {
	if engine.active == nil {
		return nil, fmt.Errorf("active HTTP templates unavailable")
	}

	entry := engine.active.byID[id]
	if entry == nil {
		return nil, fmt.Errorf("unknown HTTP template %s", id)
	}
	if entry.passiveIndex >= 0 {
		request, err := engine.SimpleRootRequest(ctx, id, baseURL)
		if err != nil {
			return nil, err
		}
		response, err := transport.RoundTrip(request)
		if err != nil {
			return nil, err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, (2<<20)+1))
		if err != nil {
			return nil, err
		}
		body, err = neutronhttp.DecodeBoundedResponseBody(body, response.Header.Get("Content-Encoding"), 2<<20)
		if err != nil {
			return nil, err
		}
		raw, err := httputil.DumpResponse(response, false)
		if err != nil {
			return nil, err
		}
		raw = append(raw, body...)
		hashes := ""
		if icons, ok := transport.(interface{ FaviconHashEvidence() string }); ok {
			hashes = icons.FaviconHashEvidence()
		}
		matched, err := engine.matchSimpleRootTemplates(raw, hashes, baseURL, request.URL.String(), map[string]bool{id: true})
		return matched[id], err
	}
	t := entry.compiled
	result, err := t.ExecuteWithContextAndTransport(ctx, baseURL, nil, transport)
	if err != nil {
		return nil, err
	}
	if result == nil || !result.Matched {
		return nil, nil
	}
	name := t.Info.Name
	if name == "" {
		name = t.Id
	}
	frame := common.NewFramework(name, common.FrameFromFingerprintHub)
	frame.MatchDetail = &common.MatchDetail{MatcherType: "template", MatcherValue: t.Id}
	if t.Info.Metadata != nil {
		if v, ok := t.Info.Metadata["vendor"].(string); ok {
			frame.Attributes.Vendor = v
		}
		if v, ok := t.Info.Metadata["product"].(string); ok {
			frame.Attributes.Product = v
		}
	}
	return frame, nil
}

type activeHTTPTemplate struct {
	HTTPTemplate
	originalID   string
	passiveIndex int
	compiled     *templates.Template
}

func simpleResponseTemplate(raw map[string]interface{}, pt *passiveTemplate) bool {
	// Template variables, alternate protocols and flow also change execution.
	for key := range raw {
		switch key {
		case "id", "info", "http", "requests", "_source_file":
		default:
			return false
		}
	}
	if raw["http"] != nil && raw["requests"] != nil {
		return false
	}
	if len(pt.requests) != 1 {
		return false
	}
	r := pt.requests[0]
	for _, m := range r.Matchers {
		// These fields depend on execution rather than the retained response.
		if m.Type == "dsl" || m.Part != strings.ToLower(m.Part) {
			return false
		}
		switch m.Part {
		case "request", "duration", "latency", "emails", "serial", "not_before", "not_after", "domains", "wildcard_certificate", "self_signed", "expired", "mismatched", "untrusted", "revoked", "sni", "cipher", "fingerprint_hash", "probe_status", "raw_cert":
			return false
		}
		if strings.HasPrefix(m.Part, "cert_") || strings.HasPrefix(m.Part, "tls_") || strings.HasPrefix(m.Part, "subject_") || strings.HasPrefix(m.Part, "issuer_") {
			return false
		}
		for _, word := range m.Words {
			if strings.Contains(word, "{{") || strings.Contains(word, "§") {
				return false
			}
		}
	}
	return r.independent && (r.Method == "" || strings.EqualFold(r.Method, "GET")) && len(r.Path) == 1 && staticResponsePath(r.Path[0])
}

func (engine *FingerPrintHubEngine) SimpleRootRequest(ctx context.Context, id, baseURL string) (*http.Request, error) {
	if !engine.IsSharedResponseTemplate(id) {
		return nil, fmt.Errorf("not a simple root template: %s", id)
	}
	entry := engine.active.byID[id]
	return neutronhttp.NewStaticGETRequest(ctx, baseURL, engine.webTemplates[entry.passiveIndex].requests[0].Path[0])
}

func (engine *FingerPrintHubEngine) IsSharedResponseTemplate(id string) bool {
	return engine.active != nil && engine.active.byID[id] != nil && engine.active.byID[id].passiveIndex >= 0
}

func (engine *FingerPrintHubEngine) IsSimpleRootTemplate(id string) bool {
	if !engine.IsSharedResponseTemplate(id) {
		return false
	}
	p := engine.webTemplates[engine.active.byID[id].passiveIndex].requests[0].Path[0]
	return p == "{{BaseURL}}" || p == "{{BaseURL}}/"
}

func (engine *FingerPrintHubEngine) IsIndependentHTTPTemplate(id string) bool {
	if engine.active == nil {
		return false
	}
	entry := engine.active.byID[id]
	if entry == nil {
		return false
	}
	if entry.passiveIndex >= 0 {
		return true
	}
	t := entry.compiled
	if t.TotalRequests != 1 || len(t.GetRequests()) != 1 {
		return false
	}
	r := t.GetRequests()[0]
	return !r.Redirects && !r.HostRedirects && !r.ReqCondition
}

// MatchSimpleRootTemplates evaluates the indexed candidates against one parsed
// page event and its associated icons. Returned details preserve HTTPTemplateMatch.
func (engine *FingerPrintHubEngine) MatchSimpleRootTemplates(content []byte, icons [][]byte, entryURL, responseURL string, wantedIDs map[string]bool) (map[string]*common.Framework, error) {
	var hashes []string
	for _, icon := range icons {
		hashes = append(hashes, encode.Mmh3Hash32(icon), encode.Md5Hash(icon))
	}
	return engine.matchSimpleRootTemplates(content, strings.Join(hashes, " "), entryURL, responseURL, wantedIDs)
}

func (engine *FingerPrintHubEngine) matchSimpleRootTemplates(content []byte, hashes, entryURL, responseURL string, wantedIDs map[string]bool) (map[string]*common.Framework, error) {
	matched := make(map[string]*common.Framework)
	if engine.active == nil {
		return nil, fmt.Errorf("active HTTP templates unavailable")
	}
	reader := bufio.NewReader(bytes.NewReader(content))
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		return nil, err
	}
	// The envelope contains decoded bytes even when the original wire headers
	// describe compression/chunking. Read the remaining bytes without a second
	// wire decoder or the encoded Content-Length limiting the replay body.
	body, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	body = httputils.DecodeCharset(body, response.Header.Get("Content-Type"))
	request, err := http.NewRequest(http.MethodGet, responseURL, nil)
	if err != nil {
		return nil, err
	}
	event := neutronhttp.ResponseMatchEvent(request, response, entryURL, responseURL, body)
	if !strings.HasPrefix(strings.ToLower(response.Header.Get("Content-Type")), "image/") && !strings.HasSuffix(strings.ToLower(request.URL.Path), ".ico") {
		delete(event, "favicon_hash")
		if hashes != "" {
			event["favicon_hash"] = hashes
		}
	}
	mr := engine.webTemplateIndex.Match(strings.ToLower(event["all_headers"].(string)), strings.ToLower(event["body"].(string)))
	expectedURLs := make(map[string]*url.URL, 2)
	for id := range wantedIDs {
		if !wantedIDs[id] {
			continue
		}
		entry := engine.active.byID[id]
		if entry == nil || entry.passiveIndex < 0 {
			return nil, fmt.Errorf("not a simple root template: %s", id)
		}
		pi := entry.passiveIndex
		path := engine.webTemplates[pi].requests[0].Path[0]
		expected := expectedURLs[path]
		if expected == nil {
			r, err := engine.SimpleRootRequest(context.Background(), id, entryURL)
			if err != nil {
				return nil, err
			}
			expected = r.URL
			expectedURLs[path] = expected
		}
		if !sameRootURL(expected, request.URL) {
			return nil, fmt.Errorf("response URL does not match root request")
		}
		if !mr.Matched[pi] && !mr.NeedsCheck[pi] {
			continue
		}
		tmpl := engine.webTemplates[pi]
		req := tmpl.requests[0]
		result, _ := req.compiledOperators.Execute(event, protocols.HTTPMatch, protocols.HTTPExtract)
		if result != nil && result.Matched {
			frame := engine.newFramework(tmpl)
			frame.MatchDetail = &common.MatchDetail{MatcherType: "template", MatcherValue: tmpl.id}
			matched[id] = frame
		}
	}
	return matched, nil
}

func sameRootURL(a, b *url.URL) bool {
	left, right := *a, *b
	if left.Path == "" {
		left.Path = "/"
	}
	if right.Path == "" {
		right.Path = "/"
	}
	return left.String() == right.String()
}

// Only literal same-origin paths are eligible; expressions/chains retain Neutron.
func staticResponsePath(path string) bool {
	for _, prefix := range []string{"{{BaseURL}}", "{{RootURL}}"} {
		if strings.HasPrefix(path, prefix) {
			suffix := strings.TrimPrefix(path, prefix)
			return (suffix == "" || strings.HasPrefix(suffix, "/")) && !strings.ContainsAny(suffix, "{}§\r\n")
		}
	}
	return false
}
