package main

import (
	"bytes"
	"container/list"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/chainreactors/fingers/common"
	"github.com/chainreactors/neutron/protocols"
	"github.com/chainreactors/neutron/templates"
	"gopkg.in/yaml.v3"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
)

// Holds the ~546 auto-synced fingerprint-http-v1 rules plus headroom (~10-11 MiB
// compiled heap) without FIFO thrashing under GOMEMLIMIT=256MiB.
const maxNucleiCacheEntries = 768
const maxNucleiCacheBytes = 4 << 20

type cachedNucleiUnit struct {
	unit  activeUnit
	bytes int
	elem  *list.Element
}

// Compiled templates are immutable; execution owns its scan context/cookie jar.
// Bound both retained source size and entry count across the persistent IPC loop.
var nucleiCache = struct {
	sync.Mutex
	entries map[string]cachedNucleiUnit
	order   *list.List
	bytes   int
}{
	entries: make(map[string]cachedNucleiUnit),
	order:   list.New(),
}

func nucleiUnits(input webevidence.MatchRequest) ([]activeUnit, error) {
	nucleiCache.Lock()
	defer nucleiCache.Unlock()
	if nucleiCache.order == nil {
		nucleiCache.order = list.New()
	}
	units := make([]activeUnit, 0, len(input.Templates))
	seen := map[string]bool{}
	for _, source := range input.Templates {
		if source.ID == "" || source.SHA256 != webevidence.SHA256([]byte(source.Template)) || seen[source.ID] {
			return nil, fmt.Errorf("invalid Nuclei fingerprint identity %q", source.ID)
		}
		seen[source.ID] = true
		cacheID := source.ID + ":" + source.SHA256
		if cached, ok := nucleiCache.entries[cacheID]; ok {
			if cached.elem != nil {
				nucleiCache.order.MoveToBack(cached.elem)
			}
			u := cached.unit
			u.source = source.Source
			units = append(units, u)
			continue
		}
		analysis, err := rulelib.AnalyzeNucleiFingerprint([]byte(source.Template))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", source.ID, err)
		}
		var raw map[string]any
		if err = yaml.Unmarshal([]byte(source.Template), &raw); err != nil {
			return nil, err
		}
		// Neutron's author/tags metadata types are narrower than Nuclei's. Execution
		// needs only the display name; exact metadata and YAML stay in the snapshot.
		raw["info"] = map[string]any{"name": analysis.Name}
		key := "http"
		if raw[key] == nil {
			key = "requests"
		}
		reusable := true
		for _, block := range raw[key].([]any) {
			r := block.(map[string]any)
			if r["method"] == nil {
				r["method"] = "GET"
			}
			if value, ok := r["path"].(string); ok {
				r["path"] = []string{value}
			}
			if headers, ok := r["headers"].(map[string]any); ok && len(headers) > 0 {
				reusable = false
			}
		}
		encoded, err := yaml.Marshal(raw)
		if err != nil {
			return nil, err
		}
		t := &templates.Template{}
		if err = yaml.Unmarshal(encoded, t); err != nil {
			return nil, err
		}
		if err = t.Compile(&protocols.ExecuterOptions{Options: &protocols.Options{Timeout: 8}}); err != nil {
			return nil, fmt.Errorf("%s: %w", source.ID, err)
		}
		name := analysis.Name
		// A detector title is not a product identifier. Preserve the declared
		// singular product for display and existing product-trigger consumers.
		if len(analysis.Products) == 1 {
			name = analysis.Products[0]
		}
		u := activeUnit{id: "nuclei:" + source.ID + ":" + source.SHA256, name: name, hash: source.SHA256, independent: t.TotalRequests == 1, template: t, source: source.Source, reusable: reusable}
		for _, r := range t.GetRequests() {
			if r.Redirects || r.HostRedirects || r.ReqCondition {
				u.independent = false
			}
		}
		units = append(units, u)
		if len(source.Template) <= maxNucleiCacheBytes {
			for nucleiCache.order.Len() >= maxNucleiCacheEntries || (nucleiCache.order.Len() > 0 && nucleiCache.bytes+len(source.Template) > maxNucleiCacheBytes) {
				front := nucleiCache.order.Front()
				old := front.Value.(string)
				nucleiCache.order.Remove(front)
				nucleiCache.bytes -= nucleiCache.entries[old].bytes
				delete(nucleiCache.entries, old)
			}
			elem := nucleiCache.order.PushBack(cacheID)
			nucleiCache.entries[cacheID] = cachedNucleiUnit{unit: u, bytes: len(source.Template), elem: elem}
			nucleiCache.bytes += len(source.Template)
		}
	}
	return units, nil
}

func executeNucleiUnit(ctx context.Context, u activeUnit, entry string, transport http.RoundTripper) (*common.Framework, error) {
	result, err := u.template.ExecuteWithContextAndTransport(ctx, entry, nil, transport)
	if err != nil || result == nil || !result.Matched {
		return nil, err
	}
	frame := common.NewFramework(u.name, common.FrameFromFingerprintHub)
	frame.MatchDetail = &common.MatchDetail{MatcherType: "template", MatcherValue: u.template.Id + ": " + strings.Join(result.OutputExtracts(), ", ")}
	return frame, nil
}

// A replay transport cannot reach the network. Path/method checks ensure an
// unrelated response cannot satisfy a template. Custom headers/chains are active.
type fingerprintReplay struct{ response webevidence.Response }

func (r fingerprintReplay) RoundTrip(request *http.Request) (*http.Response, error) {
	e := r.response
	if request.Method != "GET" || normalizedResponseURL(request.URL.String()) != normalizedResponseURL(e.URL) || e.Completeness != "full" || e.StatusCode == 0 || e.BodyStorage == "hash_only" || e.BodySHA256 != "" && e.BodySHA256 != webevidence.SHA256(e.Body) {
		return nil, fmt.Errorf("no matching complete response evidence")
	}
	h := e.Headers.Clone()
	if h == nil {
		h = make(http.Header)
	}
	h.Del("Content-Encoding")
	h.Del("Transfer-Encoding")
	h.Del("Content-Length")
	return &http.Response{StatusCode: e.StatusCode, Status: fmt.Sprintf("%d %s", e.StatusCode, http.StatusText(e.StatusCode)), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: h, ContentLength: int64(len(e.Body)), Body: io.NopCloser(bytes.NewReader(e.Body)), Request: request}, nil
}

func normalizedResponseURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}
