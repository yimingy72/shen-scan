package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"scanplatform/internal/productcatalog"
	"scanplatform/internal/webevidence"
)

const nucleiCacheTTL = 15 * time.Second
const nucleiCacheBytes = 4 << 20
const nucleiCacheBody = 64 << 10

type nucleiCacheScope struct {
	run, task, worker, session string
	attempt                    int
}
type nucleiCacheScopeKey struct{}
type nucleiCachedResponse struct {
	at      time.Time
	status  int
	headers http.Header
	body    []byte
}
type nucleiResponseCache struct {
	sync.Mutex
	entries map[string]nucleiCachedResponse
	bytes   int
}

func statelessNucleiGET(r *http.Request) bool {
	if r == nil || r.URL == nil || r.Method != "GET" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Body != nil && r.Body != http.NoBody || r.URL.User != nil {
		return false
	}
	for _, h := range []string{"Cookie", "Authorization", "Proxy-Authorization", "Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "X-Api-Key"} {
		if r.Header.Get(h) != "" {
			return false
		}
	}
	for name := range r.Header {
		switch http.CanonicalHeaderKey(name) {
		case "Host", "User-Agent", "Accept", "Accept-Encoding", "Accept-Language", "Connection":
		default:
			return false
		}
	}
	return true
}

func statelessNucleiResponse(h http.Header) bool { return webevidence.ReadOnlyResponse(h) }

func nucleiResponseKey(scope nucleiCacheScope, ip string, r *http.Request) string {
	if scope.run == "" || scope.task == "" || scope.attempt < 1 || scope.worker == "" || scope.session == "" || net.ParseIP(ip) == nil || !statelessNucleiGET(r) {
		return ""
	}
	u := *r.URL
	u.Fragment, u.RawFragment = "", ""
	if u.Path == "" {
		u.Path = "/"
	}
	headers := r.Header.Clone()
	removeHopHeaders(headers)
	// Host is serialized separately; an empty outgoing UA gets Go's default.
	if _, ok := headers["User-Agent"]; !ok {
		headers.Set("User-Agent", "Go-http-client/1.1")
	}
	raw, _ := json.Marshal(struct {
		IP, URL, Host string
		Headers       http.Header
	}{ip, u.String(), r.Host, headers})
	return scope.run + "\x00" + scope.task + "\x00" + scope.worker + "\x00" + scope.session + "\x00" + strconv.Itoa(scope.attempt) + "\x00" + webevidence.SHA256(raw)
}

func (cache *nucleiResponseCache) put(key string, value nucleiCachedResponse) {
	if key == "" || len(value.body) > nucleiCacheBody || !statelessNucleiResponse(value.headers) || value.status < 200 || value.status >= 300 {
		return
	}
	cache.Lock()
	defer cache.Unlock()
	if cache.entries == nil {
		cache.entries = map[string]nucleiCachedResponse{}
	}
	now := time.Now()
	for k, old := range cache.entries {
		if now.Sub(old.at) >= nucleiCacheTTL {
			cache.bytes -= nucleiCachedSize(old)
			delete(cache.entries, k)
		}
	}
	if old, ok := cache.entries[key]; ok {
		cache.bytes -= nucleiCachedSize(old)
		delete(cache.entries, key)
	}
	if cache.bytes+nucleiCachedSize(value) > nucleiCacheBytes || len(cache.entries) >= 64 {
		return
	}
	value.body, value.headers = bytes.Clone(value.body), value.headers.Clone()
	cache.entries[key], cache.bytes = value, cache.bytes+nucleiCachedSize(value)
}

func (cache *nucleiResponseCache) get(key string, request *http.Request) *http.Response {
	if key == "" {
		return nil
	}
	cache.Lock()
	defer cache.Unlock()
	value, ok := cache.entries[key]
	if !ok {
		return nil
	}
	if time.Since(value.at) >= nucleiCacheTTL {
		cache.bytes -= nucleiCachedSize(value)
		delete(cache.entries, key)
		return nil
	}
	return &http.Response{StatusCode: value.status, Status: fmt.Sprintf("%d %s", value.status, http.StatusText(value.status)), Header: value.headers.Clone(), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, ContentLength: int64(len(value.body)), Body: io.NopCloser(bytes.NewReader(value.body)), Request: request}
}

// The existing emission boundary supplies validated complete probe evidence.
// Source task/attempt/run and worker/session bind reuse to exactly the PoC's
// frozen provenance, so a later attempt can never consume an earlier response.
func (a *Agent) retainFingerprintObservation(ctx context.Context, task Task, obs *Observation) {
	for i := range obs.Technologies {
		tech := &obs.Technologies[i]
		product := productcatalog.Resolve(tech.Name, tech.Version)
		tech.CanonicalProductID, tech.DetectedVersion = product.ID, product.Version
	}
	if ctx.Err() != nil || obs.Kind != "http" || obs.Truncated || obs.WebScanOptions == nil || obs.WebScanOptions.FingerprintMode == "" || obs.Error != "" {
		return
	}
	var evidence webEvidenceEnvelope
	if json.Unmarshal([]byte(obs.Evidence), &evidence) != nil {
		return
	}
	responses := append([]webevidence.Response{}, evidence.Probe.Attempts...)
	if evidence.Fingerprint.Active != nil {
		responses = append(responses, evidence.Fingerprint.Active.Responses...)
	}
	primary := evidence.Probe.Response
	if primary.BodyStorage == "hash_only" && obs.httpBody != "" {
		primary.Body, primary.BodyStorage = []byte(obs.httpBody), ""
	}
	responses = append(responses, primary)
	scope := nucleiCacheScope{task.RunID, task.ID, a.workerID, a.cfg.SessionID, task.AttemptNo}
	for _, e := range responses {
		if e.Headers.Get("Content-Encoding") != "" && !strings.EqualFold(e.Headers.Get("Content-Encoding"), "identity") {
			continue
		}
		if e.Completeness != "full" || e.BodyStorage == "hash_only" || e.BodySHA256 == "" || webevidence.SHA256(e.Body) != e.BodySHA256 || e.RequestRaw == "" || e.ObservedAt.IsZero() || time.Since(e.ObservedAt) < 0 || time.Since(e.ObservedAt) >= nucleiCacheTTL {
			continue
		}
		reader := bufio.NewReader(strings.NewReader(e.RequestRaw))
		r, err := http.ReadRequest(reader)
		if err != nil {
			continue
		}
		r.Body.Close()
		r.Body = nil
		if _, err := reader.Peek(1); err != io.EOF {
			continue
		}
		u, err := parseWebURL(e.URL)
		if err != nil || r.URL.RequestURI() != u.RequestURI() || r.Host != u.Host {
			continue
		}
		r.URL = u
		ip, err := netip.ParseAddr(e.ConnectIP)
		if err != nil || a.policy.validateIP(ip) != nil {
			continue
		}
		a.nucleiResponses.put(nucleiResponseKey(scope, e.ConnectIP, r), nucleiCachedResponse{e.ObservedAt, e.StatusCode, e.Headers, e.Body})
	}
}

func (a *Agent) nucleiCachedRoundTrip(ctx context.Context, ep Endpoint, request *http.Request, base http.RoundTripper) (*http.Response, error) {
	scope, _ := ctx.Value(nucleiCacheScopeKey{}).(nucleiCacheScope)
	key := nucleiResponseKey(scope, ep.IP, request)
	if key != "" && ctx.Err() == nil {
		ip, err := netip.ParseAddr(ep.IP)
		// Repeat the address policy at lookup; never let a cache hit turn a
		// rejected assignment into an observation. No packet means no permit.
		if err == nil && a.policy.validateIP(ip) == nil {
			if response := a.nucleiResponses.get(key, request); response != nil {
				if _, err := a.httpDialHost(ctx, request.URL.Hostname(), urlPort(request.URL), ep.IP, request.URL.Hostname()); err != nil {
					response.Body.Close()
					return nil, err
				}
				return response, nil
			}
		}
	}
	response, err := base.RoundTrip(request)
	if err != nil || key == "" || !statelessNucleiResponse(response.Header) {
		return response, err
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, maxHTTPBody+1))
	response.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	if len(body) <= nucleiCacheBody {
		a.nucleiResponses.put(key, nucleiCachedResponse{time.Now(), response.StatusCode, response.Header, body})
	}
	return response, nil
}

func nucleiCachedSize(value nucleiCachedResponse) int {
	size := len(value.body)
	for name, values := range value.headers {
		size += len(name)
		for _, v := range values {
			size += len(v)
		}
	}
	return size
}
