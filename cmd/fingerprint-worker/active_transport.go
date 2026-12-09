package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	native "github.com/chainreactors/fingers/fingers"
	neutronhttp "github.com/chainreactors/neutron/protocols/http"
	"github.com/chainreactors/utils/encode"
	"scanplatform/internal/httpadmission"
	"scanplatform/internal/webevidence"
)

var errActiveBudget = errors.New("active HTTP request budget exhausted")
var errActiveEvidenceBudget = errors.New("active HTTP segment evidence budget exhausted")
var errTargetUnreachable = errors.New("active HTTP target unreachable")
var errTargetBlocked = errors.New("active HTTP target returned an explicit WAF challenge or rate-limit block")

type activeTransport struct {
	ctx              context.Context
	cancel           context.CancelFunc
	input            webevidence.MatchRequest
	target, endpoint *url.URL
	base             *http.Transport
	permitClient     *http.Client
	timeout          time.Duration
	retained         map[string]webevidence.Response
	tlsConfig        *tls.Config
	dial             func(context.Context, string, string) (net.Conn, error)
	connections      *activeConnections
	requestSlot      chan struct{}
	releaseIP        func()
	closeOnce        sync.Once
	socketsClosed    bool

	mu                                                sync.Mutex
	used, cacheBytes, evidenceBytes, reservedEvidence int
	reused                                            int64

	responses []webevidence.Response
	cache     map[string]cachedActiveResponse
	inFlight  map[string]*activeFlight

	responded            bool
	consecutiveNetErrors int
	failedProbePaths     map[string]bool
	stopErr              error
}

// Each execution owns its cache policy, error and accounting. No mutable unit
// identity or request URL is shared between concurrent templates.
type activeUnitTransport struct {
	*activeTransport
	cacheEnabled bool
	mu           sync.Mutex
	lastErr      error
	requests     int
}

type cachedActiveResponse struct {
	response http.Response
	body     []byte
}
type activeFlight struct {
	done     chan struct{}
	response cachedActiveResponse
	err      error
}

func newActiveTransport(ctx context.Context, input webevidence.MatchRequest, target *url.URL) (*activeTransport, error) {
	a := input.Active
	admission, token := a.AdmissionURL, a.AdmissionToken
	if a.FetchEndpoint.URL != "" {
		admission, token = a.FetchEndpoint.URL, a.FetchEndpoint.Token
	}
	endpoint, err := url.Parse(admission)
	if err != nil || endpoint.Scheme != "http" || endpoint.Hostname() != "127.0.0.1" || endpoint.User != nil || token == "" {
		return nil, fmt.Errorf("active HTTP requires tokenized loopback admission")
	}
	timeout := time.Duration(a.TimeoutMillis) * time.Millisecond
	if timeout <= 0 || timeout > 8*time.Second {
		timeout = 8 * time.Second
	}
	sni := a.SNI
	if sni == "" {
		sni = target.Hostname()
	}
	ctx, cancel := context.WithCancel(ctx)
	t := &activeTransport{ctx: ctx, cancel: cancel, input: input, target: target, endpoint: endpoint, timeout: timeout, cache: make(map[string]cachedActiveResponse), retained: make(map[string]webevidence.Response), inFlight: make(map[string]*activeFlight), requestSlot: make(chan struct{}, 1), tlsConfig: &tls.Config{InsecureSkipVerify: true, ServerName: sni, NextProtos: []string{"h2", "http/1.1"}}, dial: (&net.Dialer{Timeout: timeout}).DialContext}
	t.newConnectionPool()
	t.permitClient = &http.Client{Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 6, IdleConnTimeout: 30 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// A blocked response remains useful passive evidence, but must not cause
	// another segment to restart active probing against the same block.
	seedResponses := append([]webevidence.Response{input.Response}, a.Responses...)
	for _, e := range seedResponses {
		u, parseErr := url.Parse(e.URL)
		if parseErr == nil && sameActiveOrigin(u, target) && e.StatusCode >= 100 && e.StatusCode <= 599 &&
			(e.ConnectIP == "" || e.ConnectIP == a.ConnectIP) && (e.Host == "" || e.Host == activeHost(input, target)) {
			t.responded = true
			if explicitActiveBlock(e.StatusCode, e.Headers) {
				t.stopErr = errTargetBlocked
			}
		}
	}
	// The main passive response may be the only retained response on the first
	// segment. Seed it too, but only with a complete original request identity.
	// For repeated identities, the newest observation wins within the same
	// admitted entry. Neither a product name nor a passive hit can skip rules.
	sort.SliceStable(seedResponses, func(i, j int) bool { return seedResponses[i].ObservedAt.Before(seedResponses[j].ObservedAt) })
	for _, e := range seedResponses {
		if !completeActiveGET(e) || !t.cacheableHeaders(e.Headers) {
			continue
		}
		u, err := url.Parse(e.URL)
		if err != nil || !sameActiveOrigin(u, target) || (e.ConnectIP != "" && e.ConnectIP != a.ConnectIP) || (e.Host != "" && e.Host != activeHost(input, target)) {
			continue
		}
		// New frozen profiles require an observed peer and TLS identity. Empty
		// fields remain accepted only on the unchanged historical replay path.
		if input.WebScanOptions != nil && input.WebScanOptions.PassiveMatcherProfile == webevidence.PassiveIRProfile &&
			(e.ConnectIP != a.ConnectIP || e.Host != activeHost(input, target) || u.Scheme == "https" && (e.TLS == nil || e.TLS.Source != "same_http_connection" || e.TLS.ServerName != sni)) {
			continue
		}
		r, _ := http.NewRequest(http.MethodGet, e.URL, nil)
		response, err := (fingerprintReplay{e}).RoundTrip(r)
		if err != nil {
			continue
		}
		cached := storeActiveResponse(response, e.Body)
		response.Body.Close()
		original, _ := http.ReadRequest(bufio.NewReader(strings.NewReader(e.RequestRaw)))
		original.Body.Close()
		if original.Host != activeHost(input, target) || original.URL.RequestURI() != u.RequestURI() {
			continue
		}
		original.URL = u
		// A captured packet with no User-Agent means it was omitted on the
		// wire, whereas an outgoing request with no override gets Go's default.
		if _, present := original.Header["User-Agent"]; !present {
			original.Header["User-Agent"] = []string{""}
		}
		if key := t.cacheKey(original, true); key != "" {
			previous := t.cache[key]
			if t.cacheBytes-len(previous.body)+len(cached.body) <= webevidence.MaxMessage {
				t.cache[key] = cached
				t.retained[key] = e
				t.cacheBytes += len(cached.body) - len(previous.body)
			}
		}
	}
	return t, nil
}

func activeHost(input webevidence.MatchRequest, target *url.URL) string {
	if input.Active.Host != "" {
		return input.Active.Host
	}
	return target.Host
}
func (t *activeTransport) close() bool {
	t.closeOnce.Do(func() {
		t.cancel()
		t.requestSlot <- struct{}{}
		defer func() { <-t.requestSlot }()
		t.socketsClosed = t.closeConnections()
		t.permitClient.CloseIdleConnections()
	})
	return t.socketsClosed
}
func urlPort(u *url.URL) string {
	if u.Port() != "" {
		return u.Port()
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}
func sameActiveOrigin(a, b *url.URL) bool {
	return a.User == nil && a.Scheme == b.Scheme && strings.EqualFold(a.Hostname(), b.Hostname()) && urlPort(a) == urlPort(b)
}
func completeActiveGET(e webevidence.Response) bool {
	if e.Completeness != "full" || e.StatusCode == 0 || e.BodyStorage == "hash_only" || len(e.Body) > webevidence.MaxBody || e.DecodedBytes > len(e.Body) || (e.BodySHA256 != "" && e.BodySHA256 != webevidence.SHA256(e.Body)) {
		return false
	}
	if e.RequestRaw == "" {
		return false // Without a packet the request header identity is unknown.
	}
	reader := bufio.NewReader(strings.NewReader(e.RequestRaw))
	r, err := http.ReadRequest(reader)
	if err != nil {
		return false
	}
	defer r.Body.Close()
	if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
		return false
	}
	// Even an unframed body (or a second pipelined request) changes identity.
	// Reject all trailing bytes, including whitespace, rather than guessing.
	_, err = reader.Peek(1)
	return err == io.EOF
}

// Request.Write uses outgoing ContentLength/TransferEncoding semantics without
// DumpRequestOut's synthetic gzip header. Give the writer its own body reader
// and restore the original request for the real transport, including when no
// GetBody callback exists (unknown-length/chunked bodies).
func captureActiveRequest(request *http.Request) ([]byte, error) {
	copy := request.Clone(request.Context())
	if request.Body != nil && request.Body != http.NoBody {
		body, err := io.ReadAll(io.LimitReader(request.Body, webevidence.MaxBody+1))
		closeErr := request.Body.Close()
		request.Body = io.NopCloser(bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if len(body) > webevidence.MaxBody {
			return nil, fmt.Errorf("active request evidence exceeds profile")
		}
		copy.Body = io.NopCloser(bytes.NewReader(body))
	}
	var raw bytes.Buffer
	err := copy.Write(&raw)
	return raw.Bytes(), err
}

func (t *activeTransport) stopError() error { t.mu.Lock(); defer t.mu.Unlock(); return t.stopErr }
func (t *activeTransport) snapshot() (int, []webevidence.Response) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := append([]webevidence.Response(nil), t.responses...)
	sort.SliceStable(r, func(i, j int) bool {
		if r[i].URL != r[j].URL {
			return r[i].URL < r[j].URL
		}
		return r[i].RequestRaw < r[j].RequestRaw
	})
	return t.used, r
}
func (u *activeUnitTransport) lastError() error   { u.mu.Lock(); defer u.mu.Unlock(); return u.lastErr }
func (u *activeUnitTransport) setError(err error) { u.mu.Lock(); u.lastErr = err; u.mu.Unlock() }
func (u *activeUnitTransport) RoundTrip(r *http.Request) (resp *http.Response, err error) {
	defer func() {
		if err != nil {
			u.setError(err)
		}
	}()
	return u.activeTransport.roundTrip(r, u)
}

func (t *activeTransport) roundTrip(request *http.Request, u *activeUnitTransport) (response *http.Response, err error) {
	if t.ctx.Err() != nil {
		return nil, t.ctx.Err()
	}
	if !sameActiveOrigin(request.URL, t.target) {
		return nil, fmt.Errorf("active template left admitted HTTP origin")
	}
	request = request.Clone(request.Context())
	// Respect both template cancellation and the fixed segment deadline.
	ctx, cancel := context.WithCancel(request.Context())
	stop := context.AfterFunc(t.ctx, cancel)
	defer func() { stop(); cancel() }()
	request = request.WithContext(ctx)
	request.Header = canonicalActiveHeaders(request.Header)
	if t.input.Active.Host != "" {
		request.Host = t.input.Active.Host
	}
	if _, present := request.Header["User-Agent"]; !present {
		request.Header.Set("User-Agent", "Go-http-client/1.1")
	}
	if request.Close {
		request.Header.Set("Connection", "close")
	}
	key := t.cacheKey(request, u.cacheEnabled)
	var flight *activeFlight
	var retained cachedActiveResponse
	if key != "" {
		t.mu.Lock()
		cached, ok := t.cache[key]
		if ok {
			t.reused++
			if cached.response.StatusCode > 0 {
				t.responded = true
			}
			t.mu.Unlock()
			return cached.replay(request), nil
		}
		if existing := t.inFlight[key]; existing != nil {
			t.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-existing.done:
				if existing.err != nil {
					return nil, existing.err
				}
				if !t.cacheableHeaders(existing.response.response.Header) {
					return t.roundTrip(request, u)
				}
				t.mu.Lock()
				t.reused++
				if existing.response.response.StatusCode > 0 {
					t.responded = true
				}
				t.mu.Unlock()
				return existing.response.replay(request), nil
			}
		}
		flight = &activeFlight{done: make(chan struct{})}
		t.inFlight[key] = flight
		t.mu.Unlock()
		defer func() {
			t.mu.Lock()
			flight.err = err
			if err == nil {
				flight.response = retained
			}
			delete(t.inFlight, key)
			close(flight.done)
			t.mu.Unlock()
		}()
	}
	requestRaw, e := captureActiveRequest(request)
	if e != nil {
		return nil, e
	}
	if len(requestRaw) > webevidence.MaxBody {
		return nil, fmt.Errorf("active request evidence exceeds profile")
	}
	// A pooled idle socket retains the process-wide IP lease until its real
	// closure. This local slot serializes templates that reuse that same lease.
	select {
	case t.requestSlot <- struct{}{}:
		defer func() { <-t.requestSlot }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() {
		if err != nil {
			t.discardConnections()
		}
	}()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	evidence := webevidence.Response{URL: request.URL.String(), ConnectIP: t.input.Active.ConnectIP, Host: request.Host, ObservedAt: time.Now().UTC(), RequestRaw: string(requestRaw), Completeness: "failed"}
	requestEvidence, _ := json.Marshal(evidence)
	reserve := len(requestEvidence) + 1024
	t.mu.Lock()
	if t.stopErr != nil {
		e = t.stopErr
	} else if t.evidenceBytes+t.reservedEvidence+reserve > webevidence.MaxMessage/3 {
		e = errActiveEvidenceBudget
	} else if t.used >= t.input.Active.SegmentMaxRequests || t.used+t.input.Active.RequestsUsed >= t.input.Active.MaxRequests {
		e = errActiveBudget
	}
	if e != nil {
		t.stopErr = e
		t.mu.Unlock()
		return nil, e
	}
	t.used++
	seq := t.used
	t.reservedEvidence += reserve
	t.mu.Unlock()
	u.mu.Lock()
	u.requests++
	u.mu.Unlock()
	defer func() {
		if err != nil {
			evidence.Error = err.Error()
		}
		encoded, _ := json.Marshal(evidence)
		t.mu.Lock()
		defer t.mu.Unlock()
		t.reservedEvidence -= reserve
		if t.evidenceBytes+t.reservedEvidence+len(encoded) > 2*webevidence.MaxMessage/3 {
			err = errActiveEvidenceBudget
			t.stopErr = err
			evidence.Body = nil
			evidence.Headers = nil
			evidence.HeaderRaw = ""
			evidence.Completeness = "failed"
			evidence.Error = err.Error()
			encoded, _ = json.Marshal(evidence)
			response = nil
		}
		t.responses = append(t.responses, evidence)
		t.evidenceBytes += len(encoded)
		if networkActiveError(err) && ctx.Err() == nil {
			if t.failedProbePaths == nil {
				t.failedProbePaths = make(map[string]bool)
			}
			probe := normalizedResponseURL(request.URL.String())
			if !t.failedProbePaths[probe] {
				t.failedProbePaths[probe] = true
				t.consecutiveNetErrors++
			}
			if !t.responded && t.consecutiveNetErrors >= 3 && t.stopErr == nil {
				t.stopErr = errTargetUnreachable
			}
		} else {
			t.consecutiveNetErrors = 0
			t.failedProbePaths = nil
		}
		if err == nil && key != "" && t.cacheableHeaders(retained.response.Header) && t.cacheBytes+len(retained.body) <= webevidence.MaxMessage {
			// Cache only evidence retained in this segment. Historical snapshots
			// retain their original policy; new policies reject response state.
			t.cache[key] = retained
			t.cacheBytes += len(retained.body)
		}
	}()
	response, err = t.admittedRoundTrip(request, seq)
	if err != nil {
		return nil, err
	}
	fetched := webevidence.FetchEvidence(response)
	t.mu.Lock()
	if response.StatusCode > 0 {
		t.responded = true
	}
	t.consecutiveNetErrors = 0
	t.failedProbePaths = nil
	if explicitActiveBlock(response.StatusCode, response.Header) {
		t.stopErr = errTargetBlocked
	}
	t.mu.Unlock()
	body, e := io.ReadAll(io.LimitReader(response.Body, webevidence.MaxBody+1))
	closeErr := response.Body.Close()
	if e != nil {
		return nil, e
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if len(body) > webevidence.MaxBody {
		return nil, fmt.Errorf("active response evidence exceeds profile")
	}
	decoded, e := neutronhttp.DecodeBoundedResponseBody(body, activeResponseEncoding(response), webevidence.MaxBody)
	if e != nil {
		return nil, e
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	header, _ := httputil.DumpResponse(response, false)
	evidence.StatusCode = response.StatusCode
	evidence.Proto = response.Proto
	evidence.Headers = response.Header.Clone()
	if response.TLS != nil {
		evidence.TLS = &webevidence.TLS{Source: "same_http_connection", ServerName: response.TLS.ServerName, Version: response.TLS.Version}
	}
	evidence.HeaderRaw = string(header)
	evidence.Body = decoded
	evidence.BodySHA256 = webevidence.SHA256(decoded)
	evidence.DecodedBytes = len(decoded)
	evidence.EncodedBytes = int64(len(body))
	if fetched != nil {
		evidence.EncodedBytes, evidence.HeaderRaw = fetched.EncodedBytes, fetched.HeaderRaw
	}
	evidence.Completeness = "full"
	retained = storeActiveResponse(response, body)
	if explicitActiveBlock(response.StatusCode, response.Header) {
		// Keep the collected response, but leave the blocked rule incomplete.
		// A challenge is not a negative fingerprint observation.
		return nil, errTargetBlocked
	}
	return response, nil
}

func networkActiveError(err error) bool {
	if errors.Is(err, context.Canceled) {
		return false
	}
	var admission *activeAdmissionError
	if errors.As(err, &admission) {
		return false
	}
	var fetch webevidence.FetchError
	if errors.As(err, &fetch) {
		switch fetch {
		case "fetch_network_error", "fetch_tls_error", "fetch_write_error", "fetch_response_error", "fetch_retry_exhausted", "fetch_circuit_open":
			return true
		default:
			return false
		}
	}
	var ne net.Error
	var record tls.RecordHeaderError
	var alert tls.AlertError
	return errors.As(err, &ne) || errors.As(err, &record) || errors.As(err, &alert) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		err != nil && strings.Contains(err.Error(), "remote error: tls:")
}

// Status alone, a CDN Server header, and generic page words are insufficient:
// normal protected applications can still expose useful product paths. Stop
// only on an explicit challenge signal or a server-declared retry interval.
func explicitActiveBlock(status int, h http.Header) bool {
	if strings.EqualFold(strings.TrimSpace(h.Get("Cf-Mitigated")), "challenge") {
		return true
	}
	if status == http.StatusTooManyRequests {
		if _, err := http.ParseTime(h.Get("Retry-After")); err == nil {
			return true
		}
		if seconds, err := strconv.ParseUint(strings.TrimSpace(h.Get("Retry-After")), 10, 32); err == nil && seconds > 0 {
			return true
		}
	}
	return false
}
func storeActiveResponse(r *http.Response, body []byte) cachedActiveResponse {
	copy := *r
	copy.Body = nil
	copy.Request = nil
	copy.Header = r.Header.Clone()
	return cachedActiveResponse{response: copy, body: body}
}
func (c cachedActiveResponse) replay(r *http.Request) *http.Response {
	copy := c.response
	copy.Header = c.response.Header.Clone()
	copy.Request = r
	copy.Body = io.NopCloser(bytes.NewReader(c.body))
	return &copy
}
func varyStar(h http.Header) bool {
	for name, values := range h {
		if !strings.EqualFold(name, "Vary") {
			continue
		}
		for _, value := range values {
			for _, field := range strings.Split(value, ",") {
				if strings.TrimSpace(field) == "*" {
					return true
				}
			}
		}
	}
	return false
}
func (t *activeTransport) cacheKey(r *http.Request, enabled bool) string {
	headers := canonicalActiveHeaders(r.Header)
	canonical := *r
	canonical.Header = headers
	if t.input.WebScanOptions != nil && t.input.WebScanOptions.FingerprintMode != "" && !webevidence.ReadOnlyGET(&canonical) {
		return ""
	}
	if !enabled || (r.Method != http.MethodGet && r.Method != http.MethodHead) || (r.Body != nil && r.Body != http.NoBody) || headers.Get("Cookie") != "" || headers.Get("Authorization") != "" {
		return ""
	}
	if values, present := headers["User-Agent"]; !present {
		headers.Set("User-Agent", "Go-http-client/1.1")
	} else if len(values) == 0 || values[0] == "" {
		headers.Del("User-Agent")
	}
	if r.Close {
		headers.Set("Connection", "close")
	}
	data, _ := json.Marshal(struct {
		Method, URL, ConnectIP, Host, SNI, Session string
		Headers                                    http.Header
	}{r.Method, normalizedResponseURL(r.URL.String()), t.input.Active.ConnectIP, r.Host, t.tlsConfig.ServerName, t.input.Identity.EntryID, headers})
	return webevidence.SHA256(data)
}

// Header field names are case-insensitive. Preserve value order and every
// value byte; matcher semantics must not be inferred from near-duplicates.
func canonicalActiveHeaders(input http.Header) http.Header {
	keys := make([]string, 0, len(input))
	for key := range input {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	output := make(http.Header, len(input))
	for _, key := range keys {
		name := http.CanonicalHeaderKey(key)
		output[name] = append(output[name], input[key]...)
	}
	return output
}

func decodedActiveResponse(response *http.Response) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(response.Body, webevidence.MaxBody+1))
	if err != nil {
		return nil, err
	}
	body, err = neutronhttp.DecodeBoundedResponseBody(body, activeResponseEncoding(response), webevidence.MaxBody)
	if err != nil {
		return nil, err
	}
	copy := *response
	copy.Header = response.Header.Clone()
	copy.Header.Del("Content-Encoding")
	copy.Header.Del("Transfer-Encoding")
	copy.Header.Del("Content-Length")
	copy.TransferEncoding = nil
	copy.ContentLength = int64(len(body))
	copy.Body = io.NopCloser(bytes.NewReader(body))
	return httputil.DumpResponse(&copy, true)
}

// The body is decoded but header matchers must see the original response
// fields, including Content-Encoding and the encoded Content-Length.
func rawSimpleRootResponse(response *http.Response) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(response.Body, webevidence.MaxBody+1))
	if err != nil {
		return nil, err
	}
	body, err = neutronhttp.DecodeBoundedResponseBody(body, activeResponseEncoding(response), webevidence.MaxBody)
	if err != nil {
		return nil, err
	}
	header, err := httputil.DumpResponse(response, false)
	if err != nil {
		return nil, err
	}
	return append(header, body...), nil
}

func activeResponseEncoding(response *http.Response) string {
	if response.Uncompressed {
		return ""
	}
	return response.Header.Get("Content-Encoding")
}

func (t *activeTransport) retainedResponseEvent(request *http.Request) []byte {
	request = request.Clone(request.Context())
	if t.input.Active.Host != "" {
		request.Host = t.input.Active.Host
	}
	e, ok := t.retained[t.cacheKey(request, true)]
	if !ok {
		return nil
	}
	proto := e.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	var raw bytes.Buffer
	fmt.Fprintf(&raw, "%s %d %s\r\n", proto, e.StatusCode, http.StatusText(e.StatusCode))
	e.Headers.Write(&raw)
	raw.WriteString("\r\n")
	raw.Write(e.Body)
	return raw.Bytes()
}

func validActiveIcons(input webevidence.MatchRequest) [][]byte {
	var icons [][]byte
	for _, e := range input.Icons {
		if len(e.Body) <= webevidence.MaxIcon && e.Completeness == "full" && e.StatusCode >= 200 && e.StatusCode < 300 && e.BodyStorage != "hash_only" && (e.BodySHA256 == "" || e.BodySHA256 == webevidence.SHA256(e.Body)) {
			icons = append(icons, e.Body)
		}
	}
	return icons
}
func (t *activeTransport) FaviconHashEvidence() string {
	var hashes []string
	for _, icon := range validActiveIcons(t.input) {
		hashes = append(hashes, encode.Mmh3Hash32(icon), encode.Md5Hash(icon))
	}
	return strings.Join(hashes, " ")
}
func (u *activeUnitTransport) sender(base *url.URL) native.Sender {
	return func(payload []byte) ([]byte, bool) {
		var request *http.Request
		var err error
		if bytes.Contains(payload, []byte(" HTTP/")) {
			request, err = http.ReadRequest(bufio.NewReader(bytes.NewReader(payload)))
			if err == nil {
				request.RequestURI = ""
				request.URL.Scheme = base.Scheme
				request.URL.Host = base.Host
			}
		} else {
			var ref *url.URL
			ref, err = url.Parse(string(payload))
			if err == nil {
				request, err = http.NewRequest(http.MethodGet, base.ResolveReference(ref).String(), nil)
			}
		}
		if err != nil {
			u.setError(err)
			return nil, false
		}
		request = request.WithContext(u.ctx)
		response, err := u.RoundTrip(request)
		if err != nil {
			return nil, false
		}
		defer response.Body.Close()
		raw, err := decodedActiveResponse(response)
		if err != nil {
			u.setError(err)
			return nil, false
		}
		return raw, true
	}
}

func (t *activeTransport) permit(ctx context.Context, requestURL string, seq int, wait bool) (time.Time, error) {
	payload, _ := json.Marshal(map[string]any{"id": t.input.ID, "url": requestURL, "request_seq": seq, "wait": wait})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint.String(), bytes.NewReader(payload))
	if err != nil {
		return time.Time{}, err
	}
	request.Header.Set("Authorization", "Bearer "+t.input.Active.AdmissionToken)
	sent := time.Now()
	response, err := t.permitClient.Do(request)
	if err != nil {
		return time.Time{}, err
	}
	defer response.Body.Close()
	if !wait && response.StatusCode == http.StatusTooManyRequests {
		return time.Time{}, httpadmission.ErrPending
	}
	if response.StatusCode != http.StatusOK {
		return time.Time{}, fmt.Errorf("active HTTP admission returned %s", response.Status)
	}
	var p struct {
		ValidForMS int64 `json:"valid_for_ms"`
		WaitedMS   int64 `json:"waited_ms"`
	}
	if json.NewDecoder(io.LimitReader(response.Body, 1024)).Decode(&p) != nil || p.ValidForMS < 0 || p.ValidForMS > 1000 || p.WaitedMS < 0 || p.WaitedMS > 90000 {
		return time.Time{}, fmt.Errorf("invalid active HTTP admission permit")
	}
	// Drain so the loopback permit connection can be reused as well.
	io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
	elapsed := time.Since(sent)
	waited := time.Duration(p.WaitedMS) * time.Millisecond
	overhead := max(time.Duration(0), elapsed-waited)
	if waited > elapsed || overhead >= time.Duration(p.ValidForMS)*time.Millisecond {
		return time.Time{}, httpadmission.ErrExpired
	}
	return time.Now().Add(time.Duration(p.ValidForMS)*time.Millisecond - overhead), nil
}

func (t *activeTransport) cacheableHeaders(h http.Header) bool {
	if t.input.WebScanOptions != nil && t.input.WebScanOptions.FingerprintMode != "" {
		return webevidence.ReadOnlyResponse(h)
	}
	return !varyStar(h)
}
