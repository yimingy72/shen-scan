package main

import (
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
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"github.com/projectdiscovery/fastdialer/fastdialer"
	hx "github.com/projectdiscovery/httpx/common/httpx"
	"github.com/projectdiscovery/httpx/runner"
	wapp "github.com/projectdiscovery/wappalyzergo"
	"scanplatform/internal/httpadmission"
	"scanplatform/internal/webevidence"
)

const fullEngine = "httpx-runner-v1.12.0/wappalyzergo-v0.2.96"

var (
	errBlockedDowngrade = errors.New("https to http downgrade blocked")
	errBlockedOrigin    = errors.New("request outside fixed HTTP origin")
)

func probeFull(ctx context.Context, input webevidence.ProbeRequest) (webevidence.ProbeResult, error) {
	passive := input.WebScanOptions == nil || input.WebScanOptions.Passive
	result := webevidence.ProbeResult{WebScanOptions: input.WebScanOptions, ID: input.ID, Protocol: webevidence.Protocol, Profile: webevidence.FullProfile, ExecutionProfile: webevidence.FullProfile, Identity: input.Identity, EnrichmentProfile: input.EnrichmentProfile, InputURL: input.URL, Engine: fullEngine, CFFSHA256: webevidence.SHA256(input.CFF)}
	target, err := url.Parse(input.URL)
	if err != nil || target.Hostname() == "" || target.User != nil || target.Fragment != "" || (target.Scheme != "http" && target.Scheme != "https") || net.ParseIP(input.ConnectIP) == nil {
		return result, errors.New("invalid fixed HTTP target")
	}
	if input.Protocol != webevidence.Protocol {
		return result, errors.New("unsupported IPC protocol")
	}
	if input.MaxRequests < 0 {
		return result, errors.New("negative request budget")
	}
	var matcher *wapp.Wappalyze
	if passive {
		if len(input.CFF) == 0 || len(input.CFF) > 32<<20 || (input.CFFSHA256 != "" && input.CFFSHA256 != result.CFFSHA256) {
			return result, errors.New("invalid full Wappalyzer snapshot")
		}
		matcher, err = cachedMatcher(input.CFF, result.CFFSHA256)
		if err != nil {
			return result, err
		}
		for _, fingerprint := range matcher.GetFingerprints().Apps {
			if (input.WebScanOptions == nil || input.WebScanOptions.JSDOM) && (len(fingerprint.JS) > 0 || len(fingerprint.Dom) > 0) {
				result.CapabilityGaps = []string{"wappalyzer-browser-js-dom"}
				break
			}
		}
	}
	maxTimeout := fullRequestTimeout(input)
	timeout := maxTimeout
	entryTimeout := time.Duration(input.EntryTimeoutMillis) * time.Millisecond
	if entryTimeout <= 0 || entryTimeout > 90*time.Second {
		entryTimeout = 90 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, entryTimeout)
	defer cancel()
	host, sni := input.Host, input.SNI
	if host == "" {
		host = input.HTTPHost
	}
	if sni == "" {
		sni = input.TLSSNI
	}
	if host == "" {
		host = target.Host
	}
	if sni == "" {
		sni = target.Hostname()
	}
	if strings.ContainsAny(host, "\r\n/\t ") || (strings.ContainsAny(sni, "\r\n/:\t ") && net.ParseIP(sni) == nil) {
		return result, errors.New("invalid fixed Host/SNI identity")
	}
	capture := &fullCapture{ctx: ctx, input: input, target: target, timeout: timeout, host: host, httpsLocked: target.Scheme == "https" && !input.AlternateScheme}
	sdkTarget := input.URL
	if input.AlternateScheme && (target.Path == "" || target.Path == "/") && target.RawQuery == "" {
		if target.Scheme == "http" && portOf(target) == "80" {
			// The SDK's port ordering recognizes an authority, not an HTTP URL.
			// Probe the assigned HTTP port first so ordinary HTTP remains usable;
			// a plaintext 400 can then confirm TLS on that same explicit port.
			sdkTarget = target.Host
		} else if target.Scheme == "https" {
			// An implicit port-guessed HTTPS URL must pass explicit host:port so
			// httpx can fall back to HTTP if TLS fails on that same port.
			sdkTarget = net.JoinHostPort(target.Hostname(), portOf(target))
		}
	}
	var native *runner.Result
	options := &runner.Options{
		BoundedInput: true, Context: ctx, FixedIP: input.ConnectIP, WrapTransport: capture.wrap,
		InputTargetHost: []string{sdkTarget}, Threads: 1, Timeout: 90, Retries: 0, Delay: -1,
		NoFallbackScheme: !input.AlternateScheme, DisableStdin: true, DisableStdout: true,
		// Probe keeps failed results in OnResult; it only changes SDK output,
		// not the request, protocol, retry or admission budgets.
		Silent: true, NoColor: true, Probe: true, HostMaxErrors: -1, OutputCDN: "false",
		ExtractTitle: true, TechDetect: passive, Wappalyzer: matcher, Favicon: true,
		TLSGrab: true, FollowHostRedirects: true, MaxRedirects: 10, ChainInStdout: true, CPEDetect: passive, WordPress: passive,
		StatusCode: true, ContentLength: true, OutputServerHeader: true,
		OutputContentType: true, OutputResponseTime: true, OutputIP: true,
		OutputLinesCount: true, OutputWordsCount: true, Hashes: "md5,mmh3,sha256,simhash",
		MaxResponseBodySizeToRead: webevidence.MaxBody, MaxResponseBodySizeToSave: webevidence.MaxBody,
		Protocol: "http11", SniName: sni,
		CustomHeaders: []string{"User-Agent: shen-scan/3", "Accept-Encoding: identity", "Host: " + host},
		OnResult:      func(value runner.Result) { native = &value },
	}
	instance, err := runner.New(options)
	if err != nil {
		return result, fmt.Errorf("httpx runner initialization: %w", err)
	}
	defer instance.Close()
	instance.RunEnumeration()
	result.Attempts = capture.attempts
	result.Requests = len(result.Attempts)
	capture.mu.Lock()
	blockedErr := capture.blockedErr
	capture.mu.Unlock()
	blockedTerminated := false
	// A blocked favicon chain must not replace a completed SDK navigation.
	// Only synthesize the stopped navigation when the SDK returned no response.
	missingNavigation := native == nil || native.Response == nil
	if missingNavigation && (blockedErr != nil || (native != nil && (errors.Is(native.Err, errBlockedDowngrade) || errors.Is(native.Err, errBlockedOrigin)))) && len(result.Attempts) > 0 && result.Attempts[len(result.Attempts)-1].StatusCode > 0 {
		blockedTerminated = true
		result.Response = result.Attempts[len(result.Attempts)-1]
		result.Title = hx.ExtractTitle(&hx.Response{Data: result.Response.Body, Raw: result.Response.HeaderRaw + string(result.Response.Body)})
		if passive && matcher != nil && result.Response.Completeness == "full" {
			for name := range matcher.Fingerprint(result.Response.Headers, result.Response.Body) {
				result.Technologies = append(result.Technologies, name)
			}
			sort.Strings(result.Technologies)
		}
		if native == nil {
			native = &runner.Result{URL: result.Response.URL, FinalURL: result.Response.URL, StatusCode: result.Response.StatusCode, Title: result.Title, Technologies: result.Technologies}
		} else {
			native.Err = nil
			native.Failed = false
		}
	}
	if native == nil {
		if ctx.Err() != nil {
			return result, fmt.Errorf("httpx runner ended before OnResult: %w", context.Cause(ctx))
		}
		return result, errors.New("httpx runner completed without OnResult")
	}
	if !blockedTerminated {
		result.Title = native.Title
		if !passive {
			native.Technologies = nil
			native.TechnologyDetails = nil
			native.CPE = nil
			native.WordPress = nil
		}
		result.Technologies = append([]string(nil), native.Technologies...)
		sort.Strings(result.Technologies)
	}
	// The SDK retains the actual terminal transaction for navigation and favicon
	// collection. URL/status alone cannot distinguish a revisit or a resource at
	// the same URL. Keep each captured response intact, including its body bytes.
	if !blockedTerminated && native.Response != nil {
		if response, ok := capture.observedResponse(native.Response); ok {
			result.Response = response
		} else {
			finalURL := native.FinalURL
			if finalURL == "" {
				finalURL = native.URL
			}
			result.Response = webevidence.Response{URL: finalURL, Host: target.Host, ConnectIP: input.ConnectIP, Completeness: "partial", Error: "SDK response lacks observed transport evidence"}
		}
	}
	var evidenceErr error
	if len(native.FaviconData) > 0 {
		if icon, ok := capture.observedResponse(native.FaviconResponse); ok {
			icon = boundedIcon(icon)
			result.Icons = append(result.Icons, icon)
		} else if native.FaviconPath == "data:" {
			result.Icons = append(result.Icons, boundedIcon(webevidence.Response{URL: result.Response.URL, Host: result.Response.Host, ConnectIP: result.Response.ConnectIP, ObservedAt: result.Response.ObservedAt, BodyStorage: "inline-favicon-data-url", Body: native.FaviconData, DecodedBytes: len(native.FaviconData), BodySHA256: webevidence.SHA256(native.FaviconData), Completeness: "full"}))
		} else {
			evidenceErr = errors.New("SDK favicon lacks observed transport evidence")
		}
	}
	if len(native.FaviconData) > webevidence.MaxIcon {
		native.FavIconMMH3, native.FavIconMD5 = "", ""
	}
	native.FaviconData = nil
	result.Redirects, err = reconcileFullRedirects(ctx, target, input.AlternateScheme, result.Attempts)
	if err != nil {
		return result, err
	}
	result.SDKResult, err = json.Marshal(native)
	if err != nil {
		return result, fmt.Errorf("httpx SDK metadata: %w", err)
	}
	if native.Err != nil {
		return result, fmt.Errorf("httpx runner: %w", native.Err)
	}
	if evidenceErr != nil {
		return result, evidenceErr
	}
	if native.Failed || result.Response.StatusCode == 0 {
		return result, errors.New("httpx runner returned no successful HTTP response")
	}
	return result, nil
}

func reconcileFullRedirects(ctx context.Context, target *url.URL, alternate bool, attempts []webevidence.Response) ([]webevidence.RedirectStep, error) {
	var redirects []webevidence.RedirectStep
	seenHTTPS := target != nil && target.Scheme == "https" && !alternate
	for i, attempt := range attempts {
		source, _ := url.Parse(attempt.URL)
		if source != nil && source.Scheme == "https" && (attempt.StatusCode > 0 || !alternate) {
			seenHTTPS = true
		}
		if !redirectStatus(attempt.StatusCode) {
			continue
		}
		step := webevidence.RedirectStep{FromURL: attempt.URL, StatusCode: attempt.StatusCode, AttemptIndex: i}
		next, outcome := redirectDestination(source, attempt.Headers.Get("Location"))
		if next != nil {
			step.ToURL = next.String()
		}
		if outcome == "" && next != nil && seenHTTPS && next.Scheme == "http" {
			outcome = "blocked_downgrade"
		}
		var matched *webevidence.Response
		for j := i + 1; j < len(attempts); j++ {
			following := &attempts[j]
			if following.URL == step.ToURL {
				matched = following
				break
			}
			if next != nil {
				if followingURL, err := url.Parse(following.URL); err == nil && redirectIdentity(followingURL) == redirectIdentity(next) {
					matched = following
					break
				}
			}
		}
		if outcome != "" {
			if matched != nil {
				return nil, fmt.Errorf("blocked redirect %s -> %s unexpectedly fetched", step.FromURL, step.ToURL)
			}
			step.Outcome = outcome
		} else {
			if next != nil && next.Scheme == "https" {
				seenHTTPS = true
			}
			if matched != nil {
				if matched.StatusCode > 0 {
					step.Outcome = "followed"
				} else if ctx.Err() != nil {
					step.Outcome = "canceled"
				} else {
					step.Outcome = "fetch_failed"
				}
			} else {
				step.Outcome = "not_followed"
			}
		}
		redirects = append(redirects, step)
	}
	return redirects, nil
}

func fullRequestTimeout(input webevidence.ProbeRequest) time.Duration {
	maxTimeout := 8 * time.Second
	if input.AlternateScheme {
		maxTimeout = 5 * time.Second
	}
	timeout := time.Duration(input.TimeoutMillis) * time.Millisecond
	if timeout <= 0 || timeout > maxTimeout {
		return maxTimeout
	}
	return timeout
}

func allowedFullDialPort(target *url.URL, port string) bool {
	if target == nil {
		return false
	}
	if port == portOf(target) {
		return true
	}
	return target.Scheme == "http" && portOf(target) == "80" && port == "443"
}

func allowedFullRequestURL(target, next *url.URL, alternate bool) bool {
	if target == nil || next == nil || next.User != nil || (next.Scheme != "http" && next.Scheme != "https") {
		return false
	}
	if sameOriginOrHTTPSUpgrade(target, next) {
		return true
	}
	return alternate && strings.EqualFold(strings.TrimSuffix(next.Hostname(), "."), strings.TrimSuffix(target.Hostname(), ".")) && portOf(next) == portOf(target)
}

func (capture *fullCapture) requestHost(u *url.URL) string {
	if capture.target != nil && u != nil && capture.target.Scheme == "http" && portOf(capture.target) == "80" && u.Scheme == "https" && portOf(u) == "443" {
		if h, p, err := net.SplitHostPort(capture.host); err == nil && p == "80" {
			return h
		}
	}
	return capture.host
}

type fullCapture struct {
	ctx             context.Context
	input           webevidence.ProbeRequest
	target          *url.URL
	timeout         time.Duration
	host            string
	nativeTransport *http.Transport
	mu              sync.Mutex
	httpsLocked     bool
	blockedErr      error
	attempts        []webevidence.Response
	responses       map[*http.Response]int
}

func (capture *fullCapture) observedResponse(native *hx.Response) (webevidence.Response, bool) {
	if native == nil || native.TransportResponse == nil {
		return webevidence.Response{}, false
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	index, ok := capture.responses[native.TransportResponse]
	if !ok {
		return webevidence.Response{}, false
	}
	return capture.attempts[index], true
}

func (capture *fullCapture) wrap(base http.RoundTripper) http.RoundTripper {
	if capture.nativeTransport != nil {
		return fullRoundTripper(func(request *http.Request) (*http.Response, error) {
			return capture.roundTrip(capture.nativeTransport, request)
		})
	}
	transport, ok := base.(*http.Transport)
	if !ok {
		return fullRoundTripper(func(*http.Request) (*http.Response, error) { return nil, errors.New("unsupported SDK transport") })
	}
	capture.nativeTransport = transport
	transport.Proxy = nil
	transport.DisableCompression = true
	transport.DisableKeepAlives = true
	transport.MaxResponseHeaderBytes = 32 << 10
	dial, dialTLS := transport.DialContext, transport.DialTLSContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	wrapDial := func(original func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
		return func(ctx context.Context, network, address string) (net.Conn, error) {
			ctx = httpadmission.RequestContext(ctx)
			host, port, err := net.SplitHostPort(address)
			if err != nil || !strings.EqualFold(strings.TrimSuffix(host, "."), strings.TrimSuffix(capture.target.Hostname(), ".")) || !allowedFullDialPort(capture.target, port) {
				return nil, errors.New("dial outside fixed HTTP entry")
			}
			// Scheme monotonicity is enforced in roundTrip before admission.
			// A TLS connection to port 80 is not a plaintext downgrade.
			ctx, err = httpadmission.BeforeDial(ctx, capture.input.ConnectIP, host, port)
			if err != nil {
				return nil, err
			}
			ctx = context.WithValue(ctx, fastdialer.IP, capture.input.ConnectIP)
			conn, err := original(ctx, network, address)
			return httpadmission.AfterDial(ctx, conn, err)
		}
	}
	transport.DialContext = wrapDial(dial)
	if dialTLS != nil {
		// The SDK TLS dialer cancels both arms of its handshake watchdog on
		// success. A late watchdog can select the timeout arm and close the
		// returned connection. Own the handshake under the admission context
		// instead, preserving the SDK's TLS settings and fixed TCP dialer.
		transport.DialTLSContext = wrapDial(func(ctx context.Context, network, address string) (net.Conn, error) {
			config := fastdialer.DefaultTLSConfig.Clone()
			if transport.TLSClientConfig != nil {
				config.ServerName = transport.TLSClientConfig.ServerName
			}
			if config.ServerName == "" {
				config.ServerName, _, _ = net.SplitHostPort(address)
			}
			conn, err := dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			secured := tls.Client(conn, config)
			if err := secured.HandshakeContext(ctx); err != nil {
				secured.Close()
				return nil, err
			}
			return secured, nil
		})
	}
	return fullRoundTripper(func(request *http.Request) (*http.Response, error) { return capture.roundTrip(transport, request) })
}

type fullRoundTripper func(*http.Request) (*http.Response, error)

func (roundTrip fullRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

func (capture *fullCapture) roundTrip(base *http.Transport, request *http.Request) (*http.Response, error) {
	if capture.ctx.Err() != nil {
		return nil, context.Cause(capture.ctx)
	}
	if !allowedFullRequestURL(capture.target, request.URL, capture.input.AlternateScheme) {
		capture.mu.Lock()
		if capture.httpsLocked && request.URL.Scheme == "http" {
			capture.blockedErr = errBlockedDowngrade
			capture.mu.Unlock()
			return nil, errBlockedDowngrade
		}
		capture.blockedErr = errBlockedOrigin
		capture.mu.Unlock()
		return nil, errBlockedOrigin
	}
	reqHost := capture.requestHost(request.URL)
	capture.mu.Lock()
	if capture.httpsLocked && request.URL.Scheme == "http" {
		capture.blockedErr = errBlockedDowngrade
		capture.mu.Unlock()
		return nil, errBlockedDowngrade
	}
	if portOf(request.URL) != portOf(capture.target) {
		// The SDK may switch default ports on a protocol retry. Only an
		// observed redirect may establish a different port for this entry.
		allowed := false
		if n := len(capture.attempts); n > 0 {
			previous := capture.attempts[n-1]
			from, _ := url.Parse(previous.URL)
			next, outcome := redirectDestination(from, previous.Headers.Get("Location"))
			allowed = from != nil && from.Scheme == "https" && portOf(from) == portOf(request.URL) ||
				redirectStatus(previous.StatusCode) && outcome == "" && next != nil && redirectIdentity(next) == redirectIdentity(request.URL)
		}
		if !allowed {
			capture.blockedErr = errBlockedOrigin
			capture.mu.Unlock()
			return nil, errBlockedOrigin
		}
	}
	if capture.input.MaxRequests > 0 && len(capture.attempts) >= capture.input.MaxRequests {
		capture.mu.Unlock()
		return nil, errors.New("explicit HTTP request budget exhausted")
	}
	sequence := len(capture.attempts) + 1
	attempt := webevidence.Response{URL: request.URL.String(), Host: reqHost, ConnectIP: capture.input.ConnectIP, ObservedAt: time.Now().UTC(), Completeness: "missing"}
	capture.attempts = append(capture.attempts, attempt)
	capture.mu.Unlock()
	request = request.Clone(capture.ctx)
	request.Host = reqHost
	request.Close = capture.input.FetchEndpoint.URL == ""
	request = request.WithContext(context.WithValue(request.Context(), fastdialer.IP, capture.input.ConnectIP))
	raw, _ := httputil.DumpRequestOut(request, true)
	attempt.RequestRaw = string(raw)
	gate := newFetchTransport(base, capture.timeout, func(ctx context.Context, _, _, _ string, wait bool) (time.Time, error) {
		return localHTTPPermit(ctx, capture.input, request.URL, wait, sequence)
	}, capture.input, sequence)
	response, err := gate.RoundTrip(request)
	if err != nil {
		attempt.Error = err.Error()
	} else {
		attempt.StatusCode, attempt.Proto, attempt.Headers = response.StatusCode, response.Proto, response.Header.Clone()
		header, _ := httputil.DumpResponse(response, false)
		attempt.HeaderRaw = string(header)
		if response.TLS != nil {
			attempt.TLS = &webevidence.TLS{Source: "same_http_connection", ServerName: response.TLS.ServerName, Version: response.TLS.Version}
			for _, certificate := range response.TLS.PeerCertificates {
				attempt.TLS.PeerCertificates = append(attempt.TLS.PeerCertificates, append([]byte(nil), certificate.Raw...))
			}
		}
		encoded, readErr := io.ReadAll(io.LimitReader(response.Body, int64(webevidence.MaxBody)+1))
		response.Body.Close()
		attempt.Completeness = "full"
		attempt.EncodedBytes = int64(len(encoded))
		if fetched := webevidence.FetchEvidence(response); fetched != nil {
			attempt.EncodedBytes, attempt.HeaderRaw = fetched.EncodedBytes, fetched.HeaderRaw
		}
		if len(encoded) > webevidence.MaxBody {
			encoded = encoded[:webevidence.MaxBody]
			attempt.Completeness = "partial"
			attempt.Error = "encoded response exceeds limit"
		}
		body, decodeErr := decodeFullBody(encoded, responseEncoding(response), webevidence.MaxBody)
		if len(body) > webevidence.MaxBody {
			body = body[:webevidence.MaxBody]
			attempt.Completeness = "partial"
			attempt.Error = "decoded response exceeds limit"
		}
		if readErr != nil {
			attempt.Completeness = "partial"
			attempt.Error = readErr.Error()
		}
		if decodeErr != nil {
			attempt.Completeness = "partial"
			attempt.Error = decodeErr.Error()
		}
		attempt.Body, attempt.DecodedBytes, attempt.BodySHA256 = body, len(body), webevidence.SHA256(body)
		response.Body = io.NopCloser(bytes.NewReader(body))
		response.ContentLength = int64(len(body))
		response.Header.Del("Content-Encoding")
		response.Header.Set("Content-Length", fmt.Sprint(len(body)))
	}
	capture.mu.Lock()
	if err == nil && response != nil && response.StatusCode > 0 {
		if request.URL.Scheme == "https" {
			capture.httpsLocked = true
		} else if redirectStatus(response.StatusCode) {
			if next, outcome := redirectDestination(request.URL, response.Header.Get("Location")); outcome == "" && next != nil && next.Scheme == "https" {
				capture.httpsLocked = true
			}
		}
	}
	capture.attempts[sequence-1] = attempt
	if response != nil {
		if capture.responses == nil {
			capture.responses = make(map[*http.Response]int)
		}
		capture.responses[response] = sequence - 1
	}
	capture.mu.Unlock()
	return response, err
}

// Keep decompression bounded independently of the encoded response limit.
func decodeFullBody(data []byte, encoding string, limit int) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "br":
		return io.ReadAll(io.LimitReader(brotli.NewReader(bytes.NewReader(data)), int64(limit)+1))
	case "zstd":
		reader, err := zstd.NewReader(bytes.NewReader(data), zstd.WithDecoderMaxMemory(16<<20), zstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, err
		}
		defer reader.Close()
		return io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	default:
		return decodeBody(data, encoding, limit)
	}
}
