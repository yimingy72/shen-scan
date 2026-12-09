package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"scanplatform/internal/httpadmission"
	"scanplatform/internal/webevidence"
)

type browserCapture struct {
	mu          sync.Mutex
	ctx         context.Context
	input       webevidence.ProbeRequest
	target      *url.URL
	host        string
	timeout     time.Duration
	httpsLocked       bool
	attempts          []webevidence.Response
	retainedBodyBytes int
	actualSent        atomic.Int32
}

// Admission is loopback IPC, not a target HTTP send. Preserve its cancellation
// and scope values without inheriting the target request's wire trace.
type browserPermitContext struct{ context.Context }

func (c browserPermitContext) Value(key any) any {
	value := c.Context.Value(key)
	if _, trace := value.(*httptrace.ClientTrace); trace {
		return nil
	}
	return value
}

func (c *browserCapture) authorize(u *url.URL) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.authorizeLocked(u)
}

func (c *browserCapture) authorizeLocked(u *url.URL) string {
	if u != nil && u.Scheme == "http" && c.httpsLocked {
		return "tls_downgrade_blocked"
	}
	if !webevidence.BrowserURLAllowed(c.target, u) {
		return "outside_fixed_origin"
	}
	if u.Scheme == "https" {
		c.httpsLocked = true
	}
	return ""
}

// Origins are generated from Chrome's canonical URL, never page-supplied data.
func browserOrigins(base *url.URL) []string {
	origin := func(u *url.URL) string { return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) }
	result := []string{origin(base)}
	if base.Scheme == "http" {
		u := *base
		u.Scheme = "https"
		port := portOf(base)
		u.Host = net.JoinHostPort(base.Hostname(), port)
		if port == "443" {
			u.Host = strings.TrimSuffix(u.Host, ":443")
		}
		result = append(result, origin(&u))
		if port == "80" {
			u.Host = strings.TrimSuffix(net.JoinHostPort(base.Hostname(), "443"), ":443")
			result = append(result, origin(&u))
		}
	}
	return result
}

func (c *browserCapture) origins(origins []string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.httpsLocked {
		return origins
	}
	secure := []string{}
	for _, origin := range origins {
		if strings.HasPrefix(origin, "https://") {
			secure = append(secure, origin)
		}
	}
	return secure
}

// Defense in depth for the inert block-page representation. The fixed-origin
// Fetch gate remains installed even on engines that do not enforce CSP.
func browserEvidenceHeaders(headers http.Header, blocked bool) http.Header {
	if !blocked {
		return headers
	}
	h := headers.Clone()
	h.Add("Content-Security-Policy", "script-src 'none'; form-action 'none'")
	h.Del("Refresh")
	return h
}

func (c *browserCapture) transport(sni string) *http.Transport {
	return &http.Transport{Proxy: nil, DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true, ServerName: sni, MinVersion: tls.VersionTLS10},
		TLSHandshakeTimeout: c.timeout, ResponseHeaderTimeout: c.timeout,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			dialURL := &url.URL{Scheme: c.target.Scheme, Host: address}
			if c.target.Scheme == "http" && portOf(c.target) == "80" && port == "443" {
				dialURL.Scheme = "https"
			}
			if err != nil || !webevidence.BrowserURLAllowed(c.target, dialURL) {
				return nil, errors.New("dial outside fixed browser entry")
			}
			ctx, err = httpadmission.BeforeDial(httpadmission.RequestContext(ctx), c.input.ConnectIP, host, port)
			if err != nil {
				return nil, err
			}
			// The requested port may upgrade; the vetted IP never changes and no
			// renderer/redirect hostname is ever resolved by this dialer.
			conn, err := (&net.Dialer{Timeout: c.timeout}).DialContext(ctx, network, net.JoinHostPort(c.input.ConnectIP, port))
			return httpadmission.AfterDial(ctx, conn, err)
		},
	}
}

type browserAttemptBody struct {
	io.ReadCloser
	completeness string
}

type browserResponseMaxBytesKey struct{}
type browserPrimaryDocumentKey struct{}

func withBrowserResponseMaxBytes(ctx context.Context, maxBytes int) context.Context {
	return context.WithValue(ctx, browserResponseMaxBytesKey{}, maxBytes)
}

func withBrowserPrimaryDocument(ctx context.Context) context.Context {
	return context.WithValue(ctx, browserPrimaryDocumentKey{}, true)
}

func browserResponseMaxBytes(ctx context.Context) int {
	if maxBytes, ok := ctx.Value(browserResponseMaxBytesKey{}).(int); ok && maxBytes > 0 {
		return maxBytes
	}
	return webevidence.MaxBody
}

func isBrowserPrimaryDocument(ctx context.Context) bool {
	isPrimary, _ := ctx.Value(browserPrimaryDocumentKey{}).(bool)
	return isPrimary
}

// Keep browser navigation separate from the SDK's HTTP redirect ledger: HSTS,
// meta-refresh and JS location upgrades need not have a preceding HTTP 3xx.
// Every real request still uses the shared admission transport and one stable
// logical sequence, including permit renewals, before a fixed-IP socket opens.
func (c *browserCapture) wrap(base *http.Transport) http.RoundTripper {
	return fullRoundTripper(func(request *http.Request) (*http.Response, error) {
		if c.ctx.Err() != nil {
			return nil, context.Cause(c.ctx)
		}
		c.mu.Lock()
		if reason := c.authorizeLocked(request.URL); reason != "" {
			c.mu.Unlock()
			return nil, errors.New(reason)
		}
		if len(c.attempts) >= c.input.MaxRequests {
			c.mu.Unlock()
			return nil, errors.New("explicit HTTP request budget exhausted")
		}
		sequence := len(c.attempts) + 1
		host := (&fullCapture{target: c.target, host: c.host}).requestHost(request.URL)
		attempt := webevidence.Response{URL: request.URL.String(), Host: host, ConnectIP: c.input.ConnectIP, ObservedAt: time.Now().UTC(), Completeness: "missing"}
		c.attempts = append(c.attempts, attempt)
		c.mu.Unlock()
		maxBody := browserResponseMaxBytes(request.Context())
		isPrimaryDoc := isBrowserPrimaryDocument(request.Context())
		request = request.Clone(c.ctx)
		request.Host, request.Close = host, c.input.FetchEndpoint.URL == ""
		raw, _ := httputil.DumpRequestOut(request, true)
		attempt.RequestRaw = string(raw)
		gate := httpadmission.Transport{Base: base, NetworkTimeout: c.timeout, Permit: func(ctx context.Context, _, _, _ string, wait bool) (time.Time, error) {
			return localHTTPPermit(browserPermitContext{ctx}, c.input, request.URL, wait, sequence)
		}}
		var response *http.Response
		var err error
		if c.input.FetchEndpoint.URL != "" {
			sni := c.input.SNI
			if sni == "" {
				sni = c.input.TLSSNI
			}
			if sni == "" {
				sni = c.target.Hostname()
			}
			var fetched webevidence.FetchResponse
			fetched, err = c.input.FetchEndpoint.DoWithResponseLimit(request, c.input.Identity, int64(sequence), c.input.ConnectIP, sni, maxBody)
			if fetched.ActualSent {
				c.actualSent.Add(1)
			}
			if err == nil {
				response, err = fetched.HTTPResponse(request)
			}
		} else {
			request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{
				WroteRequest: func(info httptrace.WroteRequestInfo) {
					if info.Err == nil {
						c.actualSent.Add(1)
					}
				},
			}))
			response, err = gate.RoundTrip(request)
		}
		if err != nil {
			attempt.Error = err.Error()
		} else {
			attempt.StatusCode, attempt.Proto, attempt.Headers = response.StatusCode, response.Proto, response.Header.Clone()
			header, _ := httputil.DumpResponse(response, false)
			attempt.HeaderRaw = string(header)
			if response.TLS != nil {
				attempt.TLS = &webevidence.TLS{Source: "same_http_connection", ServerName: response.TLS.ServerName, Version: response.TLS.Version}
				for _, cert := range response.TLS.PeerCertificates {
					attempt.TLS.PeerCertificates = append(attempt.TLS.PeerCertificates, append([]byte(nil), cert.Raw...))
				}
			}
			encoded, readErr := io.ReadAll(io.LimitReader(response.Body, int64(maxBody)+1))
			response.Body.Close()
			attempt.Completeness, attempt.EncodedBytes = "full", int64(len(encoded))
			if fetched := webevidence.FetchEvidence(response); fetched != nil {
				attempt.EncodedBytes, attempt.HeaderRaw = fetched.EncodedBytes, fetched.HeaderRaw
			}
			if len(encoded) > maxBody {
				encoded = encoded[:maxBody]
				attempt.Completeness, attempt.Error = "partial", "encoded response exceeds limit"
			}
			body, decodeErr := decodeFullBody(encoded, responseEncoding(response), maxBody)
			if len(body) > maxBody {
				body = body[:maxBody]
				attempt.Completeness, attempt.Error = "partial", "decoded response exceeds limit"
			}
			for _, e := range []error{readErr, decodeErr} {
				if e != nil {
					attempt.Completeness, attempt.Error = "partial", e.Error()
				}
			}
			attempt.DecodedBytes, attempt.BodySHA256 = len(body), webevidence.SHA256(body)
			response.Body = &browserAttemptBody{ReadCloser: io.NopCloser(bytes.NewReader(body)), completeness: attempt.Completeness}
			response.ContentLength = int64(len(body))
			response.Header.Del("Content-Encoding")
			response.Header.Del("Transfer-Encoding")
			response.Header.Set("Content-Length", fmt.Sprint(len(body)))
			c.mu.Lock()
			if isPrimaryDoc {
				// Release prior retained bodies (such as intermediate 3xx redirects) so the final primary document seed is never starved by historical responses.
				for idx := range c.attempts {
					if idx == sequence-1 {
						continue
					}
					prev := &c.attempts[idx]
					if len(prev.Body) > 0 {
						c.retainedBodyBytes -= len(prev.Body)
						prev.Body = nil
						if prev.DecodedBytes > 0 {
							prev.BodyStorage = "hash_only"
						}
					}
				}
			}
			if len(body) > 0 && c.retainedBodyBytes+len(body) <= webevidence.MaxBody {
				attempt.Body = body
				attempt.BodyStorage = "inline"
				c.retainedBodyBytes += len(body)
			} else if len(body) > 0 {
				// Subresource bodies can reach 8 MiB; drop retained copy once page budget is spent so GC reclaims it after Fetch.fulfillRequest.
				attempt.Body = nil
				attempt.BodyStorage = "hash_only"
			}
			if attempt.Body == nil && attempt.DecodedBytes > 0 {
				attempt.BodyStorage = "hash_only"
			}
			c.attempts[sequence-1] = attempt
			c.mu.Unlock()
			return response, err
		}
		c.mu.Lock()
		c.attempts[sequence-1] = attempt
		c.mu.Unlock()
		return response, err
	})
}
