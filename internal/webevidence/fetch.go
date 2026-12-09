package webevidence

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
)

const FetchProfile = "agent-fetch-v1"

const (
	HTTPRateSafe = "safe"
	HTTPRateFast = "fast-nomiss"
)

func ValidHTTPRateProfile(profile string) bool {
	return profile == HTTPRateSafe || profile == HTTPRateFast
}

// Leave 512 MiB for the host and reserve 512 MiB per admitted context.
// Missing memory telemetry admits at most one; the Agent also enforces PSI.
func BrowserContexts(availableMiB float64) int {
	return max(1, min(4, int((availableMiB-512)/512)))
}

// Fetch is a tokenized loopback contract. Only the Agent holds Control
// credentials, owns the actual IP and opens target sockets. Redirects are
// returned to the caller so every hop has its own logical sequence number.
type FetchRequest struct {
	ExecutionIdentity ExecutionIdentity `json:"identity"`
	OwnerEpoch        string            `json:"owner_epoch"`
	LogicalSeq        int64             `json:"logical_seq"`
	ConnectIP         string            `json:"connect_ip"`
	Host              string            `json:"host"`
	SNI               string            `json:"sni"`
	Method            string            `json:"method"`
	URL               string            `json:"url"`
	Headers           http.Header       `json:"headers,omitempty"`
	Body              []byte            `json:"body,omitempty"`
	MaxResponseBody   int               `json:"max_response_body,omitempty"`
}

type FetchResponse struct {
	Response   *Response `json:"response,omitempty"`
	ActualSent bool      `json:"actual_sent"`
	StopReason string    `json:"stop_reason,omitempty"`
}

// A replay returns the same evidence with ActualSent=false. Each endpoint
// retains only bounded temporary responses; an evicted sequence is rejected,
// never sent again. Close the endpoint before releasing its ownership epoch.
type FetchEndpoint struct {
	URL        string `json:"fetch_url,omitempty"`
	Token      string `json:"fetch_token,omitempty"`
	OwnerEpoch string `json:"owner_epoch,omitempty"`
}

var fetchClient = &http.Client{Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// Do sends only loopback IPC. The Agent binds the peer and owns all target I/O.
func (e FetchEndpoint) Do(request *http.Request, identity ExecutionIdentity, sequence int64, ip, sni string) (FetchResponse, error) {
	return e.DoWithResponseLimit(request, identity, sequence, ip, sni, 0)
}

// DoWithResponseLimit sends loopback IPC with an optional bounded response body cap.
func (e FetchEndpoint) DoWithResponseLimit(request *http.Request, identity ExecutionIdentity, sequence int64, ip, sni string, maxResponseBody int) (FetchResponse, error) {
	endpoint, err := url.Parse(e.URL)
	if err != nil || endpoint.Scheme != "http" || endpoint.Hostname() != "127.0.0.1" || endpoint.User != nil || e.Token == "" || e.OwnerEpoch == "" {
		return FetchResponse{}, errors.New("fetch requires a tokenized loopback endpoint")
	}
	var body []byte
	if request.Body != nil {
		body, err = io.ReadAll(io.LimitReader(request.Body, MaxBody+1))
		request.Body.Close()
		if err != nil {
			return FetchResponse{}, err
		}
		if len(body) > MaxBody {
			return FetchResponse{}, errors.New("fetch request body exceeds profile")
		}
	}
	host := request.Host
	if host == "" {
		host = request.URL.Host
	}
	headers := request.Header.Clone()
	if request.Close {
		headers.Set("Connection", "close")
	}
	data, err := json.Marshal(FetchRequest{ExecutionIdentity: identity, OwnerEpoch: e.OwnerEpoch, LogicalSeq: sequence, ConnectIP: ip, Host: host, SNI: sni, Method: request.Method, URL: request.URL.String(), Headers: headers, Body: body, MaxResponseBody: maxResponseBody})
	if err != nil {
		return FetchResponse{}, err
	}
	rpc, err := http.NewRequestWithContext(request.Context(), http.MethodPost, e.URL, bytes.NewReader(data))
	if err != nil {
		return FetchResponse{}, err
	}
	rpc.Header.Set("Authorization", "Bearer "+e.Token)
	response, err := fetchClient.Do(rpc)
	if err != nil {
		return FetchResponse{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return FetchResponse{}, fmt.Errorf("Agent fetch returned %s", response.Status)
	}
	var result FetchResponse
	err = json.NewDecoder(io.LimitReader(response.Body, MaxFetchMessage)).Decode(&result)
	return result, err
}

type FetchError string

func (e FetchError) Error() string { return "Agent fetch: " + string(e) }

// HTTPResponse retains wire headers while Uncompressed marks the decoded body.
// Incomplete evidence stays a body read error instead of becoming a full match.
func (r FetchResponse) HTTPResponse(request *http.Request) (*http.Response, error) {
	if r.Response == nil {
		if err := request.Context().Err(); err != nil {
			return nil, err
		}
		return nil, FetchError(r.StopReason)
	}
	e := r.Response
	request = request.Clone(request.Context())
	request.RemoteAddr = e.ConnectIP
	body := &fetchBody{Reader: bytes.NewReader(e.Body), evidence: e}
	if e.Completeness != "full" {
		body.err = errors.New(e.Error)
	}
	major, minor, _ := http.ParseHTTPVersion(e.Proto)
	length := int64(len(e.Body))
	if value, err := strconv.ParseInt(e.Headers.Get("Content-Length"), 10, 64); err == nil {
		length = value
	}
	response := &http.Response{StatusCode: e.StatusCode, Status: fmt.Sprintf("%d %s", e.StatusCode, http.StatusText(e.StatusCode)), Proto: e.Proto, ProtoMajor: major, ProtoMinor: minor, Header: e.Headers.Clone(), Body: body, ContentLength: length, Request: request, Uncompressed: true}
	if e.TLS != nil {
		response.TLS = &tls.ConnectionState{ServerName: e.TLS.ServerName, Version: e.TLS.Version}
		for _, raw := range e.TLS.PeerCertificates {
			if cert, err := x509.ParseCertificate(raw); err == nil {
				response.TLS.PeerCertificates = append(response.TLS.PeerCertificates, cert)
			}
		}
	}
	return response, nil
}

type fetchBody struct {
	*bytes.Reader
	err      error
	evidence *Response
}

func FetchEvidence(response *http.Response) *Response {
	if body, ok := response.Body.(*fetchBody); ok {
		return body.evidence
	}
	return nil
}

func (b *fetchBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if err == io.EOF && b.err != nil {
		return n, b.err
	}
	return n, err
}
func (b *fetchBody) Close() error { return nil }
