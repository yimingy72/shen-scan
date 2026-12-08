package main

import (
	"net/http"
	"time"

	"scanplatform/internal/httpadmission"
	"scanplatform/internal/webevidence"
)

// The existing endpoint contract selects Agent egress; historical inputs keep
// their fixed dialer and loopback permit path.
func newFetchTransport(base *http.Transport, timeout time.Duration, permit httpadmission.Permit, input webevidence.ProbeRequest, sequence int) http.RoundTripper {
	if input.FetchEndpoint.URL != "" {
		return fullRoundTripper(func(request *http.Request) (*http.Response, error) {
			sni := input.SNI
			if sni == "" {
				sni = input.TLSSNI
			}
			if sni == "" {
				sni = request.URL.Hostname()
			}
			result, err := input.FetchEndpoint.Do(request, input.Identity, int64(sequence), input.ConnectIP, sni)
			if err != nil {
				return nil, err
			}
			return result.HTTPResponse(request)
		})
	}
	return httpadmission.Transport{Base: base, NetworkTimeout: timeout, Permit: permit}
}

func responseEncoding(response *http.Response) string {
	if response.Uncompressed {
		return ""
	}
	return response.Header.Get("Content-Encoding")
}
