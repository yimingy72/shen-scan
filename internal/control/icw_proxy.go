package control

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"
)

// ServerConfig holds optional control-plane integration settings.
type ServerConfig struct {
	ICWUpstreamURL        string
	ICWInternalAuthSecret string
}

// ConfigureICW configures the authenticated reverse proxy to the local ICW service.
// Passing an empty ICWUpstreamURL disables proxying and causes /api/icw/health
// to report {"enabled":false,"status":"disabled"}.
func (s *Server) ConfigureICW(cfg ServerConfig) error {
	rawURL := strings.TrimSpace(cfg.ICWUpstreamURL)
	secret := strings.TrimSpace(cfg.ICWInternalAuthSecret)
	if rawURL == "" {
		s.icwMu.Lock()
		s.icwUpstream = nil
		s.icwSecret = secret
		s.icwProxy = nil
		s.icwMu.Unlock()
		return nil
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("invalid SCAN_ICW_UPSTREAM_URL %q: must be an http or https URL with host", rawURL)
	}
	baseURL := &url.URL{
		Scheme: parsed.Scheme,
		Host:   parsed.Host,
		Path:   strings.TrimRight(parsed.Path, "/"),
	}
	proxy := newICWReverseProxy(baseURL, secret)
	s.icwMu.Lock()
	s.icwUpstream = baseURL
	s.icwSecret = secret
	s.icwProxy = proxy
	s.icwMu.Unlock()
	return nil
}

func (s *Server) configureICWFromEnv() error {
	return s.ConfigureICW(ServerConfig{
		ICWUpstreamURL:        os.Getenv("SCAN_ICW_UPSTREAM_URL"),
		ICWInternalAuthSecret: os.Getenv("ICW_INTERNAL_PROXY_SECRET"),
	})
}

func newICWReverseProxy(target *url.URL, secret string) *httputil.ReverseProxy {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true,
	}
	return &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			rewrittenPath := rewriteICWPath(pr.In.URL.Path)
			if target.Path != "" {
				rewrittenPath = target.Path + rewrittenPath
			}
			pr.Out.URL.Path = rewrittenPath
			pr.Out.URL.RawPath = ""
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.Out.Host = target.Host
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del("Cookie")
			pr.Out.Header.Del("X-Shen-Internal-Auth")
			if isICWSSERequest(pr.In) {
				pr.Out.Header.Del("Accept-Encoding")
			}
			if secret != "" {
				pr.Out.Header.Set("X-Shen-Internal-Auth", secret)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if resp != nil && strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
				resp.Header.Set("Cache-Control", "no-cache")
				resp.Header.Set("X-Accel-Buffering", "no")
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) && r.Context().Err() != nil {
				return
			}
			slog.Warn("icw upstream request failed", "path", r.URL.Path, "error", err)
			writeError(w, http.StatusServiceUnavailable, "information collection service unavailable")
		},
	}
}

func rewriteICWPath(requestPath string) string {
	rest := strings.TrimPrefix(requestPath, "/api/icw")
	if rest == "/health" {
		return "/api/health"
	}
	if rest == "" || rest == "/" {
		return "/api/v1/"
	}
	if !strings.HasPrefix(rest, "/") {
		rest = "/" + rest
	}
	return "/api/v1" + rest
}

func isICWSSERequest(r *http.Request) bool {
	if strings.HasSuffix(r.URL.Path, "/events") {
		return true
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream")
}

func (s *Server) handleICWProxy(w http.ResponseWriter, r *http.Request) {
	s.icwMu.RLock()
	proxy := s.icwProxy
	s.icwMu.RUnlock()

	if proxy == nil {
		if r.URL.Path == "/api/icw/health" {
			writeJSON(w, http.StatusOK, map[string]any{
				"enabled": false,
				"status":  "disabled",
			})
			return
		}
		writeError(w, http.StatusServiceUnavailable, "information collection service not configured")
		return
	}

	if isICWSSERequest(r) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	}
	proxy.ServeHTTP(w, r)
}
