package control

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func newICWProxyTestServer(t *testing.T, upstreamURL, secret string) *Server {
	t.Helper()
	s := &Server{}
	if err := s.ConfigureICW(ServerConfig{
		ICWUpstreamURL:        upstreamURL,
		ICWInternalAuthSecret: secret,
	}); err != nil {
		t.Fatalf("ConfigureICW: %v", err)
	}
	return s
}

func TestICWProxyDisabledAndUnavailable(t *testing.T) {
	// Disabled mode (ICWUpstreamURL == "")
	disabledSrv := newICWProxyTestServer(t, "", "secret-xyz")
	h := disabledSrv.Handler()

	// Unauthenticated and Bearer-only requests are rejected with 401.
	for _, path := range []string{"/api/icw/health", "/api/icw/overview"} {
		rec := recordAPI(h, http.MethodGet, path, "", nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s unauth = %d, want 401", path, rec.Code)
		}
		bearerRec := recordAPI(h, http.MethodGet, path, "icw-admin-token", nil)
		if bearerRec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s bearer = %d, want 401", path, bearerRec.Code)
		}
	}

	cookie := issueTestSessionCookie(t, disabledSrv, "admin")

	// Authenticated /api/icw/health reports disabled cleanly.
	healthRec := recordAdminAPI(h, http.MethodGet, "/api/icw/health", cookie, nil)
	if healthRec.Code != http.StatusOK {
		t.Fatalf("GET /api/icw/health disabled = %d %s, want 200", healthRec.Code, healthRec.Body.String())
	}
	var healthPayload struct {
		Enabled bool   `json:"enabled"`
		Status  string `json:"status"`
	}
	if err := json.Unmarshal(healthRec.Body.Bytes(), &healthPayload); err != nil {
		t.Fatalf("decode disabled health: %v", err)
	}
	if healthPayload.Enabled || healthPayload.Status != "disabled" {
		t.Fatalf("unexpected disabled health payload: %+v", healthPayload)
	}

	// Non-health routes return 503 when not configured.
	overviewRec := recordAdminAPI(h, http.MethodGet, "/api/icw/overview", cookie, nil)
	if overviewRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /api/icw/overview disabled = %d, want 503", overviewRec.Code)
	}
	if !strings.Contains(overviewRec.Body.String(), "information collection service not configured") {
		t.Fatalf("unexpected disabled body: %s", overviewRec.Body.String())
	}

	// Configured but unreachable upstream returns 503 unavailable.
	deadUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadUpstream.URL
	deadUpstream.Close()

	downSrv := newICWProxyTestServer(t, deadURL, "secret-xyz")
	downCookie := issueTestSessionCookie(t, downSrv, "admin")
	downRec := recordAdminAPI(downSrv.Handler(), http.MethodGet, "/api/icw/overview", downCookie, nil)
	if downRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /api/icw/overview dead upstream = %d, want 503", downRec.Code)
	}
	if !strings.Contains(downRec.Body.String(), "information collection service unavailable") {
		t.Fatalf("unexpected unreachable body: %s", downRec.Body.String())
	}

	// Invalid upstream URL is rejected.
	if err := downSrv.ConfigureICW(ServerConfig{ICWUpstreamURL: "ftp://127.0.0.1:8000"}); err == nil {
		t.Fatal("expected invalid SCAN_ICW_UPSTREAM_URL to return error")
	}
}

func TestICWProxyAuthRewriteAndHeaderSanitization(t *testing.T) {
	type capturedReq struct {
		Method       string
		Path         string
		RawQuery     string
		AuthHeader   string
		CookieHeader string
		InternalAuth string
		Body         string
	}
	var mu sync.Mutex
	var captured []capturedReq

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		mu.Lock()
		captured = append(captured, capturedReq{
			Method:       r.Method,
			Path:         r.URL.Path,
			RawQuery:     r.URL.RawQuery,
			AuthHeader:   r.Header.Get("Authorization"),
			CookieHeader: r.Header.Get("Cookie"),
			InternalAuth: r.Header.Get("X-Shen-Internal-Auth"),
			Body:         string(bodyBytes),
		})
		mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": r.URL.Path})
	}))
	defer upstream.Close()

	srv := newICWProxyTestServer(t, upstream.URL, "top-secret-internal-key")
	cookie := issueTestSessionCookie(t, srv, "admin")
	h := srv.Handler()

	// 1. /api/icw/health -> /api/health (also verify incoming Authorization and Cookie are stripped upstream)
	reqHealth := httptest.NewRequest(http.MethodGet, "/api/icw/health", nil)
	reqHealth.AddCookie(cookie)
	reqHealth.Header.Set("Authorization", "Bearer should-be-stripped")
	reqHealth.Header.Set("X-Shen-Internal-Auth", "forged-secret")
	recHealth := httptest.NewRecorder()
	h.ServeHTTP(recHealth, reqHealth)
	if recHealth.Code != http.StatusOK {
		t.Fatalf("GET /api/icw/health = %d %s", recHealth.Code, recHealth.Body.String())
	}

	// 2. /api/icw/collection-runs?limit=25&offset=50 -> /api/v1/collection-runs?limit=25&offset=50
	reqRuns := httptest.NewRequest(http.MethodPost, "/api/icw/collection-runs?limit=25&offset=50", strings.NewReader(`{"keyword":"example"}`))
	reqRuns.AddCookie(cookie)
	reqRuns.Header.Set("X-Requested-With", "XMLHttpRequest")
	reqRuns.Header.Set("Authorization", "Bearer should-be-stripped")
	reqRuns.Header.Set("Content-Type", "application/json")
	reqRuns.Header.Set("X-Shen-Internal-Auth", "attacker-forged")
	recRuns := httptest.NewRecorder()
	h.ServeHTTP(recRuns, reqRuns)
	if recRuns.Code != http.StatusOK {
		t.Fatalf("POST /api/icw/collection-runs = %d %s", recRuns.Code, recRuns.Body.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(captured) != 2 {
		t.Fatalf("expected 2 upstream requests, got %d", len(captured))
	}
	if captured[0].Path != "/api/health" || captured[0].RawQuery != "" {
		t.Fatalf("health rewrite mismatch: %+v", captured[0])
	}
	if captured[1].Path != "/api/v1/collection-runs" || captured[1].RawQuery != "limit=25&offset=50" {
		t.Fatalf("v1 rewrite mismatch: %+v", captured[1])
	}
	if captured[1].Body != `{"keyword":"example"}` {
		t.Fatalf("body mismatch: %q", captured[1].Body)
	}
	for i, c := range captured {
		if c.AuthHeader != "" {
			t.Fatalf("req %d leaked Authorization header: %q", i, c.AuthHeader)
		}
		if c.CookieHeader != "" {
			t.Fatalf("req %d leaked Cookie header: %q", i, c.CookieHeader)
		}
		if c.InternalAuth != "top-secret-internal-key" {
			t.Fatalf("req %d X-Shen-Internal-Auth = %q, want top-secret-internal-key", i, c.InternalAuth)
		}
	}
}

func TestICWProxyAuthAndSSEStreaming(t *testing.T) {
	t.Setenv("SCAN_HTTP_TIMING", "true")

	releaseChunk2 := make(chan struct{})
	var upstreamInternalAuth string
	var upstreamCookie string
	var upstreamAuth string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/collection-runs/run-1/events" {
			http.Error(w, "unexpected path: "+r.URL.Path, http.StatusNotFound)
			return
		}
		upstreamInternalAuth = r.Header.Get("X-Shen-Internal-Auth")
		upstreamCookie = r.Header.Get("Cookie")
		upstreamAuth = r.Header.Get("Authorization")

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Fatal("upstream ResponseWriter is not http.Flusher")
		}
		_, _ = w.Write([]byte("event: snapshot\ndata: {\"seq\":1}\n\n"))
		flusher.Flush()

		select {
		case <-releaseChunk2:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte("event: done\ndata: {\"seq\":2}\n\n"))
		flusher.Flush()
	}))
	defer upstream.Close()

	srv := newICWProxyTestServer(t, upstream.URL, "sse-internal-secret")
	cookie := issueTestSessionCookie(t, srv, "admin")
	proxyHTTP := httptest.NewServer(srv.Handler())
	defer proxyHTTP.Close()

	// Unauthenticated SSE request is rejected.
	unauthResp, err := http.Get(proxyHTTP.URL + "/api/icw/collection-runs/run-1/events")
	if err != nil {
		t.Fatalf("unauth GET: %v", err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth SSE status = %d, want 401", unauthResp.StatusCode)
	}

	// Authenticated SSE request with Accept-Encoding: gzip must NOT buffer or compress.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, proxyHTTP.URL+"/api/icw/collection-runs/run-1/events?cursor=0", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(cookie)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("X-Shen-Internal-Auth", "forged")

	resp, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(req)
	if err != nil {
		t.Fatalf("SSE request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d, want 200", resp.StatusCode)
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "" {
		t.Fatalf("SSE Content-Encoding = %q, want empty (uncompressed)", ce)
	}

	reader := bufio.NewReader(resp.Body)
	firstEventCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		var lines []string
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				errCh <- readErr
				return
			}
			lines = append(lines, line)
			if line == "\n" {
				firstEventCh <- strings.Join(lines, "")
				return
			}
		}
	}()

	select {
	case event1 := <-firstEventCh:
		if !strings.Contains(event1, `"seq":1`) {
			t.Fatalf("unexpected first SSE chunk: %q", event1)
		}
	case readErr := <-errCh:
		t.Fatalf("reading first SSE chunk failed: %v", readErr)
	case <-time.After(2 * time.Second):
		close(releaseChunk2)
		t.Fatal("first SSE chunk did not arrive before upstream closed (stream was buffered)")
	}

	close(releaseChunk2)

	restBytes, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("reading second SSE chunk failed: %v", err)
	}
	if !strings.Contains(string(restBytes), `"seq":2`) {
		t.Fatalf("missing second SSE chunk: %q", string(restBytes))
	}
	if upstreamInternalAuth != "sse-internal-secret" || upstreamAuth != "" || upstreamCookie != "" {
		t.Fatalf("unexpected upstream headers auth=%q cookie=%q internal=%q", upstreamAuth, upstreamCookie, upstreamInternalAuth)
	}
}

func TestICWProxyCookieSessionAndCSRFPG(t *testing.T) {
	databaseURL := os.Getenv("CONTROL_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("CONTROL_TEST_DATABASE_URL is not set")
	}

	var seenCookie string
	var seenInternal string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCookie = r.Header.Get("Cookie")
		seenInternal = r.Header.Get("X-Shen-Internal-Auth")
		writeJSON(w, http.StatusOK, map[string]any{"path": r.URL.Path})
	}))
	defer upstream.Close()

	t.Setenv("SCAN_ADMIN_USERNAME", "icwadmin")
	t.Setenv("SCAN_ADMIN_PASSWORD", "icw-strong-pass-123")
	t.Setenv("SCAN_ICW_UPSTREAM_URL", upstream.URL)
	t.Setenv("ICW_INTERNAL_PROXY_SECRET", "pg-internal-secret")

	ctx := context.Background()
	adminDB, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	schemaName := "icw_proxy_" + strings.ReplaceAll(newID(), "-", "")
	if _, err = adminDB.Exec(ctx, `CREATE SCHEMA `+schemaName); err != nil {
		adminDB.Close()
		t.Fatal(err)
	}
	u, _ := url.Parse(databaseURL)
	q := u.Query()
	q.Set("search_path", schemaName)
	u.RawQuery = q.Encode()
	server, err := New(ctx, u.String(), "join-token-icw")
	if err != nil {
		adminDB.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		server.Close()
		_, _ = adminDB.Exec(context.Background(), `DROP SCHEMA `+schemaName+` CASCADE`)
		adminDB.Close()
	})
	h := server.Handler()

	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"icwadmin","password":"icw-strong-pass-123"}`))
	loginReq.RemoteAddr = "198.51.100.30:44321"
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login = %d %s", loginRec.Code, loginRec.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatal("missing session cookie")
	}

	// GET SSE /events works with session cookie without CSRF headers.
	sseReq := httptest.NewRequest(http.MethodGet, "/api/icw/subdomain-runs/abc/events", nil)
	sseReq.AddCookie(sessionCookie)
	sseRec := httptest.NewRecorder()
	h.ServeHTTP(sseRec, sseReq)
	if sseRec.Code != http.StatusOK {
		t.Fatalf("GET /api/icw/.../events with cookie = %d %s", sseRec.Code, sseRec.Body.String())
	}
	if seenCookie != "" || seenInternal != "pg-internal-secret" {
		t.Fatalf("upstream headers cookie=%q internal=%q", seenCookie, seenInternal)
	}

	// Mutating POST with session cookie without CSRF header returns 403.
	badPost := httptest.NewRequest(http.MethodPost, "/api/icw/collection-runs", strings.NewReader(`{"keyword":"test"}`))
	badPost.AddCookie(sessionCookie)
	badPostRec := httptest.NewRecorder()
	h.ServeHTTP(badPostRec, badPost)
	if badPostRec.Code != http.StatusForbidden {
		t.Fatalf("POST /api/icw/collection-runs without CSRF = %d, want 403", badPostRec.Code)
	}

	// Mutating POST with session cookie + valid same-origin CSRF header succeeds.
	goodPost := httptest.NewRequest(http.MethodPost, "/api/icw/collection-runs", strings.NewReader(`{"keyword":"test"}`))
	goodPost.AddCookie(sessionCookie)
	goodPost.Header.Set("X-Requested-With", "XMLHttpRequest")
	goodPostRec := httptest.NewRecorder()
	h.ServeHTTP(goodPostRec, goodPost)
	if goodPostRec.Code != http.StatusOK {
		t.Fatalf("POST /api/icw/collection-runs with CSRF = %d %s", goodPostRec.Code, goodPostRec.Body.String())
	}
}
