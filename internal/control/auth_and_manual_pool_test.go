package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPasswordHashingAndConstantTimeVerify(t *testing.T) {
	h1, err := hashPassword("s3cure-pass-phrase")
	if err != nil {
		t.Fatal(err)
	}
	h2, err := hashPassword("s3cure-pass-phrase")
	if err != nil {
		t.Fatal(err)
	}
	if h1 == h2 {
		t.Fatal("expected random salt to produce distinct password hashes")
	}
	if !strings.HasPrefix(h1, "pbkdf2-sha256$") {
		t.Fatalf("unexpected hash format: %q", h1)
	}
	if !verifyPassword("s3cure-pass-phrase", h1) {
		t.Fatal("expected valid password to verify")
	}
	if verifyPassword("wrong-pass-phrase", h1) {
		t.Fatal("expected wrong password to fail verification")
	}
	for _, malformed := range []string{"", "bcrypt$10$aa$bb", "pbkdf2-sha256$100$aa$bb", "pbkdf2-sha256$210000$zz$bb"} {
		if verifyPassword("s3cure-pass-phrase", malformed) {
			t.Fatalf("malformed hash %q verified", malformed)
		}
	}
}

func TestLoginRateLimiter(t *testing.T) {
	var limiter loginRateLimiter
	now := time.Unix(1700000000, 0)
	ip := "198.51.100.10"
	for i := range loginRateMaxFailures {
		if limiter.isBlocked(ip, now) {
			t.Fatalf("blocked early on attempt %d", i)
		}
		limiter.recordFailure(ip, now)
	}
	if !limiter.isBlocked(ip, now.Add(time.Minute)) {
		t.Fatal("expected IP to be blocked after max failures")
	}
	if limiter.isBlocked("198.51.100.11", now.Add(time.Minute)) {
		t.Fatal("unrelated IP should not be blocked")
	}
	if limiter.isBlocked(ip, now.Add(loginRateWindow+time.Second)) {
		t.Fatal("expected block to expire after window")
	}
	limiter.recordFailure(ip, now)
	limiter.reset(ip)
	if limiter.isBlocked(ip, now) {
		t.Fatal("expected reset to clear failure bucket")
	}
}

func TestValidCookieCSRF(t *testing.T) {
	req := func(headers map[string]string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/runs", nil)
		r.Host = "127.0.0.1:8080"
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		return r
	}
	if validCookieCSRF(req(nil)) {
		t.Fatal("expected missing CSRF headers to be rejected")
	}
	if validCookieCSRF(req(map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"})) {
		t.Fatal("expected cross-site origin to be rejected")
	}
	if validCookieCSRF(req(map[string]string{"Sec-Fetch-Site": "cross-site", "X-Requested-With": "XMLHttpRequest"})) {
		t.Fatal("expected explicit cross-site Sec-Fetch-Site to be rejected")
	}
	if !validCookieCSRF(req(map[string]string{"X-Requested-With": "XMLHttpRequest"})) {
		t.Fatal("expected X-Requested-With XMLHttpRequest to be allowed")
	}
	if !validCookieCSRF(req(map[string]string{"Origin": "http://127.0.0.1:8080"})) {
		t.Fatal("expected matching same-origin Origin header to be allowed")
	}
	if !validCookieCSRF(req(map[string]string{"Sec-Fetch-Site": "same-origin"})) {
		t.Fatal("expected Sec-Fetch-Site same-origin to be allowed")
	}
}

func TestAuthEndpointsNoDBUnit(t *testing.T) {
	s := &Server{}
	h := s.Handler()

	// GET /api/auth/me without credentials -> 401
	rr := recordAPI(h, http.MethodGet, "/api/auth/me", "", nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/auth/me unauth = %d, want 401", rr.Code)
	}

	// Legacy Bearer token must be rejected with 401 on /api/auth/me
	rr = recordAPI(h, http.MethodGet, "/api/auth/me", "legacy-admin-token", nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/auth/me bearer = %d %s, want 401", rr.Code, rr.Body.String())
	}

	// Legacy {"token": "..."} login payload must be rejected
	tokenLogin := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"token":"legacy-admin-token"}`))
	tokenLogin.RemoteAddr = "203.0.113.42:12345"
	wToken := httptest.NewRecorder()
	h.ServeHTTP(wToken, tokenLogin)
	if wToken.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/auth/login token payload = %d %s, want 400", wToken.Code, wToken.Body.String())
	}

	// Valid shen_session cookie authenticates /api/auth/me without auth_mode field
	cookie := issueTestSessionCookie(t, s, "secadmin")
	rr = recordAdminAPI(h, http.MethodGet, "/api/auth/me", cookie, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/auth/me cookie = %d %s, want 200", rr.Code, rr.Body.String())
	}
	var rawMe map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &rawMe); err != nil {
		t.Fatal(err)
	}
	if _, hasAuthMode := rawMe["auth_mode"]; hasAuthMode {
		t.Fatalf("unexpected auth_mode in /api/auth/me response: %+v", rawMe)
	}
	if rawMe["authenticated"] != true || rawMe["username"] != "secadmin" {
		t.Fatalf("unexpected /api/auth/me payload: %+v", rawMe)
	}

	// POST /api/auth/login enforces rate limiting when IP bucket is saturated
	for range loginRateMaxFailures {
		s.authRate.recordFailure("203.0.113.99", time.Now())
	}
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"secadmin","password":"any-password"}`))
	req.RemoteAddr = "203.0.113.99:12345"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited login attempt = %d, want 429", w.Code)
	}

	// POST /api/auth/logout with session cookie enforces CSRF and clears cookie when valid
	logoutMissingCSRF := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	logoutMissingCSRF.AddCookie(cookie)
	wMissing := httptest.NewRecorder()
	h.ServeHTTP(wMissing, logoutMissingCSRF)
	if wMissing.Code != http.StatusForbidden {
		t.Fatalf("logout without CSRF = %d, want 403", wMissing.Code)
	}

	logoutBad := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	logoutBad.AddCookie(cookie)
	logoutBad.Header.Set("Sec-Fetch-Site", "cross-site")
	wBad := httptest.NewRecorder()
	h.ServeHTTP(wBad, logoutBad)
	if wBad.Code != http.StatusForbidden {
		t.Fatalf("cross-site logout = %d, want 403", wBad.Code)
	}

	logoutGood := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	logoutGood.AddCookie(cookie)
	logoutGood.Header.Set("X-Requested-With", "XMLHttpRequest")
	wGood := httptest.NewRecorder()
	h.ServeHTTP(wGood, logoutGood)
	if wGood.Code != http.StatusOK {
		t.Fatalf("valid logout = %d, want 200", wGood.Code)
	}
	var cleared bool
	for _, c := range wGood.Result().Cookies() {
		if c.Name == sessionCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("expected logout to expire session cookie")
	}

	// Logged-out session cookie must no longer authenticate
	afterLogout := recordAdminAPI(h, http.MethodGet, "/api/auth/me", cookie, nil)
	if afterLogout.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/auth/me after logout = %d, want 401", afterLogout.Code)
	}
}

func TestPureSessionAuthRejectsBearerAndAcceptsCookie(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": r.URL.Path})
	}))
	defer upstream.Close()

	s := &Server{}
	if err := s.ConfigureICW(ServerConfig{
		ICWUpstreamURL:        upstream.URL,
		ICWInternalAuthSecret: "unit-icw-secret",
	}); err != nil {
		t.Fatalf("ConfigureICW: %v", err)
	}
	h := s.Handler()
	cookie := issueTestSessionCookie(t, s, "admin")

	// Legacy Authorization: Bearer must return 401 across runs, library, icw, and auth endpoints.
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/auth/me", nil},
		{http.MethodGet, "/api/runs", nil},
		{http.MethodPost, "/api/runs", map[string]any{}},
		{http.MethodGet, "/api/library", nil},
		{http.MethodPost, "/api/library", map[string]any{}},
		{http.MethodGet, "/api/icw/health", nil},
		{http.MethodPost, "/api/icw/collection-runs", map[string]any{"keyword": "test"}},
		{http.MethodPost, "/api/auth/change-password", map[string]any{"current_password": "a", "new_password": "b"}},
	} {
		rec := recordAPI(h, tc.method, tc.path, "legacy-admin-token", tc.body)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s with Bearer token = %d %s, want 401", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// Mutating endpoints with shen_session cookie but no CSRF header must return 403.
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/api/runs", `{}`},
		{"/api/library", `{}`},
		{"/api/icw/collection-runs", `{"keyword":"test"}`},
		{"/api/auth/change-password", `{"current_password":"a","new_password":"new-password-123"}`},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		req.AddCookie(cookie)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("POST %s with cookie without CSRF = %d %s, want 403", tc.path, rec.Code, rec.Body.String())
		}
	}

	// Valid shen_session cookie (+ CSRF header on POST) passes auth across /api/runs, /api/library, /api/icw/*.
	if rec := recordAdminAPI(h, http.MethodGet, "/api/runs", cookie, nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /api/runs with cookie = %d %s, want 503 (past auth)", rec.Code, rec.Body.String())
	}
	if rec := recordAdminAPI(h, http.MethodPost, "/api/runs", cookie, map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/runs with cookie+CSRF = %d %s, want 400 (past auth+CSRF)", rec.Code, rec.Body.String())
	}
	if rec := recordAdminAPI(h, http.MethodGet, "/api/library?kind=invalid", cookie, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("GET /api/library with cookie = %d %s, want 400 (past auth)", rec.Code, rec.Body.String())
	}
	if rec := recordAdminAPI(h, http.MethodPost, "/api/library", cookie, map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/library with cookie+CSRF = %d %s, want 400 (past auth+CSRF)", rec.Code, rec.Body.String())
	}
	if rec := recordAdminAPI(h, http.MethodGet, "/api/icw/health", cookie, nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /api/icw/health with cookie = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if rec := recordAdminAPI(h, http.MethodPost, "/api/icw/collection-runs", cookie, map[string]any{"keyword": "test"}); rec.Code != http.StatusOK {
		t.Fatalf("POST /api/icw/collection-runs with cookie+CSRF = %d %s, want 200", rec.Code, rec.Body.String())
	}
}

func TestAdminAuthSessionLifecyclePG(t *testing.T) {
	databaseURL := os.Getenv("CONTROL_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("CONTROL_TEST_DATABASE_URL is not set")
	}
	t.Setenv("SCAN_ADMIN_USERNAME", "opsadmin")
	t.Setenv("SCAN_ADMIN_PASSWORD", "initial-pass-123")
	ctx := context.Background()
	adminDB, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	schemaName := "auth_session_" + strings.ReplaceAll(newID(), "-", "")
	if _, err = adminDB.Exec(ctx, `CREATE SCHEMA `+schemaName); err != nil {
		adminDB.Close()
		t.Fatal(err)
	}
	u, _ := url.Parse(databaseURL)
	q := u.Query()
	q.Set("search_path", schemaName)
	u.RawQuery = q.Encode()
	dbURL := u.String()
	t.Cleanup(func() {
		_, _ = adminDB.Exec(context.Background(), `DROP SCHEMA `+schemaName+` CASCADE`)
		adminDB.Close()
	})

	// Empty admin_users without SCAN_ADMIN_PASSWORD must fail cleanly.
	t.Setenv("SCAN_ADMIN_PASSWORD", "")
	if failSrv, err := New(ctx, dbURL, "join-token-fixture"); err == nil {
		failSrv.Close()
		t.Fatal("expected bootstrap without SCAN_ADMIN_PASSWORD to fail when admin_users is empty")
	} else if !strings.Contains(err.Error(), "SCAN_ADMIN_PASSWORD") {
		t.Fatalf("unexpected bootstrap error: %v", err)
	}

	t.Setenv("SCAN_ADMIN_USERNAME", "opsadmin")
	t.Setenv("SCAN_ADMIN_PASSWORD", "initial-pass-123")
	server, err := New(ctx, dbURL, "join-token-fixture")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	h := server.Handler()

	// Legacy Authorization: Bearer must be rejected with 401.
	if rec := recordAPI(h, http.MethodGet, "/api/auth/me", "initial-pass-123", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/auth/me bearer = %d, want 401", rec.Code)
	}

	// Wrong password fails with 401
	loginReq := func(ip, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(body))
		r.RemoteAddr = ip + ":44321"
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := loginReq("198.51.100.20", `{"username":"opsadmin","password":"wrong"}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d, want 401", w.Code)
	}

	// Valid username + password issues HttpOnly SameSite=Lax cookie
	w := loginReq("198.51.100.20", `{"username":"opsadmin","password":"initial-pass-123"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("valid login = %d %s", w.Code, w.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteLaxMode || sessionCookie.MaxAge != int(sessionTTL.Seconds()) {
		t.Fatalf("unexpected session cookie: %+v", sessionCookie)
	}

	// Cookie authenticates GET /api/auth/me, /api/worker-pool, and /api/observations/.../screenshot
	for _, tc := range []struct {
		path string
		code int
	}{
		{"/api/auth/me", http.StatusOK},
		{"/api/worker-pool", http.StatusOK},
		{"/api/observations/missing/screenshot", http.StatusNotFound},
	} {
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		r.AddCookie(sessionCookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != tc.code {
			t.Fatalf("GET %s with cookie = %d %s, want %d", tc.path, rec.Code, rec.Body.String(), tc.code)
		}
	}

	// Cookie mutating request enforces CSRF
	csrfFail := httptest.NewRequest(http.MethodPost, "/api/runs", strings.NewReader(`{"name":"csrf","targets":["93.184.216.34"],"modes":["port"]}`))
	csrfFail.AddCookie(sessionCookie)
	csrfFailRec := httptest.NewRecorder()
	h.ServeHTTP(csrfFailRec, csrfFail)
	if csrfFailRec.Code != http.StatusForbidden {
		t.Fatalf("cookie POST without CSRF headers = %d, want 403", csrfFailRec.Code)
	}

	// Second login creates another session so we can verify password change revokes it
	w2 := loginReq("198.51.100.21", `{"username":"opsadmin","password":"initial-pass-123"}`)
	if w2.Code != http.StatusOK {
		t.Fatalf("second password login = %d %s", w2.Code, w2.Body.String())
	}
	var otherCookie *http.Cookie
	for _, c := range w2.Result().Cookies() {
		if c.Name == sessionCookieName {
			otherCookie = c
		}
	}
	if otherCookie == nil || otherCookie.Value == sessionCookie.Value {
		t.Fatal("expected distinct session cookie for second login")
	}

	// Wrong current_password returns 400 (NOT 401)
	badCP := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", strings.NewReader(`{"current_password":"nope","new_password":"new-strong-password"}`))
	badCP.AddCookie(sessionCookie)
	badCP.Header.Set("X-Requested-With", "XMLHttpRequest")
	badCPRec := httptest.NewRecorder()
	h.ServeHTTP(badCPRec, badCP)
	if badCPRec.Code != http.StatusBadRequest {
		t.Fatalf("wrong current_password = %d, want 400", badCPRec.Code)
	}

	// Valid change-password rotates current session cookie and revokes other sessions
	goodCP := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", strings.NewReader(`{"current_password":"initial-pass-123","new_password":"new-strong-password"}`))
	goodCP.AddCookie(sessionCookie)
	goodCP.Header.Set("X-Requested-With", "XMLHttpRequest")
	goodCPRec := httptest.NewRecorder()
	h.ServeHTTP(goodCPRec, goodCP)
	if goodCPRec.Code != http.StatusOK {
		t.Fatalf("valid change-password = %d %s", goodCPRec.Code, goodCPRec.Body.String())
	}
	var rotatedCookie *http.Cookie
	for _, c := range goodCPRec.Result().Cookies() {
		if c.Name == sessionCookieName {
			rotatedCookie = c
		}
	}
	if rotatedCookie == nil || rotatedCookie.Value == sessionCookie.Value {
		t.Fatal("expected change-password to rotate current session cookie")
	}

	// Old session cookies are revoked; rotated cookie works
	for _, oldC := range []*http.Cookie{sessionCookie, otherCookie} {
		r := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
		r.AddCookie(oldC)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("revoked cookie still accepted: %d", rec.Code)
		}
	}
	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq.AddCookie(rotatedCookie)
	meRec := httptest.NewRecorder()
	h.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("rotated cookie rejected: %d", meRec.Code)
	}

	// Restarting control plane without SCAN_ADMIN_PASSWORD succeeds once admin_users exists and must NOT overwrite changed password
	t.Setenv("SCAN_ADMIN_PASSWORD", "")
	server2, err := New(ctx, dbURL, "join-token-fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer server2.Close()
	h2 := server2.Handler()
	oldLogin := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"opsadmin","password":"initial-pass-123"}`))
	oldLogin.RemoteAddr = "198.51.100.30:1234"
	oldRec := httptest.NewRecorder()
	h2.ServeHTTP(oldRec, oldLogin)
	if oldRec.Code != http.StatusUnauthorized {
		t.Fatalf("restart overwrote changed password! old login=%d", oldRec.Code)
	}
	newLogin := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"opsadmin","password":"new-strong-password"}`))
	newLogin.RemoteAddr = "198.51.100.31:1234"
	newRec := httptest.NewRecorder()
	h2.ServeHTTP(newRec, newLogin)
	if newRec.Code != http.StatusOK {
		t.Fatalf("new password failed after restart: %d %s", newRec.Code, newRec.Body.String())
	}

	// Logout revokes session in DB
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	logoutReq.AddCookie(rotatedCookie)
	logoutReq.Header.Set("X-Requested-With", "XMLHttpRequest")
	logoutRec := httptest.NewRecorder()
	h2.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout = %d", logoutRec.Code)
	}
	afterLogout := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	afterLogout.AddCookie(rotatedCookie)
	afterRec := httptest.NewRecorder()
	h2.ServeHTTP(afterRec, afterLogout)
	if afterRec.Code != http.StatusUnauthorized {
		t.Fatalf("logged out cookie still valid: %d", afterRec.Code)
	}
}

func TestManualWorkerPoolSwitchAndMaintenanceRecoveryPG(t *testing.T) {
	s, h := newPolicyTestServer(t, "manual_pool_switch")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	ctx := context.Background()
	s.SetPoolProvider("manual", func() bool { return true }, nil)

	// Register manual worker while pool is disabled (starts draining)
	var worker struct {
		ID    string `json:"worker_id"`
		Token string `json:"worker_token"`
	}
	callAPI(t, h, http.MethodPost, "/api/workers/register", "join-policy", map[string]any{
		"instance_id": "manual-master", "hostname": "master-node", "session_id": "m1",
	}, http.StatusOK, &worker)

	// Simulate legacy stale drain_reason='worker pool disabled'
	if err := s.MarkInstanceDraining(ctx, "manual-master", "worker pool disabled", nil); err != nil {
		t.Fatal(err)
	}

	// PATCH /api/worker-pool in manual mode succeeds with desired_workers=0 and clears stale drain_reason
	var pool Pool
	callAdminAPI(t, h, http.MethodPatch, "/api/worker-pool", adminCookie, map[string]any{
		"desired_workers": 0, "enabled": true, "expected_generation": 1,
	}, http.StatusOK, &pool)
	if !pool.Enabled || pool.Provider != "manual" || !pool.Configured {
		t.Fatalf("unexpected enabled manual pool: %+v", pool)
	}

	var hb struct {
		Action string `json:"action"`
		Reason string `json:"reason"`
	}
	callAPI(t, h, http.MethodPost, "/api/workers/heartbeat", worker.Token, map[string]any{
		"worker_id": worker.ID, "session_id": "m1", "status": "draining",
	}, http.StatusOK, &hb)
	if hb.Action != "continue" || hb.Reason != "" {
		t.Fatalf("expected continue after manual pool enable, got %+v", hb)
	}

	// Disable manual pool, enable maintenance, then click "允许参与" (maintenance=false) -> auto-enables manual pool
	callAdminAPI(t, h, http.MethodPatch, "/api/worker-pool", adminCookie, map[string]any{
		"desired_workers": 0, "enabled": false, "expected_generation": pool.Generation,
	}, http.StatusOK, &pool)
	callAdminAPI(t, h, http.MethodPost, "/api/workers/"+worker.ID+"/maintenance", adminCookie, map[string]any{
		"enabled": true, "expected_session_id": "m1",
	}, http.StatusOK, nil)
	var maintResp struct {
		Maintenance bool `json:"maintenance"`
		PoolEnabled bool `json:"pool_enabled"`
	}
	callAdminAPI(t, h, http.MethodPost, "/api/workers/"+worker.ID+"/maintenance", adminCookie, map[string]any{
		"enabled": false, "expected_session_id": "m1",
	}, http.StatusOK, &maintResp)
	if maintResp.Maintenance || !maintResp.PoolEnabled {
		t.Fatalf("expected maintenance=false to auto-enable manual pool, got %+v", maintResp)
	}

	// Cloud mode (aliyun) must remain strict: cannot enable unconfigured pool and maintenance=false never auto-enables pool
	s.SetPoolProvider("aliyun", func() bool { return false }, nil)
	if _, err := s.db.Exec(ctx, `UPDATE worker_pool SET enabled=false,provider='aliyun',configured=false,generation=generation+1`); err != nil {
		t.Fatal(err)
	}
	var poolNow Pool
	callAdminAPI(t, h, http.MethodGet, "/api/worker-pool", adminCookie, nil, http.StatusOK, &poolNow)
	rec := recordAdminAPI(h, http.MethodPatch, "/api/worker-pool", adminCookie, map[string]any{"desired_workers": 1, "enabled": true, "expected_generation": poolNow.Generation})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected unconfigured aliyun pool enable to return 409, got %d %s", rec.Code, rec.Body.String())
	}
	callAdminAPI(t, h, http.MethodPost, "/api/workers/"+worker.ID+"/maintenance", adminCookie, map[string]any{
		"enabled": false, "expected_session_id": "m1",
	}, http.StatusOK, &maintResp)
	if maintResp.PoolEnabled {
		t.Fatal("aliyun pool must NOT auto-enable when maintenance is disabled")
	}
}
