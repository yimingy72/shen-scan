package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

const (
	testAdminUsername = "admin"
	testAdminPassword = "test-admin-password-123"
)

// issueTestSessionCookie mints an authenticated shen_session cookie for tests.
// When s.db is nil it registers an in-memory unit-test session; when s.db is
// present it inserts a real row into admin_sessions.
func issueTestSessionCookie(t *testing.T, s *Server, username string) *http.Cookie {
	t.Helper()
	if username == "" {
		username = testAdminUsername
	}
	raw := newToken()
	tokenHash := sha256.Sum256([]byte(raw))
	if s.db == nil {
		s.testSessionsMu.Lock()
		if s.testSessions == nil {
			s.testSessions = make(map[[32]byte]adminIdentity)
		}
		s.testSessions[tokenHash] = adminIdentity{
			Username:  username,
			TokenHash: tokenHash,
		}
		s.testSessionsMu.Unlock()
		return &http.Cookie{Name: sessionCookieName, Value: raw}
	}
	expiresAt := time.Now().UTC().Add(sessionTTL)
	if _, err := s.db.Exec(t.Context(), `INSERT INTO admin_sessions (token_hash, username, expires_at, user_agent)
		VALUES ($1, $2, $3, 'go-test')`, tokenHash[:], username, expiresAt); err != nil {
		t.Fatalf("seed test admin session: %v", err)
	}
	return &http.Cookie{Name: sessionCookieName, Value: raw}
}

func loginTestAdminCookie(t *testing.T, handler http.Handler, username, password string) *http.Cookie {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"username": username,
		"password": password,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(body))
	req.RemoteAddr = "198.51.100.10:12345"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/auth/login = %d %s", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			return c
		}
	}
	t.Fatal("login response did not set shen_session cookie")
	return nil
}

func recordAdminAPI(handler http.Handler, method, path string, cookie *http.Cookie, body any) *httptest.ResponseRecorder {
	var encoded []byte
	if body != nil {
		encoded, _ = json.Marshal(body)
	}
	request := httptest.NewRequest(method, path, bytes.NewReader(encoded))
	if cookie != nil {
		request.AddCookie(cookie)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Requested-With", "XMLHttpRequest")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func callAdminAPI(t *testing.T, handler http.Handler, method, path string, cookie *http.Cookie, body any, status int, output any) {
	t.Helper()
	response := recordAdminAPI(handler, method, path, cookie, body)
	if response.Code != status {
		t.Fatalf("%s %s: got %d body=%s", method, path, response.Code, response.Body.String())
	}
	if output != nil && json.Unmarshal(response.Body.Bytes(), output) != nil {
		t.Fatalf("%s %s returned invalid JSON: %s", method, path, response.Body.String())
	}
}
