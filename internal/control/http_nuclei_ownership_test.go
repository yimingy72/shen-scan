package control

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"scanplatform/internal/httpcredit"
)

// The existing integration seam rewrites one declared endpoint to its owned
// loopback listener. Admit only that origin through real PG admission while
// asserting that the ordinary production handler still rejects it. No owner,
// quota, result or stop proof is fabricated; the normal state machine runs.
func integrationOwnedHTTPAdmission(t *testing.T, production *Server, host string, port int, next http.Handler) http.Handler {
	t.Helper()
	owned := &Server{db: production.db, allowLocal: true}
	routes := http.NewServeMux()
	routes.HandleFunc("POST /api/tasks/{id}/http-ownership", owned.worker(owned.httpOwnership))
	routes.HandleFunc("POST /api/tasks/{id}/http-permit", owned.worker(owned.httpPermit))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ownership := strings.HasSuffix(r.URL.Path, "/http-ownership")
		if !ownership && !strings.HasSuffix(r.URL.Path, "/http-permit") {
			next.ServeHTTP(w, r)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4097))
		valid := false
		guardMessage := "connect IP is not authorized"
		if ownership {
			var req httpcredit.OwnershipRequest
			valid = json.Unmarshal(raw, &req) == nil && req.IP == host && req.Host == host && req.Port == port
			guardMessage = "ownership IP is not authorized"
		} else {
			var req httpPermitRequest
			valid = json.Unmarshal(raw, &req) == nil && req.ConnectIP == host && req.Host == host && req.Port == port
		}
		if err != nil || len(raw) > 4096 || !valid {
			http.Error(w, "fixture HTTP origin mismatch", http.StatusBadRequest)
			return
		}
		protected := r.Clone(r.Context())
		protected.Header.Del("Accept-Encoding")
		protected.Body = io.NopCloser(bytes.NewReader(raw))
		check := httptest.NewRecorder()
		production.Handler().ServeHTTP(check, protected)
		if check.Code != http.StatusBadRequest || !strings.Contains(check.Body.String(), guardMessage) {
			t.Errorf("production HTTP guard changed: %d %s", check.Code, check.Body.String())
			http.Error(w, "production HTTP guard changed", http.StatusInternalServerError)
			return
		}
		local := r.Clone(r.Context())
		local.Body = io.NopCloser(bytes.NewReader(raw))
		routes.ServeHTTP(w, local)
	})
}
