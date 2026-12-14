package control

import (
	"net/http"
	"testing"
)

func TestPlatformAuthBoundaries(t *testing.T) {
	server, handler := newPolicyTestServer(t, "platform_auth")
	adminCookie := loginTestAdminCookie(t, handler, testAdminUsername, testAdminPassword)
	register := map[string]any{"instance_id": "auth-fixture", "hostname": "fixture", "session_id": "fixture-session"}
	var worker struct {
		ID    string `json:"worker_id"`
		Token string `json:"worker_token"`
	}
	callAPI(t, handler, http.MethodPost, "/api/workers/register", "join-policy", register, http.StatusOK, &worker)
	for _, token := range []string{"", "invalid-fixture", "admin-policy", testAdminPassword, "join-policy", worker.Token} {
		for _, path := range []string{"/api/worker-pool", "/api/runs?summary=true", "/api/observations/missing/screenshot", "/api/observations/missing/screenshot?thumbnail=true"} {
			callAPI(t, handler, http.MethodGet, path, token, nil, http.StatusUnauthorized, nil)
		}
	}
	for _, path := range []string{"/api/worker-pool", "/api/runs?summary=true"} {
		callAdminAPI(t, handler, http.MethodGet, path, adminCookie, nil, http.StatusOK, nil)
	}
	// Query parameters never authenticate protected data or images.
	callAPI(t, handler, http.MethodGet, "/api/observations/missing/screenshot?token=admin-policy", "", nil, http.StatusUnauthorized, nil)
	callAdminAPI(t, handler, http.MethodGet, "/api/observations/missing/screenshot", adminCookie, nil, http.StatusNotFound, nil)
	for _, token := range []string{"", "invalid-fixture", "admin-policy", adminCookie.Value, worker.Token} {
		callAPI(t, handler, http.MethodPost, "/api/workers/register", token, register, http.StatusUnauthorized, nil)
	}
	heartbeat := map[string]any{"worker_id": worker.ID, "session_id": "fixture-session", "status": "ready"}
	for _, token := range []string{"", "invalid-fixture", "admin-policy", adminCookie.Value, "join-policy"} {
		callAPI(t, handler, http.MethodPost, "/api/workers/heartbeat", token, heartbeat, http.StatusUnauthorized, nil)
	}
	callAPI(t, handler, http.MethodPost, "/api/workers/heartbeat", worker.Token, heartbeat, http.StatusOK, nil)
	heartbeat["session_id"] = "wrong-session"
	callAPI(t, handler, http.MethodPost, "/api/workers/heartbeat", worker.Token, heartbeat, http.StatusUnauthorized, nil)
	_ = server
}
