package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"scanplatform/internal/webevidence"
	"strings"
	"testing"
)

func TestPostgresRuntimeCapabilityHeartbeat(t *testing.T) {
	s, h := newPolicyTestServer(t, "runtime_capability")
	call := func(path, token string, body any, want int) []byte {
		t.Helper()
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", path, bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s HTTP=%d want=%d body=%s", path, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	var worker struct {
		ID    string `json:"worker_id"`
		Token string `json:"worker_token"`
	}
	initial := webevidence.BrowserCapability{JSDOM: &webevidence.RendererCapability{Engine: "chrome", Ready: true, Version: "Chrome fixture"}, Screenshot: &webevidence.RendererCapability{Engine: "obscura", UnavailableReason: "not installed"}}
	initial.Summarize()
	initial.Ready = true // inconsistent registration must be normalized like heartbeat
	spec := struct {
		webevidence.BrowserCapability
		WorkerLabel string `json:"worker_label"`
	}{initial, "keep unrelated spec"}
	if err := json.Unmarshal(call("/api/workers/register", "join-policy", map[string]any{"instance_id": "runtime-capability", "hostname": "local", "session_id": "runtime", "spec": spec}, 200), &worker); err != nil {
		t.Fatal(err)
	}
	readSpec := func() []byte {
		t.Helper()
		var raw []byte
		if err := s.db.QueryRow(context.Background(), `SELECT spec FROM workers WHERE id=$1`, worker.ID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var stored struct {
			WorkerLabel string `json:"worker_label"`
		}
		if err := json.Unmarshal(raw, &stored); err != nil {
			t.Fatal(err)
		}
		if stored.WorkerLabel != spec.WorkerLabel {
			t.Fatalf("unrelated spec lost: %s", raw)
		}
		return raw
	}
	read := func() webevidence.BrowserCapability {
		t.Helper()
		var status webevidence.BrowserCapability
		if err := json.Unmarshal(readSpec(), &status); err != nil {
			t.Fatal(err)
		}
		return status
	}
	heartbeat := func(status webevidence.BrowserCapability, want int) {
		call("/api/workers/heartbeat", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "runtime", "status": "ready", "metrics": map[string]any{}, "browser_status": status}, want)
	}
	if status := read(); status.Ready || !status.JSDOM.Ready || status.Screenshot.Ready {
		t.Fatalf("registered runtimes changed: %+v", status)
	}
	initial.Screenshot.Ready = true
	initial.Screenshot.Version = "Obscura fixture"
	initial.Screenshot.UnavailableReason = ""
	initial.Summarize()
	heartbeat(initial, 200)
	if status := read(); !status.Ready || status.Screenshot.Version != "Obscura fixture" || status.Version != initial.Version || status.UnavailableReason != "" {
		t.Fatalf("recovery lost runtime or retained stale diagnostics: %+v", status)
	}
	t.Logf("recovered capability: %s", readSpec())
	// Heartbeats that do not report capabilities must preserve the whole group,
	// including version and both nested runtime states, as well as unrelated spec.
	before := readSpec()
	withoutStatus := map[string]any{"worker_id": worker.ID, "session_id": "runtime", "status": "ready", "metrics": map[string]any{}}
	call("/api/workers/heartbeat", worker.Token, withoutStatus, 200)
	if after := readSpec(); !bytes.Equal(before, after) {
		t.Fatalf("heartbeat without browser_status changed spec: before=%s after=%s", before, after)
	}
	withoutStatus["browser_status"] = nil
	call("/api/workers/heartbeat", worker.Token, withoutStatus, 200)
	if after := readSpec(); !bytes.Equal(before, after) {
		t.Fatalf("null browser_status changed spec: before=%s after=%s", before, after)
	}
	for _, test := range []struct{ engine, version, reason string }{
		{"chrome", strings.Repeat("v", 129), ""}, {"obscura", "", strings.Repeat("r", 513)}, {strings.Repeat("e", 1024), "", ""},
	} {
		bad := webevidence.BrowserCapability{JSDOM: &webevidence.RendererCapability{Engine: test.engine, Version: test.version, UnavailableReason: test.reason}}
		heartbeat(bad, 400)
		call("/api/workers/register", "join-policy", map[string]any{"instance_id": "invalid-runtime", "hostname": "local", "session_id": "runtime", "spec": bad}, 400)
	}
	// Keep useful diagnostics from old Agents without treating them as proof of
	// either runtime; missing nested fields also clear stale separate readiness.
	heartbeat(webevidence.BrowserCapability{UnavailableReason: "system Chrome missing"}, 200)
	if status := read(); status.Ready || status.UnavailableReason != "system Chrome missing" || status.Version != "" || status.JSDOM != nil || status.Screenshot != nil {
		t.Fatalf("legacy failure diagnostic changed: %+v", status)
	}
	t.Logf("legacy replacement: %s", readSpec())
	// A legacy heartbeat is accepted, but cannot retain stale separate readiness.
	heartbeat(webevidence.BrowserCapability{Ready: true, Version: "Chrome legacy"}, 200)
	if status := read(); status.Ready || status.JSDOM != nil || status.Screenshot != nil || !strings.Contains(status.UnavailableReason, "unknown") {
		t.Fatalf("legacy payload inferred two runtimes: %+v", status)
	}
	call("/api/workers/register", "join-policy", map[string]any{"instance_id": "legacy-runtime", "hostname": "local", "session_id": "runtime", "spec": map[string]any{"browser_ready": true, "browser_version": "Chrome legacy"}}, 200)
	initial.JSDOM.Ready = false
	initial.JSDOM.UnavailableReason = "Chrome removed"
	initial.Ready = true // inconsistent summary must be made conservative
	heartbeat(initial, 200)
	if status := read(); status.Ready || status.JSDOM.Ready || !status.Screenshot.Ready || !strings.Contains(status.UnavailableReason, "Chrome removed") {
		t.Fatalf("mixed readiness lost: %+v", status)
	}
}
