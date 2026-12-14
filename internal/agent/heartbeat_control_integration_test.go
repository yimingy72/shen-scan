//go:build linux

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"scanplatform/internal/control"
)

// Use the production producer, encoder, route, authentication and PostgreSQL
// write together. The resource values are controlled; the heartbeat is not a
// second handwritten copy of the producer's metric list.
func TestAgentHeartbeatControlContract(t *testing.T) {
	databaseURL := os.Getenv("CONTROL_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("CONTROL_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := fmt.Sprintf("heartbeat_contract_%d", time.Now().UnixNano())
	if _, err = admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
	u, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	t.Setenv("SCAN_ADMIN_USERNAME", "admin")
	t.Setenv("SCAN_ADMIN_PASSWORD", "agent-fixture-admin-pass-123")
	s, err := control.New(ctx, u.String(), "fixture-join")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	db, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(ctx, "UPDATE worker_pool SET enabled=true"); err != nil {
		t.Fatal(err)
	}
	type exchange struct {
		request, response []byte
		status            int
	}
	exchanges := make(chan exchange, 1)
	handler := s.Handler()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/workers/heartbeat" {
			handler.ServeHTTP(w, r)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		r.Header.Del("Accept-Encoding") // Keep the recorded error JSON readable.
		recorded := httptest.NewRecorder()
		handler.ServeHTTP(recorded, r)
		exchanges <- exchange{raw, bytes.Clone(recorded.Body.Bytes()), recorded.Code}
		for name, values := range recorded.Header() {
			w.Header()[name] = values
		}
		w.WriteHeader(recorded.Code)
		_, _ = w.Write(recorded.Body.Bytes())
	}))
	defer server.Close()
	t.Setenv("WEB_PROBE_BINARY", filepath.Join(t.TempDir(), "no-helper-needed"))
	a, err := New(Config{
		ControlURL: server.URL, JoinToken: "fixture-join", InstanceID: "i-heartbeat-contract",
		Hostname: "local-heartbeat", SessionID: "heartbeat-session", AgentVersion: "fixture",
		PortExecutor: "connect", MetadataURL: "off", NmapBinary: filepath.Join(t.TempDir(), "no-nmap-needed"),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	registered, err := a.register(ctx)
	if err != nil {
		t.Fatal(err)
	}
	a.workerID = registered.WorkerID
	type stored struct {
		Heartbeat time.Time
		Status    string
		Metrics   map[string]float64
	}
	load := func() stored {
		t.Helper()
		var out stored
		var metrics []byte
		if err := db.QueryRow(ctx, "SELECT last_heartbeat,status,metrics FROM workers WHERE id=$1", a.workerID).Scan(&out.Heartbeat, &out.Status, &metrics); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(metrics, &out.Metrics); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := load(); len(got.Metrics) != 0 || got.Status != "ready" {
		t.Fatalf("registration state: %+v", got)
	}
	var actualPayload []byte
	for _, tc := range []struct {
		name                          string
		available                     float64
		reclaimed                     int64
		ordinaryPaused, browserPaused float64
	}{
		{"zero_metrics", 1100, 0, 0, 0},
		{"browser_pressure", 700, 3, 0, 1},
		{"all_memory_pressure", 170, 5, 1, 1},
		{"recovered", 1100, 5, 0, 0},
	} {
		a.resources.mu.Lock()
		a.resources.cpuKnown, a.resources.agentKnown, a.resources.memoryKnown = true, true, true
		a.resources.memoryTotal, a.resources.memoryAvailable, a.resources.minMemoryAvailable = 1737, tc.available, tc.available
		a.resources.mu.Unlock()
		a.idleHelpersReclaimed.Store(tc.reclaimed)
		before := load()
		a.sendHeartbeat(ctx, func() { t.Error("unexpected stop") })
		x := <-exchanges
		after := load()
		if actualPayload == nil {
			// Only the body is recorded, never the registered bearer credential.
			t.Logf("actual Agent heartbeat body: %s", x.request)
		}
		t.Logf("%s HTTP=%d response=%s before=%s/%v after=%s/%v", tc.name, x.status, x.response,
			before.Heartbeat.Format(time.RFC3339Nano), before.Metrics, after.Heartbeat.Format(time.RFC3339Nano), after.Metrics)
		if x.status != http.StatusOK {
			if !reflect.DeepEqual(before, after) {
				t.Error("rejected heartbeat changed persisted state")
			}
			t.Fatalf("actual Agent heartbeat rejected: HTTP %d %s", x.status, x.response)
		}
		var sent struct {
			Metrics map[string]float64 `json:"metrics"`
		}
		if err := json.Unmarshal(x.request, &sent); err != nil {
			t.Fatal(err)
		}
		if !after.Heartbeat.After(before.Heartbeat) || !reflect.DeepEqual(after.Metrics, sent.Metrics) || after.Status != "ready" {
			t.Fatal("heartbeat did not atomically advance/persist the complete producer payload")
		}
		for key, want := range map[string]float64{"idle_helpers_reclaimed_total": float64(tc.reclaimed), "browser_memory_paused": tc.browserPaused, "admission_paused": tc.ordinaryPaused} {
			if got, exists := after.Metrics[key]; !exists || got != want {
				t.Fatalf("%s=%v exists=%v want=%v", key, got, exists, want)
			}
		}
		actualPayload = x.request
	}

	// Derive old/invalid senders from the actual complete producer payload, so
	// this cannot silently omit a future unconditional producer field.
	mutate := func(metric, value string) []byte {
		t.Helper()
		var body map[string]json.RawMessage
		var metrics map[string]json.RawMessage
		if err := json.Unmarshal(actualPayload, &body); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(body["metrics"], &metrics); err != nil {
			t.Fatal(err)
		}
		if metric == "legacy" {
			delete(metrics, "idle_helpers_reclaimed_total")
			delete(metrics, "browser_memory_paused")
		} else {
			metrics[metric] = json.RawMessage(value)
		}
		raw, err := json.Marshal(metrics)
		if err != nil {
			t.Fatal(err)
		}
		body["metrics"] = raw
		raw, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	send := func(raw []byte, token string) exchange {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/api/workers/heartbeat", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		response, err := a.client.control.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		return <-exchanges
	}
	for _, raw := range [][]byte{mutate("legacy", ""), mutate("idle_helpers_reclaimed_total", "1000000000")} {
		before := load()
		x := send(raw, a.client.workerToken)
		after := load()
		var sent struct {
			Metrics map[string]float64 `json:"metrics"`
		}
		_ = json.Unmarshal(raw, &sent)
		if x.status != http.StatusOK || !after.Heartbeat.After(before.Heartbeat) || !reflect.DeepEqual(after.Metrics, sent.Metrics) {
			t.Fatalf("legacy/counter boundary not accepted: HTTP %d %s", x.status, x.response)
		}
		t.Logf("legacy/boundary HTTP=%d persisted_metrics=%d", x.status, len(after.Metrics))
	}
	for _, tc := range []struct{ name, metric, value string }{
		{"unknown", "future_unregistered_metric", "0"},
		{"counter_negative", "idle_helpers_reclaimed_total", "-1"},
		{"counter_fraction", "idle_helpers_reclaimed_total", "0.5"},
		{"counter_overflow", "idle_helpers_reclaimed_total", "1000000001"},
		{"gauge_negative", "browser_memory_paused", "-1"},
		{"gauge_fraction", "browser_memory_paused", "0.5"},
		{"gauge_overflow", "browser_memory_paused", "2"},
		{"wrong_string", "browser_memory_paused", `"1"`},
		{"wrong_bool", "browser_memory_paused", "false"},
		{"wrong_null", "idle_helpers_reclaimed_total", "null"},
		{"wrong_array", "idle_helpers_reclaimed_total", "[]"},
		{"wrong_object", "idle_helpers_reclaimed_total", "{}"},
		{"nonfinite_overflow", "idle_helpers_reclaimed_total", "1e400"},
		{"existing_metric_range", "cpu_percent", "101"},
		{"metrics_size", strings.Repeat("x", 4097), "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := load()
			x := send(mutate(tc.metric, tc.value), a.client.workerToken)
			if x.status != http.StatusBadRequest || !reflect.DeepEqual(before, load()) {
				t.Fatalf("bad heartbeat must reject without write: HTTP %d %s", x.status, x.response)
			}
			t.Logf("HTTP=%d error=%s persisted_state_unchanged=true", x.status, x.response)
		})
	}
	for _, tc := range []struct {
		name   string
		raw    []byte
		token  string
		status int
	}{
		{"missing_token", actualPayload, "", 401},
		{"join_not_worker_token", actualPayload, "fixture-join", 401},
		{"wrong_session", bytes.Replace(actualPayload, []byte("heartbeat-session"), []byte("wrong-session"), 1), a.client.workerToken, 401},
		{"nonfinite_syntax", bytes.Replace(mutate("idle_helpers_reclaimed_total", "0"), []byte(`"idle_helpers_reclaimed_total":0`), []byte(`"idle_helpers_reclaimed_total":NaN`), 1), a.client.workerToken, 400},
		{"body_limit", bytes.Replace(actualPayload, []byte(`"status":"ready"`), []byte(`"status":"`+strings.Repeat("r", 8<<20)+`"`), 1), a.client.workerToken, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := load()
			x := send(tc.raw, tc.token)
			if x.status != tc.status || !reflect.DeepEqual(before, load()) {
				t.Fatalf("invalid envelope must reject without write: HTTP %d %s", x.status, x.response)
			}
			t.Logf("HTTP=%d error=%s persisted_state_unchanged=true", x.status, x.response)
		})
	}
}
