package cloud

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
	"testing"
	"time"

	"github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	"github.com/jackc/pgx/v5/pgxpool"
	"scanplatform/internal/agent"
	"scanplatform/internal/control"
)

// Real Agent.Run -> authenticated Control HTTP -> PG -> production cloud
// reconciliation. Only the heartbeat cadence, stored timestamp ages and cloud
// transport are fixtures; no actual cloud endpoint can be called.
func TestAgentHeartbeatKeepsCloudWorkerHealthy(t *testing.T) {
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
	schema := fmt.Sprintf("heartbeat_cloud_%d", time.Now().UnixNano())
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
	t.Setenv("SCAN_ADMIN_USERNAME", cloudTestAdminUsername)
	t.Setenv("SCAN_ADMIN_PASSWORD", cloudTestAdminPassword)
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
	if _, err = db.Exec(ctx, cloudSchema); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "UPDATE worker_pool SET enabled=true,desired_workers=1"); err != nil {
		t.Fatal(err)
	}
	type heartbeat struct {
		status int
		body   []byte
	}
	heartbeats := make(chan heartbeat, 8)
	handler := s.Handler()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("Accept-Encoding")
		recorded := httptest.NewRecorder()
		handler.ServeHTTP(recorded, r)
		body := bytes.Clone(recorded.Body.Bytes())
		if r.URL.Path == "/api/workers/register" && recorded.Code == http.StatusOK {
			var registered agent.RegisterResponse
			if err := json.Unmarshal(body, &registered); err != nil {
				t.Error(err)
			}
			registered.HeartbeatSeconds = 1 // Test cadence only; production still advertises 10s.
			body, _ = json.Marshal(registered)
		}
		for name, values := range recorded.Header() {
			w.Header()[name] = values
		}
		w.WriteHeader(recorded.Code)
		_, _ = w.Write(body)
		if r.URL.Path == "/api/workers/heartbeat" {
			heartbeats <- heartbeat{recorded.Code, body}
		}
	}))
	defer server.Close()
	t.Setenv("WEB_PROBE_BINARY", filepath.Join(t.TempDir(), "no-helper-needed"))
	a, err := agent.New(agent.Config{
		ControlURL: server.URL, JoinToken: "fixture-join", InstanceID: "i-heartbeat-fixture",
		Hostname: "heartbeat-fixture", SessionID: "heartbeat-cloud-session", AgentVersion: "fixture",
		PortExecutor: "connect", MetadataURL: "off", NmapBinary: filepath.Join(t.TempDir(), "no-nmap-needed"),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Construct Agent's real loopback transport before installing the fixture
	// that intercepts every SDK request, including endpoint discovery.
	cfg := fixtureAccount()
	cfg.poolID = "heartbeat-fixture-pool"
	instance := ecs.Instance{
		InstanceId: "i-heartbeat-fixture", Status: "Running", CreationTime: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		Tags: ecs.TagsInDescribeInstances{Tag: []ecs.Tag{{TagKey: poolTag, TagValue: cfg.poolID}}},
	}
	instanceJSON, err := json.Marshal(map[string]any{"Instances": map[string]any{"Instance": []ecs.Instance{instance}}})
	if err != nil {
		t.Fatal(err)
	}
	deletes, creates := 0, 0
	useCloudFixture(t, func(r *http.Request) (*http.Response, error) {
		switch r.URL.Query().Get("Action") {
		case "DescribeInstances":
			return cloudFixtureResponse(string(instanceJSON)), nil
		case "DeleteInstances":
			deletes++
			if r.URL.Query().Get("InstanceId.1") != instance.InstanceId {
				t.Error("delete changed instance identity")
			}
			return cloudFixtureResponse(`{"RequestId":"fixture-delete"}`), nil
		case "RunInstances":
			creates++
			return nil, fmt.Errorf("unexpected fixture create")
		default:
			return successfulCloudResponse(r)
		}
	})
	ec, cm, vp, err := newAliyunClients(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := controller{cfg: cfg, db: db, server: s, ecs: ec, cms: cm, vpc: vp}
	reconcile := func(wantHealthy, wantDeletes int, wantReason string) {
		t.Helper()
		if err := c.reconcileAliyun(ctx, control.Pool{Enabled: true, DesiredWorkers: 1, Generation: 1}); err != nil {
			t.Fatal(err)
		}
		var healthy int
		var reason, poolError string
		if err := db.QueryRow(ctx, "SELECT healthy_workers,error FROM worker_pool WHERE singleton").Scan(&healthy, &poolError); err != nil {
			t.Fatal(err)
		}
		// Describe refreshes cloud_instances.details; workers.spec retains the
		// actual drain instruction across reconciliation passes.
		if err := db.QueryRow(ctx, "SELECT COALESCE(spec->>'drain_reason','') FROM workers WHERE instance_id=$1", instance.InstanceId).Scan(&reason); err != nil {
			t.Fatal(err)
		}
		if healthy != wantHealthy || deletes != wantDeletes || creates != 0 || reason != wantReason || poolError != "" {
			t.Fatalf("healthy=%d deletes=%d creates=%d reason=%q pool_error=%q", healthy, deletes, creates, reason, poolError)
		}
		t.Logf("cloud healthy=%d fake_deletes=%d fake_creates=%d worker_reason=%q", healthy, deletes, creates, reason)
	}
	ageHeartbeat := func(seconds int) {
		t.Helper()
		if _, err := db.Exec(ctx, "UPDATE workers SET last_heartbeat=now()-make_interval(secs => $1) WHERE instance_id=$2", float64(seconds), instance.InstanceId); err != nil {
			t.Fatal(err)
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	done := make(chan error, 1)
	go func() { done <- a.Run(runCtx) }()
	stopped := false
	defer func() {
		cancel()
		if !stopped {
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("Agent did not stop")
			}
		}
	}()
	var previous time.Time
	for round := 0; round < 3; round++ {
		select {
		case h := <-heartbeats:
			if h.status != http.StatusOK {
				t.Fatalf("real Agent heartbeat HTTP=%d body=%s", h.status, h.body)
			}
		case <-runCtx.Done():
			t.Fatal("timed out waiting for actual Agent heartbeat")
		}
		var last time.Time
		var metrics []byte
		if err := db.QueryRow(ctx, "SELECT last_heartbeat,metrics FROM workers WHERE instance_id=$1", instance.InstanceId).Scan(&last, &metrics); err != nil {
			t.Fatal(err)
		}
		var values map[string]float64
		if err := json.Unmarshal(metrics, &values); err != nil {
			t.Fatal(err)
		}
		_, counter := values["idle_helpers_reclaimed_total"]
		_, gauge := values["browser_memory_paused"]
		if !last.After(previous) || !counter || !gauge {
			t.Fatal("complete actual heartbeat did not advance/persist")
		}
		previous = last
		t.Logf("heartbeat %d HTTP=200 last_heartbeat=%s metrics=%d", round+1, last.UTC().Format(time.RFC3339Nano), len(values))
		reconcile(1, 0, "")
		ageHeartbeat(int(control.WorkerHeartbeatTimeout.Seconds()) - 1)
		reconcile(1, 0, "") // Existing 90s deadline has not expired.
	}
	cancel()
	select {
	case err := <-done:
		stopped = true
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Agent cancellation did not finish")
	}
	server.Close() // Finish any in-flight HTTP handler before aging the stopped worker.
	// No 90-second sleep and no changed production timeout: move only this
	// fixture's stored timestamp across the SQL deadline.
	ageHeartbeat(int(control.WorkerHeartbeatTimeout.Seconds()) + 1)
	reconcile(0, 1, "worker heartbeat lost")
	reconcile(0, 1, "worker heartbeat lost") // Existing delete operation stays idempotent.
	var completed int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM cloud_operations WHERE operation='delete' AND state='done'").Scan(&completed); err != nil || completed != 1 {
		t.Fatalf("delete operation count=%d err=%v", completed, err)
	}
}
