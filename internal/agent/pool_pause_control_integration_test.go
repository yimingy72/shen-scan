package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"scanplatform/internal/control"
)

// One Agent.Run, the production Control handler and an isolated PG schema.
// Only registration's heartbeat cadence is shortened to keep this check small.
func TestAgentPoolPauseControlResume(t *testing.T) {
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
	schema := fmt.Sprintf("pool_pause_%d", time.Now().UnixNano())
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
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// A loopback-only task, never dispatched to an executor: the response is
	// gated after Control leases it. Private targets are also blocked by Agent.
	exec(`UPDATE worker_pool SET enabled=false;
		INSERT INTO runs(id,name,targets,modes,status) VALUES('pause-run','pause','["127.0.0.1"]','{port}','running');
		INSERT INTO tasks(id,run_id,type,payload,target_key,derived_key) VALUES('pause-task','pause-run','port',
		'{"targets":["127.0.0.1"],"ports":"1-65535","rate_pps":5000,"wait_seconds":15}','127.0.0.1','pause-task')`)
	type exchange struct {
		path, status, workerID, sessionID string
		out                               struct {
			HeartbeatResponse
			Task          *Task  `json:"task"`
			BlockedReason string `json:"blocked_reason"`
		}
	}
	events := make(chan exchange, 64)
	releaseClaim := make(chan struct{})
	handler := s.Handler()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		r.Header.Del("Accept-Encoding")
		recorded := httptest.NewRecorder()
		handler.ServeHTTP(recorded, r)
		if recorded.Code != http.StatusOK {
			t.Errorf("%s HTTP %d: %s", r.URL.Path, recorded.Code, recorded.Body.String())
		}
		if r.URL.Path == "/api/workers/register" {
			var out RegisterResponse
			if err := json.Unmarshal(recorded.Body.Bytes(), &out); err != nil {
				t.Error(err)
			}
			out.HeartbeatSeconds = 1
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		var request HeartbeatRequest
		_ = json.Unmarshal(raw, &request)
		x := exchange{path: r.URL.Path, status: request.Status, workerID: request.WorkerID, sessionID: request.SessionID}
		if err := json.Unmarshal(recorded.Body.Bytes(), &x.out); err != nil {
			t.Error(err)
		}
		select {
		case events <- x:
		case <-r.Context().Done():
			return
		}
		if x.out.Task != nil {
			select {
			case <-releaseClaim:
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(recorded.Code)
		_, _ = w.Write(recorded.Body.Bytes())
	}))
	defer server.Close()
	a := poolPauseTestAgent(t, server.URL)
	setAdmissionResourceFixture(a)
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- a.Run(runCtx) }()
	defer func() {
		cancel()
		close(releaseClaim)
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("Agent.Run did not exit after cancellation")
		}
	}()
	wait := func(description string, match func(exchange) bool) exchange {
		t.Helper()
		timer := time.NewTimer(4 * time.Second)
		defer timer.Stop()
		for {
			select {
			case x := <-events:
				t.Logf("%s status=%s action=%s reason=%q blocked=%s task=%v", x.path, x.status,
					x.out.Action, x.out.Reason, x.out.BlockedReason, x.out.Task != nil)
				if match(x) {
					return x
				}
			case <-timer.C:
				t.Fatalf("timed out waiting for %s", description)
			}
		}
	}
	paused := wait("pool drain", func(x exchange) bool { return x.out.Action == "drain" && x.out.Reason == "worker pool disabled" })
	// The next heartbeat proves that the first drain reached the same process.
	wait("paused snapshot", func(x exchange) bool { return x.status == "draining" })
	exec(`UPDATE workers SET maintenance=true WHERE id=$1`, paused.workerID)
	exec(`UPDATE worker_pool SET enabled=true,generation=generation+1`)
	wait("continue while paused", func(x exchange) bool { return x.status == "draining" && x.out.Action == "continue" })
	ready := wait("same Agent's ready heartbeat after continue", func(x exchange) bool { return x.status == "ready" && x.out.Action == "continue" })
	if ready.workerID != paused.workerID || ready.sessionID != paused.sessionID {
		t.Fatal("resume changed worker or session identity")
	}
	wait("maintenance claim fence", func(x exchange) bool { return x.out.BlockedReason == "worker_maintenance" && x.out.Task == nil })
	var status string
	var maintenance, noForcedDrain bool
	if err := db.QueryRow(ctx, `SELECT status,maintenance,NOT(spec ? 'drain_reason' OR spec ? 'termination_at') FROM workers WHERE id=$1`, paused.workerID).
		Scan(&status, &maintenance, &noForcedDrain); err != nil {
		t.Fatal(err)
	}
	if status != "ready" || !maintenance || !noForcedDrain {
		t.Fatal("pool resume changed maintenance or forced-drain state")
	}
	exec(`UPDATE workers SET maintenance=false WHERE id=$1`, paused.workerID)
	claimed := wait("resumed Run to claim queued task", func(x exchange) bool { return x.out.Task != nil })
	if claimed.out.Task.ID != "pause-task" || claimed.out.Task.AttemptNo != 1 {
		t.Fatal("unexpected resumed claim")
	}
	var workerID, sessionID, state string
	var activeQuotas int
	if err := db.QueryRow(ctx, `SELECT worker_id,session_id,state,(SELECT count(*) FROM target_quotas WHERE worker_id=$1 AND state='active')
		FROM tasks WHERE id='pause-task'`, paused.workerID).Scan(&workerID, &sessionID, &state, &activeQuotas); err != nil {
		t.Fatal(err)
	}
	if workerID != paused.workerID || sessionID != paused.sessionID || state != "leased" || activeQuotas == 0 {
		t.Fatalf("claim identity/state/quota: worker=%q want=%q session=%q want=%q state=%q active_quotas=%d",
			workerID, paused.workerID, sessionID, paused.sessionID, state, activeQuotas)
	}
	t.Logf("same worker/session resumed; persisted task=%s attempt=%d state=%s active_quotas=%d; maintenance fence preserved",
		claimed.out.Task.ID, claimed.out.Task.AttemptNo, state, activeQuotas)
}
